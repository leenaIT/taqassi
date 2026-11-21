"""Run the installed scanners without executing or importing uploaded files."""

from __future__ import annotations

import json
import importlib.util
import math
import os
import signal
import stat
import sysconfig
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
from typing import Any

from .normalizer import normalize_reports

SCANNER_TIMEOUT_SECONDS = 120
SCANNER_ENV = {
    "GIT_CEILING_DIRECTORIES": str(Path(__file__).resolve().parents[2] / ".pythonlibs"),
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
    "SEMGREP_SEND_METRICS": "off",
}
SEMGREP_HELPERS = ("semgrep", "pysemgrep", "python3", "python", "git", "sh", "uname")
TOOL_NAMES = ("semgrep", "bandit", "gitleaks", "osv")
UNTRUSTED_CONFIG_NAMES = frozenset({
    ".semgrepignore", ".gitleaks.toml", ".gitleaksignore",
    "osv-scanner.toml", ".bandit", "pyproject.toml", "setup.cfg", "tox.ini",
    "bandit.yaml", "bandit.yml", ".bandit.yaml", ".bandit.yml",
})


def remove_uploaded_scanner_configs(project_root: Path) -> int:
    """Remove configs only from the extracted copy, using no-follow directory FDs.

    Extraction already rejects symbolic links. Reject them here too rather than
    traversing a link if this helper is ever used on a different input tree.
    No uploaded program or configuration is executed or imported.
    """
    removed = 0
    root_fd = os.open(project_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for _, directories, files, directory_fd in os.fwalk(
            ".", topdown=True, follow_symlinks=False, dir_fd=root_fd
        ):
            for name in directories + files:
                if stat.S_ISLNK(os.stat(name, dir_fd=directory_fd, follow_symlinks=False).st_mode):
                    raise ValueError("Symbolic links are not permitted in the scan copy.")
            for name in files:
                if name in UNTRUSTED_CONFIG_NAMES:
                    os.unlink(name, dir_fd=directory_fd)
                    removed += 1
    finally:
        os.close(root_fd)
    return removed


def _prepare_scanner_environment(output_dir: Path) -> dict[str, str]:
    helper_dir = output_dir / "bin"
    home_dir = output_dir / "home"
    helper_dir.mkdir(parents=True, exist_ok=True)
    home_dir.mkdir(parents=True, exist_ok=True)
    for name in SEMGREP_HELPERS:
        executable = shutil.which(name)
        if executable:
            link = helper_dir / name
            if not link.exists():
                link.symlink_to(executable)

    # Replit installs packages outside the interpreter's system purelib directory.
    # Resolve trusted installed packages instead of inheriting an arbitrary PYTHONPATH.
    package_paths = [sysconfig.get_paths()["purelib"]]
    for package in ("semgrep", "bandit"):
        spec = importlib.util.find_spec(package)
        if spec and spec.submodule_search_locations:
            package_paths.extend(
                str(Path(location).resolve().parent)
                for location in spec.submodule_search_locations
            )

    environment = {
        "PATH": str(helper_dir),
        "PYTHONPATH": os.pathsep.join(dict.fromkeys(package_paths)),
        "HOME": str(home_dir),
        "TMPDIR": str(output_dir),
        "TMP": str(output_dir),
        "TEMP": str(output_dir),
        **SCANNER_ENV,
    }
    for key in ("LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"):
        if key in os.environ:
            environment[key] = os.environ[key]
    return environment


def _run_process(
    command: list[str],
    timeout: int,
    *,
    cwd: Path,
    environment: dict[str, str],
) -> int:
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
        start_new_session=(os.name == "posix"),
    )
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            process.kill()
        process.wait()
        raise


def _run_report(
    tool: str,
    command: list[str],
    report_path: Path,
    environment: dict[str, str],
    timeout_seconds: int = SCANNER_TIMEOUT_SECONDS,
) -> tuple[str, str, Any | None]:
    if not Path(command[0]).is_absolute() and shutil.which(command[0]) is None:
        return "failed", "Scanner executable is unavailable.", None
    try:
        exit_code = _run_process(
            command,
            timeout_seconds,
            cwd=report_path.parent,
            environment=environment,
        )
    except subprocess.TimeoutExpired:
        return "timeout", f"Scanner exceeded the {timeout_seconds}-second limit.", None
    except OSError:
        return "failed", "Scanner could not be started.", None

    if not report_path.is_file():
        return "failed", f"{tool} did not produce a JSON report.", None
    try:
        with report_path.open(encoding="utf-8") as source:
            report = json.load(source)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return "failed", f"{tool} produced an unreadable JSON report.", None

    if tool == "semgrep":
        valid = isinstance(report, dict) and isinstance(report.get("results"), list)
        has_errors = bool(report.get("errors")) if isinstance(report, dict) else True
        allowed_exit_codes = {0}
    elif tool == "bandit":
        valid = (
            isinstance(report, dict)
            and isinstance(report.get("results"), list)
            and isinstance(report.get("errors"), list)
        )
        has_errors = bool(report.get("errors")) if isinstance(report, dict) else True
        allowed_exit_codes = {0, 1}
    elif tool == "gitleaks":
        valid = isinstance(report, list)
        has_errors = False
        allowed_exit_codes = {0, 1}
    else:
        valid = isinstance(report, dict) and isinstance(report.get("results"), list)
        has_errors = False
        allowed_exit_codes = {0, 1}

    if not valid:
        return "failed", f"{tool} JSON report had an unexpected format.", None
    if exit_code not in allowed_exit_codes or has_errors:
        return "failed", f"{tool} exited unsuccessfully (code {exit_code}).", report
    if tool in {"bandit", "gitleaks", "osv"} and exit_code == 1:
        # These tools use exit code 1 when their JSON report contains findings.
        has_findings = bool(report) if tool == "gitleaks" else bool(report.get("results"))
        if not has_findings:
            return "failed", f"{tool} exited unsuccessfully (code 1).", report
    return "ok", "", report


def _run_one_tool(
    tool: str,
    project_root: Path,
    output_dir: Path,
    environment: dict[str, str],
) -> tuple[str, dict[str, str], Any | None]:
    if tool == "semgrep":
        report_path = output_dir / "semgrep.json"
        command = [
            "semgrep", "scan", "--metrics=off", "--disable-version-check",
            "--no-git-ignore", "--config",
            str(Path(__file__).with_name("semgrep_rules.yaml")),
            "--json", "--output", str(report_path), str(project_root),
        ]
        status, message, report = _run_report(tool, command, report_path, environment)
    elif tool == "bandit":
        report_path = output_dir / "bandit.json"
        command = [
            shutil.which("bandit") or "bandit",
            "-r", str(project_root), "-f", "json", "-o", str(report_path),
        ]
        status, message, report = _run_report(tool, command, report_path, environment)
    elif tool == "gitleaks":
        report_path = output_dir / "gitleaks.json"
        command = [
            shutil.which("gitleaks") or "gitleaks",
            "dir", str(project_root), "--no-banner", "--redact",
            "--report-format", "json", "--report-path", str(report_path),
        ]
        status, message, report = _run_report(tool, command, report_path, environment)
    else:
        manifests = sorted(project_root.rglob("requirements*.txt"))
        if not manifests:
            return "skipped", {"status": "skipped", "message": "No supported requirements manifest was found."}, None
        reports: list[dict[str, Any]] = []
        deadline = time.monotonic() + SCANNER_TIMEOUT_SECONDS
        for index, manifest in enumerate(manifests):
            remaining = math.ceil(deadline - time.monotonic())
            if remaining <= 0:
                return "timeout", {
                    "status": "timeout",
                    "message": f"Scanner exceeded the {SCANNER_TIMEOUT_SECONDS}-second limit.",
                }, (
                    {"results": [r for report_data in reports for r in report_data.get("results", [])]}
                    if reports else None
                )
            report_path = output_dir / f"osv-{index}.json"
            command = [
                shutil.which("osv-scanner") or "osv-scanner",
                "scan", "source", "--lockfile", str(manifest),
                "--no-resolve", "--no-call-analysis=all", "--format", "json",
                "--output", str(report_path),
            ]
            status, message, report = _run_report(
                tool,
                command,
                report_path,
                environment,
                timeout_seconds=remaining,
            )
            if report is not None:
                reports.append(report)
            if status != "ok":
                return status, {"status": status, "message": message}, (
                    {"results": [r for report_data in reports for r in report_data.get("results", [])]}
                    if reports else None
                )
        report = {"results": [r for report_data in reports for r in report_data.get("results", [])]}
        return "ok", {"status": "ok", "message": ""}, report

    return status, {"status": status, "message": message}, report


def run_scanners(project_root: Path, output_dir: Path) -> dict[str, Any]:
    """Run scanners independently; one tool's failure does not hide others."""
    remove_uploaded_scanner_configs(project_root)
    project_root = project_root.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    environment = _prepare_scanner_environment(output_dir)
    reports: dict[str, Any] = {}
    tools: dict[str, dict[str, str]] = {}
    with ThreadPoolExecutor(max_workers=len(TOOL_NAMES)) as executor:
        futures = {
            tool: executor.submit(_run_one_tool, tool, project_root, output_dir, environment)
            for tool in TOOL_NAMES
        }
        for tool in TOOL_NAMES:
            try:
                status, tool_status, report = futures[tool].result()
            except Exception:
                status, tool_status, report = (
                    "failed",
                    {"status": "failed", "message": f"{tool} scan failed unexpectedly."},
                    None,
                )
            tools[tool] = tool_status
            if report is not None:
                reports[tool] = report
    return normalize_reports(project_root, reports, tools)

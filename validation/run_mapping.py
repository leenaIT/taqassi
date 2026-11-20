"""Run installed scanners on static Phase 3 fixtures; never execute the fixtures."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "validation" / "test-results"
RULES = ROOT / "server" / "scan" / "semgrep_rules.yaml"
SCANNER_ENV = {
    "GIT_CEILING_DIRECTORIES": str(ROOT / ".pythonlibs"),
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
    "SEMGREP_SEND_METRICS": "off",
}


def execute(command: list[str], log: Path) -> dict:
    """Use wait4 for this child only, not cumulative prior-child RSS."""
    started = time.perf_counter()
    with log.open("xb") as output:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env={**os.environ, **SCANNER_ENV},
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
    return {
        "argv": command,
        "command": shlex.join(command),
        "environment_overrides": SCANNER_ENV,
        "exit_code": process.returncode,
        "elapsed_seconds": time.perf_counter() - started,
        "peak_rss_kib": usage.ru_maxrss,
        "rss_measurement": (
            "Linux wait4 ru_maxrss: maximum resident set size, including waited "
            "descendants; not a sum of simultaneous process-tree memory."
        ),
        "log": str(log.relative_to(ROOT)),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", choices=["run-1", "run-2", "run-3", "run-4"], required=True)
    args = parser.parse_args()
    destination = RESULTS / args.run
    # Refuse to overwrite either raw results or an earlier rule/sample snapshot.
    destination.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(RULES, destination / "semgrep_rules.yaml")
    shutil.copytree(ROOT / "samples", destination / "samples")
    manifest = {"run": args.run, "rules_sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(),
                "runs": {}, "versions": {}}
    manifest_path = destination / "manifest.json"

    for tool, command in {
        "semgrep": ["semgrep", "--version"],
        "bandit": ["bandit", "--version"],
        "gitleaks": ["gitleaks", "version"],
        "osv": ["osv-scanner", "--version"],
    }.items():
        record = execute(command, destination / f"{tool}-version.log")
        manifest["versions"][tool] = record
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        if record["exit_code"] != 0:
            raise SystemExit(f"{tool} could not print its version; see its log.")

    for project in ["vulnerable-project", "clean-project"]:
        source = ROOT / "samples" / project
        label = project.removesuffix("-project")
        commands = {
            "semgrep": [
                "semgrep", "scan", "--metrics=off", "--disable-version-check",
                "--no-git-ignore", "--config", str(RULES), "--json",
                "--output", str(destination / f"semgrep-{label}.json"), str(source),
            ],
            "bandit": [
                "bandit", "-r", str(source), "-f", "json", "-o",
                str(destination / f"bandit-{label}.json"),
            ],
            "gitleaks": [
                "gitleaks", "dir", str(source), "--no-banner", "--redact",
                "--report-format", "json", "--report-path",
                str(destination / f"gitleaks-{label}.json"),
            ],
            "osv": [
                "osv-scanner", "scan", "source", "--lockfile",
                str(source / "requirements.txt"), "--no-resolve",
                "--no-call-analysis=all", "--format", "json", "--output",
                str(destination / f"osv-{label}.json"),
            ],
        }
        for tool, command in commands.items():
            name = f"{tool}-{label}"
            record = execute(command, destination / f"{name}.log")
            report = destination / f"{name}.json"
            if report.exists():
                try:
                    json.loads(report.read_text())
                    record["valid_json"] = True
                    record["json_sha256"] = hashlib.sha256(report.read_bytes()).hexdigest()
                except (ValueError, UnicodeError):
                    record["valid_json"] = False
            else:
                record["valid_json"] = False
            manifest["runs"][name] = record
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
            print(
                f"{name}: exit={record['exit_code']}, JSON={record['valid_json']}, "
                f"elapsed={record['elapsed_seconds']:.3f}s, "
                f"peakRSS={record['peak_rss_kib']} KiB", flush=True,
            )


if __name__ == "__main__":
    main()

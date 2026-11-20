"""Convert local scanner JSON reports into the API's safe finding shape."""

from __future__ import annotations

import json
import re
from pathlib import Path
from pathlib import PureWindowsPath
from typing import Any

MAPPING_PATH = Path(__file__).with_name("nca_mapping.json")
OUR_RULE_PREFIX = "server.scan.taqassi-"
DISCLAIMER_AR = (
    "الربط بين نتائج الفحص وضوابط NCA ECC-2:2024 ربط استرشادي (اجتهادي)،"
    " فهيئة الأمن السيبراني لا تنشر مطابقة رسمية بين الثغرات والضوابط،"
    " ولا يُعد هذا التقرير شهادة امتثال."
)
_CWE_PATTERN = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
_MAX_MESSAGE_LENGTH = 500


def load_nca_mapping() -> dict[str, dict[str, Any]]:
    with MAPPING_PATH.open(encoding="utf-8") as source:
        mapping = json.load(source)
    if not isinstance(mapping, dict):
        raise ValueError("The NCA mapping must be a JSON object.")
    return mapping


def _first_cwe(value: Any) -> int | None:
    values = value if isinstance(value, list) else [value]
    for item in values:
        if isinstance(item, int) and not isinstance(item, bool):
            return item
        if isinstance(item, str):
            match = _CWE_PATTERN.search(item)
            if match:
                return int(match.group(1))
    return None


def _relative_file(project_root: Path, value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    if PureWindowsPath(value).is_absolute() or PureWindowsPath(value).drive:
        return None
    root = project_root.resolve()
    candidate = Path(value.replace("\\", "/"))
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        return candidate.resolve().relative_to(root).as_posix()
    except (OSError, ValueError):
        return None


def _line(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _message(value: Any, fallback: str) -> str:
    message = value if isinstance(value, str) and value.strip() else fallback
    return message[:_MAX_MESSAGE_LENGTH]


def _semgrep_rule_id(value: Any) -> str:
    if not isinstance(value, str) or not value:
        return "unknown"
    parts = value.split(".")
    if len(parts) >= 3 and parts[-3:-1] == ["server", "scan"] and parts[-1].startswith("taqassi-"):
        return ".".join(parts[-3:])
    return value


def _finding(
    tool: str,
    rule_id: Any,
    cwe: Any,
    file: Any,
    line: Any,
    message: Any,
    project_root: Path,
) -> dict[str, Any]:
    normalized_rule_id = rule_id if isinstance(rule_id, str) and rule_id else "unknown"
    return {
        "tool": tool,
        "rule_id": normalized_rule_id,
        "cwe": _first_cwe(cwe),
        "file": _relative_file(project_root, file),
        "line": _line(line),
        "message": _message(message, normalized_rule_id),
    }


def _normalize_semgrep(report: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    findings = []
    for result in report.get("results", []):
        if not isinstance(result, dict):
            continue
        extra = result.get("extra") or {}
        if not isinstance(extra, dict):
            extra = {}
        metadata = extra.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {}
        start = result.get("start") or {}
        if not isinstance(start, dict):
            start = {}
        findings.append(
            _finding(
                "semgrep",
                _semgrep_rule_id(result.get("check_id")),
                metadata.get("cwe"),
                result.get("path"),
                start.get("line"),
                extra.get("message"),
                root,
            )
        )
    return findings


def _normalize_bandit(report: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    findings = []
    for result in report.get("results", []):
        if not isinstance(result, dict):
            continue
        issue_cwe = result.get("issue_cwe") or {}
        if not isinstance(issue_cwe, dict):
            issue_cwe = {}
        findings.append(
            _finding(
                "bandit",
                result.get("test_id"),
                issue_cwe.get("id"),
                result.get("filename"),
                result.get("line_number"),
                result.get("issue_text"),
                root,
            )
        )
    return findings


def _normalize_gitleaks(report: list[Any], root: Path) -> list[dict[str, Any]]:
    findings = []
    for result in report:
        if not isinstance(result, dict):
            continue
        # Intentionally do not read Match, Secret, or commit text from the report.
        findings.append(
            _finding(
                "gitleaks",
                result.get("RuleID"),
                None,
                result.get("File"),
                result.get("StartLine"),
                result.get("Description"),
                root,
            )
        )
    return findings


def _normalize_osv(report: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    findings = []
    for result in report.get("results", []):
        if not isinstance(result, dict):
            continue
        source = result.get("source") or {}
        if not isinstance(source, dict):
            source = {}
        relative_manifest = _relative_file(root, source.get("path"))
        for package_result in result.get("packages", []):
            if not isinstance(package_result, dict):
                continue
            package = package_result.get("package") or {}
            if not isinstance(package, dict):
                package = {}
            package_name = package.get("name") or "dependency"
            for vulnerability in package_result.get("vulnerabilities", []):
                if not isinstance(vulnerability, dict):
                    continue
                vulnerability_id = vulnerability.get("id") or "OSV finding"
                database_specific = vulnerability.get("database_specific") or {}
                if not isinstance(database_specific, dict):
                    database_specific = {}
                findings.append(
                    _finding(
                        "osv",
                        vulnerability_id,
                        database_specific.get("cwe_ids"),
                        relative_manifest,
                        None,
                        f"{package_name}: {vulnerability.get('summary') or vulnerability_id}",
                        root,
                    )
                )
    return findings


def normalize_reports(
    project_root: Path,
    reports: dict[str, Any],
    tools: dict[str, dict[str, str]],
) -> dict[str, Any]:
    root = project_root.resolve()
    normalized: list[dict[str, Any]] = []
    semgrep = reports.get("semgrep")
    if isinstance(semgrep, dict):
        normalized.extend(_normalize_semgrep(semgrep, root))
    bandit = reports.get("bandit")
    if isinstance(bandit, dict):
        normalized.extend(_normalize_bandit(bandit, root))
    gitleaks = reports.get("gitleaks")
    if isinstance(gitleaks, list):
        normalized.extend(_normalize_gitleaks(gitleaks, root))
    osv = reports.get("osv")
    if isinstance(osv, dict):
        normalized.extend(_normalize_osv(osv, root))

    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str | None, int | None]] = set()
    for finding in normalized:
        key = (finding["tool"], finding["rule_id"], finding["file"], finding["line"])
        if key not in seen:
            seen.add(key)
            unique.append(finding)

    mapping = load_nca_mapping()
    linked: list[dict[str, Any]] = []
    other: list[dict[str, Any]] = []
    for finding in unique:
        cwe_key = str(finding["cwe"]) if finding["cwe"] is not None else ""
        entry = mapping.get(cwe_key)
        if (
            finding["tool"] == "semgrep"
            and finding["rule_id"].startswith(OUR_RULE_PREFIX)
            and entry is not None
        ):
            linked.append(
                {
                    **finding,
                    "nca_control": entry["control"],
                    "reason_ar": entry["reason_ar"],
                }
            )
        else:
            other.append(finding)

    return {
        "tools": tools,
        "linked_findings": linked,
        "other_findings": other,
        "disclaimer_ar": DISCLAIMER_AR,
    }

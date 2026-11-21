"""Convert local scanner JSON reports into the API's safe finding shape."""

from __future__ import annotations

import json
import re
from pathlib import Path
from pathlib import PureWindowsPath
from typing import Any

MAPPING_PATH = Path(__file__).with_name("nca_mapping.json")
DISCLAIMER_AR = (
    "يقدّم تقصّي ربطًا استرشاديًا محدودًا بين أنواع محددة من مؤشرات الضعف البرمجي"
    " وبعض ضوابط الهيئة الوطنية للأمن السيبراني ECC-2:2024. يعتمد الربط على نتائج"
    " أدوات الفحص الآلي وقواعد أعدها الفريق، وقد تحتاج النتائج إلى مراجعة يدوية."
    " الربط اجتهادي من الفريق، فالهيئة لا تنشر مطابقة رسمية بين الثغرات والضوابط."
    " لا يعني اكتشاف ثغرة ثبوت عدم الامتثال، ولا يُعد التقرير تقييمًا أو شهادة امتثال."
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
                result.get("check_id"),
                metadata.get("cwe"),
                result.get("path"),
                start.get("line"),
                extra.get("message"),
                root,
            )
        )
    return findings


def _normalize_gitleaks(report: list[Any], root: Path) -> list[dict[str, Any]]:
    findings = []
    for result in report:
        if not isinstance(result, dict):
            continue
        # Read only the three safe fields; never access matched content or descriptions.
        findings.append(
            {
                "file": _relative_file(root, result.get("File")),
                "line": _line(result.get("StartLine")),
                "rule_id": (
                    result["RuleID"]
                    if isinstance(result.get("RuleID"), str) and result["RuleID"]
                    else "unknown"
                ),
            }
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
    gitleaks = reports.get("gitleaks")
    if isinstance(gitleaks, list):
        secret_findings = _normalize_gitleaks(gitleaks, root)
    else:
        secret_findings = []

    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str | None, int | None]] = set()
    for finding in normalized:
        key = (finding["tool"], finding["rule_id"], finding["file"], finding["line"])
        if key not in seen:
            seen.add(key)
            unique.append(finding)

    mapping = load_nca_mapping()
    linked: list[dict[str, Any]] = []
    for finding in unique:
        cwe_key = str(finding["cwe"]) if finding["cwe"] is not None else ""
        entry = mapping.get(cwe_key)
        if (
            finding["tool"] == "semgrep"
            and finding["rule_id"].rsplit(".", 1)[-1].startswith("taqassi-")
            and entry is not None
        ):
            linked.append(
                {
                    "cwe": finding["cwe"],
                    "file": finding["file"],
                    "line": finding["line"],
                    "nca_control": entry["control"],
                    "reason_ar": entry["reason_ar"],
                }
            )

    unique_secrets: list[dict[str, Any]] = []
    seen_secrets: set[tuple[str, str | None, int | None]] = set()
    for finding in secret_findings:
        key = (finding["rule_id"], finding["file"], finding["line"])
        if key not in seen_secrets:
            seen_secrets.add(key)
            unique_secrets.append(finding)

    return {
        "tools": {
            name: tools[name]
            for name in ("semgrep", "gitleaks")
            if name in tools
        },
        "linked_findings": linked,
        "secrets_findings": unique_secrets,
        "disclaimer_ar": DISCLAIMER_AR,
    }

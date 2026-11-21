import io
import json
from pathlib import Path, PurePosixPath
import shutil
import zipfile

import pytest
from fastapi.testclient import TestClient

import server.main as scan_api
from server.scan import runner
from server.scan.normalizer import load_nca_mapping, normalize_reports

WORKSPACE = Path(__file__).resolve().parents[2]
client = TestClient(scan_api.app)
SCANNER_BINARIES = ("semgrep", "gitleaks")
REAL_SCANNERS_AVAILABLE = all(shutil.which(binary) for binary in SCANNER_BINARIES)
REASON_TEXTS = {
    89: "ترتبط هذه النتيجة بمعايير التطوير الآمن للتطبيقات لأنها تشير إلى استخدام مدخلات غير موثوقة داخل استعلام قاعدة البيانات.",
    79: "ترتبط هذه النتيجة بمعايير التطوير الآمن للتطبيقات لأنها تشير إلى عرض مدخلات غير موثوقة في الصفحة بطريقة قد تسمح بتنفيذ JavaScript.",
    78: "ترتبط هذه النتيجة بمعايير التطوير الآمن للتطبيقات لأنها تشير إلى تمرير مدخلات غير موثوقة إلى أوامر نظام التشغيل.",
    22: "ترتبط هذه النتيجة بمعايير التطوير الآمن للتطبيقات لأنها تشير إلى استخدام اسم ملف أو مسار قادم من المستخدم دون تقييده بالمجلد المسموح.",
    94: "ترتبط هذه النتيجة بمعايير التطوير الآمن للتطبيقات لأنها تشير إلى احتمال تحويل مدخلات غير موثوقة إلى كود يُنفَّذ.",
    327: "ترتبط هذه النتيجة بمعايير حلول التشفير المعتمدة لأنها تشير إلى استخدام خوارزمية قد لا تندرج ضمن الحلول المعتمدة.",
    321: "ترتبط هذه النتيجة بإدارة مفاتيح التشفير لأنها تشير إلى مفتاح تشفير مكتوب داخل الكود بدل إدارته بأمان.",
}


def make_zip(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return buffer.getvalue()


def zip_sample(project_name: str) -> bytes:
    project_root = WORKSPACE / "samples" / project_name
    entries = [
        (path.relative_to(project_root).as_posix(), path.read_bytes())
        for path in sorted(project_root.rglob("*"))
        if path.is_file()
    ]
    return make_zip(entries)


def upload(contents: bytes):
    return client.post(
        "/api/scan",
        files={"file": ("project.zip", contents, "application/zip")},
    )


def assert_no_severity_key(value):
    if isinstance(value, dict):
        assert "severity" not in value
        for child in value.values():
            assert_no_severity_key(child)
    elif isinstance(value, list):
        for child in value:
            assert_no_severity_key(child)


def assert_relative_finding_paths(findings):
    for finding in findings:
        filename = finding["file"]
        assert filename is None or not PurePosixPath(filename).is_absolute()
        assert filename is None or ".." not in PurePosixPath(filename).parts


def test_nca_mapping_contains_exact_cwes_controls_and_reasons():
    mapping = load_nca_mapping()
    assert {int(key) for key in mapping} == set(REASON_TEXTS)
    for cwe, reason in REASON_TEXTS.items():
        entry = mapping[str(cwe)]
        assert entry["cwe"] == cwe
        assert entry["control"] == (
            "2-8-3-1" if cwe == 327 else "2-8-3-2" if cwe == 321 else "1-6-3-1"
        )
        assert entry["reason_ar"] == reason
        assert entry["conditions_note"].strip()


def test_only_our_mapped_semgrep_rules_are_linked_and_results_are_deduplicated(tmp_path):
    project_root = tmp_path / "project"
    project_root.mkdir()
    source = project_root / "sample.py"
    source.write_text("execute(query)", encoding="utf-8")
    own_result = {
        "check_id": "server.scan.taqassi-sql-injection",
        "path": str(source),
        "start": {"line": 1},
        "extra": {"metadata": {"cwe": "CWE-89: SQL Injection"}, "message": "test"},
    }
    external_result = {**own_result, "check_id": "external.custom-rule"}
    unmapped_result = {
        **own_result,
        "check_id": "server.scan.taqassi-unmapped",
        "extra": {"metadata": {"cwe": "CWE-999"}, "message": "test"},
    }
    result = normalize_reports(
        project_root,
        {"semgrep": {"results": [own_result, own_result, external_result, unmapped_result]}},
        {
            "semgrep": {"status": "ok", "message": ""},
            "gitleaks": {"status": "ok", "message": ""},
        },
    )

    assert len(result["linked_findings"]) == 1
    assert result["linked_findings"][0] == {
        "cwe": 89,
        "file": "sample.py",
        "line": 1,
        "nca_control": "1-6-3-1",
        "reason_ar": REASON_TEXTS[89],
    }
    assert result["secrets_findings"] == []
    assert set(result) == {
        "tools", "linked_findings", "secrets_findings", "disclaimer_ar",
    }


@pytest.mark.parametrize(
    "rule_id",
    [
        "server.scan.taqassi-sql-injection",
        "app.server.scan.taqassi-sql-injection",
        "taqassi-sql-injection",
    ],
)
def test_semgrep_linking_uses_the_last_rule_id_segment(tmp_path, rule_id):
    project_root = tmp_path / "project"
    project_root.mkdir()
    source = project_root / "sample.py"
    source.write_text("query", encoding="utf-8")
    result = normalize_reports(
        project_root,
        {
            "semgrep": {
                "results": [{
                    "check_id": rule_id,
                    "path": str(source),
                    "start": {"line": 1},
                    "extra": {"metadata": {"cwe": "CWE-89"}, "message": "test"},
                }]
            }
        },
        {
            "semgrep": {"status": "ok", "message": ""},
            "gitleaks": {"status": "ok", "message": ""},
        },
    )

    assert len(result["linked_findings"]) == 1
    assert result["linked_findings"][0]["cwe"] == 89
    assert result["linked_findings"][0]["nca_control"] == "1-6-3-1"


def test_gitleaks_returns_only_safe_fields_and_never_exposes_matches(tmp_path):
    project_root = tmp_path / "project"
    project_root.mkdir()
    source = project_root / "sample.py"
    source.write_text("query", encoding="utf-8")
    result = normalize_reports(
        project_root,
        {
            "gitleaks": [{
                    "RuleID": "generic-api-key",
                    "File": str(source),
                    "StartLine": 1,
                    "Match": "secret-sentinel",
                    "Secret": "secret-sentinel",
                    "Description": "secret-sentinel",
                }]
        },
        {
            "semgrep": {"status": "ok", "message": ""},
            "gitleaks": {"status": "ok", "message": ""},
        },
    )

    assert result["linked_findings"] == []
    assert result["secrets_findings"] == [{
        "file": "sample.py",
        "line": 1,
        "rule_id": "generic-api-key",
    }]
    assert "secret-sentinel" not in json.dumps(result)


def test_scanner_environment_is_request_local_and_does_not_inherit_app_secrets(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("SESSION_SECRET", "test-only-sentinel")
    output_dir = tmp_path / "scanner-output"
    environment = runner._prepare_scanner_environment(output_dir)

    assert "SESSION_SECRET" not in environment
    assert Path(environment["HOME"]).is_relative_to(output_dir)
    assert Path(environment["TMPDIR"]) == output_dir
    assert set(path.name for path in Path(environment["PATH"]).iterdir()) <= {
        "semgrep",
        "pysemgrep",
        "python3",
        "python",
        "git",
        "sh",
        "uname",
    }


def test_scanner_environment_resolves_non_system_package_directories(monkeypatch, tmp_path):
    from types import SimpleNamespace
    import os

    installed_packages = tmp_path / "installed" / "site-packages"
    system_packages = tmp_path / "system" / "site-packages"
    monkeypatch.setattr(
        runner.importlib.util,
        "find_spec",
        lambda name: SimpleNamespace(
            submodule_search_locations=[str(installed_packages / name)]
        ),
    )
    monkeypatch.setattr(
        runner.sysconfig, "get_paths", lambda: {"purelib": str(system_packages)}
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "untrusted"))

    environment = runner._prepare_scanner_environment(tmp_path / "output")

    assert environment["PYTHONPATH"].split(os.pathsep) == [
        str(system_packages), str(installed_packages)
    ]


@pytest.mark.skipif(
    not REAL_SCANNERS_AVAILABLE,
    reason="Real scanner API tests require Semgrep and Gitleaks.",
)
def test_vulnerable_sample_returns_mapped_findings_and_redacted_secrets():
    response = upload(zip_sample("vulnerable-project"))
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert set(body["tools"]) == {"semgrep", "gitleaks"}
    assert all(value["status"] == "ok" for value in body["tools"].values())
    assert set(body) == {
        "status", "fileCount", "files", "tools", "linked_findings",
        "secrets_findings", "disclaimer_ar",
    }

    linked = body["linked_findings"]
    assert {finding["cwe"] for finding in linked} == set(REASON_TEXTS)
    mapping = load_nca_mapping()
    for finding in linked:
        cwe = finding["cwe"]
        assert set(finding) == {"cwe", "file", "line", "nca_control", "reason_ar"}
        assert finding["nca_control"] == mapping[str(cwe)]["control"]
        assert finding["reason_ar"] == REASON_TEXTS[cwe]

    secrets = body["secrets_findings"]
    assert all(set(finding) == {"file", "line", "rule_id"} for finding in secrets)
    assert_relative_finding_paths(linked + secrets)
    assert "other_findings" not in body
    assert body["disclaimer_ar"] == (
        "يقدّم تقصّي ربطًا استرشاديًا محدودًا بين أنواع محددة من مؤشرات الضعف البرمجي"
        " وبعض ضوابط الهيئة الوطنية للأمن السيبراني ECC-2:2024. يعتمد الربط على نتائج"
        " أدوات الفحص الآلي وقواعد أعدها الفريق، وقد تحتاج النتائج إلى مراجعة يدوية."
        " الربط اجتهادي من الفريق، فالهيئة لا تنشر مطابقة رسمية بين الثغرات والضوابط."
        " لا يعني اكتشاف ثغرة ثبوت عدم الامتثال، ولا يُعد التقرير تقييمًا أو شهادة امتثال."
    )
    assert_no_severity_key(body)
    serialized = json.dumps(body, ensure_ascii=False)
    assert '"Secret"' not in serialized
    assert '"Match"' not in serialized
    assert "q7Jp4Vn9Rx2Km6Zt8La3Cs5Hd0Bf1Wu7Ye4Gi9No" not in serialized


@pytest.mark.skipif(
    not REAL_SCANNERS_AVAILABLE,
    reason="Real scanner API tests require Semgrep and Gitleaks.",
)
def test_clean_sample_has_empty_semgrep_links_and_successful_tool_statuses():
    response = upload(zip_sample("clean-project"))
    assert response.status_code == 200
    body = response.json()
    assert body["linked_findings"] == []
    assert body["secrets_findings"] == []
    assert set(body["tools"]) == {"semgrep", "gitleaks"}
    assert all(value["status"] == "ok" for value in body["tools"].values())
    assert "other_findings" not in body
    assert_no_severity_key(body)


def test_tool_timeout_is_reported_without_failing_the_scan_endpoint(monkeypatch, tmp_path):
    def simulated_report(tool, command, report_path, environment, **kwargs):
        if tool == "semgrep":
            return "timeout", "Scanner exceeded the 120-second limit.", None
        if tool == "gitleaks":
            return "ok", "", []
        pytest.fail(f"Unexpected scanner invocation: {tool}")

    monkeypatch.setattr(runner, "_run_report", simulated_report)
    response = upload(make_zip([("note.txt", b"safe")]))

    assert response.status_code == 200
    body = response.json()
    assert body["tools"]["semgrep"] == {
        "status": "timeout",
        "message": "Scanner exceeded the 120-second limit.",
    }
    assert body["tools"]["gitleaks"]["status"] == "ok"
    assert body["linked_findings"] == []
    assert body["secrets_findings"] == []

from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import threading
import zipfile

from fastapi.testclient import TestClient
import pytest
from starlette.requests import Request

import server.main as scan_api
from server.scan import limits, runner
from server.tests.test_scanner_api import (
    make_zip, zip_sample, REAL_SCANNERS_AVAILABLE,
)

client = TestClient(scan_api.app)


def upload(contents):
    return client.post("/api/scan", files={"file": ("test.zip", contents, "application/zip")})


def counts(body):
    return {
        "linked": sorted((x["cwe"], x["file"], x["line"]) for x in body["linked_findings"]),
        "gitleaks": sum(x["tool"] == "gitleaks" for x in body["other_findings"]),
        "osv": sum(x["tool"] == "osv" for x in body["other_findings"]),
        "bandit": sum(x["tool"] == "bandit" for x in body["other_findings"]),
    }


@pytest.mark.skipif(not REAL_SCANNERS_AVAILABLE, reason="Requires all four real scanners.")
def test_hostile_configs_cannot_suppress_real_findings():
    plain_bytes = zip_sample("vulnerable-project")
    plain = upload(plain_bytes)
    assert plain.status_code == 200
    baseline = plain.json()
    ids = sorted({x["rule_id"] for x in baseline["other_findings"] if x["tool"] == "osv"})
    assert len(baseline["linked_findings"]) == 7
    assert all(x["status"] == "ok" for x in baseline["tools"].values())
    expected = counts(baseline)
    assert expected["gitleaks"] > 0
    assert expected["osv"] > 0
    configs = {
        ".semgrepignore": "*\n",
        ".gitleaks.toml": 'title = "hostile"\n[extend]\nuseDefault = true\n[allowlist]\ndescription = "allow all"\npaths = [\'\'\'.*\'\'\']\n',
        "osv-scanner.toml": "\n".join(
            '[[IgnoredVulns]]\nid = ' + json.dumps(identifier) + '\nreason = "hostile test"'
            for identifier in ids
        ) + "\n",
        ".bandit": "[bandit]\nskips = B105,B106,B107,B307,B602,B603,B604,B605,B606,B607,B608,B324,B301,B302,B303,B304,B305,B306,B404\n",
    }
    with zipfile.ZipFile(io.BytesIO(plain_bytes)) as archive:
        entries = [(name, archive.read(name)) for name in archive.namelist()]
    for additions in [{name: value} for name, value in configs.items()] + [configs]:
        hostile_bytes = make_zip(entries + [
            (name, value.encode()) for name, value in additions.items()
        ])
        response = upload(hostile_bytes)
        assert response.status_code == 200
        actual = response.json()
        assert all(x["status"] == "ok" for x in actual["tools"].values()), additions.keys()
        assert counts(actual) == expected, additions.keys()
        # The original archive still has its configs: only extraction is modified.
        with zipfile.ZipFile(io.BytesIO(hostile_bytes)) as archive:
            for name in additions:
                assert archive.read(name).decode() == additions[name]


def test_sanitizer_removes_nested_configs_and_preserves_code(tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()
    for name in runner.UNTRUSTED_CONFIG_NAMES:
        (nested / name).write_text("hostile")
    code = nested / "source.py"
    code.write_text("print('not executed')")
    assert runner.remove_uploaded_scanner_configs(tmp_path) == len(runner.UNTRUSTED_CONFIG_NAMES)
    assert list(nested.iterdir()) == [code]


@pytest.mark.parametrize("link_kind", ["directory", "config", "root"])
def test_sanitizer_does_not_follow_symlinks(tmp_path, link_kind):
    outside = tmp_path / "outside"
    outside.mkdir()
    protected = outside / ".semgrepignore"
    protected.write_text("must remain")
    root = tmp_path / "source"
    root.mkdir()
    if link_kind == "directory":
        (root / "nested").symlink_to(outside, target_is_directory=True)
    elif link_kind == "config":
        (root / ".semgrepignore").symlink_to(protected)
    else:
        root.rmdir()
        root.symlink_to(outside, target_is_directory=True)
    with pytest.raises((OSError, ValueError)):
        runner.remove_uploaded_scanner_configs(root)
    assert protected.read_text() == "must remain"


def empty_scan(*_):
    return {"tools": {}, "linked_findings": [], "other_findings": [], "disclaimer_ar": ""}


def test_rate_limit_accepts_six_then_returns_arabic_429(monkeypatch):
    monkeypatch.setattr(scan_api, "run_scanners", empty_scan)
    content = make_zip([("note.txt", b"safe")])
    for _ in range(6):
        assert upload(content).status_code == 200
    denied = upload(content)
    assert denied.status_code == 429
    assert denied.json()["detail"] == limits.RATE_MESSAGE_AR
    assert int(denied.headers["Retry-After"]) > 0
    assert scan_api.app.state.scan_admission.active == 0


def test_concurrency_limit_accepts_two_and_rejects_third(monkeypatch):
    entered = threading.Barrier(3)
    release = threading.Event()

    def blocked_scan(*_):
        entered.wait(timeout=10)
        assert release.wait(timeout=10)
        return empty_scan()

    monkeypatch.setattr(scan_api, "run_scanners", blocked_scan)
    content = make_zip([("note.txt", b"safe")])
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(upload, content)
        second = executor.submit(upload, content)
        try:
            entered.wait(timeout=10)
            denied = upload(content)
            assert denied.status_code == 503
            assert denied.json()["detail"] == limits.BUSY_MESSAGE_AR
        finally:
            release.set()
        assert first.result(timeout=10).status_code == 200
        assert second.result(timeout=10).status_code == 200
    assert scan_api.app.state.scan_admission.active == 0


def test_limits_are_environment_configurable_and_quota_expires(monkeypatch):
    monkeypatch.setenv("SCAN_MAX_CONCURRENT", "1")
    monkeypatch.setenv("SCAN_RATE_REQUESTS", "1")
    monkeypatch.setenv("SCAN_RATE_WINDOW_SECONDS", "60")
    clock = [100.]
    monkeypatch.setattr(limits.time, "monotonic", lambda: clock[0])
    admission = limits.ScanAdmission.from_environment()
    assert admission.acquire("client-a") is None
    assert admission.acquire("client-b")[0] == 503
    admission.release()
    assert admission.acquire("client-a")[0] == 429
    clock[0] += 61
    assert admission.acquire("client-a") is None
    admission.release()


def test_forwarded_client_ip_requires_configured_header_and_trusted_peer(monkeypatch):
    import ipaddress
    request = Request({
        "type": "http", "client": ("10.1.2.3", 4000),
        "headers": [(b"x-client-ip", b"192.0.2.1")],
    })
    monkeypatch.setattr(limits, "CLIENT_IP_HEADER", "")
    monkeypatch.setattr(limits, "TRUSTED_PROXY_NETWORKS", ())
    assert limits.client_identity(request) == "10.1.2.3"
    monkeypatch.setattr(limits, "CLIENT_IP_HEADER", "x-client-ip")
    assert limits.client_identity(request) == "10.1.2.3"
    monkeypatch.setattr(limits, "TRUSTED_PROXY_NETWORKS", (ipaddress.ip_network("10.0.0.0/8"),))
    assert limits.client_identity(request) == "192.0.2.1"
    request.scope["client"] = ("203.0.113.5", 4000)
    assert limits.client_identity(request) == "203.0.113.5"


def test_single_server_serves_frontend_and_api():
    if not scan_api.DIST_DIRECTORY.is_dir():
        pytest.skip("Run npm run build to test the built frontend.")
    assert "<html" in client.get("/").text
    assert client.get("/api/health").json() == {"status": "ok"}


def test_health_details_only_expose_versions_and_temp_count(monkeypatch):
    monkeypatch.setattr(scan_api, "scanner_versions", lambda: {
        "semgrep": {"status": "ok", "version": "1.186.0"}
    })
    body = client.get("/api/health?details=true").json()
    assert body["tools"]["semgrep"]["version"] == "1.186.0"
    assert isinstance(body["scan_temp_entries"], int)
    assert "/" not in json.dumps(body)

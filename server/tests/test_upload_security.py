import io
import os
import stat
import zipfile

import pytest
from fastapi.testclient import TestClient

import server.main as scan_api


client = TestClient(scan_api.app)


def make_zip(*entries: tuple[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return buffer.getvalue()


def upload(contents: bytes, filename: str = "evidence.zip"):
    return client.post(
        "/api/scan",
        files={"file": (filename, contents, "application/zip")},
    )


def test_health_returns_ok():
    assert client.get("/api/health").json() == {"status": "ok"}


def test_valid_zip_returns_relative_file_list():
    response = upload(make_zip(("logs/access.log", b"example"), ("notes.txt", b"notes")))

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["fileCount"] == 2
    assert body["files"] == ["logs/access.log", "notes.txt"]
    assert set(body["tools"]) == {"semgrep", "bandit", "gitleaks", "osv"}


@pytest.mark.parametrize("member_name", ["../outside.txt", "folder/../../outside.txt"])
def test_parent_path_traversal_is_rejected(member_name: str):
    response = upload(make_zip((member_name, b"blocked")))

    assert response.status_code == 400
    assert "unsafe path" in response.json()["detail"]


def test_absolute_path_is_rejected():
    response = upload(make_zip(("/outside.txt", b"blocked")))

    assert response.status_code == 400
    assert "unsafe path" in response.json()["detail"]


def test_windows_absolute_path_is_rejected():
    response = upload(make_zip((r"C:\outside.txt", b"blocked")))

    assert response.status_code == 400
    assert "unsafe path" in response.json()["detail"]


def test_file_count_limit_is_checked_before_extraction():
    contents = make_zip(
        *((f"file-{index}.txt", b"x") for index in range(scan_api.MAX_FILES + 1))
    )
    response = upload(contents)

    assert response.status_code == 413
    assert "file limit" in response.json()["detail"]


def test_uncompressed_size_limit_is_checked_before_extraction(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(scan_api, "MAX_UNCOMPRESSED_BYTES", 4)
    response = upload(make_zip(("large.txt", b"12345")))

    assert response.status_code == 413
    assert "extracted-size limit" in response.json()["detail"]


def test_non_zip_upload_is_rejected():
    response = upload(b"not a ZIP archive", filename="evidence.txt")

    assert response.status_code == 400
    assert "not a valid ZIP" in response.json()["detail"]


def test_upload_size_limit_is_enforced(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(scan_api, "MAX_UPLOAD_BYTES", 8)
    response = upload(make_zip(("file.txt", b"content")))

    assert response.status_code == 413
    assert "50 MB limit" in response.json()["detail"]


def test_symbolic_link_is_rejected():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, "outside.txt")

    response = upload(buffer.getvalue())

    assert response.status_code == 400
    assert "symbolic link" in response.json()["detail"]


@pytest.mark.parametrize(
    ("contents", "expected_status"),
    [
        (make_zip(("safe.txt", b"safe")), 200),
        (make_zip(("../outside.txt", b"blocked")), 400),
    ],
)
def test_temporary_directory_is_removed_after_success_and_failure(
    tmp_path, monkeypatch: pytest.MonkeyPatch, contents: bytes, expected_status: int
):
    created_directories = []
    original_mkdtemp = scan_api.tempfile.mkdtemp

    def tracked_mkdtemp(*args, **kwargs):
        path = original_mkdtemp(*args, dir=tmp_path, **kwargs)
        created_directories.append(path)
        return path

    monkeypatch.setattr(scan_api.tempfile, "mkdtemp", tracked_mkdtemp)
    response = upload(contents)

    assert response.status_code == expected_status
    assert len(created_directories) == 1
    assert not os.path.exists(created_directories[0])

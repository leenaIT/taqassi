from __future__ import annotations

import asyncio
import io
import shutil
import stat
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath, PureWindowsPath

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.requests import Request

from server.scan.diagnostics import scanner_versions, scan_temp_entries
from server.scan.limits import ScanAdmission, client_identity
from server.scan.runner import run_scanners

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_FILES = 5000
UPLOAD_CHUNK_BYTES = 1024 * 1024
EXTRACT_CHUNK_BYTES = 64 * 1024

app = FastAPI(title="Taqassi Scan API")
app.state.scan_admission = ScanAdmission.from_environment()


@app.middleware("http")
async def scan_limits(request: Request, call_next):
    if request.method != "POST" or request.url.path != "/api/scan":
        return await call_next(request)
    admission = app.state.scan_admission
    denial = admission.acquire(client_identity(request))
    if denial:
        status, message, retry_after = denial
        return JSONResponse(
            status_code=status, content={"detail": message},
            headers={"Retry-After": str(retry_after)},
        )
    try:
        return await call_next(request)
    finally:
        admission.release()


async def read_upload_limited(upload: UploadFile) -> bytes:
    contents = bytearray()
    while chunk := await upload.read(UPLOAD_CHUNK_BYTES):
        if len(contents) + len(chunk) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="The uploaded ZIP exceeds the 50 MB limit.",
            )
        contents.extend(chunk)
    return bytes(contents)


def safe_member_path(name: str, root: Path) -> tuple[Path, bool]:
    normalized_name = name.replace("\\", "/")
    posix_path = PurePosixPath(normalized_name)
    windows_path = PureWindowsPath(name)
    if (
        not normalized_name
        or "\x00" in normalized_name
        or posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or ".." in normalized_name.split("/")
    ):
        raise HTTPException(status_code=400, detail="The ZIP contains an unsafe path.")

    destination = (root / Path(*posix_path.parts)).resolve()
    try:
        destination.relative_to(root)
    except ValueError as error:
        raise HTTPException(
            status_code=400, detail="The ZIP contains an unsafe path."
        ) from error
    is_directory = name.endswith(("/", "\\")) or not posix_path.parts
    return destination, is_directory


def extract_archive(archive: zipfile.ZipFile, root: Path) -> list[str]:
    members: list[tuple[zipfile.ZipInfo, Path, bool]] = []
    file_count = 0
    declared_size = 0

    # Validate all paths and declared limits before writing any archive content.
    for info in archive.infolist():
        mode = info.external_attr >> 16
        file_type = stat.S_IFMT(mode)
        if file_type == stat.S_IFLNK:
            raise HTTPException(status_code=400, detail="The ZIP contains a symbolic link.")
        if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise HTTPException(status_code=400, detail="The ZIP contains an unsupported entry.")

        destination, is_directory = safe_member_path(info.filename, root)
        is_directory = is_directory or file_type == stat.S_IFDIR
        if not is_directory:
            file_count += 1
            declared_size += info.file_size
            if file_count > MAX_FILES:
                raise HTTPException(
                    status_code=413, detail="The ZIP exceeds the 5,000-file limit."
                )
            if declared_size > MAX_UNCOMPRESSED_BYTES:
                raise HTTPException(
                    status_code=413, detail="The ZIP exceeds the 200 MB extracted-size limit."
                )
        elif info.file_size:
            raise HTTPException(
                status_code=400, detail="The ZIP contains an invalid directory entry."
            )
        members.append((info, destination, is_directory))

    extracted_size = 0
    extracted_files: list[str] = []
    for info, destination, is_directory in members:
        if is_directory:
            destination.mkdir(parents=True, exist_ok=True)
            continue

        destination.parent.mkdir(parents=True, exist_ok=True)
        written_for_file = 0
        with archive.open(info) as source, destination.open("xb") as output:
            while chunk := source.read(EXTRACT_CHUNK_BYTES):
                written_for_file += len(chunk)
                extracted_size += len(chunk)
                if (
                    written_for_file > info.file_size
                    or extracted_size > MAX_UNCOMPRESSED_BYTES
                ):
                    raise HTTPException(
                        status_code=413,
                        detail="The ZIP exceeds the 200 MB extracted-size limit.",
                    )
                output.write(chunk)

        if written_for_file != info.file_size:
            raise HTTPException(status_code=400, detail="The ZIP is incomplete or invalid.")
        extracted_files.append(destination.relative_to(root).as_posix())

    return extracted_files


@app.get("/api/health")
async def health(details: bool = False) -> dict:
    result = {"status": "ok"}
    if details:
        result["tools"] = await asyncio.to_thread(scanner_versions)
        result["scan_temp_entries"] = scan_temp_entries()
    return result


@app.post("/api/scan")
async def scan(file: UploadFile = File(...)) -> dict[str, object]:
    temp_dir = Path(tempfile.mkdtemp(prefix="taqassi-scan-")).resolve()
    try:
        contents = await read_upload_limited(file)
        if not zipfile.is_zipfile(io.BytesIO(contents)):
            raise HTTPException(status_code=400, detail="The uploaded file is not a valid ZIP.")

        try:
            extracted_root = temp_dir / "source"
            extracted_root.mkdir()
            scanner_output_dir = temp_dir / "scanner-output"
            with zipfile.ZipFile(io.BytesIO(contents)) as archive:
                extracted_files = extract_archive(archive, extracted_root)
        except HTTPException:
            raise
        except (
            OSError,
            RuntimeError,
            NotImplementedError,
            zipfile.BadZipFile,
            EOFError,
            zlib.error,
        ):
            raise HTTPException(status_code=400, detail="The ZIP is invalid or unreadable.")

        scan_result = await asyncio.to_thread(
            run_scanners, extracted_root, scanner_output_dir
        )
        return {
            "status": "ok",
            "fileCount": len(extracted_files),
            "files": extracted_files,
            **scan_result,
        }
    finally:
        try:
            shutil.rmtree(temp_dir)
        finally:
            await file.close()


# API routes come first. One production server serves the built hash-routed app.
DIST_DIRECTORY = Path(__file__).resolve().parents[1] / "dist"
if DIST_DIRECTORY.is_dir():
    app.mount("/", StaticFiles(directory=DIST_DIRECTORY, html=True), name="frontend")

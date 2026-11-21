import pytest

import server.main as scan_api
from server.scan.limits import ScanAdmission


@pytest.fixture(autouse=True)
def fresh_scan_admission():
    # Independent test clients must not share quota across unrelated tests.
    previous = scan_api.app.state.scan_admission
    scan_api.app.state.scan_admission = ScanAdmission()
    try:
        yield
    finally:
        scan_api.app.state.scan_admission = previous

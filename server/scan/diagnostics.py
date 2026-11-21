"""Fixed-command health diagnostics, with no executable paths in responses."""

from functools import lru_cache
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from .runner import _prepare_scanner_environment


@lru_cache(maxsize=1)
def scanner_versions() -> dict:
    tools = {}
    with tempfile.TemporaryDirectory(prefix="taqassi-health-") as directory:
        environment = _prepare_scanner_environment(Path(directory))
        for name in ("semgrep", "bandit", "gitleaks", "osv-scanner"):
            executable = shutil.which(name)
            status, version = "unavailable", None
            if executable:
                try:
                    result = subprocess.run(
                        [executable, "--version" if name != "gitleaks" else "version"],
                        env=environment, cwd=directory, capture_output=True,
                        timeout=20, text=True, check=False,
                    )
                    match = re.search(r"\b[vV]?(\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.]+)?)", result.stdout)
                    if result.returncode == 0 and match:
                        status, version = "ok", match.group(1)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            tools[name] = {"status": status, "version": version}
    return tools


def scan_temp_entries() -> int:
    return sum(1 for _ in Path(tempfile.gettempdir()).glob("taqassi-scan-*"))

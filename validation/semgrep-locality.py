#!/usr/bin/env python3
"""Observe isolated Semgrep scans; requires Linux, strace, and libseccomp.

No application files are scanned. Raw evidence goes to an ignored directory;
synthetic inputs and Semgrep's HOME live outside the repository.
"""

import argparse
import ctypes
import ctypes.util
import errno
import glob
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PINNED_VERSION = "1.186.0"


def restrict_internet(kill_uring=False):
    """Deny Internet sockets, but retain AF_UNIX IPC, across exec/children.

    This is a diagnostic control, not a sandbox for hostile executables:
    callers must start with no inherited network descriptors.
    """
    candidates = sorted(glob.glob("/nix/store/*libseccomp*/lib/libseccomp.so.2"))
    library = candidates[0] if candidates else ctypes.util.find_library("seccomp")
    if not library:
        raise RuntimeError("libseccomp is required")
    lib = ctypes.CDLL(library, use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    # The final arguments of seccomp_rule_add are variadic scmp_arg_cmp values.
    lib.seccomp_rule_add.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint
    ]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]

    class Comparison(ctypes.Structure):
        _fields_ = [
            ("arg", ctypes.c_uint), ("op", ctypes.c_uint),
            ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)
        ]

    context = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not context:
        raise RuntimeError("seccomp_init failed")
    deny = 0x00050000 | errno.EPERM  # SCMP_ACT_ERRNO
    try:
        for family in (2, 10):  # AF_INET, AF_INET6
            syscall = lib.seccomp_syscall_resolve_name(b"socket")
            result = lib.seccomp_rule_add(
                context, deny, syscall, 1, Comparison(0, 4, family, 0)
            )  # SCMP_CMP_EQ = 4
            if result != 0:
                raise RuntimeError(f"socket filter failed: {result}")
        # Prevent alternative socket creation paths in this diagnostic.
        for name in (b"socketcall", b"io_uring_setup"):
            syscall = lib.seccomp_syscall_resolve_name(name)
            if syscall >= 0:
                action = 0x80000000 if kill_uring and name == b"io_uring_setup" else deny
                result = lib.seccomp_rule_add(context, action, syscall, 0)
                if result != 0:
                    raise RuntimeError(f"{name!r} filter failed: {result}")
        result = lib.seccomp_load(context)
        if result != 0:
            raise RuntimeError(f"seccomp_load failed: {result}")
    finally:
        lib.seccomp_release(context)


CONTROL = """
import errno, json, socket
a, b = socket.socketpair()
a.sendall(b"synthetic-local-ipc")
assert b.recv(64) == b"synthetic-local-ipc"
a.close()
b.close()
blocked = []
for family in (socket.AF_INET, socket.AF_INET6):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        try:
            sock = socket.socket(family, kind)
        except OSError as exc:
            assert exc.errno == errno.EPERM, exc
            blocked.append([family, kind, exc.errno])
        else:
            sock.close()
            raise AssertionError("Internet socket was permitted")
print(json.dumps({"unix_ipc": "passed", "blocked": blocked}))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path,
        default=ROOT / "generated-artifacts" / "semgrep-locality",
    )
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    semgrep = shutil.which("semgrep")
    strace = shutil.which("strace")
    if not semgrep or not strace:
        raise RuntimeError("semgrep and strace must be on PATH")
    package = importlib.util.find_spec("semgrep")
    if not package or not package.origin:
        raise RuntimeError("Semgrep must be importable by this Python interpreter")
    site_packages = str(Path(package.origin).parent.parent)
    summary = {"expected_version": PINNED_VERSION, "runs": {}}
    with tempfile.TemporaryDirectory(prefix="taqassi-semgrep-locality-") as temp:
        sandbox = Path(temp)
        home = sandbox / "home"
        home.mkdir()
        # Exclude unrelated system Semgrep/Pro helpers from native RPC lookup.
        # Do not patch the installation or turn off workspace Git protection.
        binaries = sandbox / "bin"
        binaries.mkdir()
        for name in ("semgrep", "pysemgrep", "python3", "python", "git", "sh", "uname"):
            executable = shutil.which(name)
            if not executable:
                raise RuntimeError(f"Required executable missing: {name}")
            (binaries / name).symlink_to(executable)
        sample = sandbox / "sample"
        sample.mkdir()
        (sample / "unsafe.py").write_text(
            '# Synthetic data only: TAQASSI_LOCALITY_CANARY_2026\n'
            'def calculate(expression):\n    return eval(expression)\n'
        )
        rules = sandbox / "rules.yaml"
        rules.write_text(
            "rules:\n"
            "  - id: locality-eval\n"
            "    languages: [python]\n"
            "    message: Synthetic locality test\n"
            "    severity: WARNING\n"
            "    pattern: eval(...)\n"
        )
        # Deliberate allowlist: no inherited API keys, proxies, Semgrep login,
        # application credentials, or user config. No inherited socket FDs.
        env = {
            "PATH": str(binaries),
            "PYTHONPATH": site_packages,
            "HOME": str(home),
            "TMPDIR": str(sandbox),
            "LANG": "C.UTF-8",
            "GIT_CEILING_DIRECTORIES": str(ROOT / ".pythonlibs"),
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_SETTINGS_FILE": str(home / "settings.yml"),
        }

        def run(name, command):
            trace = output / f"{name}.trace"
            result = subprocess.run(
                [strace, "-f", "-qq", "-yy", "-s", "512",
                 "-e", "trace=%network,execve,io_uring_setup", "-o", str(trace),
                 *command],
                cwd=sandbox, env=env, capture_output=True, text=True,
                timeout=120, close_fds=True, stdin=subprocess.DEVNULL,
            )
            (output / f"{name}.stdout").write_text(result.stdout)
            (output / f"{name}.stderr").write_text(result.stderr)
            lines = trace.read_text().splitlines()
            internet = [
                line for line in lines
                if "execve(" not in line
                and re.search(r"\bAF_INET6?\b|sin6?_port=|sin6?_addr=", line)
            ]
            ipc = [line for line in lines if "AF_UNIX" in line]
            summary["runs"][name] = {
                "exit": result.returncode,
                "internet_events": internet,
                "unix_events": ipc,
            }
            return result

        helper = [sys.executable, str(Path(__file__).resolve()), "--restricted-exec"]
        control = run("restriction-control", [*helper, sys.executable, "-c", CONTROL])
        if control.returncode != 0:
            raise RuntimeError(f"Restriction control failed: {control.stderr}")
        version = run("version", [semgrep, "--version"])
        if version.returncode != 0 or version.stdout.strip() != PINNED_VERSION:
            raise RuntimeError(f"Unexpected version: {version.stdout} {version.stderr}")
        summary["actual_version"] = version.stdout.strip()
        for name, prefix in (("observed", []), ("restricted", helper)):
            report = output / f"{name}.json"
            result = run(name, [
                *prefix, semgrep, "scan", "--oss-only",
                "--metrics=off", "--disable-version-check",
                "--no-git-ignore", "--config", str(rules),
                "--json", "--output", str(report), str(sample),
            ])
            if result.returncode != 0:
                raise RuntimeError(f"{name} scan failed: {result.stderr}")
            data = json.loads(report.read_text())
            assert not data["errors"], data["errors"]
            assert len(data["results"]) == 1, data["results"]
            finding = data["results"][0]
            assert finding["check_id"].endswith("locality-eval"), finding["check_id"]
            assert finding["start"]["line"] == 3, finding["start"]
            summary["runs"][name]["findings"] = len(data["results"])
            # Fail rather than silently reporting success if a future version
            # attempts an Internet connection or sends to an unknown endpoint.
            events = summary["runs"][name]["internet_events"]
            assert all("socket(" in event and "= -1 " in event for event in events), events
            traffic = [
                line for line in (output / f"{name}.trace").read_text().splitlines()
                if re.search(r"\b(connect|sendto|sendmsg|sendmmsg)\(", line)
            ]
            assert all("UNIX-" in event or "AF_UNIX" in event for event in traffic), traffic
            summary["runs"][name]["traffic"] = traffic
        # Reproduce the earlier "native validation died" symptom independently
        # of all socket families: only io_uring_setup changes from EPERM to kill.
        command = [
            sys.executable, str(Path(__file__).resolve()), "--kill-uring-exec",
            semgrep, "scan", "--oss-only", "--metrics=off", "--disable-version-check",
            "--no-git-ignore", "--config", str(rules), "--json", str(sample),
        ]
        killed = run("kill-uring", command)
        trace = (output / "kill-uring.trace").read_text()
        assert killed.returncode != 0, "kill-on-io_uring scan unexpectedly succeeded"
        assert "killed by SIGSYS" in trace and "io_uring_setup(" in trace, trace
        assert "rule validation failed" in killed.stderr, killed.stderr
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("--restricted-exec", "--kill-uring-exec"):
        restrict_internet(kill_uring=sys.argv[1] == "--kill-uring-exec")
        os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
    else:
        main()

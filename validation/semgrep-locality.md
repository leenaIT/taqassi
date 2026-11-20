# Semgrep local-only verification

Verified on 2026-11-20 in the development workspace: Linux x86-64,
Python 3.13.11, Semgrep Community Edition **1.186.0**.

## Conclusion

**The isolated local-rule scan succeeded with Internet sockets blocked.**
Both an observed baseline and a restricted run found the single synthetic
`eval(...)` issue, exited **0**, and wrote valid JSON with no scan errors.
No source was observed leaving the scanner process environment over the
network. No application source or real evidence was used.

This resolves the earlier inconclusive strict-denial experiment, not every
possible Semgrep mode. It is process-tree syscall observation plus an
address-family restriction, **not** host-wide packet capture or a production
network-isolation certification.

## Method and reproduction

Run from the workspace with the existing Python scanner dependencies:

```bash
python3 validation/semgrep-locality.py \
  --output generated-artifacts/semgrep-locality-verified
```

Use a new output directory on subsequent runs; the helper refuses to overwrite
existing evidence. It requires Linux, `strace`, and `libseccomp`, already present
in this workspace. No dependency was installed or updated for this task.

The checked-in helper creates a fresh `/tmp/taqassi-semgrep-locality-*` directory
outside the repository. It contains only a synthetic Python file, a locally
authored YAML rule, a temporary HOME/settings path, and executable links.
The sample has a canary comment, a function, and `return eval(expression)` on
line 3. That function is scanned, never executed.

Scanner command (paths expanded by the helper):

```text
semgrep scan --oss-only --metrics=off --disable-version-check \
  --no-git-ignore --config /tmp/taqassi-semgrep-locality-*/rules.yaml \
  --json --output <evidence-directory>/<run>.json \
  /tmp/taqassi-semgrep-locality-*/sample
```

The environment is allowlisted, not copied wholesale. It includes the installed
Python package path, a controlled executable PATH, a fresh HOME, local TMPDIR,
locale, `GIT_CEILING_DIRECTORIES`, `SEMGREP_ENABLE_VERSION_CHECK=0`,
`SEMGREP_SEND_METRICS=off`, and a fresh `SEMGREP_SETTINGS_FILE`. There are no
inherited API keys, proxy settings, Semgrep login, or application credentials.
Child stdin is `/dev/null`; stdout/stderr are captured pipes, and other inherited
file descriptors are closed.

`strace -f -qq -yy -s 512 -e trace=%network,execve,io_uring_setup` follows the
launcher, Python fallback, Git probes, native RPC validators, and native scan
engine. Descriptor decoding distinguishes Unix IPC from IP traffic.

The restricted run loads an inherited seccomp filter before executing Semgrep:

- `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` return `EPERM`.
- Unix sockets and Unix socket pairs remain usable.
- `socketcall` (if available) and `io_uring_setup` return `EPERM` to prevent
  alternative socket-creation paths. The native engine handles this denial.
- A control first transfers synthetic bytes over a Unix socket pair, then
  confirms that IPv4 and IPv6 TCP **and** UDP sockets all fail with `EPERM`.

This is intentionally a diagnostic filter, not a sandbox for malicious
executables. Other address families are not blocked. No inherited network
descriptors, successful IP sockets, ancillary descriptor transfers, or external
Unix-service connections were observed in the scan traces.

### Runtime isolation mattered

The ambient PATH also exposes an unrelated system `semgrep-core-proprietary`
from `semgrep-pro-fast-1.181.0`, while the installed Python CE package is
1.186.0. The initial ambient-PATH attempt selected that helper for `-rpc` and
exited 127, even with local inputs. The final runs use a temporary PATH with
links only to `semgrep`, `pysemgrep`, `python3`, `python`, `git`, `sh`, and
`uname`; native RPC and scan children then use the **packaged 1.186.0
`semgrep-core`**. No installation or system executable was modified.

Removing the inherited environment also requires explicitly restoring the
installed package directory as `PYTHONPATH`; otherwise this environment's Python
launcher cannot import Semgrep. `uname` is needed by native networking-library
initialization even when there is no network connection.

## Observed destinations and results

The final evidence directory is
`generated-artifacts/semgrep-locality-verified/`. Raw traces, JSON, captured
stdout/stderr, and `summary.json` are retained there but excluded from Git and
deployment inputs. Temporary inputs/HOME are deleted on completion.

| Run | Exit | Findings | Internet-family activity | Actual destination |
| --- | --- | --- | --- | --- |
| Restriction control | 0 | n/a | Four TCP/UDP socket requests denied, IPv4 and IPv6 | None |
| `semgrep --version` | 0 | n/a | One IPv6 stream socket request, `EAFNOSUPPORT` | None |
| Observed local scan | 0 | 1 | One IPv6 stream socket request, `EAFNOSUPPORT` | None |
| Restricted local scan | 0 | 1 | One IPv6 stream socket request, `EPERM` | None |
| Kill-on-`io_uring_setup` diagnostic | 2 | No completed scan | IPv6 socket denied; native validators killed | None |

There was **no remote hostname, IP address, or port** in either successful scan:
no `connect()`, no DNS send, and no Internet `sendto`/`sendmsg`/`sendmmsg`.
The IPv6 call does not specify a destination and fails before any connection.
The installed `urllib3/util/connection.py` probes IPv6 availability by creating
an IPv6 socket and, if possible, binding `::1`; that explains a harmless
capability-check path. No bind to `::1` occurred in these traces.

Concrete successful-run Unix endpoints and transfer, copied from the traces
(descriptor/inode numbers are specific to this run):

```text
# observed.trace, PID 443
socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = -1 EAFNOSUPPORT
socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0,
           [8<UNIX-STREAM:[852]>, 9<UNIX-STREAM:[853]>]) = 0
sendto(9<UNIX-STREAM:[853]>, "\0", 1, 0, NULL, 0) = 1

# restricted.trace, PID 477
socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = -1 EPERM
socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0,
           [8<UNIX-STREAM:[3631]>, 9<UNIX-STREAM:[3632]>]) = 0
sendto(9<UNIX-STREAM:[3632]>, "\0", 1, 0, NULL, 0) = 1
```

These are **unnamed local socket pairs**, not filesystem service paths or
loopback TCP connections. The observed socket send is one NUL wake-up byte,
not the sample source. Source/rules necessarily pass to local scanner
subprocesses and findings are written to local output files; that is local
processing, not remote upload.

## Why strict syscall killing was misleading

Native RPC children call `io_uring_setup(64, ...)`. In the baseline environment
this already returns `EPERM`, and native rule validation succeeds using fallback.
The restricted successful run behaves the same way.

A separate diagnostic changes **only** the `io_uring_setup` action from
`EPERM` to `KILL_PROCESS`, keeping the Internet-socket restriction unchanged.
It reproduces:

```text
semgrep-core was killed by signal 31 (SIGSYS).
semgrep-core rule validation failed (SemgrepError)
```

The trace places `SIGSYS` immediately after the native child's
`io_uring_setup`, before any network transfer. (The tracer's displayed syscall
return value on a killed syscall is not a successful ring creation.)
Thus killing a general I/O initialization syscall is sufficient to reproduce
the earlier validation failure; it is **not evidence of attempted upload**.
Blocking all socket creation would additionally prevent legitimate Unix IPC.
This reproduces a cause of the prior symptom, not a forensic reconstruction of
the now-unavailable earlier raw trace.

## Verification boundaries

- Verified only CE 1.186.0, a synthetic Python input, a local custom rule, fresh
  user state, explicit telemetry/version-check disabling, and the controlled
  runtime described above.
- Registry configs, `--config auto`, `semgrep ci`, login/Pro services, remote
  output URLs, different inherited settings/proxies, other languages/rules,
  and future versions were **not** tested. Do not generalize this result to them.
- Baseline IPv6 is unavailable in this container. The control independently
  verifies that the filter denies both IP families, including UDP. The helper
  intentionally flags newly successful IP socket events for investigation.
- No whole-host or unrelated-process traffic was monitored; source passing
  through ordinary local files and pipes is not exhaustively traced.
- No app code, API integration, frontend, case/evidence/compliance flow,
  dependency versions, workflow settings, or production deployment was changed.
  App/UI regression checks and deployment testing were not needed or run for
  this isolated diagnostic-only change.

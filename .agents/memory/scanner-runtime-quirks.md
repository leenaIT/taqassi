---
name: Scanner runtime caveats
description: Non-obvious runtime isolation and syscall-denial caveats for Semgrep diagnostics.
---

Semgrep installed inside a workspace's `.pythonlibs` may probe the parent project's Git metadata while constructing its user agent, even for `--version`. Set `GIT_CEILING_DIRECTORIES` to the absolute `.pythonlibs` directory for isolated diagnostic runs instead of disabling Git protections.

**Why:** Semgrep's user-agent initialization invokes `git describe --dirty` from its own library directory; Git's index refresh can trigger the workspace's write protection when that library lives under the project's Git root.

**How to apply:** When this specific launch error occurs, check the current package location before setting the ceiling. For standalone upload diagnostics outside Git, also use `--no-git-ignore`. Do not assume that changing the current directory alone prevents this library-level Git probe.

## Separate Internet access from local runtime initialization

For locality diagnostics, preserve Unix IPC and return `EPERM` rather than
killing on `io_uring_setup`. Do not infer an upload from native rule-validation
death under a broad syscall-kill policy.

**Why:** Native validators initialize general async I/O even for local rules.
Killing that initialization reproduces SIGSYS/rule-validation failure, while
graceful denial allows a successful Internet-socket-restricted scan.

**How to apply:** Trace the entire child process tree and record actual address
families and destinations; distinguish socket capability probes, local IPC,
and real outbound connections. Revalidate for each runtime/version.

## Keep the diagnostic engine unambiguous

Use a controlled executable PATH for pinned CE diagnostics, including `uname`,
and explicitly preserve the installed package directory as `PYTHONPATH` when
starting from an allowlisted environment.

**Why:** This environment can expose an unrelated Pro helper on the system PATH;
the local-rule RPC lookup selected it and failed, despite using the pinned CE
launcher. Removing all inherited Python configuration also made the wrapper
unable to import its installed package. Neither failure was evidence of traffic.

**How to apply:** Confirm the actual child executable paths in traces, not just
the launcher's version string. Do not patch scanner installations, disable Git
protections, or inherit credentials merely to make isolated diagnostics run.

Replit's Python installation may report a system-only `purelib` while installing
project dependencies elsewhere. Do not assume `sysconfig` identifies where the
scanner packages were actually installed.

**Why:** A sanitized scanner environment can lose access to installed packages
even while imports work in the parent API process.

**How to apply:** Resolve trusted installed package locations explicitly when
building an isolated Python search path; do not inherit arbitrary `PYTHONPATH`.

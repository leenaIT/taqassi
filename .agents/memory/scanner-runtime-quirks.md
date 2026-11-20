---
name: Scanner runtime caveats
description: Why a pip-installed Semgrep under the workspace can trigger Replit's Git protection.
---

Semgrep installed inside a workspace's `.pythonlibs` may probe the parent project's Git metadata while constructing its user agent, even for `--version`. Set `GIT_CEILING_DIRECTORIES` to the absolute `.pythonlibs` directory for isolated diagnostic runs instead of disabling Git protections.

**Why:** Semgrep's user-agent initialization invokes `git describe --dirty` from its own library directory; Git's index refresh can trigger the workspace's write protection when that library lives under the project's Git root.

**How to apply:** When this specific launch error occurs, check the current package location before setting the ceiling. For standalone upload diagnostics outside Git, also use `--no-git-ignore`. Do not assume that changing the current directory alone prevents this library-level Git probe.

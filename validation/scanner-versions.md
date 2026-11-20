# Scanner installation and validation — Phase 2

Verified in the Replit development workspace on 2026-11-20, Linux x86-64,
Python 3.13.11. No scanners have been connected to `/api/scan`. No frontend,
case/evidence, or compliance source files were changed.

## Versions, licenses, and installation

| Tool | Actual version output | License | Installation |
| --- | --- | --- | --- |
| Semgrep Community Edition | `1.186.0` | `LGPL-2.1-or-later` for the engine/CLI; rule licenses are separate | Python/PyPI package `semgrep==1.186.0`, pinned in `server/requirements-scan.txt` |
| Bandit | `bandit 1.9.4` | Apache-2.0 | Python/PyPI package `bandit==1.9.4`, pinned in `server/requirements-scan.txt` |
| Gitleaks | `8.26.0` | MIT | Nix Go binary: `.replit` → `[nix] packages = ["gitleaks", "osv-scanner"]`, channel `stable-25_05` |
| OSV-Scanner | `osv-scanner version: 2.0.2` (`commit: n/a`, `built at: n/a`) | Apache-2.0 | Nix Go binary from the same declarative configuration |

The Python packages were installed with Replit's Python dependency manager,
which used `uv add semgrep==1.186.0 bandit==1.9.4` against PyPI and placed
the commands in `.pythonlibs/bin`. The temporary project scaffold generated
by that installer was removed; the intended dependency manifests are the
requirements files. Root `requirements.txt` includes both the existing API
requirements and the separate scanner requirements for dependency discovery.
No vulnerable sample package was installed.

The Go executables resolve to Nix store packages, not temporary downloads or
`~/go/bin`:

```text
/nix/store/qca382a1kzpnbf62x39wfij9p73sfh66-gitleaks-8.26.0/bin/gitleaks
/nix/store/zncwig46aiii3kj6nddcf5026vd8q8id-osv-scanner-2.0.2/bin/osv-scanner
```

These are the versions available in this project's selected Nix channel,
not the latest upstream versions. Nix versions are selected by that channel;
changing/updating it can change the resolved versions.

### Deployment durability and limitations

Gitleaks and OSV-Scanner are declared as system packages in `.replit`, so
Replit provisions them as part of the configured environment when publishing.
They do not depend on `/tmp`, an interactive shell's PATH change, or an
untracked Go install cache. Keep the `[nix]` channel and package declarations.

Keep `requirements.txt`, `server/requirements.txt`, and
`server/requirements-scan.txt` in the published source so Python dependencies
can be restored. A conventional pip-enabled Python environment can install
them with:

```bash
python -m pip install -r requirements.txt
```

The current Replit Python environment does not have a `pip` module; use
Replit's dependency manager there. In an environment that already has Replit's
`.pythonlibs` interpreter and `uv`, the corresponding build-install command is:

```bash
uv pip install --python .pythonlibs/bin/python -r requirements.txt
```

The deployment setup is **not production-verified**: no deployment was built,
published, or changed during this phase. A fresh deployment must restore
these Python dependencies and recheck all four version commands. A static
frontend-only deployment cannot execute any scanner; running scanners later
requires a server deployment. The existing development workflows are not
themselves production process configuration.

## Exact version commands

```bash
GIT_CEILING_DIRECTORIES=/home/runner/workspace/.pythonlibs \
  SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off semgrep --version
bandit --version
gitleaks version
osv-scanner --version
```

Captured output is `/tmp/taqassi-scanner-check.8bhEWz/versions.txt`:

```text
Semgrep: 1.186.0
bandit 1.9.4
  python version = 3.13.11 (main, Dec  5 2025, 16:06:33) [GCC 15.2.0]
Gitleaks: 8.26.0
osv-scanner version: 2.0.2
commit: n/a
built at: n/a
```

**Semgrep workspace caveat:** the Python package probes Git metadata from
its own installation directory while constructing its user agent. Since
`.pythonlibs` sits inside this repository, `git describe --dirty` initially
hit Replit's Git index-write protection, even for `--version`. Setting
`GIT_CEILING_DIRECTORIES` to the absolute `.pythonlibs` path prevents Git from
discovering the parent project during this probe. No Git protection was
disabled, and no scanner installation was patched. Use the actual absolute
installation path if the project is moved.

## Isolated sample commands and observed results

All samples, local test rules, JSON files, and privacy-test helpers were placed
under `/tmp/taqassi-scanner-check.8bhEWz`, outside the project. They are temporary
and will not survive workspace recycling. Raw JSON is kept there as requested;
it is not checked into the project.

### Semgrep

The Python sample uses `eval(expression)`. The locally authored `rules.yaml`
contains one Python `eval(...)` pattern with explicit CWE-95 metadata.
This is a diagnostic rule, not a complete production ruleset.

```bash
cd /tmp/taqassi-scanner-check.8bhEWz
GIT_CEILING_DIRECTORIES=/home/runner/workspace/.pythonlibs \
  SEMGREP_ENABLE_VERSION_CHECK=0 \
  semgrep scan --metrics=off --disable-version-check --no-git-ignore \
  --config /tmp/taqassi-scanner-check.8bhEWz/rules.yaml \
  --json --output /tmp/taqassi-scanner-check.8bhEWz/semgrep.json \
  /tmp/taqassi-scanner-check.8bhEWz/semgrep
```

Observed: exit **0**, `Ran 1 rule on 1 file: 1 finding.`

CWE field: `results[].extra.metadata.cwe`.

```json
["CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code"]
```

That field comes from the rule metadata; not every Semgrep rule supplies it.

### Bandit

The Python sample calls `hashlib.md5` on a literal byte string.

```bash
bandit -r /tmp/taqassi-scanner-check.8bhEWz/bandit \
  -f json -o /tmp/taqassi-scanner-check.8bhEWz/bandit.json
```

Observed: exit **1** (findings present), one finding; valid JSON was written.

CWE field: `results[].issue_cwe.id` = **327**.

```json
{"id":327,"link":"https://cwe.mitre.org/data/definitions/327.html"}
```

### Gitleaks

The text sample contains the exact **fake AWS documentation example** requested
in the Phase 2 instructions. The fake key itself is present only in the `/tmp`
sample, not in this document or the project.

```bash
gitleaks dir /tmp/taqassi-scanner-check.8bhEWz/gitleaks \
  --no-banner --redact --report-format json \
  --report-path /tmp/taqassi-scanner-check.8bhEWz/gitleaks.json
```

Observed: exit **0**, `no leaks found`, JSON **`[]`**.

This is not a positive secret-detection test. The default `aws-access-token`
rule in Gitleaks 8.26.0 explicitly allowlists matches ending in `EXAMPLE`
with `.+EXAMPLE$`. The requested known-fake sample is therefore intentionally
ignored. No alternate key or altered rule was silently substituted.

### OSV-Scanner

The sample `/tmp/.../osv/requirements.txt` contains only `requests==2.19.1`.
This old package was **not installed**.

```bash
osv-scanner scan source \
  --lockfile /tmp/taqassi-scanner-check.8bhEWz/osv/requirements.txt \
  --no-resolve --no-call-analysis=all --format json \
  --output /tmp/taqassi-scanner-check.8bhEWz/osv.json
```

Observed: exit **1** (vulnerabilities present).

```text
Scanned /tmp/taqassi-scanner-check.8bhEWz/osv/requirements.txt file and found 1 package
```

Parsed JSON: one source, package `requests`, version `2.19.1`, ecosystem
`PyPI`, **10 vulnerability records**. The count depends on current OSV data
and may change on later runs.

## Privacy findings

### Semgrep

- The successful run explicitly used **`--metrics=off`**. It also used
  `--disable-version-check` and `SEMGREP_ENABLE_VERSION_CHECK=0`.
- The successful run used a local YAML rule, so no registry rules were
  downloaded. Semgrep supports rules stored locally.
- A registry configuration such as `--config p/default` requires network
  access to Semgrep's registry (`semgrep.dev`) to retrieve rule configuration
  and rule definitions/metadata. Those downloads are not scanner binaries
  or uploads of the scanned source. Rule licensing is separate from the
  LGPL engine license; Semgrep-maintained registry rules have their own
  restrictions, including restrictions on competing SaaS use.
- `--metrics=off` is not a network sandbox. Do not treat it as proof that
  every possible network operation has been disabled.
- Additional strict syscall-denial experiments did **not** establish a
  working fully network-isolated Semgrep run: blocking sockets or `connect()`
  killed the native `semgrep-core` rule-validation subprocess. Such blocks
  can also affect local IPC. The successful normal local-rule run is
  verified; zero outbound packets and a fully offline runtime are **not**
  claimed by that Phase 2 experiment.
- **Follow-up verification (2026-11-20):** the pinned Community Edition now
  completes the synthetic local-rule scan with IPv4/IPv6 socket creation
  denied and Unix IPC preserved. Process-tree tracing observed no IP
  connection, DNS query, or source upload. Killing `io_uring_setup` alone
  reproduces the native rule-validation failure; returning `EPERM` allows
  fallback and a successful scan. See
  [the detailed locality report](semgrep-locality.md) for exact destinations,
  controls, runtime isolation, reproducible commands, and limits. This is
  not a blanket claim about other rules, modes, versions, or deployments.

### OSV-Scanner

- For the pinned-requirements command above, the version-pinned source
  constructs a query with package **name, ecosystem, and version**, then
  calls **`https://api.osv.dev/v1/querybatch`**. It subsequently requests
  advisory records from **`https://api.osv.dev/v1/vulns/{id}`**.
- For this sample, the query identifies `requests`, `PyPI`, `2.19.1`.
  It does **not** upload Python source code or the raw requirements file.
  Advisory IDs, pagination tokens when required, a User-Agent, and normal
  transport metadata such as the client's IP are also involved; “only
  names and versions” is not literally the entire HTTP exchange.
- Evidence: inspected the `v2.0.2` package-to-query implementation and its
  exact OSV API client dependency. This is source/API verification, **not
  packet capture**.
- `--no-resolve` and `--no-call-analysis=all` were used. Optional license
  lookup and dependency resolution may contact `api.deps.dev` or package
  registries in other modes. Git scanning can query commit hashes.
  These additional modes were not enabled or verified here.
- OSV offers offline database modes, but they require staging vulnerability
  databases first. No offline databases were downloaded in this phase.

### Gitleaks

- The tested command uses **local directory mode** and bundled rules; it
  does not need an API key or a remote service.
- Confirmed for this actual run: it completed successfully under a
  kill-on-network-syscall policy. The temporary test helper used Linux
  seccomp to kill on `socket`, `socketpair`, `connect`, `sendto`, `sendmsg`,
  `sendmmsg`, `socketcall` (where available), and `io_uring_setup`.
- The policy was first self-tested: creating a socket exited with
  **`-31` / SIGSYS**. Under that same policy, Gitleaks exited **0** and wrote
  `gitleaks-network-disabled.json`, again `[]`. No network calls were made
  in that scan. This does not assert behavior for future versions or
  user-supplied wrappers.
- Exact extra check:

  ```bash
  cd /tmp/taqassi-scanner-check.8bhEWz
  python3 no_network_exec.py gitleaks dir \
    /tmp/taqassi-scanner-check.8bhEWz/gitleaks \
    --no-banner --redact --report-format json \
    --report-path /tmp/taqassi-scanner-check.8bhEWz/gitleaks-network-disabled.json
  ```

## Existing application regression checks

These commands were actually run after the scanner installations:

```text
$ python3 -m pytest server/tests -q
13 passed, 1 warning in 3.05s

$ npm run build
✓ 51 modules transformed.
✓ built in 609ms

$ npm test
Test Files  11 passed (11)
     Tests  83 passed (83)

$ npm run lint
> eslint .
```

Lint exited 0. The pytest warning is the existing Starlette/httpx test-client
deprecation warning, not a failed test.

## Sources

- [Semgrep license information](https://semgrep.dev/docs/licensing)
- [Semgrep metrics](https://docs.semgrep.dev/metrics)
- [Semgrep local rules](https://docs.semgrep.dev/running-rules)
- [Bandit source and license](https://github.com/PyCQA/bandit)
- [Gitleaks 8.26.0 default configuration](https://github.com/gitleaks/gitleaks/blob/v8.26.0/config/gitleaks.toml)
- [Gitleaks MIT license](https://github.com/gitleaks/gitleaks/blob/v8.26.0/LICENSE)
- [OSV-Scanner 2.0.2 package-to-query code](https://github.com/google/osv-scanner/blob/v2.0.2/internal/clients/clientimpl/osvmatcher/osvmatcher.go)
- [OSV-Scanner 2.0.2 dependency versions](https://github.com/google/osv-scanner/blob/v2.0.2/go.mod)
- [OSV API client used by this scanner](https://github.com/google/osv.dev/blob/b8445788211b/bindings/go/osvdev/osvdev.go)
- [OSV query API](https://google.github.io/osv.dev/post-v1-querybatch)
- [OSV-Scanner Apache-2.0 license](https://github.com/google/osv-scanner/blob/v2.0.2/LICENSE)
- [Replit configuration](https://docs.replit.com/features/project-setup/configuration)
- [Replit dependency management](https://docs.replit.com/features/project-setup/dependency-management)

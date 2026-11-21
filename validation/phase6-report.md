# Phase 6 — local hardening passed; real deployment pending

## Status and scope

**A: locally verified. B: locally verified. C: Pending Validation.
D: not performed because C has not passed.**

The deployment metadata service reported `success=true`, `isDeployed=false`,
an empty deployment type and no public URL. Configuration was prepared, but
no deployment was created. No production results, memory measurements or
scanner resolution are claimed.

The Semgrep rules, `nca_mapping.json`, sample files, and case/evidence
implementation were not changed. The old in-browser compliance engine and its
tests remain.

## A. Config hijacking — real development API requests

Before changing the runner, ZIPs were built from `samples/vulnerable-project`
and sent to the running `POST /api/scan` through the development URL. Each
hostile config was tested separately and all four were tested together.

The OSV config contained an `IgnoredVulns` entry for each advisory returned by
the plain ZIP. The Gitleaks config extended the defaults and allowlisted all
paths. `.semgrepignore` contained `*`; `.bandit` skipped a list of checks.

### Before mitigation

| Added config | Linked Semgrep | Bandit | Gitleaks | OSV | Wall time |
| --- | ---: | ---: | ---: | ---: | ---: |
| None (plain ZIP) | 7 | 5 | 1 | 10 | 6.01 s |
| `.semgrepignore` only | 0 | 5 | 1 | 10 | 1.89 s |
| `.gitleaks.toml` only | 7 | 5 | 0 | 10 | 1.95 s |
| `osv-scanner.toml` only | 7 | 5 | 1 | 0 | 2.25 s |
| `.bandit` only | 7 | 2 | 1 | 10 | 2.16 s |
| All four together | 0 | 2 | 0 | 0 | 2.26 s |

All four tools reported `ok` even when their findings disappeared. These
results establish config influence, not a general scanner-evasion audit.

### Mitigation and after results

The runner deletes known scanner-config filenames recursively from the
per-request extracted source tree before starting any scanner. This includes
`.gitleaksignore` and the whole `pyproject.toml`, `setup.cfg`, and `tox.ini`
files, not just their Bandit sections. File deletion uses directory descriptors
and `unlink(..., dir_fd=...)`; directory traversal does not follow symlinks.
The root is opened with `O_NOFOLLOW`. ZIP extraction already rejects symlinks;
the sanitizer independently rejects them too. Original ZIP bytes are not
modified.

| Added config | Linked Semgrep | Bandit | Gitleaks | OSV | Wall time |
| --- | ---: | ---: | ---: | ---: | ---: |
| None (plain ZIP) | 7 | 5 | 1 | 10 | 1.80 s |
| `.semgrepignore` only | 7 | 5 | 1 | 10 | 1.84 s |
| `.gitleaks.toml` only | 7 | 5 | 1 | 10 | 2.08 s |
| `osv-scanner.toml` only | 7 | 5 | 1 | 10 | 1.74 s |
| `.bandit` only | 7 | 5 | 1 | 10 | 1.79 s |
| All four together | 7 | 5 | 1 | 10 | 1.84 s |

These are raw API counts, before the report merges same-location Bandit
duplicates. Every after-mitigation response had all four tool statuses `ok`.
The linked counts per control were `1-6-3-1: 5`, `2-8-3-1: 1`,
`2-8-3-2: 1`.

Pytest also performed the plain-versus-hostile comparisons with real scanners,
asserting the same seven linked locations and the same Gitleaks, OSV and Bandit
counts for each config and the combined ZIP. Separate tests covered all
supported config names in nested directories and config, directory and root
symlinks targeting an external file. The external file remained untouched.
Real per-tool suppression tests for `.gitleaksignore` or Bandit sections inside
the three packaging config formats were not performed; deletion of those
filenames was verified locally.

## B. Abuse protection

- Defaults: 2 concurrent accepted requests; 6 accepted requests per client in
  a rolling 600-second window.
- Environment configuration: `SCAN_MAX_CONCURRENT`, `SCAN_RATE_REQUESTS`,
  `SCAN_RATE_WINDOW_SECONDS`; invalid nonpositive values fail startup.
- In-process locking protects admission. Extra simultaneous requests get
  **503**; rate-exceeded requests get **429**. Arabic errors and `Retry-After`
  are returned. The frontend displays the corresponding Arabic messages.
- Pytest blocked two scan workers, verified that a third received 503, then
  released both and verified successful completion and zero active slots.
- Pytest verified six successes followed by a 429, environment settings, quota
  expiry, and forwarded-IP trust behavior.
- The running development API also returned a real 429 on the seventh request
  after the six after-mitigation scans:
  `تجاوزت الحد المسموح لطلبات الفحص. انتظر قليلًا ثم حاول مجددًا.`
- Only the socket IP is used unless both a trusted header name and trusted
  proxy CIDRs are configured. The trusted header must contain a single IP;
  untrusted peers cannot override identity. Uvicorn uses `--no-proxy-headers`.
- Limits reset on restart and are not coordinated across instances or worker
  processes. Behind an unconfigured proxy, multiple users can share a quota.
  The identity map is bounded to 10,000 active identities.
- No content logging was added. Scanner subprocess output remains suppressed;
  application access logs showed method, endpoint, status and client address,
  not archive-member names or code. Hosting-provider logging was not audited.

## C. Deployment preparation and blocker

Selected target: **Reserved VM** (`vm`). It supports scanner subprocesses and
keeps a single instance for process-local quotas. This is a configured choice,
not evidence that a machine has been provisioned or has adequate memory.

- Build: `npm run build`.
- Run: `python -m uvicorn server.main:app --host 0.0.0.0 --port 5000 --workers 1 --no-proxy-headers`.
- FastAPI now serves built `dist/` at `/`, after its API routes. Local tests
  verified the built HTML and health API from the same application. The hash
  router continues to handle `/#/compliance`.
- Only port 5000 is externally mapped. Port 8000 remains an internal development
  service behind Vite's proxy, avoiding multiple external ports in deployment.
- Browser snapshots from the built-app FastAPI server showed both
  `/#/compliance` and the `/#/intake` evidence form loading. No evidence was
  submitted in this check, and this is not a deployed case-flow verification.
- Gitleaks and OSV remain declared as Nix packages. Semgrep and Bandit remain
  pinned in Python requirements.

The **development** health-details endpoint executed fixed version commands
and returned:

| Tool | Local status | Version |
| --- | --- | --- |
| Semgrep | ok | 1.186.0 |
| Bandit | ok | 1.9.4 |
| Gitleaks | ok | 8.26.0 |
| OSV-Scanner | ok | 2.0.2 |

Development `scan_temp_entries` was **0 before and 0 after** the six scans.
The endpoint returns versions and a count, not executable or directory paths.
The simple health endpoint remains a liveness response, not proof that all
scanner dependencies are healthy.

### Pending Validation — public deployment

Publishing requires the user's action. Open Publishing, review Reserved VM,
build/run commands, machine resources and price, choose Public only if intended,
then click Publish. Stop at any plan-upgrade/billing requirement rather than
working around it. No actual plan requirement or deployment error was observed:
publishing has not been attempted.

The following remain **Pending Validation**:

1. A successful publish and verified production URL.
2. Public `GET /api/health` and real deployed scanner versions.
3. Vulnerable and clean ZIP scans through the deployed UI and API, including
   per-control counts, raw and deduplicated other counts, tool statuses and
   wall time.
4. Semgrep's actual memory use and completion within the deployed machine's
   memory limit. Local scan success does not establish this.
5. Deployed temporary-entry counts before/after a scan.
6. Deployed rejection of Zip Slip and extracted-size/ZIP-bomb payloads.
   Existing local upload-security tests passed; these are not deployment tests.
7. Deployed case/evidence demo verification. Its source was unchanged.

## D. Conditional legacy removal

**Not done.** No legacy engine files or tests were deleted, because C has not
passed. The import audit and removal are deferred until A–C all pass with real
output. No deletion is justified by the local results alone.

## E. Local verification

- `python -m pytest server/tests`: **34 passed**, one Starlette/httpx
  deprecation warning.
- `npm test`: **99 passed** across 12 test files.
- `npm run build`: passed.
- `npm run lint`: passed.

No existing backend assertions were weakened. A new per-test admission fixture
prevents unrelated tests from sharing rate quota. The frontend's previous
generic-503 assertion was updated to the new requested busy message; generic
server-error coverage now uses HTTP 500, with new 429 coverage.

The Phase 6 request is **not fully complete** until the public-deployment
checks above pass.

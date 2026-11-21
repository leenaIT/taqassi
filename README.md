# تقصّي — Taqassi

Arabic React/TypeScript app with a FastAPI ZIP-scanning backend. The scanner
links a limited set of local Semgrep findings to NCA ECC-2:2024 controls; this
is not an assessment or certificate of compliance.

## Development on Replit

The **Project** workflow starts Vite on port 5000 and FastAPI on port 8000.
Vite proxies relative `/api` requests to FastAPI. Open `/#/compliance`.

Dependencies:

```sh
npm ci
python -m pip install -r requirements.txt
```

`requirements.txt` includes API dependencies and the pinned
`server/requirements-scan.txt`: Semgrep 1.186.0 and Bandit 1.9.4. Gitleaks and
OSV-Scanner are Nix packages declared in `.replit`. Do not replace them with
uploaded project dependencies.

To start the services separately:

```sh
npm run dev
python -m uvicorn server.main:app --host 0.0.0.0 --port 8000 --no-proxy-headers
```

## One-server production build

```sh
npm run build
python -m uvicorn server.main:app --host 0.0.0.0 --port 5000 --workers 1 --no-proxy-headers
```

FastAPI serves `dist/` at `/` and the API at `/api/*`. Hash routes such as
`/#/compliance` and `/#/intake` use that same server; Vite is not used in
production. Build before starting the server.
Only port 5000 is mapped externally; the development API's port 8000 is reached
through Vite's internal proxy.

### Replit Publishing

The configured target is **Reserved VM**, not Static or GitHub Pages. It can run
the four scanner subprocesses and keeps a single instance/process for the
in-memory admission limits. It does not establish that the selected machine has
enough memory; scanner availability and memory still need verification in the
actual deployment.

1. Open **Publishing**, then **Adjust settings** if available.
2. Confirm **Reserved VM**, build command `npm run build`, and run command:
   `python -m uvicorn server.main:app --host 0.0.0.0 --port 5000 --workers 1 --no-proxy-headers`.
3. Review the machine's memory/CPU and displayed price. If a plan upgrade or
   billing confirmation is required, stop and decide whether to approve it.
4. To permit unauthenticated public-URL verification, set deployment visibility
   to **Public**. This makes the scanner endpoint accessible to the internet.
   Do not change privacy if that is not intended.
5. Click **Publish**. Publishing is a user action; configuring the commands does
   not publish the app.
6. After a successful publish, verify the actual URL reported by Publishing.
   The workspace `.replit.dev` URL is not the production URL.

Do not claim production readiness from development results alone. Check
`/api/health?details=true`, both sample ZIPs through UI and API, malicious ZIP
rejection, time/memory, and temporary-entry counts. See
`validation/phase6-report.md` for current evidence and pending checks.

## API

- `GET /api/health` → `{"status":"ok"}` (server liveness).
- `GET /api/health?details=true` → fixed scanner version checks and the count
  of `taqassi-scan-*` entries in the process's temporary directory. No server
  paths are returned. Tool version results are cached for the process lifetime;
  inspect each tool's `status`, not just the top-level liveness status.
- `POST /api/scan` → multipart ZIP field `file`. Maximum upload 50 MiB,
  uncompressed total 200 MiB, and 5,000 files. Unsafe paths and symlinks are
  rejected. Uploaded code is not intentionally executed or imported.

Before running scanners, the runner removes these names recursively from the
extracted per-request copy only: `.semgrepignore`, `.gitleaks.toml`,
`.gitleaksignore`, `osv-scanner.toml`, `.bandit`, `pyproject.toml`, `setup.cfg`,
`tox.ini`, and common Bandit YAML config filenames. This removes whole config
files, not just their scanner sections. It does not edit the uploaded ZIP or
the original project. No-follow directory descriptors and symlink rejection
limit this deletion to the extracted tree; this is not a claim of a complete
OS-level sandbox.

Each request's working directory is removed after processing. OSV-Scanner
queries its vulnerability service using dependency coordinates, so the scan is
not fully offline.

## Abuse limits

| Environment variable | Default | Meaning |
| --- | ---: | --- |
| `SCAN_MAX_CONCURRENT` | 2 | Maximum accepted uploads/scans active at once |
| `SCAN_RATE_REQUESTS` | 6 | Accepted requests per client per rolling window |
| `SCAN_RATE_WINDOW_SECONDS` | 600 | Window length in seconds |
| `SCAN_TRUSTED_CLIENT_IP_HEADER` | unset | Optional single-IP header overwritten by a trusted proxy |
| `SCAN_TRUSTED_PROXY_CIDRS` | unset | Comma-separated networks allowed to supply that header |

All numeric values must be positive integers. Admission happens before the
route reads/extracts the ZIP. Busy requests receive 503, quota-exceeded requests
429; both include Arabic text and `Retry-After`. Accepted requests consume quota
even if the ZIP is invalid. Rejected requests do not consume another slot.

By default only the socket address is used. Uvicorn's automatic proxy-header
rewriting is disabled. **Behind a proxy this can mean several users share one
quota.** Only configure both proxy settings after confirming the actual
proxy's source network and a single-IP header it overwrites. Do not trust an
arbitrary client-provided forwarded header or set a blanket trusted network.

These limits are **in memory**, reset on restart, and are **not shared across
processes or instances**. Keep one worker/instance for these limits, or implement
a shared limiter before scaling out. The client map is bounded at 10,000 active
identities; new identities receive 503 at capacity.

No code, findings, internal ZIP filenames, or secret values are added to request
logs. Normal access logs contain HTTP method, URL, status, and client address.
This is a statement about application logging, not an audit of hosting-provider
logs or a guarantee of data isolation.

## Verification

```sh
python -m pytest server/tests
npm test
npm run build
npm run lint
```

The real scanner tests require all four executables and OSV network access.
The hostile-config test compares plain and modified copies of the vulnerable
sample, including linked locations and Gitleaks/OSV/Bandit counts. The old
browser compliance engine is intentionally retained until all Phase 6
production checks pass.

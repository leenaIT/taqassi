# Phase 4 — scanner API integration

## What was wired

`POST /api/scan` retains the ZIP validation, upload/extraction limits, relative
file list, error codes, and temporary-directory cleanup. After safe extraction,
it runs Semgrep, Bandit, Gitleaks, and OSV-Scanner independently with
120-second limits. Scanner JSON and private tool state stay in the per-request
temporary directory, which is removed after the response. Uploaded files are
never imported or executed.

Results are normalized to relative file paths and deduplicated by tool, file,
line, and rule ID. Only Semgrep findings from the local `taqassi-` rules with a
mapped CWE are linked to NCA controls from `server/scan/nca_mapping.json`.
Bandit, Gitleaks, OSV-Scanner, and unmapped Semgrep findings stay in
`other_findings`, without an NCA control. Gitleaks runs with redaction, and
secret and match values are never copied into the API response. The response
does not contain a severity field, grade, or compliance percentage.

If a scanner fails or times out, its tool status says so and the other tools
continue. OSV-Scanner is `skipped` when no supported `requirements*.txt`
manifest exists. For dependency lookup, OSV-Scanner contacts its public
vulnerability service with package coordinates; uploaded source files are not
intentionally sent as part of that lookup.

## Real end-to-end results

Both project ZIPs were posted to the running API after integration. Counts
below come from the actual JSON responses; no secret values or finding
messages are included.

| Uploaded sample | HTTP/API status | Files | Tool statuses | Linked findings | Other findings |
| --- | --- | ---: | --- | ---: | --- |
| Vulnerable project | 200 / `ok` | 4 | All four `ok` | 7 | 16 |
| Clean project | 200 / `ok` | 4 | All four `ok` | 0 | 3 |

The vulnerable ZIP produced one linked Semgrep finding for each of CWE-89,
CWE-79, CWE-78, CWE-22, CWE-94, CWE-327, and CWE-321. They map respectively to
controls `1-6-3-1` (the five CWE types 89, 79, 78, 22, and 94), `2-8-3-1`
(CWE-327), and `2-8-3-2` (CWE-321).

The vulnerable ZIP's 16 other findings were 5 Bandit, 1 redacted Gitleaks,
and 10 OSV-Scanner findings. None was linked to an NCA control. The clean ZIP
had no Semgrep-linked findings; its 3 other findings were Bandit's existing
safe-subprocess warnings. Both projects had `ok` status for all four tools, so
the empty linked result for the clean sample is from completed scans.

## Verification

- `python -m pytest server/tests`: **19 passed**, one existing Starlette/httpx
  test-client deprecation warning.
- `npm test`: **84 passed** across 11 test files.
- `npm run build`: passed.
- The tests include the two real sample ZIP scans, exact checks for all seven
  NCA mapping entries and Arabic reasons, relative paths, absence of severity
  fields, scanner-result separation, temporary-directory cleanup, and a
  simulated Bandit timeout. The simulated timeout returned HTTP 200, marked
  Bandit `timeout`, and let the other tools continue.

The frontend, `src/services/compliance`, local Semgrep rules, and sample
fixtures were not changed. The existing upload-security checks remain covered
by the passing tests.

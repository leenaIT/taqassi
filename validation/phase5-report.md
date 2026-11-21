# Phase 5 — scanner upload and report

## Changes

- The `/compliance` page uploads ZIP files as multipart field `file` to the
  relative URL `/api/scan`; the Vite development proxy forwards `/api` to the
  FastAPI service.
- ZIP extension, empty-file, and 50 MiB checks run in the browser. The page
  reports Arabic network and HTTP errors, shows a loading state, and offers a
  print/PDF action.
- The report renders scan metadata, all three fixed NCA control sections,
  linked findings, separate tool-grouped other findings, and the API disclaimer.
  A same-file-and-line Bandit result is merged into a linked card and removed
  from the other-findings list.
- Normalization now recognizes local Semgrep rules by the last dot-separated
  rule-ID segment while preserving the emitted ID. Bandit findings remain
  unlinked regardless of mapped CWE.
- The old in-browser compliance engine remains in place and is no longer called
  from the upload page. The case/evidence code and scanner rules, samples, and
  NCA mapping file were not changed.

## Real UI uploads

Both ZIPs were selected through the running `/​#/compliance` page in a browser.
The counts below are from the rendered report, after same-file-and-line Bandit
matches were merged into linked cards.

| Sample | Files | Page status | 1-6-3-1 | 2-8-3-1 | 2-8-3-2 | Other findings |
| --- | ---: | --- | ---: | ---: | ---: | --- |
| `vulnerable-project.zip` | 4 | مكتمل | 5 | 1 | 1 | 12: Gitleaks 1, OSV-Scanner 10, Bandit 1 |
| `clean-project.zip` | 4 | مكتمل | 0 | 0 | 0 | 3: Bandit 3 |

All four tools displayed “اكتمل” for the vulnerable ZIP. Four same-file-and-line
Bandit findings appeared as “اكتشفتها أيضًا: Bandit” on linked cards and were
not repeated under other findings. The clean ZIP showed all three empty-control
messages and three separate Bandit findings.

The `/​#/intake` route opened and displayed the evidence-upload form. No case or
evidence was submitted; that flow was left unchanged.

## Verification

- `python -m pytest server/tests`: **23 passed** (one existing Starlette/httpx
  test-client deprecation warning).
- `npm test`: **97 passed** across 12 test files.
- `npm run build`: passed.
- `npm run lint`: passed.
- The previous report-component test was updated because its old score-and-grade
  props were removed. The legacy compliance engine implementation and its other
  tests remain unchanged.

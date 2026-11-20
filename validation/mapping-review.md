# Phase 3 — detection mapping review

**Current result after run 4: CWE-321 detected on the vulnerable project,
with no clean-project trigger.** The rules file passed schema validation.
Semgrep returned **seven vulnerable-case findings and zero clean-project
findings** in run 4, including the unchanged variable-assigned key case.
The CWE-321 rule did not trigger on the fake API token. No scanners were wired
into the API.

This document records actual results, including failures. An empty result
array in a failed scan is **not** evidence of a clean project.

## Scope and evidence

- Fixtures: `samples/vulnerable-project/` and `samples/clean-project/`.
  They were only read by scanners, never executed, imported, or installed.
- Installed versions printed in all four runs: Semgrep **1.186.0**, Bandit
  **1.9.4**, Gitleaks **8.26.0**, OSV-Scanner **2.0.2**.
- Raw scanner output, unmodified: `validation/test-results/run-1/`,
  `validation/test-results/run-2/`, `validation/test-results/run-3/`, and
  `validation/test-results/run-4/`.
  Each contains eight scanner JSON files,
  logs, tool-version logs, the rule snapshot, sample snapshots, and a manifest.
- Each `manifest.json` records the exact command, environment overrides,
  exit code, JSON SHA-256, duration, and peak RSS.
- Generated results are retained in this workspace but excluded from Git and
  publishing. Download them if they must be retained beyond this workspace.
  Sample projects are also excluded from publishing.
- Frontend, existing case/evidence/compliance files, and `server/main.py`
  were not changed. The samples' old `requests` version was **not installed**.

## Runs and explicitly permitted adjustments

### Run 1 — initial rules

Command: `python3 validation/run_mapping.py --run run-1`

| Tool | Vulnerable exit | Vulnerable findings | Clean exit | Clean findings |
| --- | ---: | --- | ---: | --- |
| Semgrep | 0 | 7, one per requested CWE | 0 | 1: CWE-321 false positive |
| Bandit | 1 | 5 | 1 | 3 subprocess warnings |
| Gitleaks | 1 | 1 invented generic API token, redacted | 0 | 0 |
| OSV-Scanner | 1 | 1 package with 10 vulnerability records | 0 | 0 |

Semgrep's initial CWE-321 rule used literal sources and cryptographic key
sinks in taint mode. On the clean example, the literal `"utf-8"` in
`os.environ["APP_ENC_KEY"].encode("utf-8")` propagated to the key argument,
despite the environment lookup sanitizer. The actual environment key value
was never read by validation; this was a static-analysis false positive.

Initial rule-file SHA-256:
`3fa3304994ef5df1977915d8708e46451805d48c454dcb377c1799981ae2ffa0`.

### Run 2 — the original single permitted revision

Only the CWE-321 rule was changed. No fixtures or other rules were adjusted.
The revision attempted to replace broad literal tainting with a direct
literal-key match or a preceding literal assignment.

Command: `python3 validation/run_mapping.py --run run-2`

| Tool | Vulnerable exit | Vulnerable outcome | Clean exit | Clean outcome |
| --- | ---: | --- | ---: | --- |
| Semgrep | **7** | **Configuration rejected; no scan** | **7** | **Configuration rejected; no scan** |
| Bandit | 1 | 5 findings, unchanged | 1 | 3 warnings, unchanged |
| Gitleaks | 1 | 1 fake token finding, redacted | 0 | 0 findings |
| OSV-Scanner | 1 | 10 vulnerability records, unchanged | 0 | 0 findings |

Actual Semgrep error from both JSON files:

```text
InvalidRuleSchemaError
Additional properties are not allowed ('pattern-either' was unexpected)
SemgrepError: invalid configuration file found (1 configs were invalid)
```

The error span covers the revised rule, lines 55–79 of its rule snapshot.
Its unsupported schema structure prevented the entire ruleset from scanning;
the other six rules were not assessed in this run.

Run-2 rule-file SHA-256 (historical, no longer the current rules file):
`7630d7f1eedc91366206f2a328a1a90175bce9b8e8c49ec2ac559d5555d1b231`.

The original pass stopped at this point. The user subsequently authorized
**one additional fix to CWE-321 only**, followed by schema validation and
a new run 3 on both unchanged projects.

### Run 3 — separately authorized CWE-321-only fix

The CWE-321 rule was replaced with six simple direct-literal patterns:
string and bytes arguments to `AESGCM`, `Fernet`, and `Crypto.Cipher.AES.new`.
No other rule or sample was changed. The runner's allowed run names were
extended to include `run-3`; its scanner commands were not changed.

Schema validation was executed **before** the project scans:

```bash
GIT_CEILING_DIRECTORIES=/home/runner/workspace/.pythonlibs \
SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off \
semgrep scan --validate --metrics=off --disable-version-check \
  --config /home/runner/workspace/server/scan/semgrep_rules.yaml
```

Actual output, saved in `validation/test-results/run-3-rule-validation.log`:

```text
Configuration is valid - found 0 configuration error(s), and 7 rule(s).
Semgrep rule-validation exit code: 0
```

Only after that passed, `python3 validation/run_mapping.py --run run-3`
ran all four tools on both projects.

| Tool | Vulnerable exit | Vulnerable outcome | Clean exit | Clean outcome |
| --- | ---: | --- | ---: | --- |
| Semgrep | 0 | **6 findings; CWE-321 missed** | 0 | **0 findings** |
| Bandit | 1 | 5 findings, unchanged | 1 | 3 warnings, unchanged |
| Gitleaks | 1 | 1 fake token finding, redacted | 0 | 0 findings |
| OSV-Scanner | 1 | 10 advisory records for the old dependency | 0 | 0 findings |

Both Semgrep JSON files have empty `errors` arrays. Their empty clean
result is therefore a completed scan, unlike run 2's configuration error.

Current/run-3 rule-file SHA-256:
`af5384812b92ee7c158df7c8d20594885bf30068fd5ebe9a343d153481e698cc`.

### Semgrep per-type mapping — run 3 (historical)

| Type | Actual emitted rule ID | CWE actually reported | Vulnerable file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- |
| SQL injection | `server.scan.taqassi-sql-injection` | CWE-89 | `vulnerable-project/cases.py:10` | Yes | No |
| XSS | `server.scan.taqassi-dom-xss` | CWE-79 | `vulnerable-project/welcome.js:4` | Yes | No |
| OS command injection | `server.scan.taqassi-os-command-injection` | CWE-78 | `vulnerable-project/cases.py:14` | Yes | No |
| Path traversal | `server.scan.taqassi-path-traversal` | CWE-22 | `vulnerable-project/cases.py:18` | Yes | No |
| Code injection | `server.scan.taqassi-code-injection` | CWE-94 | `vulnerable-project/cases.py:22` | Yes | No |
| Weak cryptography | `server.scan.taqassi-weak-cryptography` | CWE-327 | `vulnerable-project/cases.py:26` | Yes | No |
| Hardcoded cryptographic key | — (configured rule did not match) | **Not supplied: no corresponding finding** | — | **No — Pending Validation** | No |

The missed key assignment is at `vulnerable-project/cases.py:30`, followed
by `AESGCM(key)` at line 31. Those locations come from the unchanged
fixture, not a run-3 finding. The run-3 direct-literal patterns did not
match that variable-based use. Schema validation alone does not prove
that any alternate direct-literal branch detects a case: those branches
were not separately tested and are **not claimed as detection-validated**.

No rule-321 finding appeared on the generic API token or the clean
environment-derived key. This does not compensate for the missed positive.

The other six rule definitions were compared byte-for-byte against run 2,
and every file in `samples/` was compared byte-for-byte against the run-2
sample snapshot. Both unchanged-scope checks passed.

### Run 4 — final authorized CWE-321-only fix

The six direct-literal alternatives were retained. Six variable-based
`patterns` alternatives were added, pairing a preceding string or bytes
literal assignment with the corresponding `AESGCM`, `Fernet`, or
`Crypto.Cipher.AES.new` key argument. Each uses `pattern-inside` within a
`patterns` block; no metavariable-regex, taint mode, or focus-metavariable was
added. No fixtures or other rules changed.

The rules were validated before running the scanners:

```bash
GIT_CEILING_DIRECTORIES=/home/runner/workspace/.pythonlibs \
SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off \
semgrep scan --validate --metrics=off --disable-version-check \
  --config /home/runner/workspace/server/scan/semgrep_rules.yaml
```

Actual output, saved in `validation/test-results/run-4-rule-validation.log`:

```text
Configuration is valid - found 0 configuration error(s), and 7 rule(s).
```

After validation passed, `python3 validation/run_mapping.py --run run-4`
ran all four tools against both projects. The runner refuses to overwrite
an existing run directory.

| Tool | Vulnerable exit | Vulnerable outcome | Clean exit | Clean outcome |
| --- | ---: | --- | ---: | --- |
| Semgrep | 0 | **7 findings, including CWE-321** | 0 | **0 findings** |
| Bandit | 1 | 5 findings | 1 | 3 warnings |
| Gitleaks | 1 | 1 redacted generic API token | 0 | 0 findings |
| OSV-Scanner | 1 | 10 advisory records for the old dependency | 0 | 0 findings |

Both Semgrep JSON files have empty `errors` arrays. The CWE-321 finding is
`server.scan.taqassi-hardcoded-cryptographic-key` at
`vulnerable-project/cases.py:31` (`AESGCM(key)`). There was no matching
Semgrep result in the clean project, including no trigger from
`clean-project/cases.py:32`. The fake token at
`vulnerable-project/fake_token.py:3` was not a CWE-321 Semgrep finding;
Gitleaks separately reported it as `generic-api-key` with the secret redacted.

Run-4 rule-file SHA-256:
`1b8b46b88cb8faed84ff1ec79410e5f3e75102731b523c2d774962b8d3de4dc1`.
The first six rules and every sample file match their run-3 snapshots
byte-for-byte.

### Current Semgrep per-type mapping — run 4

| Type | Actual emitted rule ID | CWE actually reported | Vulnerable file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- |
| SQL injection | `server.scan.taqassi-sql-injection` | CWE-89 | `vulnerable-project/cases.py:10` | Yes | No |
| XSS | `server.scan.taqassi-dom-xss` | CWE-79 | `vulnerable-project/welcome.js:4` | Yes | No |
| OS command injection | `server.scan.taqassi-os-command-injection` | CWE-78 | `vulnerable-project/cases.py:14` | Yes | No |
| Path traversal | `server.scan.taqassi-path-traversal` | CWE-22 | `vulnerable-project/cases.py:18` | Yes | No |
| Code injection | `server.scan.taqassi-code-injection` | CWE-94 | `vulnerable-project/cases.py:22` | Yes | No |
| Weak cryptography | `server.scan.taqassi-weak-cryptography` | CWE-327 | `vulnerable-project/cases.py:26` | Yes | No |
| Hardcoded cryptographic key | `server.scan.taqassi-hardcoded-cryptographic-key` | CWE-321 | `vulnerable-project/cases.py:31` | **Yes — run 4** | **No** |

The CWE-321 result is based on run-4 Semgrep output. Its direct-literal and
variable-assignment alternatives were exercised collectively by this
fixture; the rule's other construct variants are not individually proven by
this one fixture.

## Historical per-type mapping — initial successful scans

These tables preserve **run 1 for Semgrep**, since run 2 did not scan. Use
the current run-4 table above for the current Semgrep rule. Bandit,
Gitleaks, and OSV results are unchanged across all four runs. Paths below are relative
to `samples/`; full absolute paths are present in the raw JSON.

“No” means no corresponding finding was present in a completed scan, not
proof that the tool generally cannot detect this vulnerability. “Not
supplied” means the tool did not supply a CWE for that source-code case.
There are no invented CWE substitutions.

### CWE-89 — SQL injection

| Tool / run | Actual rule ID | CWE actually reported | Vulnerable file:line | Clean file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- | --- |
| Semgrep / 1 | `server.scan.taqassi-sql-injection` | CWE-89 | `vulnerable-project/cases.py:10` | — | Yes | No |
| Bandit / 1, 2 | `B608` | CWE-89 | `vulnerable-project/cases.py:10` | — | Yes | No |
| Gitleaks / 1, 2 | — | Not supplied | — | — | No | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

### CWE-79 — JavaScript XSS

| Tool / run | Actual rule ID | CWE actually reported | Vulnerable file:line | Clean file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- | --- |
| Semgrep / 1 | `server.scan.taqassi-dom-xss` | CWE-79 | `vulnerable-project/welcome.js:4` | — | Yes | No |
| Bandit / 1, 2 | — | Not supplied; Python-only scanner | — | — | No | No |
| Gitleaks / 1, 2 | — | Not supplied | — | — | No | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

The sample's `name` is obtained from
`new URLSearchParams(location.search).get("name")` via the `params` variable.
The initial rule matches the `innerHTML` assignment, not full source-to-sink
taint flow. The safe counterpart uses `textContent`.

### CWE-78 — OS command injection

| Tool / run | Actual rule ID | CWE actually reported | Vulnerable file:line | Clean file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- | --- |
| Semgrep / 1 | `server.scan.taqassi-os-command-injection` | CWE-78 | `vulnerable-project/cases.py:14` | — | Yes | No |
| Bandit / 1, 2 | `B605`; clean: `B404`, `B607`, `B603` | CWE-78 for all four rule IDs | `vulnerable-project/cases.py:14` | `clean-project/cases.py:4,15` | Yes | **Yes** |
| Gitleaks / 1, 2 | — | Not supplied | — | — | No | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

Bandit's clean findings are `B404` on importing `subprocess` and `B607` plus
`B603` on the `subprocess.run` call. They are broad cautionary checks, not
proof of shell injection: the fixture uses a list, `shell=False`, and an
option terminator before the supplied host. The executable is still found
through PATH, explaining the partial-path warning. These triggers were not
suppressed or edited away. Bandit clean-sample specificity remains
**Pending Validation**.

### CWE-22 — path traversal

| Tool / run | Actual rule ID | CWE actually reported | Vulnerable file:line | Clean file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- | --- |
| Semgrep / 1 | `server.scan.taqassi-path-traversal` | CWE-22 | `vulnerable-project/cases.py:18` | — | Yes | No |
| Bandit / 1, 2 | — | Not supplied | — | — | No | No |
| Gitleaks / 1, 2 | — | Not supplied | — | — | No | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

The initial rule matches the requested direct `Path(...) / filename` read.
It does not prove general path-sanitization or race-safety analysis.

### CWE-94 — code injection

| Tool / run | Actual rule ID | CWE actually reported | Vulnerable file:line | Clean file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- | --- |
| Semgrep / 1 | `server.scan.taqassi-code-injection` | CWE-94 | `vulnerable-project/cases.py:22` | — | Yes | No |
| Bandit / 1, 2 | `B102` | **CWE-78, not CWE-94** | `vulnerable-project/cases.py:22` | — | Yes for `exec` behavior; **No for the requested CWE-94 label** | No |
| Gitleaks / 1, 2 | — | Not supplied | — | — | No | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

Bandit's CWE is reported exactly as emitted. Re-labeling it to CWE-94 would
require an explicit mapping policy; it is not done here. That mapping is
**Pending Validation**.

### CWE-327 — weak cryptography

| Tool / run | Actual rule ID | CWE actually reported | Vulnerable file:line | Clean file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- | --- |
| Semgrep / 1 | `server.scan.taqassi-weak-cryptography` | CWE-327 | `vulnerable-project/cases.py:26` | — | Yes | No |
| Bandit / 1, 2 | `B413`, `B304` | CWE-327 | `vulnerable-project/cases.py:5,26` | — | Yes | No |
| Gitleaks / 1, 2 | — | Not supplied | — | — | No | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

The rule is limited to DES, ARC4, and ECB patterns. It does not flag general
MD5 or SHA-1 calls. This sample exercised DES/ECB, **not** every alternate
cipher pattern. Those alternatives are not claimed as empirically validated.

### CWE-321 — hardcoded cryptographic key

| Tool / run | Actual rule ID | CWE actually reported | Vulnerable file:line | Clean file:line | DETECTED | TRIGGERED on clean |
| --- | --- | --- | --- | --- | --- | --- |
| Semgrep / 1 | `server.scan.taqassi-hardcoded-cryptographic-key` | CWE-321 | `vulnerable-project/cases.py:31` | `clean-project/cases.py:32` | Yes | **Yes — false positive** |
| Semgrep / 4 | `server.scan.taqassi-hardcoded-cryptographic-key` | CWE-321 | `vulnerable-project/cases.py:31` | — | **Yes — variable-assigned bytes key** | **No** |
| Bandit / 1, 2 | — | Not supplied | — | — | No | No |
| Gitleaks / 1, 2 | — for the cryptographic key | **No CWE field supplied** | — | — | No for the cryptographic key | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

The vulnerable assignment is at line 30; the initial Semgrep finding is on the
cryptographic call's key argument at line 31. The invented generic API token
was **not** reported by this rule in run 1. Run 2 failed schema validation.
Run 3's direct-literal-only rule missed the variable-assigned key. Run 4
detected it using the added assignment-and-use pattern and had no clean
trigger. The fake API token was not a CWE-321 Semgrep finding.

## Additional tool results: do not mis-map these to the seven code cases

### Gitleaks generic token

All four runs emitted one `generic-api-key` finding at
`vulnerable-project/fake_token.py:3`. Its `Secret` is `REDACTED`, its `Match`
contains `REDACTED`, and no CWE property exists in the emitted JSON.

The clean environment lookup at `clean-project/token.py:4` did not trigger.
The redacted token finding is **not CWE-321**: it is not used as a
cryptographic key. No real token was used.

### OSV dependency results

All four vulnerable runs scanned `requests==2.19.1` from
`vulnerable-project/requirements.txt:2` and returned ten advisory records.
The scanner supplies the manifest path but no source line; line 2 here was
read from the fixture, **not supplied by OSV**.

| Advisory ID actually emitted | CWE metadata actually supplied |
| --- | --- |
| `GHSA-9hjg-9r4m-mvj7` | CWE-522 |
| `GHSA-9wx4-h78v-vm56` | CWE-670 |
| `GHSA-gc5v-m9x4-r6x2` | CWE-377 |
| `GHSA-j8r2-6x86-q33q` | CWE-200 |
| `GHSA-x84v-xcm2-53pg` | CWE-522 |
| `PYSEC-2018-28` | Not supplied |
| `PYSEC-2023-74` | Not supplied |
| `PYSEC-2026-1872` | Not supplied |
| `PYSEC-2026-1873` | Not supplied |
| `PYSEC-2026-2275` | Not supplied |

CWE metadata above comes from `vulnerabilities[].database_specific.cwe_ids`.
These dependency advisories do not prove detection of the seven source-code
fixtures. Advisory records can overlap; ten records do not necessarily mean
ten distinct vulnerabilities. The clean manifest `requests==2.34.2` produced
no findings in any run. Dependency results reflect the live OSV database
at scan time and can change.

## Semgrep runtime and peak memory

Measured by the runner around the actual scanner process, without installing
a timing utility. Linux `wait4(...).ru_maxrss` reports peak resident set size
in KiB, including waited descendants. This is the maximum RSS value, **not
the sum of simultaneous process-tree memory**. Wall time includes CLI
startup, rule validation, and child-process work.

| Vulnerable-project run | Outcome | Wall time | Peak RSS |
| --- | --- | ---: | ---: |
| Run 1 | Successful scan, seven findings | **7.348752 s** | **158,572 KiB ≈ 154.86 MiB** |
| Run 2 | Configuration rejected; not a scan benchmark | **4.009554 s** | **159,940 KiB ≈ 156.19 MiB** |
| Run 3 | Successful scan, six findings; CWE-321 missed | **7.511454 s** | **158,832 KiB ≈ 155.11 MiB** |
| Run 4 | Successful scan, seven findings; CWE-321 detected | **7.491514 s** | **158,740 KiB ≈ 155.02 MiB** |

These are one observation per revision, not a statistical benchmark.
The first observation is not claimed to be a cold-cache measurement.

## Commands and privacy settings

The runner refuses to overwrite any existing run directory. Each raw manifest
contains all exact absolute command lines. For example, run 1 used:

```bash
GIT_CEILING_DIRECTORIES=/home/runner/workspace/.pythonlibs \
SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off \
semgrep scan --metrics=off --disable-version-check --no-git-ignore \
  --config /home/runner/workspace/server/scan/semgrep_rules.yaml \
  --json --output /home/runner/workspace/validation/test-results/run-1/semgrep-vulnerable.json \
  /home/runner/workspace/samples/vulnerable-project

bandit -r /home/runner/workspace/samples/vulnerable-project -f json \
  -o /home/runner/workspace/validation/test-results/run-1/bandit-vulnerable.json

gitleaks dir /home/runner/workspace/samples/vulnerable-project \
  --no-banner --redact --report-format json \
  --report-path /home/runner/workspace/validation/test-results/run-1/gitleaks-vulnerable.json

osv-scanner scan source \
  --lockfile /home/runner/workspace/samples/vulnerable-project/requirements.txt \
  --no-resolve --no-call-analysis=all --format json \
  --output /home/runner/workspace/validation/test-results/run-1/osv-vulnerable.json
```

The clean commands substitute `clean-project` for `vulnerable-project`
and `*-clean.json` for `*-vulnerable.json`. Each run uses its own `run-N`
output location and recorded rule revision.
No registry configuration
(`p/default` or otherwise) was used. No dependency from either fixture was
installed. This phase did not repeat or claim packet-level privacy testing.

## Existing-application regression checks

Actual regression output after run 4:

```text
$ npm run build
✓ 51 modules transformed.
✓ built in 631ms

$ npm test
Test Files  11 passed (11)
      Tests  84 passed (84)

$ python -m pytest server/tests
collected 13 items
server/tests/test_upload_security.py ............. [100%]
13 passed, 1 warning in 3.27s
```

The warning is the existing Starlette/httpx deprecation warning. Full
command output for this pass is preserved in
`validation/test-results/run-4-regression-*.log`; earlier regression logs are
also preserved unchanged.

## Remaining validation status

- **Validated on the exact fixtures in run 4:** the current rules file has
  no schema errors; all seven Semgrep vulnerability types are detected with
  zero clean-project findings, including the unchanged variable-assigned
  CWE-321 key case.
- **Pending Validation:** Bandit CWE-78 clean triggers and its B102 CWE-78
  versus requested CWE-94 mapping need an explicit interpretation policy.
- The remaining tools' absent findings and missing CWEs are recorded above,
  not filled with inferred classifications.

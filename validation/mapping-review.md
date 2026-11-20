# Phase 3 — detection mapping review

**Result: Pending Validation.** The first Semgrep run detected all seven
vulnerable examples, but also flagged the clean environment-loaded key.
The one permitted rule revision failed Semgrep's schema validation, so the
**current `server/scan/semgrep_rules.yaml` is not a validated usable ruleset**.
No third edit or scan attempt was made. No scanners were wired into the API.

This document records actual results, including failures. An empty result
array in a failed scan is **not** evidence of a clean project.

## Scope and evidence

- Fixtures: `samples/vulnerable-project/` and `samples/clean-project/`.
  They were only read by scanners, never executed, imported, or installed.
- Installed versions printed in both runs: Semgrep **1.186.0**, Bandit
  **1.9.4**, Gitleaks **8.26.0**, OSV-Scanner **2.0.2**.
- Raw scanner output, unmodified: `validation/test-results/run-1/` and
  `validation/test-results/run-2/`. Each contains eight scanner JSON files,
  logs, tool-version logs, the rule snapshot, sample snapshots, and a manifest.
- Each `manifest.json` records the exact command, environment overrides,
  exit code, JSON SHA-256, duration, and peak RSS.
- Generated results are retained in this workspace but excluded from Git and
  publishing. Download them if they must be retained beyond this workspace.
  Sample projects are also excluded from publishing.
- Frontend, existing case/evidence/compliance files, and `server/main.py`
  were not changed. The samples' old `requests` version was **not installed**.

## Runs and the one permitted adjustment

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

### Run 2 — the single revision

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

Revised/current rule-file SHA-256:
`7630d7f1eedc91366206f2a328a1a90175bce9b8e8c49ec2ac559d5555d1b231`.

**No further rule or sample adjustment is included in Phase 3.** The initial
successes below remain valid evidence for the archived initial rules only,
not a claim that the current bundle works.

## Per-type mapping from actual successful scans

These tables use **run 1 for Semgrep**, since run 2 did not scan. Bandit,
Gitleaks, and OSV results are the same in both runs. Paths below are relative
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
| Bandit / 1, 2 | — | Not supplied | — | — | No | No |
| Gitleaks / 1, 2 | — for the cryptographic key | **No CWE field supplied** | — | — | No for the cryptographic key | No |
| OSV / 1, 2 | — | Not supplied for this code case | — | — | No | No |

The vulnerable assignment is at line 30; the Semgrep finding is on the
cryptographic call's key argument at line 31. The invented generic API token
was **not** reported by this rule in run 1. The revised rule failed schema
validation, so neither direct literal keys nor literal-assignment handling
in the current revision can be claimed to work. **Pending Validation**.

## Additional tool results: do not mis-map these to the seven code cases

### Gitleaks generic token

Both runs emitted one `generic-api-key` finding at
`vulnerable-project/fake_token.py:3`. Its `Secret` is `REDACTED`, its `Match`
contains `REDACTED`, and no CWE property exists in the emitted JSON.

The clean environment lookup at `clean-project/token.py:4` did not trigger.
The redacted token finding is **not CWE-321**: it is not used as a
cryptographic key. No real token was used.

### OSV dependency results

Both vulnerable runs scanned `requests==2.19.1` from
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
no findings in either run. Dependency results reflect the live OSV database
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

These are one observation per revision, not a statistical benchmark.
The first observation is not claimed to be a cold-cache measurement.

## Commands and privacy settings

The runner refuses to overwrite either run directory. Each raw manifest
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
and `*-clean.json` for `*-vulnerable.json`. Run 2 substitutes `run-2` in
the output locations, using the revised rules. No registry configuration
(`p/default` or otherwise) was used. No dependency from either fixture was
installed. This phase did not repeat or claim packet-level privacy testing.

## Existing-application regression checks

Actual output after both scanner runs:

```text
$ npm run build
✓ 51 modules transformed.
✓ built in 568ms

$ npm test
Test Files  11 passed (11)
     Tests  83 passed (83)

$ python -m pytest server/tests
collected 13 items
server/tests/test_upload_security.py ............. [100%]
13 passed, 1 warning in 2.98s
```

The warning is the existing Starlette/httpx deprecation warning. Full
command output is preserved in the three `regression-*.log` files under
`validation/test-results/`.

## Remaining validation status

- **Pending Validation:** current Semgrep bundle has a schema error and
  cannot scan. Its six unchanged rules have positive archived run-1 evidence,
  but the current combined configuration must not be treated as validated.
- **Pending Validation:** a valid CWE-321 rule must detect the literal key
  without triggering on the environment-derived key or generic API token.
- **Pending Validation:** Bandit CWE-78 clean triggers and its B102 CWE-78
  versus requested CWE-94 mapping need an explicit interpretation policy.
- The remaining tools' absent findings and missing CWEs are recorded above,
  not filled with inferred classifications.

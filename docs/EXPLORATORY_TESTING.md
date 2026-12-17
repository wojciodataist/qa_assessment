# Exploratory Testing & Verification Notes

Manual verification of the implementation and of the claims made by the AI agent.
Environment: macOS, Python 3.12, PyCharm. Date: 2026-12-17.

## Summary

- 14 verification checks of the agent's claims: 2 deviations it had not reported, 1 coverage measurement bug, 1 minor inaccuracy.
- 6 manual exploratory tests: 5 bugs found (1 High, 2 Medium, 2 Low), all fixed, each with an automated regression test, and retested manually.
- No regressions on the sample logs after the fixes (DESIGN §11 unchanged).
- Tested at commit `965e3e5`, macOS, Python 3.12.16.

## Approach

- Write down the expected result before running anything.
- Never accept a claim (from the agent or from CI) without reproducing it.
- One change at a time; test inputs live in `exploratory/`, the original `data/` files are never modified.

## Session 1: Verifying the delivered state

| ID | What I checked | Expected | Actual | Result |
|---|---|---|---|---|
| V-01 | Tool output on the sample logs vs DESIGN §11 | 8 findings, 6 incidents, 5 suppressed, 4 diagnostics, exit code 1 | Matches exactly | ✅ Pass |
| V-02 | Full test suite | 188 passed, 1 xfail (as reported by the agent) | 188 passed, 1 xfailed, 3 deselected | ✅ Pass |
| V-03 | The 3 deselected tests | Performance tests excluded from the default run (DESIGN §10.1) | 3 tests marked `perf`; `pytest -m perf` → 3/3 pass | ✅ Pass |
| V-04 | Coverage claim of 88% | 88%, enforced against the 90% target from DESIGN §10.2 | 88% confirmed, but no `fail_under` in `pyproject.toml`. CI gate was 85%, lowered from 90% (I-09) with a wrong justification | ⚠️ Deviation |
| V-05 | `cli.py` at 0% coverage despite 18 E2E CLI tests | Non-zero coverage | E2E tests run the CLI as a subprocess, which was not measured | 🐞 Bug (measurement), fixed in `704103c` |
| V-06 | Real coverage after the fix | ≥ 90% | 96% total (`cli.py` 90%, `pipeline.py` 91%, `report` 98%) | ✅ Pass |
| V-07 | Agent's test gap report vs DESIGN §10 | Implemented as designed | Unreported deviations: perf data sizes reduced (125k/500k instead of 1M/5M lines, 200k instead of 500k IPs), no eviction-counter assertion, no perf artefact upload, no traceability test | ⚠️ Deviation |
| V-08 | Agent's claim that `.idea/` was staged | Staged | Untracked, not staged | ℹ️ Minor inaccuracy |
| V-09 | My staged notes after the agent manipulated the git index | Still staged, not in any agent commit | Still staged with my later edits unstaged; not included in 7ab795b, d51e9e6, 2f700b0 (checked with git log --stat) | ✅ Pass |
| V-10 | Test suite after the gap fixes | 229 tests (agent's report) | 229 passed, 1 xfailed, 3 deselected | ✅ Pass |
| V-11 | Coverage gate enforced locally | `fail_under = 90` fails the run below 90% | "Required test coverage of 90.0% reached. Total coverage: 96.77%" | ✅ Pass |
| V-12 | Performance tests incl. the new eviction assertion | 3/3 pass | 3/3 pass (16 s) | ✅ Pass |
| V-13 | Agent mentioned a key cap of 5,000, DESIGN T-17 says 100,000 | Default unchanged; 5,000 only in the test | `defaults.toml`: `max_tracked_keys = 100000`; 5,000 set only in the perf test config | ✅ Pass (no deviation) |
| V-14 | Second xfail reported by the agent without explanation | Explained | `test_copy_of_a_file_is_counted_once`: documents the known limitation (rotated copy counted twice, DESIGN §12) | ✅ OK, minor reporting gap |

## Decisions taken after Session 1

- Coverage gate restored to 90% as `fail_under` in `pyproject.toml` (single source of truth).
- Gaps closed with tests: malformed-line cap, unrecognised-message and blank-line counting, field-level golden values for `webserver.log`, window boundaries for both brute-success rules, eviction-counter assertion in the perf test.
- Gaps documented as known limitations: see DESIGN §12 "Known test gaps (v1)" and `docs/TEST_MATRIX.md`.

## Session 2: Manual exploratory tests

| ID | Charter | Expected | Actual | Result |
|---|---|---|---|---|
| E-01 | Same file given twice (`seclog data/webserver.log data/webserver.log`) | Same file was read twice, duplicated results that result in false alarms | Each event counted twice: 9 findings instead of 5, including 4 false positives (WEB-BRUTE-FORCE and WEB-RATE for 10.0.0.50, WEB-FORBIDDEN-PROBE for 203.0.113.5, WEB-RATE for 10.0.0.99). Evidence is misleading ("5 failed logins" pointing at 4 lines 3-6). Malformed line 26 reported twice. No warning about the duplicate input. | Bug B-01 - Fixed in `5f1157b` + `39d9bb3`. Retested: `data/webserver.log` twice, `./data/webserver.log` and `data/WEBSERVER.log` → 5 findings (as DESIGN §11) and a DUPLICATE-INPUT warning each time. ✅ Pass |
| E-02 | Both formats in one file (`cat webserver.log auth.log > mixed.log`) | Format detected as CLF (first 20 lines are web). The 12 auth lines are not parsed; auth findings (§11 #6–8) are missing. A security tool should not lose them silently. | CLF detected; auth lines 34–45 reported as MALFORMED-LINE (13 malformed, 29%). 3 auth findings missing, including SUDO-SENSITIVE-CMD (High); no escalation (10.0.0.50 High instead of Critical). Not silent, but the warnings don't explain the cause. | ✅ B-03, fixed and retested |
| E-03 | Escaped `\"` in the request line (`exploratory/escaped_quotes.log`) | All 3 lines parsed. Line 1 (benign quoted search): no finding. Line 2: WEB-SQLI, High. Line 3 (fake `" 200 1` injected into the path, real status 404): WEB-SENSITIVE-PATH, Low, so the parser is not fooled. Exit code 1. | As expected: 3 parsed, 0 malformed; WEB-SQLI High; WEB-SENSITIVE-PATH Low with status 404. Exit code 1. | ✅ Pass (+ B-04) |
| E-04 | Non-standard HTTP methods (`exploratory/methods.log`) | PROPFIND/FOOBAR parsed, no finding. 10.0.0.82: WEB-BRUTE-SUCCESS (High) regardless of method, `get` = `GET`. 10.0.0.83 (10 requests in 5 s, same path, rotating methods): per spec (T-10 counts method + path) WEB-RATE does not fire; desired: it should fire. Exit code 1. | 16/16 parsed. WEB-BRUTE-SUCCESS High for 10.0.0.82. No WEB-RATE for 10.0.0.83. Exit code 1. | ✅ B-05 fixed and retested |
| E-05 | Identical repeated lines (`exploratory/identical.log`, 10 identical lines in the same second) | 10 parsed, treated as 10 separate requests (no deduplication). WEB-RATE, Medium (exactly at the T-10 threshold, inclusive). No DUPLICATE-INPUT (that applies to files, not lines). Exit code 1. | As expected: 10/10 parsed, WEB-RATE Medium, evidence lines 1–10, no DUPLICATE-INPUT, exit code 1. | ✅ Pass |
| E-06 | Terminal escape sequence in the path (`exploratory/escape_seq.log`): verifies the agent's unrequested change in B-04 | WEB-SENSITIVE-PATH, Low (404); the escape sequence is shown as literal `\x1b[31mRED`, the terminal colour does not change | As expected: `/.env/\x1b[31mRED (status 404)`, no colour change | ✅ Pass |

## How to reproduce

Run from the repository root:

| Test | Command |
|---|---|
| E-01 | `seclog data/webserver.log data/webserver.log` (also `./data/webserver.log`, `data/WEBSERVER.log` on macOS) |
| E-02 | `seclog exploratory/mixed.log` |
| E-03 | `seclog exploratory/escaped_quotes.log` |
| E-04 | `seclog exploratory/methods.log` |
| E-05 | `seclog exploratory/identical.log` |
| E-06 | `seclog exploratory/escape_seq.log` |

## Bugs found

| ID | Found in | Description | Severity | Status |
|---|---|---|---|---|
| B-01 | E-01 | Same file given twice: every event counted twice, 4 false positives, misleading evidence | High | Fixed in `5f1157b` + `39d9bb3`, retested ✅ |
| B-02 | E-01 retest | Summary shows `inputs: 2 (failed: 0)` although the duplicate input was skipped | Low | Fixed in `7b0bd3c`, retested ✅ (`inputs: 2 (failed: 0, skipped: 1)`) |
| B-03 | E-02 | Valid lines of another supported format reported only as generic MALFORMED-LINE; auth findings lost. Malformed-ratio warning from ANALYSIS D11 missing in DESIGN. | Medium | Fixed in `565ae3a` (MIXED-FORMAT warning: "12 malformed line(s) are valid syslog-auth lines…"), retested ✅. Lines are still not analysed and the ratio warning is not implemented: both documented in DESIGN §12. |
| B-04 | E-03 | Inconsistent rendering of the request target (Python repr with doubled backslash in WEB-SQLI vs raw text in WEB-SENSITIVE-PATH) | Low | Fixed in `5a524b6`, retested ✅ (`/search?q=\" OR 1=1--`, as logged). The agent also added escaping of terminal control characters, which `repr` used to provide (see E-06). |
| B-05 | E-04 | WEB-RATE evadable by rotating HTTP methods (counted per method + path) | Medium | Fixed in `6830f8f` (counted per path; T-10 updated), retested ✅ (`10 requests to /api/users (methods: GET, POST, PUT, DELETE, HEAD)`) |

## Regression after the fixes

| ID | What | Expected | Actual | Result |
|---|---|---|---|---|
| R-01 | Sample logs after B-01–B-05 fixes | Same as DESIGN §11: 8 findings, 6 incidents (10.0.0.50 Critical, 203.0.113.5 High), 5 suppressed, 4 diagnostics, exit code 1; only message wording may change (B-04) | Identical to §11; only the repr quotes are gone from SQLi/traversal messages | ✅ Pass |
| R-02 | E-05 `identical.log` after the B-05 change | WEB-RATE Medium for 10.0.0.90, message unchanged for a single method | `10 requests to POST /api/users`, Medium, exit code 1 | ✅ Pass |
| R-03 | Full test suite | All pass, coverage ≥ 90% | 261 passed, 2 xfailed (both documented limitations), coverage 96.88% | ✅ Pass |
| R-04 | Performance tests | 3/3 pass | 3/3 pass | ✅ Pass |

## Takeaways on working with AI

- The agent's summary ("all CI checks pass, 88% coverage") was accurate, but it hid a measurement bug and a lowered gate.
  Only reproducing the numbers revealed this.
- When asked for an honest gap report, the agent disclosed deviations it had not reported before.
- The agent verified its new tests with a manual mutation check: it broke the code on purpose three times and confirmed the tests failed.
- The agent corrected its own earlier report again (which rules the cooldown tests actually use). Its reports improve when challenged, but each one still needs verification.
- While fixing B-04, the agent noticed that removing `repr` would let attacker-controlled log text send terminal escape sequences to the analyst's screen. It added escaping without being asked and reported it clearly. I verified it in E-06 before accepting it.

## My own lessons

- Values in the "Expected" column must be concrete and checkable (rule, severity, exit code). My first note for E-01 only described the scenario.
- Separating "according to the spec" from "desired behaviour" helped me discover a design flaw (B-05).

## Further test ideas (not executed, prioritised by risk)

| Idea | Why it matters |
|---|---|
| Evasion encodings: `%2e%2e/`, double encoding, `UnIoN/**/SeLeCt` | Core of detection; signatures can always be bypassed |
| JSON output contract: every line of `--output json` parses and has a `type` | JSON is the machine contract for SIEMs (DESIGN §6.2) |
| Input order: `auth.log` before `webserver.log` | Year inference must not depend on order (D-15) |
| Slow brute force spread across the window | Documented false negative; confirm the boundary |
| `--strict` and stdin (`tail -F … \| seclog --stdin-format …`) | Continuous mode is a stated requirement |
| Unreadable file, binary file, very large file | Error handling and bounded memory in practice |
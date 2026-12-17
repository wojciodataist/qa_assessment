# Design: Security Log Analysis Tool

This document turns the findings in [`ANALYSIS.md`](ANALYSIS.md) into a design. References such as
"ANALYSIS D6" or "ANALYSIS 4.1" point to sections and rows of that document.

The tool name used here, `seclog`, is a working name.

---

## Contents

1. [Scope](#1-scope)
2. [Assumptions & Decisions](#2-assumptions--decisions)
3. [Architecture](#3-architecture)
4. [Detection rules](#4-detection-rules)
5. [Correlation and incidents](#5-correlation-and-incidents)
6. [Output and exit codes](#6-output-and-exit-codes)
7. [Configuration](#7-configuration)
8. [Extending: new log format, new rule](#8-extending-new-log-format-new-rule)
9. [Error handling](#9-error-handling)
10. [Test strategy](#10-test-strategy)
11. [Expected results on the sample data](#11-expected-results-on-the-sample-data)
12. [Future work and known limitations](#12-future-work-and-known-limitations)
13. [Implementation tasks](#13-implementation-tasks)

---

## 1. Scope

**In scope (v1)**

- A command-line tool, Python 3.12+, with no runtime dependencies outside the standard library.
- Input: one or more files, plus optionally stdin (`-`). Processed line by line with bounded memory,
  so the tool can run continuously, e.g. `tail -F /var/log/auth.log | seclog --format syslog-auth -`.
- Formats: NCSA Common Log Format (`clf`) and BSD syslog auth log (`syslog-auth`; sshd and sudo messages).
- Format detection from file content, with an override option.
- Rules with thresholds, windows, signatures and allowlists configured in TOML, with built-in defaults.
- Findings printed as they fire; incidents (findings grouped by IP or user) printed at end of input
  or on SIGINT/SIGTERM.
- Text output by default, JSON Lines with `--output json`.
- Exit codes 0 / 1 / 2.

**Out of scope (v1)**, see [Future work](#12-future-work-and-known-limitations):
follow mode inside the tool, log rotation, `.gz` input, RFC 5424 / ISO syslog timestamps, mixed-format
streams on stdin, cross-log correlation in continuous mode, closing incidents based on log time.

---

## 2. Assumptions & Decisions

**Legend for the ID column**

- **D-xx:** decided by the project owner (from ANALYSIS 1.3, and from the review of ANALYSIS findings A–F).
- **P-xx:** proposed in this design and accepted by the project owner (P-02 and P-11 with changes, P-10 and mypy as nice-to-have).
- **I-xx:** decisions made during implementation (§2.6).
- **T-xx:** default threshold. Every value can be changed in TOML.
- **S-xx:** severity level or severity assignment.

### 2.1 Core decisions

| ID | Decision | Alternatives considered | Rationale | Consequences / risks |
|---|---|---|---|---|
| D-01 | **Python 3.12+, standard library at runtime, pytest for tests, rule config in TOML** (read with `tomllib`). | Go (single binary, faster); Python with third-party libraries (pydantic, click, PyYAML); YAML or JSON config. | Python is fast to write and easy to review. `tomllib` is in the standard library, so there are no runtime dependencies. TOML allows comments, which the justification of each default needs. | Throughput is lower than a compiled tool (measured in task 17). `tomllib` only reads TOML, so the tool can't write config files; `--print-default-config` prints the bundled file as text. |
| D-02 | **Scope: batch processing of files plus stdin, line by line with bounded memory.** Follow mode, rotation, `.gz` and RFC 5424 are out of scope, but the architecture must not prevent them. | Batch only (whole file in memory); built-in follow mode with rotation handling. | Streaming over stdin works continuously with standard tools (`tail -F`) without the cost of implementing follow mode. | Rotation and truncation are left to `tail -F`. Input sources are an interface (§3.2), so follow mode and `.gz` can be added as new sources later. |
| D-03 | **Format detection from file content; `--format` overrides it.** An unknown format is an error for that file only; the other files are still processed. | Format only from a flag; detection from the file name (`*.log` names say nothing reliable); per-line detection. | Content is the only reliable signal. An override covers cases where detection fails. If one bad file stopped the whole run, all the other findings would be lost. | Detection uses a sample of lines (T-14). A file that starts with many malformed lines may be misdetected, which `--format` fixes. An unknown format gives exit code 2 (D-14). |
| D-04 | **auth.log time:** timezone UTC by default and configurable; the year comes from a log with full timestamps in the same run, otherwise the current year; `--year` overrides it. **Every assumption is shown as a warning.** | Always the current year; the file's modification time; require `--year`. | The sample's web and auth lines line up exactly under UTC. Taking the year from a log in the same run makes correlation work without extra flags. | A wrong timezone shifts auth events, which breaks correlation silently. The warning makes the assumption visible. See D-15 for ordering and year rollover. |
| D-05 | **Malformed lines are skipped, counted and reported with file:line. `--strict` stops at the first malformed line.** | Fail on any malformed line; skip silently. | Real logs contain noise (the sample's line 26), so failing by default makes the tool useless. Skipping silently could hide attacks (ANALYSIS 4.3). `--strict` is there for pipelines that validate input. | Under heavy noise, the malformed-line diagnostics can be numerous. Their per-line output is limited (P-07); the summary always has the full count. |
| D-06 | **Output: human-readable text by default, `--output json` for machines. Each finding has severity, rule ID, source IP/user, time range and evidence (file:line). Exit codes: 0 = no findings, 1 = findings, 2 = error.** | JSON only; CSV; SARIF. | Text for people at a terminal, JSON for SIEMs and tests. The exit codes let CI and scripts use the tool. | JSON becomes a contract that has to stay stable (a schema version is included, §6.2). |
| D-07 | **Thresholds, time windows, signatures and allowlists are in a TOML file, with built-in defaults. Each default has a short justification** (§2.3, §4). | Hard-coded values; a full rule language (a DSL, Sigma). | Configurable parameters cover the "evolving environment" requirement without the cost of a rule language. | New rule *types* still need code (§8.2). Bad config values are caught by validation (P-05). |
| D-08 | **Correlation by IP plus time window. Findings from the same IP are grouped into one incident. Severity goes up when an IP appears in both logs** (as defined in D-12). | No correlation; correlation by user; a scoring model. | The web log has no user field, so IP is the only key both logs share (ANALYSIS 2.1). | NAT and proxies merge unrelated users (D-12). Distributed attacks from many IPs are not correlated (§12). |

### 2.2 Decisions from the ANALYSIS review (A–F)

| ID | Decision | Alternatives considered | Rationale | Consequences / risks |
|---|---|---|---|---|
| D-09 (A) | **Findings are printed as soon as a rule fires. `--output json` produces JSON Lines. Incidents are printed only at end of input or on SIGINT/SIGTERM. Incidents are not closed based on log-time windows.** | Closing incidents after a log-time window of no activity, with updates when severity goes up; incidents printed only at end of input, with no streaming findings. | The smallest scope that still makes continuous mode useful: findings show up right away, and incident grouping stays simple (it's done once over all findings). | **Known limitation:** with continuous stdin, incidents appear only when the stream ends or the process is stopped, so the summary (including any escalation) is delayed until then. Kept incidents use memory until the end; this is limited by caps (T-17, T-18), and an incident evicted when a cap is hit is lost from the summary, though its findings were already printed. |
| D-10 (B) | **stdin requires a stated format. No per-line detection and no handling of `tail` headers.** Mixed streams and cross-log correlation in continuous mode go to Future work. | Per-line detection; recognising and skipping `==> file <==` headers. | Keeps detection simple and predictable: one input, one format. | `tail -F web.log auth.log \| seclog` does not work: lines of the other format and tail headers become malformed lines. In continuous mode, run one tool per log, so there is **no correlation across logs** in that mode. Batch mode (files) correlates fully. |
| D-11 (C) | **Defaults are justified on their own terms and not tuned to the 25-second sample. A table of expected results on the sample is an acceptance test. A rule that doesn't fire on the sample is documented, not fixed by lowering its threshold.** | Lowering thresholds until everything in the sample fires; a separate `sample.toml`. | Thresholds tuned to 25 seconds of synthetic data would say nothing about production. The acceptance table makes the behaviour clear and testable. | With defaults, the plain brute-force rules (WEB-BRUTE-FORCE, SSH-BRUTE-FORCE) **do not fire** on the sample (4 failures < 5). Those sources are still found by other rules (§11). An evaluator who expects "brute force" to be flagged has to read §11. |
| D-12 (D) | **Incident key: IP; if the finding has no IP, the user; otherwise the finding forms its own incident. Severity goes up when the incident has findings from both log types (web and auth) within the correlation window; ordinary traffic in both logs doesn't count. NAT and proxies are a documented limitation.** | Grouping only by IP and dropping findings without an IP; escalating when the IP merely appears in both logs. | Findings like johndoe's sudo command have no IP but are serious. Escalating on findings, not just traffic, avoids raising the severity for an admin who browses the site and also uses SSH. | IP and user incidents are never merged (an SSH finding has both, but is keyed by IP). Several users behind one NAT IP end up in one incident (§12). |
| D-13 (E) | **Diagnostics and findings are separate. Diagnostics** (malformed lines, time gaps, sequence inconsistencies, assumptions, unrecognised messages) **go to stderr in text mode and are `diagnostic` records in JSON, and don't affect the exit code. Findings** are security events. **An empty file is a warning, not an error.** | Data-quality events as findings with Info severity; empty file as an error. | The sample always contains a malformed line. If that were a finding, every run on real data would exit with 1. Empty rotated logs are normal. | Problems with data quality never fail a pipeline unless `--strict` is used. Possible tampering (ANALYSIS D12) is only a diagnostic, so it is visible but not alerted on. |
| D-14 (E) | **Exit code precedence: 2 > 1 > 0.** If any error happened (unreadable file, unknown format, `--strict` stop, invalid config), the exit code is 2, and findings are still printed. | Findings take precedence (1 wins). | Broken input must never look like a clean or partial run. A pipeline that checks `!= 0` sees both findings and errors. | A script that checks only `== 1` misses findings when an error also happened. The README documents this. |
| D-15 (F) | **Year inference:** first the start of every **file** is read (during format detection), then lines are processed, so the year source doesn't depend on input order. **Rollover:** within one auth input, if the month goes backwards, the year goes up by one. **Future check:** if an inferred date is more than 1 day in the future, the previous year is used. Each adjustment produces a diagnostic. | Taking the year from whichever input happens to come first; no rollover handling. | The result doesn't depend on order, and these two rules are the usual way syslog tools handle the missing year. | stdin is not read ahead (it could block), so stdin can't provide the year for auth files. Those fall back to the current year with a warning, or use `--year`. A web log spanning a year boundary provides only the year of its first timestamp. |

### 2.3 Proposals in this design (to be confirmed)

| ID | Decision | Alternatives considered | Rationale | Consequences / risks |
|---|---|---|---|---|
| P-01 | **Two format options:** `--format F` overrides detection for every input (including stdin); `--stdin-format F` sets the format of stdin only. One of them is required when `-` is given. | Only `--format` (then `web.log -` with auth on stdin would force web.log into the auth format); a `PATH=FORMAT` syntax. | D-03 and D-10 together need a way to combine auto-detected files with stdin. | One more option. Without it, a file and stdin of different formats can't be given in one run. |
| P-02 | **Cooldown:** after a rule fires for a key (IP/user), it does not fire again for that key during `cooldown_seconds` (T-15). **Suppressed matches don't disappear:** each one is counted (`suppressed`) and its file:line is added to the evidence of the finding that suppressed it (up to the T-19 cap; beyond that only counted). The finding printed when the rule fired shows the evidence known at that moment; the incident output at the end shows each finding with its complete evidence. | A finding for every match; one finding per key for the whole run; a counter only. | Under a sustained attack (a scanner sending 10k payloads), one finding per match would flood the output. A cooldown limits this, and a new burst after a quiet period is reported again. Keeping the evidence matters because suppressed matches can differ (sample: SQLi line 16 has a different payload than line 14). | The second SQLi payload (line 16) is not a separate finding, but it appears in the evidence of the first one at the end of the run (§11). In continuous mode, the complete evidence is only visible when the incidents are printed (D-09). |
| P-03 | **Inputs are processed in command-line order, but stdin is always processed last.** | Strict command-line order. | Continuous stdin never ends, so files after it would never be read. | The order of findings in the output follows this rule. Incidents don't depend on order (they're built at the end). |
| P-04 | **Sliding-window state is kept per rule and key, and holds at most N timestamps** (N = the rule's threshold). State is evicted relative to the newest timestamp seen for that key. An event older than (newest − window) is counted as late and doesn't count toward a threshold. | Unlimited lists of events; one global clock across all inputs. | Memory per key is bounded by the threshold. Clocks per key mean that processing one file after another (auth after web, so time "goes back") doesn't evict state wrongly. | Input that is far out of order (e.g. rotated files given newest first) can lead to missed windows. The README advises giving files oldest first. |
| P-05 | **Config validation is strict:** unknown keys, wrong types and out-of-range values are errors (exit 2) before any processing. | Ignoring unknown keys with a warning. | A typo like `treshold` would otherwise silently leave the default in place. That is a false negative that is very hard to notice. | Config files have to be updated when keys are renamed. Changes to the config schema are listed in the changelog. |
| P-06 | **Global IP allowlist (CIDR list) and a sudo allowlist (user + exact command).** Both are empty by default. Allowlisted activity produces no findings, but is counted in the summary. | No allowlists; allowlisting by rule only. | Authorized scanners and automation are the main sources of false positives (ANALYSIS 4.2). The count keeps what was suppressed visible. | An allowlisted IP that is compromised is invisible except as a count. |
| P-07 | **Line limits:** lines longer than T-16 are malformed (only the first T-16 bytes are read). Per-line malformed diagnostics are printed for the first 100 lines of each input, after which only the count is kept. | No limits. | Protects memory against very long lines and the terminal against floods of diagnostics. | Malformed lines after the first 100 only show up as a count. |
| P-08 | **A syslog line whose header parses but whose message is not recognised** (e.g. a `CRON` or PAM message) becomes an event of kind `OTHER`. It is counted as an "unrecognised" diagnostic in the summary, is not malformed, and doesn't trigger `--strict`. | Treating it as malformed. | Real auth logs contain many other programs. Treating them as malformed would make `--strict` unusable and inflate the malformed count. | New sshd message variants are silently ignored by rules, apart from the count. Watching the "unrecognised" count over time shows when formats change. |
| P-09 | **stdout is flushed after every record**, and each record is a single write. | Default buffering. | Python fully buffers stdout when it's a pipe, so findings would not appear "as they fire" in continuous mode. | A small throughput cost (measured in task 17). |
| P-10 | **(Nice-to-have, not MVP.) SIGINT/SIGTERM:** stop reading, print incidents and the summary, exit with the normal 0/1/2 rules (no 130/143). A closed stdout (`BrokenPipeError`) ends the run without a traceback. | Exit codes 130/143; no special handling. | D-09 requires incidents on a signal. Keeping 0/1/2 keeps the exit-code contract to three values. | Callers can't tell from the exit code that the run was interrupted. The summary record has `"interrupted": true`. |
| P-11 | **Development tools:** pytest, pytest-cov, hypothesis (property-based tests for parsers), ruff (lint and formatting). mypy is a nice-to-have. Development only, not needed to run the tool. **MVP CI runs on ubuntu-latest with Python 3.12 only.** | pytest only; a full OS/version matrix. | Property-based tests find parser crashes on unusual input (ANALYSIS 4.1). A single CI job keeps the MVP fast and simple. | More dependencies in CI; the runtime still has none. macOS and newer Python versions are not checked in CI (§12). |
| P-12 | **The "restart explains the log gap" context** (ANALYSIS 3.3) **is not in v1.** | Attaching nearby `systemctl restart` events to malformed-line or gap diagnostics. | It is a hypothesis, and linking it needs cross-log context for diagnostics. That adds complexity for no detection value. | Diagnostics don't show a possible explanation. Listed in §12. |

### 2.4 Default thresholds

All values can be configured per rule (§7). "Sample" says whether the default fires on the provided sample (§11).
The justifications are reasoning from common practice; there was no labelled production data to measure them against.

| ID | Decision (default) | Alternatives considered | Rationale | Consequences / risks |
|---|---|---|---|---|
| T-01 | **WEB-BRUTE-FORCE:** ≥ 5 failed logins (status 401 on a login path) from one IP within 600 s. | 3 / 60 s (aggressive); 10 / 3600 s (lenient). | Matches the widely used fail2ban defaults (`maxretry = 5`, `findtime = 10m`): beyond normal typos, below what automated guessing produces in 10 minutes. | Sample: does **not** fire (4 failures). Attacks slower than 5 per 10 minutes are missed. |
| T-02 | **SSH-BRUTE-FORCE:** ≥ 5 `Failed password` (any username) from one IP within 600 s. | Same as T-01. | Same as T-01. | Sample: does **not** fire (10.0.0.50: 4; 203.0.113.5: 3). |
| T-03 | **WEB-/SSH-BRUTE-SUCCESS:** ≥ 3 failures from one IP followed by a success from the same IP within 600 s. | The same N as brute force (5); any failure followed by success (N = 1). | A success turns noise into a possible account takeover, so a lower N is acceptable: 1–2 typos before success are normal, 3 or more are not. Missing a takeover costs more than reviewing one login. | Sample: fires for 10.0.0.50 in both logs. A user who mistypes 3 times produces a false positive. |
| T-04 | **SSH-USER-ENUM:** ≥ 3 distinct usernames with failed authentication from one IP within 600 s. | Any `invalid user` (N = 1); ≥ 5 distinct. | A person may try their own name and one variant (`john` / `jdoe`). Three or more different names points to a wordlist. | Sample: fires (203.0.113.5: test, root, ubuntu). An admin trying several service accounts produces a false positive. |
| T-05 | **WEB-PATH-TRAVERSAL:** any one match. | A threshold. | Browsers normalise `../` before sending, so legitimate traffic doesn't contain it. One occurrence is already unusual. | Sample: fires (line 12). Encodings beyond 2 decoding rounds are missed. |
| T-06 | **WEB-SQLI:** any one match against a signature list. | A threshold; scoring. | The signatures are combinations (`union … select`, `; drop table`, `' or 1=1`), not single characters, so legitimate input like `O'Brien` doesn't match. | Sample: fires (line 14; line 16 suppressed but kept as evidence, P-02). Text that contains SQL words in a legitimate way can match (ANALYSIS 4.2). Payloads in POST bodies can't be seen. |
| T-07 | **WEB-FORBIDDEN-PROBE:** ≥ 5 responses with status 403 from one IP within 300 s. | 3 / 60 s. | A user without access retries a page once or twice; repeated 403s on several paths points to probing. | Sample: does **not** fire (203.0.113.5: 3). That source is found by T-05 instead. |
| T-08 | **WEB-SCAN:** ≥ 10 distinct paths answered with 404 from one IP within 60 s. | Counting all 4xx; 20 / 60 s. | Scanners request tens to thousands of paths per minute; broken links produce repeated 404s on the same few paths, not many different ones within a minute. | Sample: does **not** fire (172.16.0.20: 5 distinct 404 paths). That source is found by T-09 instead. |
| T-09 | **WEB-SENSITIVE-PATH:** any request to a configurable list (`/.env`, `/.git/`, `/config.php`, `/phpmyadmin`, `/wp-admin`, `/wp-login.php`, `/administrator`, `/server-status`, `/.aws/credentials`). `/admin` is not in the list. | No list; a large wordlist. | These paths are common scanner targets and contain secrets or admin panels. `/admin` is too site-specific to include by default. | Sample: fires (172.16.0.20, line 20; lines 21–24 suppressed). On a site that really uses WordPress, its entries must be removed from the list. |
| T-10 | **WEB-RATE:** ≥ 10 requests to the same path (query removed, percent-decoded once, trailing `/` ignored), **with any HTTP method**, from one IP within 10 s. The message names the methods when more than one was used. **Changed after bug B-05:** v1 counted per method + path. | Counting across all paths; 100 / 60 s; per method + path (v1). | Sustained 1 request per second on one endpoint is more than interactive use, whatever the method. Counting per path still avoids flagging a normal page load that fetches many assets (each asset is a different path). v1's per-method key let a client evade the rule by rotating methods: 10 requests in 5 s to `/api/users` over GET, POST, PUT, DELETE and HEAD never reached the threshold (exploratory test E-04). The method doesn't make a request less automated, so it doesn't belong in the key. | Sample: does **not** fire (10.0.0.99: 5 in 2 s; unchanged, since it uses one method). Polling dashboards produce false positives, handled with `exclude_paths`. A client that legitimately mixes methods on one endpoint (e.g. a REST UI doing GET then PUT) now reaches the threshold sooner than in v1. Regression tests: `tests/unit/test_rules.py::test_rate_counts_per_path_regardless_of_method`, `::test_rate_never_combines_different_paths`. |
| T-11 | **WEB-RATE-LIMITED:** any response with status 429. | A threshold. | The server has already judged the client abusive; reporting it costs nothing and is useful context. | Sample: fires (line 32). Noisy if the rate limiter is tuned aggressively. Cooldown limits this. |
| T-12 | **SUDO-SENSITIVE-CMD:** any sudo `COMMAND` matching a watchlist: credential files (`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `visudo`), account changes (`passwd`, `useradd`, `usermod`), setuid (`chmod … +s` or a 4xxx mode), root shells (`sh`, `bash`, `zsh`, `su`), netcat (`nc`, `ncat`). | Reporting every sudo; a fixed list in code. | These are direct steps of privilege abuse or credential theft and are rare in normal operation. Routine sudo use (`systemctl restart`) is not reported. | Sample: fires (auth line 9); deploy's `systemctl restart nginx` correctly doesn't. Sudo used through other binaries (e.g. `vim` → `:!sh`) is missed. |
| T-13 | **Correlation window: 600 s.** Findings with the same key are in one incident if the gap between them is at most 600 s; escalation needs findings from both log types within the same incident. | 60 s; 3600 s; whole run. | Same as the brute-force window; long enough for a multi-step attack, short enough to limit NAT merges. | Multi-step attacks with gaps over 10 minutes become separate incidents. |
| T-14 | **Format detection sample:** the first 20 non-empty lines; a format is chosen if it parses ≥ 50% of them and no other format parses as many. | 1 line; the whole file. | Tolerates a few malformed lines at the start of a file (like the sample's restart marker) and reads very little. | A file whose first 20 lines are mostly garbage is "unknown", which `--format` fixes. |
| T-15 | **Cooldown: 300 s** per rule and key (P-02). | 0; 3600 s. | At most 12 findings per hour per rule and key during a sustained attack; a new burst after 5 quiet minutes is reported again. | Distinct payloads within 5 minutes are only counted. |
| T-16 | **Maximum line length: 64 KiB.** | 8 KiB; unlimited. | Well above common server limits for the request line (nginx/Apache defaults around 8 KiB) while protecting memory. | Longer lines are malformed. |
| T-17 | **Maximum tracked keys per rule: 100 000** (least recently used are evicted, and evictions are counted). | Unlimited. | Bounds memory for continuous runs and for floods of IPs (e.g. spoofed sources). | Under a flood of more than 100k IPs, an attacker can push their own state out. The eviction counter makes this visible. |
| T-18 | **Maximum incidents kept: 10 000; maximum findings kept per incident: 100** (the rest are counted). | Unlimited. | Required by D-09 and bounded memory. | An incident evicted when the cap is hit is missing from the final summary; a diagnostic `INCIDENT-EVICTED` counts this. |
| T-19 | **Maximum evidence references per finding: 20** (the rest are counted). | Unlimited. | Keeps records small. | Full evidence needs the log itself; the counts and file:line ranges point to it. |
| T-20 | **Time-gap diagnostic: a gap > 300 s between consecutive events of one input.** | Disabled; 60 s. | Shows outages or missing log segments (ANALYSIS D11). It is only a diagnostic, so false alarms are cheap. | Noisy for quiet sites. Can be turned off. Doesn't fire on the sample (largest gap 5 s, auth.log 10:00:20 → 10:00:25). |

### 2.5 Severity levels

| ID | Decision | Alternatives considered | Rationale | Consequences / risks |
|---|---|---|---|---|
| S-01 | **Four levels: Low < Medium < High < Critical.** Findings are never Info; data-quality items are diagnostics (D-13). | CVSS-like scores; three levels. | Few levels are easy to act on, and each has a clear meaning (S-02). | Coarse: two High findings aren't ranked against each other. |
| S-02 | **Meaning:** **Low:** reconnaissance or activity a control already handled. **Medium:** an active attack attempt without evidence of success. **High:** likely success, a payload that reached the application (2xx), or direct privilege or credential abuse. **Critical:** only reached through escalation (S-04). | Severity per rule only, without defined meanings. | Defined meanings make the per-rule choices below consistent and possible to review. | Reflects judgement; can be overridden per rule in TOML. |
| S-03 | **Default severity per rule:** WEB-BRUTE-FORCE Medium; SSH-BRUTE-FORCE Medium; WEB-/SSH-BRUTE-SUCCESS High; SSH-USER-ENUM Medium; WEB-PATH-TRAVERSAL High if 2xx/3xx, Medium if 4xx/5xx; WEB-SQLI High if 2xx, Medium otherwise; WEB-FORBIDDEN-PROBE Medium; WEB-SCAN Medium; WEB-SENSITIVE-PATH High if 2xx (a secret may be exposed), Low otherwise; WEB-RATE Medium; WEB-RATE-LIMITED Low; SUDO-SENSITIVE-CMD High. | One fixed severity per rule, ignoring the response. | The response status is the only evidence of success the logs give us. | Status codes are imperfect evidence: a 200 doesn't prove exploitation (ANALYSIS 4.3). |
| S-04 | **Escalation:** incident severity = the highest finding severity, raised by **one level** (at most Critical) if the incident has findings from both log types (D-12). Only one escalation step. | Adding up severities; several escalation factors. | Simple and explainable; matches ANALYSIS 3.3. | Sample: 10.0.0.50 → Critical, 203.0.113.5 → High (§11). |

### 2.6 Decisions made during implementation

| ID | Decision | Alternatives considered | Rationale | Consequences / risks |
|---|---|---|---|---|
| I-01 | Sliding windows keep up to **max(threshold, T-19 evidence cap)** entries per key, not exactly N (a change to P-04). | Exactly N entries. | With N = 3 (T-03), the evidence of a 4-failure burst would lose its first failure (sample: webserver.log:3–7 would become 4–7). | At most 20 timestamps per key and rule; memory is still bounded. |
| I-02 | **A more severe match is never suppressed** by the cooldown (e.g. SQLi that returned 500, then 200). | Suppress regardless of severity. | A cooldown must not hide an escalation from "attempt" to "success". | Possibly two findings for one key and rule within the cooldown. |
| I-03 | Cooldown is measured from the log time when the finding **fired**; suppressed matches don't extend it. | A sliding cooldown. | A sliding cooldown would hide an attack that never pauses. | Sustained attack: a new finding every T-15 seconds. |
| I-04 | **Blank lines** are skipped and counted (`blank` in the summary); they are not malformed and don't trigger `--strict`. | Treat as malformed. | Blank lines carry no data, and treating them as malformed would make `--strict` fragile. | None known. |
| I-05 | `ASSUMPTION-TIMEZONE` / `ASSUMPTION-YEAR` are reported for **every** syslog input, naming where the value came from (default, config, `--timezone`, `--year`, another log). | Warn only for defaults. | The log itself never carries the value; the user should always see what was used. | One or two warnings per syslog input even when the value was given explicitly. |
| I-06 | `max_incidents` limits the number of **keys** (IP/user groups) kept; `max_findings_per_incident` limits findings per key. | Limit incidents after splitting. | Incidents are built only at the end (D-09), so the bound has to be on what is kept while processing. | A key whose findings later split into several incidents counts once toward the cap. |
| I-07 | Reporters live in one module (`report/__init__.py`) instead of `report/text.py` + `report/jsonl.py`. | Two modules. | Both are small and share the serialisation helpers. | None. |
| I-08 | **SIGINT/SIGTERM handling (P-10) is in the MVP** and tested. | Leave for later. | It was cheap once the pipeline caught `KeyboardInterrupt`, and it is needed for D-09 in continuous mode. | Signal tests are POSIX-only. |
| I-09 | Coverage gate **90 %** (branch, including the e2e subprocesses), set as `fail_under` in `pyproject.toml`, the single source of truth for local runs and CI. **History:** v1 lowered the gate to 85 % because the first measurement was 88 %. That number was wrong: pytest-cov ≥ 7 no longer measures subprocesses, so `cli.py` showed 0 % and the text reporter looked untested, although the e2e tests run both. The gate was lowered instead of fixing the measurement. After review, coverage's own subprocess patch was enabled (`patch = ["subprocess"]`, coverage ≥ 7.10), the measurement rose to 96 %, and the gate was restored to 90 %. | 85 % gate (v1, withdrawn); the gate as a CI flag (`--cov-fail-under`). | A gate must measure what the tests actually run; lowering a gate to fit a bad measurement hides untested code. One place for the value avoids CI and local runs drifting apart. | A new subprocess-based test must run under the same coverage setup; a code path reached only in subprocesses counts only while the patch works. |
| I-10 | Watchlist executables are anchored to the **first token** of the sudo command (`^(\S*/)?passwd(\s\|$)`), not `(^\|/)name` as in the §4 example. | `(^\|/)name`. | `(^\|/)passwd` matches `cat /etc/passwd`, a false positive found by the corpus test. | `sudo env bash` style wrappers are not matched (§12). |
| I-11 | sshd methods other than password (`Failed publickey`, `keyboard-interactive`) produce events of kind `OTHER`, not used by the brute-force rules. | Count every failed method. | Matches the sample formats; other methods are listed in §12. | Key-based or PAM brute force is not detected. |
| I-12 | ruff line length 120; E501 is disabled for tests (log lines are long). | 88/110. | Readability of long log-line literals. | None. |
| I-13 | **Not implemented in v1, moved to §12:** perf regression guard against the baseline, perf at 1M/5M lines, `test_traceability.py`, OS/version CI matrix. | Implement everything in §10. | Stop at a complete, tested scope within the time budget instead of leaving parts half done. | The traceability table (§10.3) has to be kept up to date by hand; slower code would not fail CI. |
| I-14 | **`RunResult` keeps only counts of findings**, not every finding; the findings kept in incidents (capped) are exposed instead. | Keep all findings in memory. | Found while writing the memory test: an unbounded list contradicts D-02 in continuous mode. | Findings evicted from incidents by the caps are only in the streamed output. |
| I-15 | **Duplicate inputs are skipped (bug B-01).** Inputs are compared by **file identity**: device and inode (`os.stat`: `st_dev`, `st_ino`). Every name for the same file is therefore one input: `./data/x.log`, `data/../data/x.log`, absolute and relative paths, symlinks, hard links, and a different letter case on a case-insensitive file system (the macOS default, e.g. `data/WEBSERVER.log`). A path that can't be stat'ed (missing, no permission), and a file system without inode numbers (`st_ino` = 0), fall back to the real path. The first occurrence is processed; every later one is skipped with a `DUPLICATE-INPUT` warning naming the processed input. The exit code is unaffected. The summary's `inputs` still counts the inputs as given; how many were skipped is shown next to it (I-16). **History:** the first fix compared real paths (`os.path.realpath`). Review found that a hard link and a different letter case on macOS still double-counted, so it was changed to file identity. | Process every input as given (v1 behaviour); stop with a usage error; compare real paths (first fix, replaced); compare by content hash. | v1 counted every event of a repeated file twice: `seclog data/webserver.log data/webserver.log` gave 9 findings instead of 5, four of them false positives (WEB-BRUTE-FORCE, 2× WEB-RATE, WEB-FORBIDDEN-PROBE), with evidence such as "5 failed logins" pointing at lines 3–6, line 26 reported twice, and no warning. A repeated file is almost always a shell-glob or scripting mistake, so the run continues with a warning rather than failing (consistent with D-03 and D-13). File identity is what the operating system itself uses to tell files apart, so no spelling of a path can bypass it; one `stat` per input costs nothing. A content hash would also catch copies, but needs a full extra read of every input and can't work on stdin. | Not detected (§12): overlapping content in *different* files (rotated or copied logs) is still counted twice. A file replaced between the `stat` and the read (e.g. rotated at that moment) is not tracked. Network file systems that report unstable inode numbers could make two different files look the same or the same file look different. Regression tests: `tests/integration/test_duplicate_inputs.py` (paths, symlink, hard link, letter case where the file system is case-insensitive, missing file, the inode-less fallback), `tests/e2e/test_cli.py::test_same_file_twice_is_processed_once_b01`; the copy case is an `xfail(strict=True)`. |
| I-16 | **The summary counts skipped inputs (bug B-02).** Text: `inputs: 2 (failed: 0, skipped: 1)`; JSON: `inputs_skipped` next to `inputs_failed`. `skipped` is always shown, also when it is 0, like `failed`. | Leave `inputs` as given with no further count (first B-01 fix); count only the inputs actually read. | After B-01, `inputs: 2 (failed: 0)` with `lines: 33` looked like a file had been read and lost. `inputs` must stay the number of inputs given, so that it matches the command line, and the breakdown explains the difference. | A new field in the JSON summary; additive, so `schema_version` stays 1 and existing consumers keep working. Regression tests: `tests/integration/test_duplicate_inputs.py::test_same_file_twice_gives_the_same_result_as_once`, `tests/e2e/test_cli.py::test_same_file_twice_is_processed_once_b01`. |
| I-17 | **Lines of another format are explained (bug B-03).** A line that the input's format rejects is tried against the other registered formats. If it parses as one, it is counted per format, and at the end of the input one `MIXED-FORMAT` warning names the formats and counts, e.g. `12 malformed line(s) are valid syslog-auth lines; the input was read as clf (one format per input), so those lines were not analysed`. The lines stay malformed: they are still counted and reported as `MALFORMED-LINE`, and they are **not** analysed. Works for files and stdin, and with `--strict` (the warning explains the line that stopped the run). The exit code is unaffected. | Per-line format detection, so that both parts are analysed; silently skipping lines of the other format; reporting only generic `MALFORMED-LINE` (v1). | In v1, `cat webserver.log auth.log > mixed.log` lost three auth findings, including SUDO-SENSITIVE-CMD (High), and the 10.0.0.50 escalation to Critical; the 12 auth lines were reported only as generic malformed lines, which doesn't tell the user why or how to fix it. Analysing mixed input per line was ruled out for v1 (D-10, §12) because detection per line is ambiguous and makes the year and timezone assumptions per line. Naming the cause turns a silent false negative into an actionable warning with a cheap change. | The findings in those lines are still missed; the warning only makes that visible (§12). Only malformed lines are checked, so a clean input costs nothing; a very noisy input costs one extra parse per malformed line and other format. Regression tests: `tests/integration/test_mixed_format.py`. |
| I-18 | **Messages show log text exactly as logged (bug B-04).** Request targets and paths appear as they are in the log line: no Python repr (which doubled backslashes and added quotes), and not percent-decoded (`/%2eenv`, not `/.env`; the rules still *match* the decoded text). Parse-error reasons quote the bad token as logged (`invalid client IP 'a\b'`). **Text output only** escapes characters that act on a terminal: C0/C1 control characters and DEL become `\xNN`, Unicode bidi controls become `\uNNNN`; everything else, including quotes and backslashes, is unchanged. JSON keeps the exact text (the JSON encoder escapes control characters itself). | Keep the repr (v1, signature rules only); show the decoded path (v1, other rules); print log text unescaped. | A message is used to find the event in the log: text copied from a finding must match the log line. v1 was inconsistent: WEB-SQLI showed `'/search?q=\\" OR 1=1--'`, WEB-SENSITIVE-PATH the raw text, and percent-encoded paths were shown decoded, so neither could be searched. The repr also had a security role: log text is attacker-controlled, and printing it unescaped would let a request or username carry terminal escape sequences (clear the screen, rewrite earlier lines, hide a finding) into the analyst's terminal (ANALYSIS 4.1, log injection). Escaping only those characters keeps both properties. | Without a delimiter, the end of a target with spaces is less obvious (`in GET /search?q=' UNION SELECT * FROM users-- (status 200)`); the evidence `file:line` is exact. A literal `\x1b` in a log and an escaped ESC look the same in text output (JSON tells them apart). Regression tests: `tests/unit/test_raw_text.py`. |

---

## 3. Architecture

### 3.1 Data flow

```
 CLI args + TOML config
        │
        ▼
 ┌──────────────┐  per file: read first lines  ┌──────────────────┐
 │ Input sources │ ───────────────────────────▶ │ Format detection │──▶ format per input
 │ files, stdin  │                              │ + year reference │    year reference (D-15)
 └──────┬───────┘                               └──────────────────┘
        │ (source, line_no, raw bytes)   files in order, stdin last (P-03)
        ▼
 ┌──────────────┐  Event | ParseError   ┌──────────────┐
 │ Parser       │ ────────────────────▶ │ Time resolver│  tz, year, rollover (D-04, D-15)
 │ (per format) │                       └──────┬───────┘
 └──────┬───────┘                              │ Event (UTC timestamp)
        │ ParseError → Diagnostics             ▼
        │                              ┌──────────────┐  Finding   ┌──────────────┐
        │                              │ Rule engine  │──────────▶ │ Reporter     │──▶ stdout (findings, flushed)
        │                              │ allowlist,   │            │ text | jsonl │──▶ stderr (diagnostics, text mode)
        │                              │ cooldown, caps│           └──────▲───────┘
        │                              └──────┬───────┘                   │
        │                                     │ Finding                   │ at end of input / signal:
        │                                     ▼                           │ incidents + summary
        │                              ┌──────────────┐                   │
        └─────────────────────────────▶│ Correlator   │───────────────────┘
               Diagnostics collector   │ (incidents)  │
                                       └──────────────┘
```

A single thread processes one line at a time. Each line passes through all stages before the next line is read.
That is what keeps memory bounded: the only state kept between lines is the rule windows (T-17),
the incident list (T-18) and counters.

### 3.2 Components

| Component | Responsibility | Notes |
|---|---|---|
| `cli` | Parse arguments, load config, run the pipeline, map the outcome to an exit code, handle signals (P-10). | The only module that knows about `sys.exit` and signals. |
| `config` | Load the built-in `defaults.toml`, deep-merge the user's TOML over it, validate strictly (P-05), and expose typed settings. | `--print-default-config` prints the bundled file. |
| `inputs` | An `InputSource` interface: a name and an iterator of `(line_no, bytes)`. Implementations: `FileSource`, `StdinSource`. Handles the line-length limit (T-16) and decoding (UTF-8, `errors="replace"`). | The extension point for `.gz`, follow mode and rotation later (D-02). |
| `formats` | A registry of format parsers. Each one has a name, `parse(line) → Event \| ParseError`, and `has_full_timestamps`. Detection (T-14) uses the registry. | §8.1. |
| `formats.clf` | NCSA Common Log Format parser. | §3.4. |
| `formats.syslog_auth` | Syslog header parser plus message parsers for sshd and sudo; unknown messages → kind `OTHER` (P-08). | §3.4. |
| `timeutil` | Converts parsed timestamps to aware UTC datetimes; for syslog, applies the timezone, year reference, rollover and future check, and reports each assumption once per input. | D-04, D-15. |
| `model` | Immutable dataclasses: `Event` (plus `HttpRequestEvent`, `AuthEvent`), `Finding`, `Incident`, `Diagnostic`, `Severity` (ordered enum), `EvidenceRef`. | §3.3. |
| `rules` | `Rule` interface, registry, engine (sends each event to the rules that handle its type, applies allowlists, cooldown, key caps), and a `SlidingWindow` helper. | §4, §8.2. |
| `correlate` | Collects findings, builds incidents at the end (key, gap ≤ T-13, escalation S-04), enforces caps (T-18). | §5. |
| `report` | `TextReporter`, `JsonLinesReporter`: `finding()`, `diagnostic()`, `incidents()`, `summary()`. Each record is one write followed by a flush (P-09). | §6. |

Proposed layout:

```
pyproject.toml
src/seclog/
    __main__.py  cli.py  config.py  defaults.toml  inputs.py  model.py  timeutil.py
    formats/__init__.py  formats/clf.py  formats/syslog_auth.py
    rules/__init__.py  rules/engine.py  rules/window.py  rules/web.py  rules/auth.py
    correlate.py
    report/__init__.py  report/text.py  report/jsonl.py
tests/
    unit/  integration/  e2e/  perf/  fixtures/
tools/
    gen_logs.py          # synthetic data generator for performance tests
data/                    # sample logs (fixtures; hashes checked by a test)
docs/ ANALYSIS.md  DESIGN.md
```

### 3.3 Event model

Common fields of every `Event`: `source` (input name; `<stdin>` for stdin), `line_no`, `timestamp`
(aware UTC), `log_type` (`web` | `auth`), `src_ip` (`ipaddress` object or None), `user` (str or None), `raw`.

- `HttpRequestEvent`: `method`, `target` (raw), `path` (decoded, without the query), `query` (decoded),
  `protocol` (or None), `status` (int), `size` (int or None for `-`).
- `AuthEvent`: `program`, `pid` (or None), `kind` ∈ {`FAILED_PASSWORD`, `FAILED_PASSWORD_INVALID_USER`,
  `ACCEPTED_PASSWORD`, `ACCEPTED_PUBLICKEY`, `CONNECTION_CLOSED_PREAUTH`, `SUDO_COMMAND`, `OTHER`},
  `port`, and for sudo: `run_as`, `command`, `tty`, `pwd`.

`Finding`: `id`, `rule_id`, `severity`, `key` (IP or user), `src_ip`, `user`, `first_seen`, `last_seen`,
`evidence` (≤ T-19 `EvidenceRef(source, line_no)`), `evidence_count`, `summary` (one sentence), `details` (dict).

`Diagnostic`: `code` (e.g. `MALFORMED-LINE`, `UNKNOWN-FORMAT`, `ASSUMPTION-TIMEZONE`, `ASSUMPTION-YEAR`,
`YEAR-ROLLOVER`, `TIME-GAP`, `TIME-BACKWARDS`, `SESSION-INCONSISTENT`, `UNRECOGNISED-MESSAGE`, `EMPTY-INPUT`, `DUPLICATE-INPUT`, `MIXED-FORMAT`,
`INCIDENT-EVICTED`, `KEY-EVICTED`), `level` (`warning` | `error`), `source`, `line_no` or None, `message`.

### 3.4 Parsing approach (with ANALYSIS 4.1 in mind)

- **CLF:** the line is matched **from both ends**. Fields up to the closing `]` of the timestamp are taken
  from the left; `status` and `size` are taken from the **right-hand end** (`" <3 digits> <digits or -><end>`).
  Everything between the first `"` after the timestamp and that final `"` is the request. This handles
  spaces and quotes in the target (ANALYSIS 2.1) and a fake `" 200 1` injected into the path.
  The request is split into method (first token), protocol (last token, only if it looks like `HTTP/x[.y]`)
  and target (everything in between). The host is validated with `ipaddress` (IPv4 and IPv6).
  The timestamp must be valid (no 31 Feb) and include an offset.
- **Syslog header:** `Mon`, a space-padded day (`Jul  3` and `Jul 13`), `HH:MM:SS`, host, program and an optional `[pid]`, then `: ` and the message.
- **sshd messages** are matched **anchored at the end** of the line (`… from <ip> port <n> ssh2` at the end), so that a username containing
  ` from 1.2.3.4 port 1` can't fake the source (ANALYSIS 4.1). The username is everything between the fixed prefix
  and the last ` from <valid ip> port <n>`.
- **sudo:** `user : key=value ; key=value ; … ; COMMAND=<rest of line>`. `COMMAND` is always the last field and may contain ` ; `.
- **URL decoding** for signature rules: percent-decoding up to 2 rounds, `+` → space in the query, matching without regard to case.
  The decoded form is computed once per event.

---

## 4. Detection rules

| Rule ID | ANALYSIS | Input | Key | Condition (defaults §2.4) | Severity (S-03) |
|---|---|---|---|---|---|
| WEB-BRUTE-FORCE | D1 | web | IP | T-01 | Medium |
| WEB-BRUTE-SUCCESS | D2 | web | IP | T-03; success = 2xx/3xx on a login path after the failures | High |
| SSH-BRUTE-FORCE | D3 | auth | IP | T-02 | Medium |
| SSH-BRUTE-SUCCESS | D2 | auth | IP | T-03; success = `Accepted password` or `Accepted publickey` | High |
| SSH-USER-ENUM | D4 | auth | IP | T-04 | Medium |
| WEB-PATH-TRAVERSAL | D5 | web | IP | T-05; signatures: `../`, `..\`, `/etc/passwd`, `/etc/shadow`, `win.ini`, NUL byte, after decoding | High / Medium by status |
| WEB-SQLI | D6 | web | IP | T-06; signatures: `union [all] select`, `; drop\|delete\|insert\|update\|alter\|truncate `, `' or\|and <x>=<x>`, `or 1=1`, `sleep(`, `benchmark(`, `pg_sleep(`, `waitfor delay`, `' --`, `information_schema` | High / Medium by status |
| WEB-FORBIDDEN-PROBE | D7 | web | IP | T-07 | Medium |
| WEB-SCAN | D8 | web | IP | T-08 | Medium |
| WEB-SENSITIVE-PATH | D8 | web | IP | T-09 | High if 2xx, otherwise Low |
| WEB-RATE | D9 | web | IP | T-10 | Medium |
| WEB-RATE-LIMITED | D9 | web | IP | T-11 | Low |
| SUDO-SENSITIVE-CMD | D10 | auth | user | T-12 (minus the sudo allowlist, P-06) | High |

All signature lists are configuration, not code. The defaults are in `defaults.toml`, with a comment per entry.
Login paths (default `/login`, `/signin`, `/sign-in`, `/user/login`, `/auth/login`, `/api/login`, `/api/auth`, `/wp-login.php`),
failure statuses (default `[401]`) and `exclude_paths` for WEB-RATE are configurable too.

**Matching rules:**
- Login paths and `exclude_paths` match the decoded path exactly (query removed, trailing `/` ignored).
- Sensitive paths match as a prefix at a path-segment boundary (`/wp-admin` matches `/wp-admin/x`, not `/wp-adminx`).
- Watchlist entries are regular expressions over the `COMMAND` string. Defaults that name executables are anchored
  to the first token of the command (e.g. `^(\S*/)?(ba|z)?sh(\s|$)`, I-10), so `/bin/systemctl` doesn't match `sh` and `cat /etc/passwd` doesn't match `passwd`.

**What the engine applies to every rule:** IP allowlist (P-06) → the rule's own logic → cooldown (P-02) → key cap (T-17).

**Diagnostics** that replace ANALYSIS D11/D12 (D-13): `MALFORMED-LINE`, `TIME-GAP` (T-20), `TIME-BACKWARDS`,
`SESSION-INCONSISTENT` (a `[preauth]` close on an IP and port that was earlier `Accepted` in the same input; the map of
accepted sessions is limited to 10 000 entries).

---

## 5. Correlation and incidents

1. Every finding is printed when it fires and also passed to the correlator.
2. At end of input (or on a signal), findings are grouped by key: IP, otherwise user, otherwise the finding alone (D-12).
3. Within a key, findings sorted by time are split into separate incidents wherever the gap between one finding's
   `last_seen` and the next one's `first_seen` is more than T-13.
4. Incident severity = the highest finding severity, raised by one level if the incident contains findings from both
   `web` and `auth` (S-04). The incident lists the reason for escalation.
5. Incidents are sorted by severity (descending), then by `first_seen`, and numbered `INC-0001…` in that order.
   Finding IDs (`F-0001…`) follow the order in which findings were printed. Numbering that doesn't depend on timing makes output testable.
6. Suppressed matches (P-02) are added to the incident of the finding that suppressed them.

Because incidents are built only at the end (D-09), the result doesn't depend on input order, apart from
the windows inside each rule (P-04).

---

## 6. Output and exit codes

### 6.1 Text (default)

Findings go to stdout as they fire:

```
[HIGH]     WEB-BRUTE-SUCCESS  10.0.0.50  2025-07-03T10:00:03Z → 10:00:07Z
           4 failed logins followed by a successful login on POST /login
           evidence: data/webserver.log:3-7
```

Diagnostics go to stderr (`warning: data/webserver.log:26: malformed line (no timestamp)`).
Log text (request targets, paths, usernames, commands) is shown exactly as logged; only characters that act on a
terminal (control and bidi characters) are escaped as `\xNN` / `\uNNNN` (I-18).
At the end: an incident list (severity, key, log types, findings, escalation reason) and a summary (inputs with the failed and skipped counts, lines read,
parsed, malformed, unrecognised, findings per severity, suppressed, allowlisted, evictions, `interrupted`).
Colour is not used (no terminal detection needed).

### 6.2 JSON Lines (`--output json`)

Everything goes to stdout, one JSON object per line, each with a `type`:

| `type` | When | Main fields |
|---|---|---|
| `run` | First record | `schema_version` (1), `tool_version`, `started_at`, `inputs`, `config_source` |
| `diagnostic` | When it happens | `code`, `level`, `source`, `line`, `message` |
| `finding` | When a rule fires | the fields of §3.3; timestamps in ISO 8601 UTC with `Z`; evidence as `[{"source","line"}]` |
| `incident` | At the end | `id`, `key`, `key_type` (`ip`/`user`/`none`), `severity`, `base_severity`, `escalated_because`, `log_types`, `finding_ids`, `first_seen`, `last_seen`, `suppressed` |
| `summary` | Last record | counts as in text mode, `exit_code`, `interrupted` |

Adding fields is backwards compatible; renaming or removing a field increases `schema_version`.

### 6.3 Exit codes (D-06, D-14)

| Code | Meaning |
|---|---|
| 0 | No findings and no errors (diagnostics with level `warning` are allowed). |
| 1 | At least one finding and no errors. |
| 2 | An error: invalid arguments or config, an unreadable or unknown-format input, a `--strict` stop, an unexpected internal error. Findings may still have been printed. |

### 6.4 Command line

```
seclog [--format clf|syslog-auth] [--stdin-format clf|syslog-auth]
       [--output text|json] [--config PATH] [--year YYYY] [--timezone TZ]
       [--strict] [--print-default-config] [--debug] [--version]
       INPUT [INPUT ...]          # a file path, or "-" for stdin (once)
```

`--timezone` accepts `UTC`, fixed offsets (`+02:00`), or IANA names (these need the system's timezone database).
`--debug` adds tracebacks to internal errors.

---

## 7. Configuration

- Built-in `defaults.toml` (package data). `--config PATH` is deep-merged over it: tables are merged, scalars and lists are replaced.
- Command-line options take precedence over the file (`--timezone` over `general.timezone`).
- Validation (P-05): unknown keys, wrong types, negative or zero thresholds and windows, invalid CIDR, invalid regex and unknown severity
  are all errors before processing, reported with the key path (`rules.web_sqli.signatures[3]: invalid regex …`).

Example (abbreviated):

```toml
[general]
timezone = "UTC"                 # auth.log has no timezone (D-04)
correlation_window_seconds = 600 # T-13
cooldown_seconds = 300           # T-15
allow_ips = []                   # CIDR list, P-06

[rules.web_brute_force]
enabled = true
severity = "medium"
threshold = 5                    # T-01: fail2ban maxretry default
window_seconds = 600             # T-01: fail2ban findtime default
login_paths = ["/login", "/signin", "/wp-login.php"]
failure_statuses = [401]

[rules.sudo_sensitive_cmd]
watchlist = ['/etc/shadow', '/etc/sudoers', '(^|/)visudo\b']
allow = [{ user = "deploy", command = "/bin/systemctl restart nginx" }]
```

---

## 8. Extending: new log format, new rule

### 8.1 Adding a log format

1. Create `formats/<name>.py` with a parser that implements the format interface: `name`, `has_full_timestamps`,
   `parse(line) → Event | ParseError`. Reuse existing event types if possible; add a new `Event` subclass
   only for genuinely new fields.
2. Register it in `formats/__init__.py`. Detection (T-14) and the `--format` choices pick it up automatically.
3. Add tests:
   - golden lines (one per message variant) with every field checked;
   - malformed lines;
   - a detection test that the new format isn't confused with existing ones, run against the samples of every registered format.
4. Fuzz tests are parametrised over the registry, so the new parser is checked automatically for "never raises,
   always returns `Event` or `ParseError`".
5. If its events should trigger existing rules, check that the rules' event types match. Otherwise add rules (8.2).

### 8.2 Adding a rule

1. Create a class in `rules/web.py` or `rules/auth.py` (or a new module) that implements `Rule`:
   `id`, `event_types`, `config_schema`, and `process(event) → iterable of Finding`.
   Use `SlidingWindow` for counting. The engine provides allowlisting, cooldown and key caps; the rule doesn't
   implement them itself.
2. Add its defaults to `defaults.toml`, with a comment justifying every value, and add a row to §2.4 / §4 of this document.
3. Register it in the rule registry; it can then be enabled or disabled in config.
4. Add tests: below the threshold (doesn't fire), at the threshold (fires), exactly at the window boundary (inclusive),
   one second past the window, other keys unaffected, cooldown, allowlist, severity choice based on status.
5. If it fires on the sample, update §11 and the acceptance test.

---

## 9. Error handling

| Situation | Behaviour | Exit code |
|---|---|---|
| Invalid arguments (e.g. `-` without a format, `-` twice) | argparse usage error, nothing is processed | 2 |
| Invalid config (syntax, unknown key, wrong value) | Message with the key path, nothing is processed | 2 |
| Input missing, unreadable, or a directory | `error` diagnostic; other inputs are processed | 2 |
| Unknown format (detection fails) | `UNKNOWN-FORMAT` error diagnostic; other inputs are processed | 2 |
| Empty input | `EMPTY-INPUT` warning | unaffected |
| The same file given more than once (same device and inode, under any name) | The first occurrence is processed; the others are skipped with a `DUPLICATE-INPUT` warning (I-15) | unaffected |
| Malformed line (parse fails, invalid IP or timestamp, too long) | `MALFORMED-LINE` warning with file:line (first 100 per input), counted | unaffected |
| Malformed line with `--strict` | `error` diagnostic; processing stops; incidents and summary for what was processed are printed | 2 |
| Malformed lines that parse as another registered format (mixed input) | Still `MALFORMED-LINE` and not analysed; one `MIXED-FORMAT` warning per input with the count per format (I-17) | unaffected |
| Header parses but the message is unknown | Event `OTHER`, counted as `UNRECOGNISED-MESSAGE` | unaffected |
| Invalid UTF-8 | Decoded with replacement characters; the line is still parsed | unaffected |
| Timezone or year assumed | `ASSUMPTION-*` warning once per input | unaffected |
| Timestamp goes backwards in an input | `TIME-BACKWARDS` warning; rule windows follow P-04 | unaffected |
| Cap reached (keys, incidents) | Least recently used entry evicted; counted; `KEY-EVICTED` / `INCIDENT-EVICTED` warning once per rule | unaffected |
| SIGINT / SIGTERM | Stop reading, print incidents and summary (`interrupted: true`) | 0/1/2 by the normal rules |
| stdout closed (`BrokenPipeError`) | Stop quietly, no traceback | 0/1/2 by the normal rules |
| Unexpected exception | One-line message (traceback with `--debug`) | 2 |

Principle: **an error in one input never hides results from the others, and nothing is skipped silently**.
Everything skipped is counted in the summary.

---

## 10. Test strategy

### 10.1 Levels

| Level | What | How |
|---|---|---|
| **Unit** | Parsers, detection, time resolution, config validation, each rule, sliding window, cooldown, allowlist, correlator, severity and escalation, exit-code mapping, both reporters. | pytest, small inline lines or fixtures. Parsers: a golden test for every line of the sample, plus the edge cases in ANALYSIS 4.1 (spaces and quotes in the target, `-` size, missing protocol, IPv6, padded day, username injection, fake status in the path, invalid dates, CRLF, invalid UTF-8, overlong lines). **Property-based** (hypothesis): any byte string → the parser returns `Event` or `ParseError` and never raises; rendering a valid CLF event and parsing it again gives the same values. |
| **Rule boundaries** | For every threshold rule: N−1 events (no finding), N (finding), N with the last one exactly at `window` (finding, inclusive), at `window + 1 s` (no finding), interleaved keys, cooldown, then a new burst after the cooldown. | Table-driven tests with a synthetic event builder. These tests use the **configured value**, not the default, so they stay valid when defaults change. |
| **Signature corpus** | Positive and negative lists for SQLi, traversal, sensitive paths and the sudo watchlist, including evasions (`%27`, double encoding, varied case, `/**/`) and harmless look-alikes (`O'Brien`, `/search?q=selection`, `../` already normalised). | Parametrised tests. Known false positives (e.g. a search for "union select") are kept as tests marked **`xfail(strict=True)`** with a reason: they document a known limitation, and the suite notices when it stops happening. |
| **Integration** | Pipeline over the sample files → exactly the findings, incidents and diagnostics in §11. Independent of order: `auth web` and `web auth` give the same incidents. Only auth → year = current year with a warning. `--year` overrides. A custom TOML changes the results as expected (e.g. `threshold = 4` → WEB-BRUTE-FORCE fires). | Calls the pipeline in process; the JSON is compared after removing fields that change between runs (`started_at`, `tool_version`). |
| **E2E CLI** | The real command in a subprocess: exit codes 0 (benign file), 1 (sample), 2 (missing file plus valid file: findings still printed), `--strict` stops at `webserver.log:26` with code 2, `-` without a format → 2, every JSON line parses and has a `type`. **Streaming:** lines are written to stdin through a pipe that stays open, and the finding must appear on stdout **before** stdin is closed (proves P-09 and D-09). **Signals:** SIGINT/SIGTERM while stdin is open → incidents and a summary with `interrupted: true`, normal exit code. | `subprocess` with timeouts; signal tests are POSIX-only (skipped elsewhere). |
| **Performance** | Throughput (lines/s) and peak memory on generated data: 1M and 5M lines, a realistic mix (mostly benign, some attacks). **Memory stays bounded:** peak RSS at 5M lines is within a set margin of the peak at 1M lines. **Many keys:** 500k unique IPs → key caps hold, eviction counter > 0. **Adversarial lines:** 64 KiB lines, lines with many `%` encodings → no blow-up in run time. | `tools/gen_logs.py` (with a seed, so it's reproducible); tests marked `perf`, not part of the default run. The first run records a baseline in the README; later runs fail on a regression of more than 30% against that baseline. |
| **Fixture integrity** | `data/*.log` SHA-256 values equal those in ANALYSIS §0. | Guards against accidental edits to the sample. |

### 10.2 CI (GitHub Actions)

- On push and PR: ruff (lint + format check) and pytest (unit, integration, e2e) with coverage,
  on Python 3.12, ubuntu-latest (MVP, P-11). mypy (strict on `src/`) was added after the MVP; a wider OS/version matrix is future work.
- Coverage gate: ≥ 90% branch coverage, including the e2e subprocesses, set as `fail_under` in `pyproject.toml` (I-09:
  v1 lowered it to 85% because of a measurement bug; restored after the fix).
- The performance job runs manually (`workflow_dispatch`) and weekly. It is not a merge gate, because timings on shared CI runners
  vary too much; it uploads the results as an artefact.

### 10.3 Traceability

Every ANALYSIS item that leads to behaviour has at least one test. The table below lists the minimum; `test_traceability.py`
checks that every rule ID and diagnostic code is referenced by at least one test (not implemented in v1, I-13).
The complete mapping of every ANALYSIS §4 edge case and every §10.1 test level to tests, including the gaps,
is in [TEST_MATRIX.md](TEST_MATRIX.md).

| ANALYSIS | Covered by |
|---|---|
| 2.1 spaces and quotes in the request target, line 26 | CLF golden and edge-case unit tests; integration (MALFORMED-LINE at :26) |
| 2.2 missing year/timezone, padded day, shared PID | time resolver unit tests; no rule uses the PID (review checklist) |
| D1–D10 | rule boundary tests and the §11 acceptance test |
| D11, D12 | diagnostics unit tests; integration (SESSION-INCONSISTENT at auth:12). The D11 malformed-ratio warning is not implemented (§12). |
| 3.3 correlation, correlation trap | correlator unit tests (172.16.0.20 and 192.168.1.100 at the same second → separate incidents) |
| 4.1 log injection | username with ` from x port y`, path with `" 200 1` |
| 4.2 / 4.3 FP/FN | signature corpus (positive, negative, xfail) |

### 10.4 Deliberately not tested

| Not tested | Why |
|---|---|
| Real detection quality (precision/recall) on production traffic | There is no labelled data. Thresholds are justified by reasoning (§2.4), not measured. This is stated in the README. |
| Windows | Signal handling and `tail -F` usage are POSIX. The tool may work on Windows, but that is not claimed. |
| Follow mode, rotation, `.gz`, RFC 5424, mixed stdin | Out of scope (§12). |
| The exact text of text output | Only structure and key content are tested (severity, rule ID, key, file:line). Full text snapshots break on every wording change; JSON is the contract and is tested exactly. |
| `tail -F` itself and the system timezone database | Third-party behaviour. The tool's side (reading stdin, the `--timezone` option) is tested. |
| Completeness against evasion | Signature lists can always be evaded. The corpus documents what is and isn't caught, without claiming completeness. |
| Performance as a merge gate | Timings on CI runners vary too much (10.2). |

---

## 11. Expected results on the sample data

Command: `seclog data/webserver.log data/auth.log` with the default config. This table **is** the acceptance test (§10.1).

**Findings**

| # | Rule | Key | Severity | Evidence | Note |
|---|---|---|---|---|---|
| 1 | WEB-BRUTE-SUCCESS | 10.0.0.50 | High | webserver.log:3–7 | 4×401 then 200 on `POST /login` |
| 2 | WEB-PATH-TRAVERSAL | 203.0.113.5 | Medium | webserver.log:12 | Status 400 (blocked) |
| 3 | WEB-SQLI | 10.0.0.88 | High | webserver.log:14 (+16 at end of run) | 200; line 16 suppressed by cooldown: counted and added to evidence (P-02) |
| 4 | WEB-SENSITIVE-PATH | 172.16.0.20 | Low | webserver.log:20 (+21–24 at end of run) | `/phpmyadmin` 404; lines 21–24 suppressed: counted (4) and added to evidence |
| 5 | WEB-RATE-LIMITED | 10.0.0.99 | Low | webserver.log:32 | 429 |
| 6 | SSH-BRUTE-SUCCESS | 10.0.0.50 | High | auth.log:1–5 | 4× failed, then accepted, user admin |
| 7 | SSH-USER-ENUM | 203.0.113.5 | Medium | auth.log:6–8 | test, root, ubuntu |
| 8 | SUDO-SENSITIVE-CMD | user johndoe | High | auth.log:9 | `/bin/cat /etc/shadow` |

**Rules that intentionally don't fire with defaults (D-11)**

| Rule | Sample | Default | Found instead by |
|---|---|---|---|
| WEB-BRUTE-FORCE | 10.0.0.50: 4 failures | 5 / 600 s | WEB-BRUTE-SUCCESS |
| SSH-BRUTE-FORCE | 10.0.0.50: 4; 203.0.113.5: 3 | 5 / 600 s | SSH-BRUTE-SUCCESS, SSH-USER-ENUM |
| WEB-FORBIDDEN-PROBE | 203.0.113.5: 3×403 | 5 / 300 s | WEB-PATH-TRAVERSAL |
| WEB-SCAN | 172.16.0.20: 5 distinct 404 paths | 10 / 60 s | WEB-SENSITIVE-PATH |
| WEB-RATE | 10.0.0.99: 5 in 2 s | 10 / 10 s | WEB-RATE-LIMITED |

**Must not produce a finding:** `O'Brien` (line 15), deploy's `systemctl restart nginx` (auth:11), deploy's publickey login (auth:10), normal traffic.

**Incidents**

| Incident | Key | Base severity | Log types | Final severity | First seen |
|---|---|---|---|---|---|
| INC-0001 | 10.0.0.50 | High | web + auth | **Critical** (escalated) | 10:00:03 |
| INC-0002 | 203.0.113.5 | Medium | web + auth | **High** (escalated) | 10:00:09 |
| INC-0003 | 10.0.0.88 | High | web | High | 10:00:14 |
| INC-0004 | user johndoe | High | auth | High | 10:00:15 |
| INC-0005 | 172.16.0.20 | Low | web | Low | 10:00:18 |
| INC-0006 | 10.0.0.99 | Low | web | Low | 10:00:24 |

Order (§5): final severity descending, then `first_seen`. The acceptance test checks the exact numbering.

**Diagnostics:** `MALFORMED-LINE` webserver.log:26; `ASSUMPTION-TIMEZONE` auth.log (UTC);
`ASSUMPTION-YEAR` auth.log (2025, from webserver.log); `SESSION-INCONSISTENT` auth.log:12. No `TIME-GAP`.

**Exit code:** 1.

---

## 12. Future work and known limitations

**Future work (scope not in v1)**

- *Planned in this design but not implemented in v1 (I-13):* an automated performance regression guard (fail on > 30% slower
  than the recorded baseline; the baseline is in the README and perf tests check memory bounds and correctness only);
  perf runs at 1M/5M lines (v1 uses 125k/500k for run time); `test_traceability.py` (the §10.3 table is maintained by hand);
  a macOS / newer-Python CI matrix.

- Follow mode inside the tool, handling of rotation and truncation, `.gz` input (new `InputSource` implementations, D-02).
- RFC 5424 and ISO 8601 syslog timestamps (new format parsers, §8.1).
- Mixed-format stdin: per-line detection, skipping `tail` headers (D-10).
- Cross-log correlation in continuous mode (several stream inputs in one process, e.g. named pipes).
- Closing incidents based on log-time windows, with severity-update events (D-09).
- Context for diagnostics, such as "service restart near this gap" (P-12, ANALYSIS 3.3), shown as context without lowering severity.
- Combined log format (referrer, user agent) and more sshd/PAM message variants (`Invalid user`, `Failed publickey`, `message repeated N times`, PAM failures).
- Detecting distributed attacks (one username attacked from many IPs, password spraying).
- Trusted proxies and `X-Forwarded-For`.
- `--fail-on SEVERITY` for the exit code; SARIF output; keeping state across restarts.
- Context on sudo findings when no login was seen for the user (ANALYSIS 3.3, johndoe).

**Known limitations (v1)**

- Incidents appear only at end of input or on a signal (D-09). Continuous mode has no correlation across logs (D-10).
- Correlation by IP: NAT and proxies merge users; attackers who change IP are split (D-08, D-12).
- The web log has no user identity and no POST bodies, so injection in a body can't be seen (ANALYSIS 4.3).
- A 2xx status is used as evidence of success but doesn't prove it (S-03).
- Year and timezone for syslog are assumptions; a wrong timezone silently shifts correlation (D-04, visible as a warning).
- Rule windows assume input that is roughly in time order per key (P-04).
- **Mixed-format input is not analysed** (I-17). An input is read in one format; lines of another format are only
  reported (`MIXED-FORMAT`, with counts), so findings in them are missed. Pass each log as its own input.
- **No warning on a high malformed-line ratio** (ANALYSIS D11). ANALYSIS proposed reporting parser health above a
  configurable ratio of unparsable lines; this was not carried into the design and is not implemented. Malformed
  lines are counted in the summary and listed (first 100 per input), but an input that is, say, 40% malformed gets no
  dedicated warning unless the lines parse as another format (`MIXED-FORMAT`). This is a known gap, found in
  exploratory testing (B-03).
- **Overlapping content in different files is counted twice** (I-15). Only the same *file* is detected (device and
  inode, under any name, including symlinks, hard links and a different letter case). A rotated or copied log
  (`auth.log` and `auth.log.1` sharing lines, or a copy of a file) is a different file, so shared lines are counted
  again: thresholds can fire on doubled events, evidence lists both files, and malformed lines are reported in each.
  Don't combine a log with its rotated copies.
- Signature rules can be evaded (§10.4).
- Default thresholds are not validated on real traffic (§10.4).

**Known test gaps (v1)**

Behaviour that no automated test checks. The full edge case → test mapping is in
[TEST_MATRIX.md](TEST_MATRIX.md); the items marked "manual" there are checked by exploratory testing, not listed here.

- *Parsing and input:* DST transitions for a configured IANA timezone (ambiguous and non-existent local times);
  sshd `Invalid user X from`, `message repeated N times`, `Disconnected from`, `maximum authentication attempts exceeded`
  and sudo `NOT in sudoers` (expected to be counted as unrecognised messages, not checked); a partial last line while a
  writer is still appending; an unreadable file (permissions); a read error after format detection succeeded.
- *Time and order:* stable ordering of many events within the same second; the TIME-BACKWARDS total at the end of an
  input; year warnings (YEAR-CONFLICT) surfaced in a full run (only unit-tested in the year resolver).
- *Detection and correlation:* no test asserts that a TIME-GAP (e.g. a planned restart) leaves the severity of nearby
  findings unchanged; the tool has no logic that could lower it, but nothing guards against adding one. NAT and proxies,
  distributed attacks and state across restarts have no feature to test (see above).
- *Rule boundaries (§10.1):* N−1 / N / exactly at the window / window + 1 s are tested for every threshold rule.
  Interleaved keys are tested for WEB-BRUTE-FORCE only. Cooldown is tested for WEB-SQLI (suppression, more severe
  match) and WEB-SENSITIVE-PATH (fires again after the cooldown), not for any threshold rule. The cooldown code is
  shared by every rule in the engine, but that is not proven per rule.
- *Test levels:* auth.log has a per-line golden test of the event kind, not of every field; exit-code mapping and the
  text reporter have no unit tests (they are checked by the integration and e2e tests); the
  `max_findings_per_incident` line of the text output, `--year` out of range and the internal-error handler (`--debug`)
  are not exercised.
- *Performance and CI:* the many-keys test uses 200k unique IPs instead of 500k; the KEY-EVICTED warning is only
  checked by that perf test, which is not part of the default run; the perf CI job prints its results but does not upload
  them as an artefact (§10.2); the signal tests and the whole CI workflow have not yet run on Linux / GitHub.

---

## 13. Implementation tasks

In order. Each task is small, is written test-first, and is done when its tests and CI pass.

**Status (v1):** tasks 1–18 are done, with the exceptions listed at the top of §12 (I-13). Tasks were committed in larger
groups than listed (one commit per layer).

| # | Task | Done when |
|---|---|---|
| 1 | Project skeleton: `pyproject.toml`, `src/` layout, ruff/mypy/pytest config, GitHub Actions workflow, fixture integrity test for `data/`. | CI runs green on an empty package; the hash test passes. |
| 2 | `model`: `Severity`, events, `Finding`, `Incident`, `Diagnostic`, `EvidenceRef`. | Unit tests for severity ordering and escalation cap; mypy clean. |
| 3 | `inputs`: `FileSource`, `StdinSource`, line numbers, decoding, line-length limit; missing/unreadable/directory/empty handling. | Unit tests for each case in §9 that concerns inputs. |
| 4 | CLF parser (§3.4). | Golden tests for all 33 sample lines (line 26 → `ParseError`), ANALYSIS 4.1 web cases, hypothesis fuzz. |
| 5 | Syslog auth parser: header, sshd and sudo messages, `OTHER`. | Golden tests for all 12 sample lines, injection cases, fuzz. |
| 6 | Format registry and detection (T-14), `--format` / `--stdin-format` resolution (P-01). | Detection tests: each sample detected correctly, garbage → unknown, empty → warning. |
| 7 | `timeutil`: timezone, year reference (D-15), rollover, future check, assumption diagnostics. | Unit tests: rollover from Dec to Jan, future date, `--year`, conflicting reference years. |
| 8 | `config`: `defaults.toml` with justification comments, deep merge, strict validation, `--print-default-config`. | Tests: defaults load, override merge, unknown key / bad type / bad regex / bad CIDR → error with key path. |
| 9 | Rule engine: registry, dispatch, `SlidingWindow` (P-04), cooldown (P-02), key caps (T-17), IP allowlist (P-06). | Engine unit tests with a dummy rule. |
| 10 | Auth rules: SSH-BRUTE-FORCE, SSH-BRUTE-SUCCESS, SSH-USER-ENUM, SUDO-SENSITIVE-CMD (+ sudo allowlist). | Boundary tests (§10.1) and watchlist corpus. |
| 11 | Web rules: brute force and success, traversal, SQLi, forbidden, scan, sensitive path, rate, rate-limited; URL decoding. | Boundary tests and signature corpus, including `xfail` cases. |
| 12 | Diagnostics: TIME-GAP, TIME-BACKWARDS, SESSION-INCONSISTENT, counters. | Unit tests; auth:12 flagged. |
| 13 | Correlator: grouping (§5), escalation (S-04), caps (T-18), suppressed counts, numbering independent of timing. | Unit tests including the correlation trap and order independence. |
| 14 | Reporters: text and JSON Lines (§6), flush per record (P-09), summary. | JSON records validated against the field list in §6.2; text structure tests. |
| 15 | CLI: options (§6.4), pipeline wiring, input order (P-03), exit codes (D-14), `--strict`, signals and broken pipe (P-10). | E2E tests (§10.1) for every exit code path, streaming and signals. |
| 16 | Acceptance: the §11 expected results as an integration test; order independence; custom config changes results. | Test passes against the table in §11 exactly. |
| 17 | Performance: `tools/gen_logs.py`, perf tests, baseline recorded, perf CI job. | Numbers recorded in the README; memory-bound and key-cap tests pass. |
| 18 | README: installation, usage, examples (batch, `tail -F`), config reference, exit codes, limitations, links to ANALYSIS/DESIGN, AI transcript. | A reviewer can run the sample in 3 commands from a fresh clone. |

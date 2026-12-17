# seclog: security log analysis CLI

`seclog` reads web server access logs (NCSA Common Log Format) and auth logs (BSD syslog:
sshd and sudo), detects suspicious activity with configurable rules, and groups findings into
incidents across both logs.

- Detects brute force (and brute force that **succeeded**), SSH user enumeration, path traversal,
  SQL injection, admin probing, scanning, requests for sensitive files, request floods, rate limiting,
  and sensitive sudo commands.
- Correlates by source IP: an IP with findings in **both** the web and the auth log is escalated.
- Streams line by line with bounded memory, so it works on files and on `tail -F` output.
- Text output for people, JSON Lines for machines, exit codes for scripts and CI.
- No runtime dependencies beyond the Python 3.12+ standard library.

Background documents:

- [`docs/ANALYSIS.md`](docs/ANALYSIS.md): task and data analysis (formats, anomalies, threats, edge cases).
- [`docs/DESIGN.md`](docs/DESIGN.md): decisions with alternatives and risks, every default threshold and its
  justification, architecture, test strategy, the expected results on the sample, and known limitations.
- [`docs/TEST_MATRIX.md`](docs/TEST_MATRIX.md): every edge case and test level mapped to the tests that cover it, or marked as a gap.
- [`docs/EXPLORATORY_TESTING.md`](docs/EXPLORATORY_TESTING.md): my manual verification and exploratory testing: 5 bugs found, fixed and retested.

## Quick start

```bash
git clone https://github.com/wojciodataist/qa_assessment.git && cd qa_assessment
python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/seclog data/webserver.log data/auth.log
```

With [uv](https://docs.astral.sh/uv/): `uv venv --python 3.12 && uv pip install -e ".[dev]"`.
Without installing: `PYTHONPATH=src python3.12 -m seclog data/webserver.log data/auth.log`.

## Usage

```
seclog [--format clf|syslog-auth] [--stdin-format clf|syslog-auth]
       [--output text|json] [--config PATH] [--year YYYY] [--timezone TZ]
       [--strict] [--print-default-config] [--debug] [--version]
       INPUT [INPUT ...]          # a file path, or "-" for stdin (once)
```

| Option | Meaning |
|---|---|
| `INPUT` | Log files. The format is detected from the content of each file. `-` reads stdin (processed after all files). |
| `--format F` | Skip detection: treat every input as format `F`. |
| `--stdin-format F` | Format of stdin. stdin needs `--format` or `--stdin-format`. |
| `--output json` | JSON Lines on stdout (one record per line). Default is text. |
| `--config PATH` | TOML file merged over the built-in defaults (unknown keys are errors). |
| `--year`, `--timezone` | For syslog lines, which have neither. Defaults: the year of a web log in the same run (otherwise the current year), and UTC. The assumption is always shown as a warning. |
| `--strict` | Stop at the first malformed line, with exit code 2. |
| `--print-default-config` | Print the built-in defaults, with a justification for each value. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings. |
| 1 | At least one finding. |
| 2 | An error: bad arguments or config, an unreadable file or unknown format, a `--strict` stop. **Takes precedence over 1**; findings from the other inputs are still printed. Check `!= 0`, not `== 1`. |

Data-quality problems (malformed lines, time gaps, assumptions) are **diagnostics**: warnings on stderr
(text) or `diagnostic` records (JSON). They never change the exit code, except with `--strict`.

### Examples

```bash
# Both sample logs, text output
seclog data/webserver.log data/auth.log

# JSON Lines for a SIEM or jq
seclog --output json data/webserver.log data/auth.log | jq 'select(.type == "incident")'

# Continuous: one process per log. Findings appear as they fire; incidents and summary when
# the stream ends or on Ctrl-C / SIGTERM.
tail -F /var/log/auth.log | seclog --stdin-format syslog-auth -

# A web log file plus an auth stream in one run (correlated)
seclog --stdin-format syslog-auth access.log - < auth.log

# Custom thresholds
seclog --print-default-config > my.toml   # edit, then:
seclog --config my.toml access.log auth.log
```

### Output on the sample (text, abbreviated)

```
[HIGH] WEB-BRUTE-SUCCESS  10.0.0.50  2025-07-03T10:00:03Z -> 2025-07-03T10:00:07Z
    4 failed logins followed by a successful login (status 200) on POST /login
    evidence: data/webserver.log:3-7
...
== Incidents (6) ==
INC-0001 [CRITICAL] 10.0.0.50 (base HIGH, escalated: findings in both web and auth logs)
    - F-0001 [HIGH] WEB-BRUTE-SUCCESS: 4 failed logins followed by a successful login ...
    - F-0006 [HIGH] SSH-BRUTE-SUCCESS: 4 failed SSH attempts followed by a successful password login as admin
INC-0002 [HIGH] 203.0.113.5 (base MEDIUM, escalated: findings in both web and auth logs)
INC-0003 [HIGH] 10.0.0.88          (SQL injection, 200; second payload kept as evidence)
INC-0004 [HIGH] user johndoe       (sudo cat /etc/shadow)
INC-0005 [LOW] 172.16.0.20         (sensitive paths: /phpmyadmin, /wp-admin, /.env, ...)
INC-0006 [LOW] 10.0.0.99           (rate limited, 429)
```

Expected results on the sample, including which rules **do not** fire with the defaults and why, are in
[DESIGN.md §11](docs/DESIGN.md#11-expected-results-on-the-sample-data). The acceptance test checks them exactly.

## Rules

| Rule | What it detects | Default |
|---|---|---|
| WEB-BRUTE-FORCE | Failed logins (401 on a login path) | 5 in 10 min (fail2ban default) |
| WEB-BRUTE-SUCCESS | Failed logins followed by a successful one | 3 failures, then 2xx/3xx, within 10 min |
| SSH-BRUTE-FORCE | `Failed password` from one IP | 5 in 10 min |
| SSH-BRUTE-SUCCESS | SSH failures followed by `Accepted` | 3 failures within 10 min |
| SSH-USER-ENUM | Many usernames from one IP | 3 distinct names in 10 min |
| WEB-PATH-TRAVERSAL | `../`, `/etc/passwd`, NUL, … after URL decoding | 1 match |
| WEB-SQLI | `union select`, `; drop table`, `' or 1=1`, `sleep(`, … | 1 match |
| WEB-FORBIDDEN-PROBE | Repeated 403s | 5 in 5 min |
| WEB-SCAN | Many distinct 404 paths | 10 in 1 min |
| WEB-SENSITIVE-PATH | `/.env`, `/.git`, `/phpmyadmin`, `/wp-admin`, … | 1 request |
| WEB-RATE | Requests to one path, any HTTP method | 10 in 10 s |
| WEB-RATE-LIMITED | 429 responses | 1 |
| SUDO-SENSITIVE-CMD | sudo on `/etc/shadow`, shells, `passwd`, setuid `chmod`, `nc`, … | 1 |

Severity depends on the response where it can: e.g. SQLi with 2xx is High, with 4xx Medium. After a rule fires
for an IP or user, it doesn't fire again for 5 minutes. Further matches are counted and their file:line is
added to the finding's evidence. Every value is configurable; see `seclog --print-default-config` and
[DESIGN.md §2.4](docs/DESIGN.md#24-default-thresholds) for the justifications.

## Development

```bash
.venv/bin/pytest                      # unit, integration, e2e (perf tests excluded by default)
.venv/bin/pytest --cov                # with branch coverage; fails below 90% (fail_under in pyproject.toml)
.venv/bin/pytest -m perf -s           # performance tests on generated data
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

| Path | Contents |
|---|---|
| `src/seclog/formats/` | Format parsers and detection. Add a format here (DESIGN §8.1). |
| `src/seclog/rules/` | Rule engine and rules. Add a rule here (DESIGN §8.2). |
| `src/seclog/defaults.toml` | Built-in configuration with a justification per value. |
| `src/seclog/pipeline.py`, `cli.py` | Wiring, error handling, exit codes. |
| `tests/unit`, `tests/integration`, `tests/e2e` | Test levels (DESIGN §10). `tests/integration/test_acceptance.py` is the §11 acceptance test. |
| [`docs/TEST_MATRIX.md`](docs/TEST_MATRIX.md) | Every edge case from ANALYSIS §4 and every test level from DESIGN §10, mapped to the tests that cover it, or marked as a gap. |
| `data/` | The two sample logs from the task, unchanged (their hashes are checked by a test). |

CI (GitHub Actions) runs ruff, mypy and the tests with the same 90% coverage gate on Python 3.12 / ubuntu-latest.
Coverage includes the e2e tests, which run the CLI in a subprocess. A separate perf job
runs on demand and weekly (not a merge gate).

**Performance baseline** (`pytest -m perf -s`, Apple Silicon laptop, Python 3.12, generated data):

| Input | Time | Peak memory |
|---|---|---|
| 125k lines (100k web + 25k auth) | 1.7 s | 80 MiB |
| 500k lines (400k web + 100k auth) | 6.5 s (~77k lines/s) | 79 MiB |
| 200k web lines, every line a new IP (key caps at 5000) | 2.8 s | 43 MiB |

Memory does not grow with input size: rule state, incidents and evidence are capped (DESIGN T-16 to T-19), and
findings are only counted after they are printed.

## Known limitations

Short version; the full list is in [DESIGN.md §12](docs/DESIGN.md#12-future-work-and-known-limitations).

- Incidents are printed only at the end of input or on a signal; in continuous mode, findings are real time
  but incidents are not.
- Continuous mode runs one log per process, so it can't correlate across logs; batch mode can.
- Correlation is by IP: NAT and proxies merge users, and attacks from many IPs aren't linked.
- The web log has no user and no POST bodies; a 2xx status suggests, but doesn't prove, success.
- Syslog year and timezone are assumptions (always reported). A wrong timezone breaks correlation.
- Thresholds are justified by reasoning, not measured on real traffic. Signature lists can be evaded.
- A file given twice is processed once (`DUPLICATE-INPUT` warning), under any name: relative or absolute path,
  symlink, hard link, or a different letter case on macOS. Overlapping content in *different* files (a log and its
  rotated copy) is counted twice.
- Not in scope: follow mode, rotation, `.gz`, RFC 5424, Combined log format, mixed formats on one stdin.
- Not covered by automated tests: DST transitions, several sshd/sudo message variants (`Invalid user`,
  `message repeated`, `NOT in sudoers`, …), unreadable files, a partial last line while tailing, ordering within one
  second, and a guard that a log gap never lowers severity. Interleaved keys and cooldown are not tested for every rule.
  The perf job doesn't upload its results. Details:
  [TEST_MATRIX.md](docs/TEST_MATRIX.md) and [DESIGN.md §12](docs/DESIGN.md#12-future-work-and-known-limitations).
- A file that mixes formats is read as one format; lines of the other format are not analysed. They are counted as 
  malformed and explained by a `MIXED-FORMAT` warning. A warning on a high malformed-line ratio (ANALYSIS D11) is not implemented.

## How I worked with AI

I used two AI assistants, with different roles:

- **Coding agent (Claude Code):** analysed the task and data, wrote ANALYSIS.md and DESIGN.md with me, and implemented the tool and the tests.
  Transcript: [`docs/ai/agent-chat.md`](docs/ai/agent-chat.md).
- **Planning and review assistant (Claude, chat):** helped me draft prompts for the agent, review its output and plan my verification and manual testing.
  Transcript: [`docs/ai/assistant-chat.md`](docs/ai/assistant-chat.md).

My part:

- **Decisions:** scope (batch + stdin, no follow mode), output and exit codes, the 90% coverage gate, how duplicate inputs are handled, and which gaps to close vs. document.
- **Verification:** I reproduced the agent's claims instead of trusting them. This revealed a coverage measurement bug (`cli.py` at 0% despite 18 E2E tests), a gate lowered for the wrong reason, and deviations from the design that the agent had not reported.
- **Manual exploratory testing:** 6 tests, 5 bugs found (1 High, 2 Medium, 2 Low), all fixed with regression tests and retested. See [`docs/EXPLORATORY_TESTING.md`](docs/EXPLORATORY_TESTING.md).

What I learned: AI output is a draft, not a result. Every claim (test counts, coverage, "matches the design") has to be reproduced.
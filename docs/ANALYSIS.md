# Analysis: Task and Log Data

This document records what the task asks for and what the provided log data contains.
It is analysis only. **No decisions are made here**: scope, rule thresholds, severity
model, output format and answers to the open questions are decided in `DESIGN.md`.

---

## 0. Log extraction

The task file is `qa-assessment.md` at the repository root. It is plain ASCII with LF line endings.
The two embedded logs were extracted as the exact content of their code blocks, without the
fence lines, unchanged and in the original order. The malformed line was left as it is.

| File | Source lines in `qa-assessment.md` | Lines | Bytes | SHA-256 |
|---|---|---|---|---|
| `data/webserver.log` | 27–59 | 33 | 2580 | `53aded2edc238eff9ac314ab502322e538df4454e9879925739a5a3f17d7ba1d` |
| `data/auth.log` | 64–75 | 12 | 1195 | `e0329f6d32ec6da3d4dba10e03467ccc2574d87d336f1e616399bb9dc4be7f2d` |

**Verification:** each file was compared byte-for-byte with a second extraction done a different way
(the text between the heading's opening fence and the closing fence). Both match. Neither file has CR
characters, tabs, non-ASCII bytes or trailing whitespace, and each ends with a newline.

---

## 1. Task analysis

### 1.1 Explicit requirements

1. A **command-line tool**.
2. It accepts **one or more log files** as input.
3. It **parses both provided formats** (web access log and syslog auth log).
4. It **detects suspicious activity using configurable rules**.
5. It **presents findings in a clear, actionable format**.
6. It **processes both files and correlates findings** where relevant.
7. Submission: a public GitHub repository with a README on how to run the tool, plus the AI conversation history.

### 1.2 Implicit expectations

| Phrase or context | What it likely means |
|---|---|
| **QA Engineer role** ("demonstrate your approach to quality engineering") | Tests, test strategy, edge-case coverage and documented assumptions are likely weighted at least as much as the detections themselves. |
| **"evolving environment"** | Log formats and rules change over time. That suggests pluggable parsers, rules driven by configuration, and handling unknown or changed formats without crashing. |
| **"high volumes"** | Suggests line-by-line processing with bounded memory, sliding windows with eviction instead of loading whole files, and measurable throughput. |
| **"continuously"** | Suggests stdin or follow mode, state kept across chunks, log rotation, lines arriving late or out of order, and not repeating the same alert. Whether batch processing is enough is an open question (1.3). |
| **"actionable"** | A finding probably needs at least: what fired, who (IP or user), when (time range), evidence (file and line), and how serious it is. A machine-readable form may be needed for downstream tools. |
| **The AI transcript is evaluated** | How the work is done with AI is part of the evaluation. Decisions and their reasons should be visible. |

### 1.3 Ambiguities and open questions (to be decided in DESIGN.md)

1. **Timezone and year for `auth.log`:** syslog timestamps have neither. Where do they come from (an assumption, a CLI option, the other log, the file's metadata)?
2. **Format detection:** detect the format from file content automatically, or require the user to state it? What happens with an unknown format?
3. **Scope of "continuously":** is batch processing enough, or is follow/stdin mode expected?
4. **Output:** human-readable, machine-readable, or both? Is there a severity model? What should exit codes signal?
5. **Rule configuration:** only parameters (thresholds, windows, lists), or rules defined by the user?
6. **Default thresholds:** the task gives none. Defaults will be configurable, and their values will be justified separately in DESIGN.md. They will **not** be tuned to this 25-second sample (see 3.1).
7. **Malformed lines:** skip, count and report, or fail (strict mode)?
8. **Correlation:** which keys (IP, user, time) and what time window?
9. **Trust model:** are private (RFC 1918) IPs or known automation accounts treated differently (allowlists)?
10. **Implementation language and runtime:** not specified.
11. **Finding vs. incident:** should related findings (e.g. the same IP across rules or files) be grouped into one incident?

---

## 2. Log analysis

### 2.1 `webserver.log`: NCSA Common Log Format

```
host ident authuser [dd/Mon/yyyy:HH:MM:SS ±zzzz] "METHOD target PROTOCOL" status bytes
```

- `ident` and `authuser` are always `-`, so the web log has **no user identity**. Only IP and time are available for correlation.
- There is no referrer or user agent, so this is Common format, not Combined.
- Timestamps include the **year and timezone (`+0000`)**. The range is 10:00:01–10:00:25, and lines are in time order.

**Status codes:** 200×16, 404×5, 403×4, 401×4, 400×1, 429×1, 302×1, plus 1 malformed line.
**Methods:** GET×21, POST×11.

**Activity groups (they add up to 33 lines):**

| Group | IP | Lines | Pattern |
|---|---|---|---|
| Repeated login failures, then success | 10.0.0.50 | 5 | `POST /login` 401×4, then 200 (3842 B) |
| Admin probing and path traversal | 203.0.113.5 | 4 | `/admin`, `/admin/`, `/admin/config` → 403; `/admin/../../../etc/passwd` → 400 |
| SQL injection payloads | 10.0.0.88 | 2 | `' UNION SELECT * FROM users--` and `1; DROP TABLE users--`, both **200** with 54 B |
| Scanning / reconnaissance | 172.16.0.20 | 7 | 7 requests in 2 seconds: `/` 200, `/admin` 403, `/phpmyadmin`, `/wp-admin`, `/administrator`, `/.env`, `/config.php` → 404 |
| API burst, then rate limit | 10.0.0.99 | 5 | `POST /api/users` 5× in 2 seconds: 4×200, then **429** |
| Normal traffic | 192.168.1.10–.18 | 9 | One per IP; includes `q=O'Brien`, a harmless apostrophe |
| Malformed | n/a | 1 | Line 26 |

**Unusual:**

- **Line 26: `[MALFORMED ENTRY - system restart`.** No IP, no timestamp, and an unclosed bracket.
  Second **10:00:21 is missing**, the only gap in the sequence.
- **Lines 14 and 16: the request target contains unescaped spaces** (`/search?q=' UNION SELECT * FROM users--`,
  `/search?q=1; DROP TABLE users--`). Splitting on whitespace gives 15 and 13 fields instead of 10, so a parser
  that splits on whitespace or assumes a request of the form `METHOD target PROTOCOL` with no spaces in the target misreads these lines.
  A quoted-field pattern such as `"[^"]*"` still works here, because the line contains no double quotes
  (the single quote `'` does not affect it). It would only break if a request contained a double quote, escaped or not.
- **Many events share the same second** (5 at 10:00:18, and identical repeated lines for 10.0.0.99).
  The timestamp resolution is 1 second, and identical lines are separate requests, not duplicates.
- Several unrelated responses are exactly 54 bytes (the 401s, the SQLi 200s, the API calls), which suggests
  synthetic data. Response size does not show whether an injection succeeded.

### 2.2 `auth.log`: BSD syslog (RFC 3164 style)

```
Mmm dd HH:MM:SS host program[pid]: message
```

- **No year and no timezone.** The day is space-padded (`Jul  3`, with two spaces), so splitting on single spaces gives an empty field.
- `sudo` has no `[pid]`. The message body has a different structure for each program.
- Range is 10:00:03–10:00:25, and lines are in time order.

| Event type | Count | Details |
|---|---|---|
| `sshd` Failed password (existing user) | 4 | `admin` from 10.0.0.50, ports 52341–52344 |
| `sshd` Failed password for invalid user | 3 | `test`, `root`, `ubuntu` from 203.0.113.5 |
| `sshd` Accepted password | 1 | `admin` from 10.0.0.50 port 52345, 10:00:07 |
| `sshd` Accepted publickey | 1 | `deploy` from 192.168.1.100 |
| `sshd` Connection closed `[preauth]` | 1 | 10.0.0.50 port 52345, 10:00:25 |
| `sudo` command | 2 | `johndoe` → `/bin/cat /etc/shadow`; `deploy` → `/bin/systemctl restart nginx` |

**Unusual:**

- **The same sshd PID (1234) appears for 5 connections on different ports.** Real sshd forks a process per
  connection, so the PID is not a reliable session key.
- **`Connection closed … port 52345 [preauth]` comes after `Accepted … port 52345`.** That is contradictory,
  since `[preauth]` means authentication never finished. It is either a data inconsistency or a sign of tampering.
- **`invalid user root`:** `root` normally exists, so real sshd would log `Failed password for root`. Another synthetic quirk.
- **The `sudo` lines have no success or failure marker and no source IP,** and `johndoe` has no login event in the file.
- **The username is controlled by the attacker** in `Failed password for invalid user <name> from <ip>`,
  which makes it a log-injection vector (see 4.1).

---

## 3. Security perspective

### 3.1 Note on thresholds

The rules below are written with **parameters** (N events within W seconds), not fixed values. Default values
will be configurable and justified separately in DESIGN.md (e.g. from common practice and the expected
production volume). They will **not** be tuned to this sample: it covers 25 seconds and its bursts are 3–4
events long, which makes it useful as test fixtures but not representative for tuning. The counts quoted
in this section describe the sample only.

Severities below are **indicative**. The severity model is decided in DESIGN.md.

### 3.2 Candidate detections

| # | Incident | Observed in sample | Rule shape (parameters) | Indicative severity |
|---|---|---|---|---|
| D1 | Web login brute force | 10.0.0.50: 4×401 on `POST /login` | ≥ N failed logins (401 on login paths) from one IP within W s | Medium |
| D2 | Brute force followed by success | 10.0.0.50: 401×4 → 200 (web) **and** Failed×4 → Accepted (SSH) | D1 or D3 condition met, then a success from the same IP within W s | High / Critical |
| D3 | SSH brute force | 10.0.0.50: 4× `Failed password for admin` | ≥ N `Failed password` from one IP within W s | Medium |
| D4 | SSH user enumeration / password spraying | 203.0.113.5: invalid users `test`, `root`, `ubuntu` | ≥ N distinct usernames or `invalid user` events from one IP within W s; privileged names (`root`, `admin`) as a factor that raises severity | Medium |
| D5 | Path traversal | `/admin/../../../etc/passwd` → 400 | Signature match after URL-decoding (`../`, `..%2f`, `%2e%2e`, `/etc/passwd`, …); fires on a single occurrence | High (lower if the response shows it was blocked) |
| D6 | SQL injection | `' UNION SELECT …--`, `; DROP TABLE …--` → 200 | Signature match (case-insensitive, after URL-decoding): `union\s+select`, `;\s*drop\s+table`, `'\s*or\s+1=1`, comment `--`, `sleep(`…; fires on a single occurrence. A lone apostrophe (`O'Brien`) is not a match. | High if 2xx, otherwise Medium |
| D7 | Forbidden-area probing | 203.0.113.5: 3×403 on `/admin*` | ≥ N 403 responses from one IP within W s | Medium |
| D8 | Scanning / reconnaissance | 172.16.0.20: 7 requests in 2 s, 5×404 | ≥ N distinct paths returning 4xx from one IP within W s, **or** any hit on a configurable sensitive-path list (`.env`, `config.php`, `wp-admin`, `phpmyadmin`, `.git`, …) | Medium (Low for a single sensitive-path hit) |
| D9 | Rate abuse / automated API use | 10.0.0.99: 5× `POST /api/users` in 2 s, last one 429 | ≥ N requests to one endpoint from one IP within W s, **or** any 429 (the server itself flagged it). 4 requests succeeded, which may mean mass account creation. | Medium |
| D10 | Sensitive privilege use | `sudo … COMMAND=/bin/cat /etc/shadow` | `sudo` command matches a configurable watchlist (`/etc/shadow`, `/etc/sudoers`, `passwd`, `useradd`, `chmod u+s`, shells, `su`, `nc`, …), with an allowlist of user+command pairs for expected automation | High |
| D11 | Log integrity / parser health | Malformed line 26, missing second 10:00:21 | Count unparsable lines and time gaps; report above a configurable ratio or gap length | Info / Low |
| D12 | Session inconsistency | `[preauth]` close after `Accepted` on the same port | Reported as an anomaly, not as an attack | Info |

### 3.3 Correlation across both files

| Correlation | Evidence | Meaning |
|---|---|---|
| **10.0.0.50: credential compromise on two services** | Web `POST /login` 401×4 → 200 at 10:00:03–07, **at exactly the same seconds** as SSH `admin` Failed×4 → Accepted. Later, a `[preauth]` close on the accepted port at 10:00:25. | The same source succeeded on both web and SSH, possibly by reusing credentials. The most serious pattern in the sample. |
| **203.0.113.5: multi-vector activity** | Web admin probing and path traversal (10:00:09–12) at the same time as SSH spraying of invalid users (10:00:09–11) | One source active against several services. It is also the only non-private IP (TEST-NET-3, RFC 5737), so it stands in for "external". Activity in both logs is a candidate factor for raising severity. |
| **Hypothesis: the deploy restart explains the web log gap** | `deploy` runs `sudo systemctl restart nginx` at 10:00:20; the web log then has `[MALFORMED ENTRY - system restart` and no entry for 10:00:21 | **A plausible explanation, not a confirmed fact.** The timing fits, but nothing in the logs proves the two are linked. The tool should report this as **context** attached to the log-gap / malformed-line finding (D11) and **must not automatically lower its severity**. Otherwise an attacker could time activity to a planned restart, or cause a restart to hide a gap. |
| **`johndoe` has no session** | `sudo` at 10:00:15 with no login event and no IP | Cannot be tied to an IP. Possibly a session that started before the log window, or a missing log. Worth flagging alongside D10. |
| **A correlation trap** | 172.16.0.20 scanning at 10:00:18, the same second as `deploy`'s SSH login from 192.168.1.100 | Different IPs, so the events are unrelated. Correlating on time alone produces false links. |

---

## 4. Edge cases and risks

### 4.1 Parsing edge cases

- **Web:** spaces in the request target (lines 14 and 16); double quotes inside the request (`\"` escaped by nginx/Apache, or unescaped); `-` as the byte count;
  an empty request `"-"`; requests without a protocol (HTTP/0.9); non-standard methods; IPv6 hosts;
  Combined format with referrer and user agent appearing later.
- **Syslog:** day padding (`Jul  3` vs `Jul 13`); **no year** (and rollover from Dec 31 to Jan 1 in a continuous
  stream); no timezone, plus DST; RFC 5424 / ISO 8601 timestamps from modern rsyslog; IPv6 in sshd lines; other
  sshd message variants (`Invalid user X from`, `Failed publickey`, `message repeated N times`, `Disconnected from`,
  PAM failures, `maximum authentication attempts exceeded`); `sudo` failures (`NOT in sudoers`, `incorrect password attempts`).
- **Log injection:** an attacker controls the SSH username and the HTTP request target. A username such as
  `x from 1.2.3.4 port 1` could fake the source IP, and a request target could contain a fake `" 200 123`.
  Parsing from the right-hand end of the line and validating IPs are ways to reduce this.
- **Malformed input:** truncated lines (an unclosed `[`), a partial last line while tailing, CRLF endings,
  non-UTF-8 bytes, very long lines, empty lines.
- **Files:** empty files, missing paths, unreadable files, directories, rotated or `.gz` files, both formats in one
  file, unknown formats, the same file given twice.
- **Time:** many events in the same second (ordering must be stable); late or out-of-order lines across files;
  behaviour exactly at window boundaries (inclusive or exclusive); timestamps that go backwards.
- **Identical repeated lines** are real repeats and must not be deduplicated.

### 4.2 False-positive risks

- Apostrophes in legitimate input (`O'Brien`) or search terms like "union select" matching SQLi signatures.
- Legitimate users mistyping passwords, combined with thresholds that are too low.
- NAT, proxies or load balancers: many users behind one IP, or all traffic appearing to come from the proxy
  (the log has no `X-Forwarded-For`).
- Authorized vulnerability scanners, health checks and monitoring.
- Expected automation (e.g. `deploy` using `sudo`) without an allowlist.
- Bursts that hit 429 legitimately; 404s caused by broken links.
- Log gaps caused by planned restarts. Correlation can add context but should not suppress the finding (see 3.3).

### 4.3 False-negative risks

- Thresholds or windows set too strictly for the real traffic (e.g. the sample's 3–4-event bursts would go undetected with N = 5).
  This is a reason to make them configurable and to test behaviour at the boundaries, not to tune defaults to the sample.
- Slow attacks that stay below the threshold, or spread across windows.
- **Distributed attacks:** credential stuffing or spraying across many IPs. Rules keyed only on IP cannot see these.
- Encoded or obfuscated payloads (`%27`, double encoding, `UnIoN/**/SeLeCt`, varied case).
- **POST bodies are never logged,** so injection in a request body is invisible.
- A 200 status does not prove exploitation, and a 4xx does not prove the attack was blocked everywhere.
- **Malformed lines dropped silently** could hide attacks. An attacker could craft lines that fail to parse in order to evade detection.
- Relying on correlation context (e.g. a planned restart) to suppress findings, which creates a blind spot an attacker can use.
- Clock or timezone mismatch between files breaks correlation.
- The web log has no user identity, so web and auth events cannot be correlated by user.
- Window state evicted too early in streaming mode, or state lost on restart or rotation.

### 4.4 Data-quality risks specific to this sample

- Synthetic artefacts: a shared sshd PID, `invalid user root`, a `[preauth]` close after `Accepted`, identical
  response sizes. Rules should not depend on them (e.g. using the PID as a session key).
- The sample covers 25 seconds. It is suitable for unit and acceptance fixtures, but not for tuning
  thresholds or testing performance. Representative volume data would have to be generated.

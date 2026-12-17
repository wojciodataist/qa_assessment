"""B-04: messages show log text as logged, so it can be searched in the log (DESIGN I-18)."""

import dataclasses
import io
import json

import pytest

from seclog.formats.base import ParseContext
from seclog.formats.clf import ClfFormat
from seclog.formats.syslog_auth import SyslogAuthFormat
from seclog.model import AuthKind, HttpRequestEvent, LogType, ParseError, Severity
from seclog.report import JsonLinesReporter, TextReporter
from tests.unit.helpers import auth, ids, run, web
from tests.unit.test_correlate_monitor_report import build, finding

F = AuthKind.FAILED_PASSWORD_INVALID_USER

# exploratory/escaped_quotes.log, line 2 (E-03): an escaped quote in the request target
ESCAPED = '10.0.0.78 - - [03/Jul/2025:10:01:01 +0000] "GET /search?q=\\" OR 1=1-- HTTP/1.1" 200 54'


def test_sqli_message_contains_the_target_exactly_as_in_the_log_line():
    ev = ClfFormat().parse(ESCAPED, 1, ParseContext(source="web.log"))
    assert isinstance(ev, HttpRequestEvent)
    (f,) = run([ev])[0]
    assert f.rule_id == "WEB-SQLI"
    shown = '/search?q=\\" OR 1=1--'  # one backslash, as in the log
    assert shown in ESCAPED and shown in f.summary
    assert "\\\\" not in f.summary, "no doubled backslash (Python repr)"


# Percent-encoded paths: the rules match the decoded text, but the message shows what was logged.
RAW_CASES = [
    (
        "WEB-PATH-TRAVERSAL",
        [dict(target="/static/%2e%2e/%2e%2e/etc/passwd", status=404, method="GET")],
        "/static/%2e%2e/%2e%2e/etc/passwd",
    ),
    ("WEB-SENSITIVE-PATH", [dict(target="/%2eenv", status=404, method="GET")], "/%2eenv"),
    ("WEB-RATE-LIMITED", [dict(target="/api/%75sers", status=429)], "/api/%75sers"),
    ("WEB-BRUTE-FORCE", [dict(target="/log%69n")] * 5, "/log%69n"),
    ("WEB-BRUTE-SUCCESS", [dict(target="/log%69n")] * 3 + [dict(target="/log%69n", status=302)], "/log%69n"),
    ("WEB-RATE", [dict(target="/api/%75sers?id=1", status=200)] * 10, "/api/%75sers"),
]


@pytest.mark.parametrize(("rule_id", "events", "logged"), RAW_CASES, ids=[c[0] for c in RAW_CASES])
def test_messages_show_the_path_as_logged_not_decoded(rule_id, events, logged):
    found, _ = run([web(i, **kw) for i, kw in enumerate(events)])
    (f,) = [f for f in found if f.rule_id == rule_id]
    assert logged in f.summary


def test_json_keeps_the_raw_text_and_text_output_escapes_control_characters():
    """Log text is attacker-controlled: in a terminal, control characters must not act (I-18)."""
    f = dataclasses.replace(
        finding(1, "evil\x1b[2Juser", LogType.AUTH, key_type="user"),
        summary="request for /a\x1b[31mred\x07 and a \\ backslash",
        severity=Severity.HIGH,
    )
    text = io.StringIO()
    TextReporter(text, io.StringIO()).finding(f)
    assert "\x1b" not in text.getvalue() and "\x07" not in text.getvalue()
    assert "/a\\x1b[31mred\\x07 and a \\ backslash" in text.getvalue(), "only control characters are escaped"
    assert "user evil\\x1b[2Juser" in text.getvalue()
    incidents = io.StringIO()
    TextReporter(incidents, io.StringIO()).incidents(build([f])[0])
    assert "\x1b" not in incidents.getvalue() and "\\x1b[31m" in incidents.getvalue()
    out = io.StringIO()
    JsonLinesReporter(out, io.StringIO()).finding(f)
    assert json.loads(out.getvalue())["summary"] == f.summary, "JSON keeps the exact log text"


def test_bidi_controls_are_escaped_in_text_output():
    f = dataclasses.replace(finding(1, "1.1.1.1", LogType.WEB), summary="path /a‮gnp.exe")
    text = io.StringIO()
    TextReporter(text, io.StringIO()).finding(f)
    assert "‮" not in text.getvalue() and "/a\\u202egnp.exe" in text.getvalue()


def test_usernames_are_shown_as_logged():
    found, _ = run([auth(i, F, user=f'o\\"neil{i}') for i in range(3)])
    assert "SSH-USER-ENUM" in ids(found)
    (f,) = [f for f in found if f.rule_id == "SSH-USER-ENUM"]
    assert 'o\\"neil0' in f.summary and "\\\\" not in f.summary


@pytest.mark.parametrize(
    ("fmt", "line", "expected"),
    [
        (ClfFormat(), 'a\\b - - [03/Jul/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 1', "invalid client IP 'a\\b'"),
        (SyslogAuthFormat(), "Jul  3 10:00:03 server sshd[1]: Failed password for a from x\\y port 1 ssh2", "'x\\y'"),
    ],
)
def test_parse_error_reasons_quote_the_token_as_logged(fmt, line, expected):
    result = fmt.parse(line, 1, ParseContext(source="x"))
    assert isinstance(result, ParseError)
    assert expected in result.reason and "\\\\" not in result.reason

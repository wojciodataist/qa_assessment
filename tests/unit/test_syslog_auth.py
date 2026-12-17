import ipaddress
from datetime import UTC, datetime

import pytest

from seclog.formats.base import ParseContext
from seclog.formats.syslog_auth import SyslogAuthFormat
from seclog.model import AuthEvent, AuthKind, ParseError

CTX = ParseContext(source="auth.log")
SYS = SyslogAuthFormat()


def parse(line: str):
    return SYS.parse(line, 1, CTX)


EXPECTED_KINDS = [
    AuthKind.FAILED_PASSWORD,
    AuthKind.FAILED_PASSWORD,
    AuthKind.FAILED_PASSWORD,
    AuthKind.FAILED_PASSWORD,
    AuthKind.ACCEPTED_PASSWORD,
    AuthKind.FAILED_PASSWORD_INVALID_USER,
    AuthKind.FAILED_PASSWORD_INVALID_USER,
    AuthKind.FAILED_PASSWORD_INVALID_USER,
    AuthKind.SUDO_COMMAND,
    AuthKind.ACCEPTED_PUBLICKEY,
    AuthKind.SUDO_COMMAND,
    AuthKind.CONNECTION_CLOSED_PREAUTH,
]


def test_all_sample_lines_parse_with_expected_kinds(auth_lines):
    events = [SYS.parse(line, i, CTX) for i, line in enumerate(auth_lines, 1)]
    assert all(isinstance(e, AuthEvent) for e in events)
    assert [e.kind for e in events] == EXPECTED_KINDS


def test_failed_password_fields():
    ev = parse("Jul  3 10:00:03 server sshd[1234]: Failed password for admin from 10.0.0.50 port 52341 ssh2")
    assert isinstance(ev, AuthEvent)
    assert ev.timestamp == datetime(2000, 7, 3, 10, 0, 3, tzinfo=UTC)  # probe clock
    assert (ev.user, ev.port, ev.pid, ev.program) == ("admin", 52341, 1234, "sshd")
    assert ev.src_ip == ipaddress.ip_address("10.0.0.50")


def test_invalid_user_and_two_digit_day():
    ev = parse(
        "Jul 13 10:00:09 server sshd[1]: Failed password for invalid user test from 203.0.113.5 port 1 ssh2"
    )
    assert ev.kind == AuthKind.FAILED_PASSWORD_INVALID_USER
    assert ev.user == "test"
    assert ev.timestamp.day == 13


def test_username_injection_cannot_fake_source_ip():
    line = (
        "Jul  3 10:00:09 server sshd[1]: Failed password for invalid user x from 6.6.6.6 port 1 ssh2"
        " from 203.0.113.5 port 44123 ssh2"
    )
    ev = parse(line)
    assert ev.src_ip == ipaddress.ip_address("203.0.113.5")
    assert ev.user == "x from 6.6.6.6 port 1 ssh2"


def test_publickey_with_key_suffix_and_ipv6():
    ev = parse(
        "Jul  3 10:00:18 server sshd[1]: Accepted publickey for deploy from 2001:db8::5 port 22 ssh2: RSA SHA256:x"
    )
    assert ev.kind == AuthKind.ACCEPTED_PUBLICKEY
    assert ev.src_ip == ipaddress.ip_address("2001:db8::5")


def test_sudo_fields():
    ev = parse(
        "Jul  3 10:00:15 server sudo: johndoe : TTY=pts/0 ; PWD=/home/johndoe ; USER=root ; "
        "COMMAND=/bin/sh -c 'a ; b'"
    )
    assert ev.kind == AuthKind.SUDO_COMMAND
    assert (ev.user, ev.run_as, ev.tty, ev.pwd) == ("johndoe", "root", "pts/0", "/home/johndoe")
    assert ev.command == "/bin/sh -c 'a ; b'"
    assert ev.src_ip is None


@pytest.mark.parametrize(
    "line",
    [
        "Jul  3 10:00:15 server sudo: johndoe : 3 incorrect password attempts ; TTY=pts/0 ; USER=root ; COMMAND=/bin/ls",
        "Jul  3 10:00:15 server sudo: pam_unix(sudo:session): session opened for user root",
        "Jul  3 10:00:15 server CRON[99]: (root) CMD (true)",
        "Jul  3 10:00:15 server sshd[1]: Server listening on 0.0.0.0 port 22.",
        "Jul  3 10:00:15 server sshd[1]: Failed publickey for bob from 1.2.3.4 port 5 ssh2",
        "Jul  3 10:00:25 server sshd[1]: Connection closed by 10.0.0.50 port 52345",
    ],
)
def test_unrecognised_messages_are_other_not_malformed(line):
    ev = parse(line)
    assert isinstance(ev, AuthEvent)
    assert ev.kind == AuthKind.OTHER


@pytest.mark.parametrize(
    "line",
    [
        "",
        "garbage",
        "Foo  3 10:00:03 server sshd[1]: x",
        "Feb 30 10:00:03 server sshd[1]: x",
        "Jul  3 10:00:03 server sshd[1]: Failed password for a from not-an-ip port 1 ssh2",
        '192.168.1.10 - - [03/Jul/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234',
    ],
)
def test_malformed(line):
    assert isinstance(parse(line), ParseError)

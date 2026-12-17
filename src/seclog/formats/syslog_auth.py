"""BSD syslog (RFC 3164 style) auth log parser: sshd and sudo messages (DESIGN §3.4).

Mmm dd HH:MM:SS host program[pid]: message

sshd messages are matched anchored at the end of the line, so a username containing
" from 1.2.3.4 port 1" cannot fake the source address (ANALYSIS 4.1). A line whose header
parses but whose message is unknown becomes an OTHER event, not a malformed line (DESIGN P-08).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from seclog.formats.base import MONTHS, ParseContext
from seclog.model import AuthEvent, AuthKind, Event, LogType, ParseError

_HEADER = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2}) "
    r"(?P<host>\S+) (?P<prog>[^\s\[\]:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)
_SSHD_AUTH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port (?P<port>\d+) ssh2(?:: .*)?$"
)
_SSHD_CLOSED = re.compile(
    r"^Connection closed by (?:(?:invalid|authenticating) user (?P<user>.*) )?"
    r"(?P<ip>\S+) port (?P<port>\d+)(?P<preauth> \[preauth\])?$"
)
_SUDO = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$")


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


class SyslogAuthFormat:
    name = "syslog-auth"
    log_type = LogType.AUTH
    has_full_timestamps = False

    def parse(self, line: str, line_no: int, ctx: ParseContext) -> Event | ParseError:
        h = _HEADER.match(line)
        if not h:
            return ParseError("not a syslog line")
        month = MONTHS.get(h["mon"])
        if month is None:
            return ParseError(f"invalid month {h['mon']!r}")
        try:
            ts = ctx.clock(month, int(h["day"]), int(h["h"]), int(h["m"]), int(h["s"]))
        except ValueError as exc:
            return ParseError(f"invalid timestamp: {exc}")
        base: dict[str, Any] = {
            "source": ctx.source,
            "line_no": line_no,
            "timestamp": ts,
            "log_type": LogType.AUTH,
            "raw": line,
            "program": h["prog"],
            "pid": int(h["pid"]) if h["pid"] else None,
            "message": h["msg"],
        }
        prog = h["prog"]
        msg = h["msg"]
        if prog == "sshd":
            return self._sshd(msg, base)
        if prog == "sudo":
            return self._sudo(msg, base)
        return AuthEvent(src_ip=None, user=None, kind=AuthKind.OTHER, **base)

    @staticmethod
    def _sshd(msg: str, base: dict[str, Any]) -> Event | ParseError:
        m = _SSHD_AUTH.match(msg)
        if m:
            ip = _ip(m["ip"])
            if ip is None:
                return ParseError(f"invalid source IP {m['ip']!r}")
            kind = AuthKind.OTHER
            if m["method"] == "password":
                if m["result"] == "Failed":
                    kind = AuthKind.FAILED_PASSWORD_INVALID_USER if m["invalid"] else AuthKind.FAILED_PASSWORD
                else:
                    kind = AuthKind.ACCEPTED_PASSWORD
            elif m["method"] == "publickey" and m["result"] == "Accepted":
                kind = AuthKind.ACCEPTED_PUBLICKEY
            return AuthEvent(src_ip=ip, user=m["user"], kind=kind, port=int(m["port"]), **base)
        m = _SSHD_CLOSED.match(msg)
        if m:
            ip = _ip(m["ip"])
            if ip is None:
                return ParseError(f"invalid source IP {m['ip']!r}")
            kind = AuthKind.CONNECTION_CLOSED_PREAUTH if m["preauth"] else AuthKind.OTHER
            return AuthEvent(src_ip=ip, user=m["user"], kind=kind, port=int(m["port"]), **base)
        return AuthEvent(src_ip=None, user=None, kind=AuthKind.OTHER, **base)

    @staticmethod
    def _sudo(msg: str, base: dict[str, Any]) -> Event:
        m = _SUDO.match(msg)
        if not m:
            return AuthEvent(src_ip=None, user=None, kind=AuthKind.OTHER, **base)
        rest = m["rest"]
        # COMMAND is always the last field and may itself contain " ; ".
        head, sep, command = rest.partition("COMMAND=")
        fields: dict[str, str] = {}
        for part in head.split(" ; "):
            key, eq, value = part.strip().partition("=")
            if eq:
                fields[key] = value
        # A successful command has only key=value fields before COMMAND; failures such as
        # "3 incorrect password attempts ; ..." or "user NOT in sudoers ; ..." do not.
        first = head.split(" ; ")[0]
        if not sep or "=" not in first:
            return AuthEvent(src_ip=None, user=m["user"], kind=AuthKind.OTHER, **base)
        return AuthEvent(
            src_ip=None,
            user=m["user"],
            kind=AuthKind.SUDO_COMMAND,
            run_as=fields.get("USER"),
            command=command,
            tty=fields.get("TTY"),
            pwd=fields.get("PWD"),
            **base,
        )

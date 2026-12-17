"""NCSA Common Log Format parser (DESIGN §3.4).

host ident authuser [dd/Mon/yyyy:HH:MM:SS +zzzz] "METHOD target PROTOCOL" status bytes

The line is matched from both ends: status and size are taken from the right-hand end, and the
request is everything between the first quote after the timestamp and the last quote. This
handles spaces and quotes inside the request target (ANALYSIS 2.1) and a fake `" 200 1`
injected into the path (ANALYSIS 4.1).
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta, timezone
from urllib.parse import unquote, unquote_plus

from seclog.formats.base import MONTHS, ParseContext
from seclog.model import Event, HttpRequestEvent, LogType, ParseError

_LINE = re.compile(
    r"^(?P<host>\S+) (?P<ident>\S+) (?P<authuser>\S+) \[(?P<ts>[^\]]*)\] "
    r'"(?P<request>.*)" (?P<status>\d{3}) (?P<size>\d+|-)$'
)
_TS = re.compile(r"^(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$")
_PROTOCOL = re.compile(r"^HTTP/\d(?:\.\d)?$")


def parse_clf_time(text: str) -> datetime:
    m = _TS.match(text)
    if not m:
        raise ValueError(f"bad timestamp '{text}'")
    day, mon, year, hh, mm, ss, sign, oh, om = m.groups()
    if mon not in MONTHS:
        raise ValueError(f"bad month '{mon}'")
    offset = timedelta(hours=int(oh), minutes=int(om))
    tz = timezone(offset if sign == "+" else -offset)
    local = datetime(int(year), MONTHS[mon], int(day), int(hh), int(mm), int(ss), tzinfo=tz)
    return local.astimezone(UTC)


def decode_target(target: str) -> str:
    """Decode for signature matching: up to 2 rounds of percent-decoding, '+' -> space in the query."""
    path, sep, query = target.partition("?")
    path = unquote(unquote(path))
    if sep:
        query = unquote_plus(unquote_plus(query))
    return path + sep + query


def split_request(request: str) -> tuple[str, str, str | None]:
    """Return (method, target, protocol). The target may contain spaces."""
    if request == "-" or not request:
        return "", "", None
    parts = request.split(" ")
    method = parts[0]
    if len(parts) >= 3 and _PROTOCOL.match(parts[-1]):
        return method, " ".join(parts[1:-1]), parts[-1]
    return method, " ".join(parts[1:]), None


class ClfFormat:
    name = "clf"
    log_type = LogType.WEB
    has_full_timestamps = True

    def parse(self, line: str, line_no: int, ctx: ParseContext) -> Event | ParseError:
        m = _LINE.match(line)
        if not m:
            return ParseError("not a Common Log Format line")
        try:
            ip = ipaddress.ip_address(m["host"])
        except ValueError:
            return ParseError(f"invalid client IP '{m['host']}'")
        try:
            ts = parse_clf_time(m["ts"])
        except ValueError as exc:
            return ParseError(f"invalid timestamp: {exc}")
        method, target, protocol = split_request(m["request"])
        raw_path = target.partition("?")[0]
        user = m["authuser"] if m["authuser"] != "-" else None
        return HttpRequestEvent(
            source=ctx.source,
            line_no=line_no,
            timestamp=ts,
            log_type=LogType.WEB,
            src_ip=ip,
            user=user,
            raw=line,
            method=method,
            target=target,
            path=unquote(raw_path),
            decoded=decode_target(target),
            protocol=protocol,
            status=int(m["status"]),
            size=None if m["size"] == "-" else int(m["size"]),
        )

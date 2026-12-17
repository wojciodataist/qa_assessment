"""Format parser interface (DESIGN §8.1)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from seclog.model import Event, LogType, ParseError

MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
    )
}

# (month, day, hour, minute, second) -> aware UTC datetime. Raises ValueError for impossible dates.
SyslogClock = Callable[[int, int, int, int, int], datetime]


def probe_clock(month: int, day: int, hour: int, minute: int, second: int) -> datetime:
    """Clock used for format detection only: a fixed leap year, no diagnostics."""
    return datetime(2000, month, day, hour, minute, second, tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class ParseContext:
    source: str
    clock: SyslogClock = probe_clock


class LogFormat(Protocol):
    name: str
    log_type: LogType
    has_full_timestamps: bool

    def parse(self, line: str, line_no: int, ctx: ParseContext) -> Event | ParseError: ...

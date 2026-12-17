"""Time handling for logs without year/timezone (DESIGN D-04, D-15)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from seclog.model import DiagLevel, Diagnostic

_OFFSET = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


def parse_timezone(text: str) -> tzinfo:
    """UTC, a fixed offset (+02:00 / -0500) or an IANA name (needs the system tz database)."""
    if text.upper() in ("UTC", "Z"):
        return UTC
    m = _OFFSET.match(text)
    if m:
        sign, hh, mm = m.groups()
        delta = timedelta(hours=int(hh), minutes=int(mm))
        if delta >= timedelta(hours=24):
            raise ValueError(f"invalid timezone offset {text!r}")
        return timezone(delta if sign == "+" else -delta)
    try:
        return ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"unknown timezone {text!r}") from None


@dataclass(frozen=True, slots=True)
class YearChoice:
    year: int
    origin: str  # human-readable: "--year", "from data/webserver.log", "current year"
    inferred: bool  # False only when given explicitly with --year


def resolve_year(
    cli_year: int | None, references: list[tuple[int, str]], now: datetime
) -> tuple[YearChoice, list[Diagnostic]]:
    """Choose the year for syslog timestamps. References are (year, source) from full-timestamp logs."""
    if cli_year is not None:
        return YearChoice(cli_year, "--year", inferred=False), []
    if references:
        year, source = references[0]
        diags = []
        others = sorted({y for y, _ in references} - {year})
        if others:
            diags.append(
                Diagnostic(
                    "YEAR-CONFLICT",
                    DiagLevel.WARNING,
                    f"logs with full timestamps start in different years ({year}, "
                    f"{', '.join(map(str, others))}); using {year} from {source}",
                )
            )
        return YearChoice(year, f"from {source}", inferred=True), diags
    return YearChoice(now.year, "current year", inferred=True), []


class SyslogTimeResolver:
    """Turns syslog (month, day, h, m, s) into aware UTC datetimes for one input.

    - Rollover: if the month goes backwards within the input, the year goes up by one.
    - Future check (only for an inferred year): a date more than 1 day in the future
      means the previous year.
    """

    def __init__(
        self,
        source: str,
        tz: tzinfo,
        year: YearChoice,
        now: datetime,
        report: Callable[[Diagnostic], None],
    ) -> None:
        self._source = source
        self._tz = tz
        self._year = year.year
        self._inferred = year.inferred
        self._now = now
        self._report = report
        self._last_month: int | None = None

    def __call__(self, month: int, day: int, hour: int, minute: int, second: int) -> datetime:
        if self._last_month is not None and month < self._last_month:
            self._year += 1
            self._report(
                Diagnostic(
                    "YEAR-ROLLOVER",
                    DiagLevel.WARNING,
                    f"month went backwards; assuming the log continues into {self._year}",
                    self._source,
                )
            )
        self._last_month = month
        ts = datetime(self._year, month, day, hour, minute, second, tzinfo=self._tz).astimezone(UTC)
        if self._inferred and ts > self._now + timedelta(days=1):
            self._year -= 1
            self._report(
                Diagnostic(
                    "YEAR-FUTURE",
                    DiagLevel.WARNING,
                    f"date would be in the future; assuming {self._year} instead",
                    self._source,
                )
            )
            ts = datetime(self._year, month, day, hour, minute, second, tzinfo=self._tz).astimezone(UTC)
        return ts

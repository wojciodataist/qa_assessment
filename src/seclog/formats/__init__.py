"""Format registry and content-based detection (DESIGN D-03, T-14)."""

from __future__ import annotations

from dataclasses import dataclass

from seclog.formats.base import LogFormat, ParseContext
from seclog.formats.clf import ClfFormat
from seclog.formats.syslog_auth import SyslogAuthFormat
from seclog.model import Event

REGISTRY: dict[str, LogFormat] = {f.name: f for f in (ClfFormat(), SyslogAuthFormat())}


def get_format(name: str) -> LogFormat:
    return REGISTRY[name]


@dataclass(frozen=True, slots=True)
class Detection:
    format: LogFormat | None
    reason: str
    first_year: int | None = None  # year of the first parsed full timestamp (DESIGN D-15)


def first_year(fmt: LogFormat, sample: list[str], source: str) -> int | None:
    if not fmt.has_full_timestamps:
        return None
    ctx = ParseContext(source=source)
    for i, line in enumerate(sample, start=1):
        ev = fmt.parse(line, i, ctx)
        if isinstance(ev, Event):
            return ev.timestamp.year
    return None


def detect(sample: list[str], source: str, min_ratio: float = 0.5) -> Detection:
    """Pick the format that parses the most sample lines, if it parses >= min_ratio and is unique."""
    if not sample:
        return Detection(None, "empty input")
    ctx = ParseContext(source=source)
    scores = {
        name: sum(isinstance(fmt.parse(line, i, ctx), Event) for i, line in enumerate(sample, 1))
        for name, fmt in REGISTRY.items()
    }
    best = max(scores.values())
    winners = [n for n, s in scores.items() if s == best]
    if best == 0 or best / len(sample) < min_ratio:
        return Detection(None, f"no known format parses at least {min_ratio:.0%} of the first lines")
    if len(winners) > 1:
        return Detection(None, f"ambiguous format: {', '.join(winners)}")
    fmt = REGISTRY[winners[0]]
    return Detection(fmt, f"{best}/{len(sample)} sample lines parsed", first_year(fmt, sample, source))

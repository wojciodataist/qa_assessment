"""Data-quality diagnostics per input: time gaps, time going backwards, session inconsistencies
(DESIGN D-13, ANALYSIS D11/D12). Diagnostics never affect the exit code."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime, timedelta

from seclog.model import ACCEPTED_KINDS, AuthEvent, AuthKind, DiagLevel, Diagnostic, Event

MAX_SESSIONS = 10_000


class InputMonitor:
    def __init__(self, source: str, gap_seconds: int, report: Callable[[Diagnostic], None]) -> None:
        self._source = source
        self._gap = timedelta(seconds=gap_seconds) if gap_seconds > 0 else None
        self._report = report
        self._prev: datetime | None = None
        self.backwards = 0
        self._accepted: OrderedDict[tuple[str, int], int] = OrderedDict()

    def observe(self, ev: Event) -> None:
        if self._prev is not None:
            if ev.timestamp < self._prev:
                self.backwards += 1
                if self.backwards == 1:
                    self._report(
                        Diagnostic(
                            "TIME-BACKWARDS",
                            DiagLevel.WARNING,
                            f"timestamp goes backwards ({_iso(self._prev)} -> {_iso(ev.timestamp)}); "
                            "further occurrences in this input are only counted",
                            self._source,
                            ev.line_no,
                        )
                    )
            elif self._gap is not None and ev.timestamp - self._prev > self._gap:
                self._report(
                    Diagnostic(
                        "TIME-GAP",
                        DiagLevel.WARNING,
                        f"no events for {int((ev.timestamp - self._prev).total_seconds())} s "
                        f"({_iso(self._prev)} -> {_iso(ev.timestamp)})",
                        self._source,
                        ev.line_no,
                    )
                )
        self._prev = ev.timestamp if self._prev is None else max(self._prev, ev.timestamp)
        if isinstance(ev, AuthEvent) and ev.src_ip is not None and ev.port is not None:
            self._session(ev)

    def _session(self, ev: AuthEvent) -> None:
        key = (str(ev.src_ip), ev.port or 0)
        if ev.kind in ACCEPTED_KINDS:
            self._accepted[key] = ev.line_no
            if len(self._accepted) > MAX_SESSIONS:
                self._accepted.popitem(last=False)
        elif ev.kind == AuthKind.CONNECTION_CLOSED_PREAUTH and key in self._accepted:
            self._report(
                Diagnostic(
                    "SESSION-INCONSISTENT",
                    DiagLevel.WARNING,
                    f"[preauth] close for {key[0]} port {key[1]}, which was accepted at line {self._accepted[key]}",
                    self._source,
                    ev.line_no,
                )
            )


def _iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")

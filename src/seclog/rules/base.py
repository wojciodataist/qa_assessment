"""Rule interface and sliding-window helper (DESIGN §8.2, P-04)."""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Hashable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

from seclog.config import Config
from seclog.model import Event, EvidenceRef, LogType, Severity


@dataclass(slots=True)
class Match:
    """What a rule reports; the engine turns it into a Finding (or suppresses it)."""

    key: str
    key_type: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    evidence: list[EvidenceRef]
    summary: str
    src_ip: str | None = None
    user: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


class SlidingWindow:
    """Per-key time window holding at most `maxlen` entries; LRU-bounded number of keys.

    Eviction is relative to the newest timestamp seen for the key (P-04), so processing
    one file after another (time "going back" between files) does not corrupt state.
    An event older than (newest - window) for its key is "late" and ignored.
    The window is inclusive: an entry exactly `window` seconds old still counts.
    """

    def __init__(self, window_seconds: int, maxlen: int, max_keys: int) -> None:
        self.window = timedelta(seconds=window_seconds)
        self.maxlen = maxlen
        self.max_keys = max_keys
        self._state: OrderedDict[Hashable, deque[tuple[datetime, Any]]] = OrderedDict()
        self.late = 0
        self.evicted = 0

    def add(self, key: Hashable, ts: datetime, item: Any) -> list[tuple[datetime, Any]] | None:
        dq = self._state.get(key)
        if dq is None:
            dq = deque(maxlen=self.maxlen)
            self._state[key] = dq
            if len(self._state) > self.max_keys:
                self._state.popitem(last=False)
                self.evicted += 1
        else:
            self._state.move_to_end(key)
        newest = max((t for t, _ in dq), default=ts)
        if ts < newest - self.window:
            self.late += 1
            return None
        dq.append((ts, item))
        ref = max(ts, newest)
        while dq and dq[0][0] < ref - self.window:
            dq.popleft()
        return list(dq)

    def entries(self, key: Hashable, ts: datetime) -> list[tuple[datetime, Any]]:
        """Entries within the window ending at ts (does not add anything)."""
        dq = self._state.get(key)
        if not dq:
            return []
        return [(t, item) for t, item in dq if ts - self.window <= t <= ts]

    def clear(self, key: Hashable) -> None:
        self._state.pop(key, None)

    def __len__(self) -> int:
        return len(self._state)


class Rule:
    id: ClassVar[str]
    config_name: ClassVar[str]
    log_type: ClassVar[LogType]

    def __init__(self, config: Config) -> None:
        self.cfg = config.rule(self.config_name)
        self.config = config
        self.severity = Severity.parse(self.cfg["severity"])
        self.max_keys: int = config.general["max_tracked_keys"]
        self.max_evidence: int = config.general["max_evidence_per_finding"]
        self.allowlisted = 0

    @property
    def enabled(self) -> bool:
        return bool(self.cfg["enabled"])

    def window(self, threshold: int) -> SlidingWindow:
        return SlidingWindow(self.cfg["window_seconds"], max(threshold, self.max_evidence), self.max_keys)

    def windows(self) -> list[SlidingWindow]:
        """Windows owned by the rule, for eviction/late counters."""
        return [v for v in vars(self).values() if isinstance(v, SlidingWindow)]

    def process(self, event: Event) -> list[Match]:  # pragma: no cover - interface
        raise NotImplementedError

    def ip_match(
        self,
        event: Event,
        entries: list[tuple[datetime, Any]],
        summary: str,
        severity: Severity | None = None,
        **details: Any,
    ) -> Match:
        refs = [item if isinstance(item, EvidenceRef) else item[-1] for _, item in entries]
        return Match(
            key=str(event.src_ip),
            key_type="ip",
            severity=severity or self.severity,
            first_seen=entries[0][0],
            last_seen=event.timestamp,
            evidence=refs,
            summary=summary,
            src_ip=str(event.src_ip),
            user=event.user,
            details=details,
        )

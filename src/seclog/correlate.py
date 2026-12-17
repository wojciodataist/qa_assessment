"""Incidents: group findings by IP, else user, else alone; escalate on web+auth (DESIGN §5, D-12, S-04)."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from datetime import timedelta

from seclog.model import DiagLevel, Diagnostic, Finding, Incident, LogType

ESCALATION_REASON = "findings in both web and auth logs"


class Correlator:
    def __init__(
        self,
        window_seconds: int,
        max_groups: int,
        max_findings_per_group: int,
        report: Callable[[Diagnostic], None],
    ) -> None:
        self._window = timedelta(seconds=window_seconds)
        self._max_groups = max_groups
        self._max_findings = max_findings_per_group
        self._report = report
        self._groups: OrderedDict[tuple[str, str], list[Finding]] = OrderedDict()
        self._dropped: dict[tuple[str, str], int] = {}
        self.evicted_groups = 0

    def add(self, finding: Finding) -> None:
        key = (finding.key_type, finding.key) if finding.key_type in ("ip", "user") else ("none", finding.id)
        group = self._groups.get(key)
        if group is None:
            group = self._groups[key] = []
            if len(self._groups) > self._max_groups:
                old, _ = self._groups.popitem(last=False)
                self._dropped.pop(old, None)
                self.evicted_groups += 1
        self._groups.move_to_end(key)
        if len(group) < self._max_findings:
            group.append(finding)
        else:
            self._dropped[key] = self._dropped.get(key, 0) + 1

    def build(self) -> list[Incident]:
        if self.evicted_groups:
            self._report(
                Diagnostic(
                    "INCIDENT-EVICTED",
                    DiagLevel.WARNING,
                    f"{self.evicted_groups} incident group(s) evicted (max_incidents reached); "
                    "their findings were printed but are missing from the incident list",
                )
            )
        incidents: list[Incident] = []
        for (key_type, key), findings in self._groups.items():
            dropped = self._dropped.get((key_type, key), 0)
            for chunk in self._split(sorted(findings, key=lambda f: (f.first_seen, f.id))):
                incidents.append(self._incident(key_type, key, chunk, dropped))
                dropped = 0  # attribute dropped findings to the first incident of the key
        incidents.sort(key=lambda i: (-i.severity, i.first_seen, i.key))
        for n, inc in enumerate(incidents, start=1):
            inc.id = f"INC-{n:04d}"
        return incidents

    def _split(self, findings: list[Finding]) -> list[list[Finding]]:
        chunks: list[list[Finding]] = []
        last_seen = None
        for f in findings:
            if last_seen is None or f.first_seen - last_seen > self._window:
                chunks.append([])
                last_seen = f.last_seen
            chunks[-1].append(f)
            last_seen = max(last_seen, f.last_seen)
        return chunks

    @staticmethod
    def _incident(key_type: str, key: str, findings: list[Finding], dropped: int) -> Incident:
        base = max(f.severity for f in findings)
        log_types = sorted({f.log_type for f in findings}, key=lambda t: list(LogType).index(t))
        both = LogType.WEB in log_types and LogType.AUTH in log_types
        return Incident(
            id="",
            key=key,
            key_type=key_type,
            findings=findings,
            base_severity=base,
            severity=base.escalate() if both else base,
            escalated_because=ESCALATION_REASON if both else None,
            log_types=log_types,
            first_seen=min(f.first_seen for f in findings),
            last_seen=max(f.last_seen for f in findings),
            findings_dropped=dropped,
        )

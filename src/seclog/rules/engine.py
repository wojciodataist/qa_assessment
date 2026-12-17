"""Rule engine: dispatch, IP allowlist, cooldown with evidence kept, key caps (DESIGN §4, P-02, P-06)."""

from __future__ import annotations

import ipaddress
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime, timedelta

from seclog.config import Config
from seclog.model import Event, Finding, LogType
from seclog.rules.auth import AUTH_RULES
from seclog.rules.base import Match, Rule
from seclog.rules.web import WEB_RULES

ALL_RULES: list[type[Rule]] = [*WEB_RULES, *AUTH_RULES]


class RuleEngine:
    def __init__(self, config: Config, on_finding: Callable[[Finding], None]) -> None:
        self.rules: list[Rule] = [cls(config) for cls in ALL_RULES]
        self.rules = [r for r in self.rules if r.enabled]
        self._by_type: dict[LogType, list[Rule]] = {t: [] for t in LogType}
        for rule in self.rules:
            self._by_type[rule.log_type].append(rule)
        self._on_finding = on_finding
        self._cooldown = timedelta(seconds=config.general["cooldown_seconds"])
        self._max_evidence: int = config.general["max_evidence_per_finding"]
        self._max_keys: int = config.general["max_tracked_keys"]
        self._allow = [ipaddress.ip_network(c, strict=False) for c in config.general["allow_ips"]]
        # (rule id, key) -> (time the finding fired, finding)
        self._fired: OrderedDict[tuple[str, str], tuple[datetime, Finding]] = OrderedDict()
        self.findings_count = 0
        self.suppressed = 0
        self.allowlisted_events = 0
        self.cooldown_evicted = 0

    def _allowlisted(self, event: Event) -> bool:
        ip = event.src_ip
        return ip is not None and any(ip.version == n.version and ip in n for n in self._allow)

    def process(self, event: Event) -> None:
        if self._allow and self._allowlisted(event):
            self.allowlisted_events += 1
            return
        for rule in self._by_type[event.log_type]:
            for match in rule.process(event):
                self._handle(rule, match)

    def _handle(self, rule: Rule, m: Match) -> None:
        key = (rule.id, m.key)
        fired = self._fired.get(key)
        if fired is not None:
            fired_at, finding = fired
            within = abs(m.last_seen - fired_at) < self._cooldown
            # A more severe match (e.g. SQLi that now returned 200) is never suppressed.
            if within and m.severity <= finding.severity:
                self._suppress(finding, m)
                self._fired.move_to_end(key)
                return
        finding = Finding(
            id=f"F-{self.findings_count + 1:04d}",
            rule_id=rule.id,
            severity=m.severity,
            key=m.key,
            key_type=m.key_type,
            log_type=rule.log_type,
            src_ip=m.src_ip,
            user=m.user,
            first_seen=m.first_seen,
            last_seen=m.last_seen,
            summary=m.summary,
            evidence=m.evidence[-self._max_evidence :],
            evidence_count=len(m.evidence),
            details=m.details,
        )
        self.findings_count += 1
        self._fired[key] = (m.last_seen, finding)
        self._fired.move_to_end(key)
        if len(self._fired) > self._max_keys:
            self._fired.popitem(last=False)
            self.cooldown_evicted += 1
        self._on_finding(finding)

    def _suppress(self, finding: Finding, m: Match) -> None:
        """Suppressed matches stay visible: counted and added to the evidence (P-02)."""
        self.suppressed += 1
        finding.suppressed += 1
        known = set(finding.evidence)
        for ref in m.evidence:
            if ref in known:
                continue
            known.add(ref)
            finding.evidence_count += 1
            if len(finding.evidence) < self._max_evidence:
                finding.evidence.append(ref)
        finding.first_seen = min(finding.first_seen, m.first_seen)
        finding.last_seen = max(finding.last_seen, m.last_seen)

    def window_stats(self) -> dict[str, tuple[int, int]]:
        """rule id -> (keys evicted, late events) for diagnostics."""
        out = {}
        for rule in self.rules:
            evicted = sum(w.evicted for w in rule.windows())
            late = sum(w.late for w in rule.windows())
            if evicted or late:
                out[rule.id] = (evicted, late)
        return out

    @property
    def rule_allowlisted(self) -> int:
        return sum(r.allowlisted for r in self.rules)

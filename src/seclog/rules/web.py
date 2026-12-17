"""Web access log rules (DESIGN §4: D1, D2, D5-D9)."""

from __future__ import annotations

import re
from typing import ClassVar

from seclog.config import Config
from seclog.model import Event, HttpRequestEvent, LogType, Severity
from seclog.rules.base import Match, Rule


def normalise_path(path: str) -> str:
    return path.rstrip("/") or "/"


class _WebRule(Rule):
    log_type = LogType.WEB

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.login_paths = {normalise_path(p) for p in config.web["login_paths"]}
        self.failure_statuses = set(config.web["failure_statuses"])

    def is_login(self, ev: HttpRequestEvent) -> bool:
        return normalise_path(ev.path) in self.login_paths

    def process(self, event: Event) -> list[Match]:
        if not isinstance(event, HttpRequestEvent) or event.src_ip is None:
            return []
        return self.check(event)

    def check(self, ev: HttpRequestEvent) -> list[Match]:  # pragma: no cover - interface
        raise NotImplementedError


class WebBruteForce(_WebRule):
    id = "WEB-BRUTE-FORCE"
    config_name = "web_brute_force"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.threshold: int = self.cfg["threshold"]
        self.failures = self.window(self.threshold)

    def check(self, ev: HttpRequestEvent) -> list[Match]:
        if not (self.is_login(ev) and ev.status in self.failure_statuses):
            return []
        entries = self.failures.add(ev.src_ip, ev.timestamp, ev.ref)
        if entries is None or len(entries) < self.threshold:
            return []
        self.failures.clear(ev.src_ip)
        return [
            self.ip_match(
                ev,
                entries,
                f"{len(entries)} failed logins on {ev.method} {ev.raw_path}",
                failures=len(entries),
            )
        ]


class WebBruteSuccess(_WebRule):
    id = "WEB-BRUTE-SUCCESS"
    config_name = "web_brute_success"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.min_failures: int = self.cfg["min_failures"]
        self.failures = self.window(self.min_failures)

    def check(self, ev: HttpRequestEvent) -> list[Match]:
        if not self.is_login(ev):
            return []
        if ev.status in self.failure_statuses:
            self.failures.add(ev.src_ip, ev.timestamp, ev.ref)
            return []
        if not 200 <= ev.status < 400:
            return []
        entries = self.failures.entries(ev.src_ip, ev.timestamp)
        if len(entries) < self.min_failures:
            return []
        self.failures.clear(ev.src_ip)
        return [
            self.ip_match(
                ev,
                [*entries, (ev.timestamp, ev.ref)],
                f"{len(entries)} failed logins followed by a successful login "
                f"(status {ev.status}) on {ev.method} {ev.raw_path}",
                failures=len(entries),
                success_status=ev.status,
            )
        ]


class _SignatureRule(_WebRule):
    label: ClassVar[str] = ""
    success_statuses: ClassVar[range] = range(200, 300)

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.patterns = [re.compile(p, re.IGNORECASE) for p in self.cfg["signatures"]]
        self.severity_if_success = Severity.parse(self.cfg["severity_if_success"])

    def check(self, ev: HttpRequestEvent) -> list[Match]:
        for pattern in self.patterns:
            if pattern.search(ev.decoded):
                ok = ev.status in self.success_statuses
                severity = self.severity_if_success if ok else self.severity
                return [
                    self.ip_match(
                        ev,
                        [(ev.timestamp, ev.ref)],
                        f"{self.label} in {ev.method} {ev.target} (status {ev.status})",
                        severity,
                        signature=pattern.pattern,
                        status=ev.status,
                    )
                ]
        return []


class WebPathTraversal(_SignatureRule):
    id = "WEB-PATH-TRAVERSAL"
    config_name = "web_path_traversal"
    label = "path traversal pattern"
    success_statuses = range(200, 400)  # S-03: 2xx/3xx


class WebSqli(_SignatureRule):
    id = "WEB-SQLI"
    config_name = "web_sqli"
    label = "SQL injection pattern"
    success_statuses = range(200, 300)  # S-03: 2xx


class _StatusCountRule(_WebRule):
    """Counts responses with given statuses per IP; optionally distinct paths only."""

    distinct_paths = False
    what = ""

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.threshold: int = self.cfg["threshold"]
        self.statuses = set(self.cfg["statuses"])
        self.state = self.window(self.threshold)

    def check(self, ev: HttpRequestEvent) -> list[Match]:
        if ev.status not in self.statuses:
            return []
        entries = self.state.add(ev.src_ip, ev.timestamp, (ev.path, ev.ref))
        if entries is None:
            return []
        count = len({p for _, (p, _) in entries}) if self.distinct_paths else len(entries)
        if count < self.threshold:
            return []
        self.state.clear(ev.src_ip)
        return [self.ip_match(ev, entries, f"{count} {self.what}", count=count)]


class WebForbiddenProbe(_StatusCountRule):
    id = "WEB-FORBIDDEN-PROBE"
    config_name = "web_forbidden_probe"
    what = "forbidden (403) responses"


class WebScan(_StatusCountRule):
    id = "WEB-SCAN"
    config_name = "web_scan"
    distinct_paths = True
    what = "distinct paths answered with 404"


class WebSensitivePath(_WebRule):
    id = "WEB-SENSITIVE-PATH"
    config_name = "web_sensitive_path"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.paths = [normalise_path(p) for p in self.cfg["paths"]]
        self.severity_if_success = Severity.parse(self.cfg["severity_if_success"])

    def matches(self, path: str) -> str | None:
        path = normalise_path(path)
        for p in self.paths:
            if path == p or path.startswith(p + "/"):
                return p
        return None

    def check(self, ev: HttpRequestEvent) -> list[Match]:
        hit = self.matches(ev.path)
        if hit is None:
            return []
        severity = self.severity_if_success if 200 <= ev.status < 300 else self.severity
        return [
            self.ip_match(
                ev,
                [(ev.timestamp, ev.ref)],
                f"request for sensitive path {ev.raw_path} (status {ev.status})",
                severity,
                path=ev.path,
                status=ev.status,
            )
        ]


class WebRate(_WebRule):
    id = "WEB-RATE"
    config_name = "web_rate"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.threshold: int = self.cfg["threshold"]
        self.exclude = {normalise_path(p) for p in self.cfg["exclude_paths"]}
        self.state = self.window(self.threshold)

    def check(self, ev: HttpRequestEvent) -> list[Match]:
        path = normalise_path(ev.path)
        if path in self.exclude:
            return []
        # Per IP and path, regardless of method (T-10, B-05): rotating methods must not split the count.
        key = (ev.src_ip, path)
        entries = self.state.add(key, ev.timestamp, (ev.method, ev.ref))
        if entries is None or len(entries) < self.threshold:
            return []
        self.state.clear(key)
        methods = list(dict.fromkeys(method for _, (method, _) in entries))
        target = (
            f"{methods[0]} {ev.raw_path}" if len(methods) == 1 else f"{ev.raw_path} (methods: {', '.join(methods)})"
        )
        return [self.ip_match(ev, entries, f"{len(entries)} requests to {target}", count=len(entries), methods=methods)]


class WebRateLimited(_WebRule):
    id = "WEB-RATE-LIMITED"
    config_name = "web_rate_limited"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.statuses = set(self.cfg["statuses"])

    def check(self, ev: HttpRequestEvent) -> list[Match]:
        if ev.status not in self.statuses:
            return []
        return [
            self.ip_match(
                ev,
                [(ev.timestamp, ev.ref)],
                f"server rate-limited the client (status {ev.status}) on {ev.method} {ev.raw_path}",
                status=ev.status,
            )
        ]


WEB_RULES: list[type[Rule]] = [
    WebBruteForce,
    WebBruteSuccess,
    WebPathTraversal,
    WebSqli,
    WebForbiddenProbe,
    WebScan,
    WebSensitivePath,
    WebRate,
    WebRateLimited,
]

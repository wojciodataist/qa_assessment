"""Auth log rules (DESIGN §4: D2, D3, D4, D10)."""

from __future__ import annotations

import re

from seclog.config import Config
from seclog.model import ACCEPTED_KINDS, FAILED_KINDS, AuthEvent, AuthKind, Event, LogType
from seclog.rules.base import Match, Rule


class _AuthRule(Rule):
    log_type = LogType.AUTH

    def process(self, event: Event) -> list[Match]:
        if not isinstance(event, AuthEvent):
            return []
        return self.check(event)

    def check(self, ev: AuthEvent) -> list[Match]:  # pragma: no cover - interface
        raise NotImplementedError


class SshBruteForce(_AuthRule):
    id = "SSH-BRUTE-FORCE"
    config_name = "ssh_brute_force"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.threshold: int = self.cfg["threshold"]
        self.failures = self.window(self.threshold)

    def check(self, ev: AuthEvent) -> list[Match]:
        if ev.kind not in FAILED_KINDS or ev.src_ip is None:
            return []
        entries = self.failures.add(ev.src_ip, ev.timestamp, (ev.user, ev.ref))
        if entries is None or len(entries) < self.threshold:
            return []
        self.failures.clear(ev.src_ip)
        users = sorted({u for _, (u, _) in entries})
        return [
            self.ip_match(
                ev,
                entries,
                f"{len(entries)} failed SSH password attempts (users: {', '.join(users)})",
                failures=len(entries),
                users=users,
            )
        ]


class SshBruteSuccess(_AuthRule):
    id = "SSH-BRUTE-SUCCESS"
    config_name = "ssh_brute_success"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.min_failures: int = self.cfg["min_failures"]
        self.failures = self.window(self.min_failures)

    def check(self, ev: AuthEvent) -> list[Match]:
        if ev.src_ip is None:
            return []
        if ev.kind in FAILED_KINDS:
            self.failures.add(ev.src_ip, ev.timestamp, (ev.user, ev.ref))
            return []
        if ev.kind not in ACCEPTED_KINDS:
            return []
        entries = self.failures.entries(ev.src_ip, ev.timestamp)
        if len(entries) < self.min_failures:
            return []
        self.failures.clear(ev.src_ip)
        method = "password" if ev.kind == AuthKind.ACCEPTED_PASSWORD else "publickey"
        return [
            self.ip_match(
                ev,
                [*entries, (ev.timestamp, (ev.user, ev.ref))],
                f"{len(entries)} failed SSH attempts followed by a successful {method} login as {ev.user}",
                failures=len(entries),
                accepted_user=ev.user,
            )
        ]


class SshUserEnum(_AuthRule):
    id = "SSH-USER-ENUM"
    config_name = "ssh_user_enum"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.threshold: int = self.cfg["threshold"]
        self.attempts = self.window(self.threshold)

    def check(self, ev: AuthEvent) -> list[Match]:
        if ev.kind not in FAILED_KINDS or ev.src_ip is None:
            return []
        entries = self.attempts.add(ev.src_ip, ev.timestamp, (ev.user, ev.ref))
        if entries is None:
            return []
        users = sorted({u for _, (u, _) in entries})
        if len(users) < self.threshold:
            return []
        self.attempts.clear(ev.src_ip)
        return [
            self.ip_match(
                ev,
                entries,
                f"failed SSH logins for {len(users)} distinct users: {', '.join(users)}",
                users=users,
            )
        ]


class SudoSensitiveCmd(_AuthRule):
    id = "SUDO-SENSITIVE-CMD"
    config_name = "sudo_sensitive_cmd"

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self.patterns = [re.compile(p) for p in self.cfg["watchlist"]]
        self.allow = {(a["user"], a["command"]) for a in self.cfg["allow"]}

    def check(self, ev: AuthEvent) -> list[Match]:
        if ev.kind != AuthKind.SUDO_COMMAND or ev.command is None:
            return []
        for pattern in self.patterns:
            if pattern.search(ev.command):
                if (ev.user, ev.command) in self.allow:
                    self.allowlisted += 1
                    return []
                return [
                    Match(
                        key=ev.user or "?",
                        key_type="user",
                        severity=self.severity,
                        first_seen=ev.timestamp,
                        last_seen=ev.timestamp,
                        evidence=[ev.ref],
                        summary=f"sudo as {ev.run_as or '?'} ran sensitive command: {ev.command}",
                        user=ev.user,
                        details={"command": ev.command, "run_as": ev.run_as, "watchlist": pattern.pattern},
                    )
                ]
        return []


AUTH_RULES: list[type[Rule]] = [SshBruteForce, SshBruteSuccess, SshUserEnum, SudoSensitiveCmd]

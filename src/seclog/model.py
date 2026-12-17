"""Data model shared by all components (DESIGN §3.3)."""

from __future__ import annotations

import enum
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class Severity(enum.IntEnum):
    """Finding / incident severity (DESIGN S-01, S-02). Ordered: LOW < ... < CRITICAL."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> Severity:
        try:
            return cls[name.upper()]
        except KeyError:
            raise ValueError(f"unknown severity {name!r} (expected low, medium, high or critical)") from None

    def escalate(self) -> Severity:
        """One level up, capped at CRITICAL (DESIGN S-04)."""
        return Severity(min(self.value + 1, Severity.CRITICAL.value))

    @property
    def label(self) -> str:
        return self.name.lower()


class LogType(enum.StrEnum):
    WEB = "web"
    AUTH = "auth"


class AuthKind(enum.StrEnum):
    FAILED_PASSWORD = "failed_password"
    FAILED_PASSWORD_INVALID_USER = "failed_password_invalid_user"
    ACCEPTED_PASSWORD = "accepted_password"
    ACCEPTED_PUBLICKEY = "accepted_publickey"
    CONNECTION_CLOSED_PREAUTH = "connection_closed_preauth"
    SUDO_COMMAND = "sudo_command"
    OTHER = "other"


FAILED_KINDS = frozenset({AuthKind.FAILED_PASSWORD, AuthKind.FAILED_PASSWORD_INVALID_USER})
ACCEPTED_KINDS = frozenset({AuthKind.ACCEPTED_PASSWORD, AuthKind.ACCEPTED_PUBLICKEY})


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    source: str
    line: int


@dataclass(frozen=True, slots=True, kw_only=True)
class Event:
    source: str
    line_no: int
    timestamp: datetime  # timezone-aware, UTC
    log_type: LogType
    src_ip: IPAddress | None
    user: str | None
    raw: str

    @property
    def ref(self) -> EvidenceRef:
        return EvidenceRef(self.source, self.line_no)


@dataclass(frozen=True, slots=True, kw_only=True)
class HttpRequestEvent(Event):
    method: str
    target: str  # raw request target as logged
    path: str  # percent-decoded once, without query
    decoded: str  # whole target, decoded up to 2 rounds (+ -> space in query); for signatures
    protocol: str | None
    status: int
    size: int | None

    @property
    def raw_path(self) -> str:
        """The path exactly as logged (not decoded), without the query: for messages (I-18)."""
        return self.target.partition("?")[0]


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthEvent(Event):
    program: str
    pid: int | None
    kind: AuthKind
    message: str
    port: int | None = None
    run_as: str | None = None
    command: str | None = None
    tty: str | None = None
    pwd: str | None = None


@dataclass(frozen=True, slots=True)
class ParseError:
    reason: str


class DiagLevel(enum.StrEnum):
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Diagnostic:
    code: str
    level: DiagLevel
    message: str
    source: str | None = None
    line: int | None = None


@dataclass(slots=True, kw_only=True)
class Finding:
    """A rule firing. Mutable: suppressed matches add evidence later (DESIGN P-02)."""

    id: str
    rule_id: str
    severity: Severity
    key: str
    key_type: str  # "ip" | "user" | "none"
    log_type: LogType
    src_ip: str | None
    user: str | None
    first_seen: datetime
    last_seen: datetime
    summary: str
    evidence: list[EvidenceRef]
    evidence_count: int
    suppressed: int = 0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True, kw_only=True)
class Incident:
    id: str
    key: str
    key_type: str
    findings: list[Finding]
    base_severity: Severity
    severity: Severity
    escalated_because: str | None
    log_types: list[LogType]
    first_seen: datetime
    last_seen: datetime
    findings_dropped: int = 0

    @property
    def suppressed(self) -> int:
        return sum(f.suppressed for f in self.findings)

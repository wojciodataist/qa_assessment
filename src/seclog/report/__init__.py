"""Reporters: human-readable text and JSON Lines (DESIGN §6)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Protocol, TextIO

from seclog.model import Diagnostic, EvidenceRef, Finding, Incident

SCHEMA_VERSION = 1

# Characters that act on a terminal instead of being shown: C0/C1 controls and DEL (except the newline that ends
# our own lines), and Unicode bidi controls that can make text read differently from what it is (I-18).
_BIDI = [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
_UNSAFE = {c: (f"\\x{c:02x}" if c < 0x100 else f"\\u{c:04x}") for c in [*range(0x20), *range(0x7F, 0xA0), *_BIDI]}
del _UNSAFE[ord("\n")]


def terminal_safe(text: str) -> str:
    """Log text as logged, except that characters that act on a terminal are escaped (\\x1b, \\u202e).

    Everything else is unchanged, including quotes and backslashes, so the text can be searched in the log (I-18).
    Used for text output only: JSON keeps the exact text, and the JSON encoder escapes control characters itself.
    """
    return text.translate(_UNSAFE)


class Reporter(Protocol):
    def run_started(self, meta: dict[str, Any]) -> None: ...
    def finding(self, finding: Finding) -> None: ...
    def diagnostic(self, diag: Diagnostic) -> None: ...
    def incidents(self, incidents: list[Incident]) -> None: ...
    def summary(self, summary: dict[str, Any]) -> None: ...


def iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def format_evidence(refs: list[EvidenceRef]) -> str:
    """file:3-7, file:12 ... in order of first appearance per file, consecutive lines compressed."""
    by_source: dict[str, list[int]] = {}
    for r in refs:
        by_source.setdefault(r.source, []).append(r.line)
    parts = []
    for source, lines in by_source.items():
        lines = sorted(set(lines))
        ranges = []
        start = prev = lines[0]
        for n in lines[1:]:
            if n == prev + 1:
                prev = n
                continue
            ranges.append((start, prev))
            start = prev = n
        ranges.append((start, prev))
        parts.append(f"{source}:" + ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges))
    return " ".join(parts)


def finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "rule_id": f.rule_id,
        "severity": f.severity.label,
        "key": f.key,
        "key_type": f.key_type,
        "log_type": f.log_type.value,
        "src_ip": f.src_ip,
        "user": f.user,
        "first_seen": iso(f.first_seen),
        "last_seen": iso(f.last_seen),
        "summary": f.summary,
        "evidence": [{"source": r.source, "line": r.line} for r in f.evidence],
        "evidence_count": f.evidence_count,
        "suppressed": f.suppressed,
        "details": f.details,
    }


def incident_dict(i: Incident) -> dict[str, Any]:
    return {
        "id": i.id,
        "key": i.key,
        "key_type": i.key_type,
        "severity": i.severity.label,
        "base_severity": i.base_severity.label,
        "escalated_because": i.escalated_because,
        "log_types": [t.value for t in i.log_types],
        "finding_ids": [f.id for f in i.findings],
        "findings": [finding_dict(f) for f in i.findings],  # complete evidence (P-02)
        "first_seen": iso(i.first_seen),
        "last_seen": iso(i.last_seen),
        "suppressed": i.suppressed,
        "findings_dropped": i.findings_dropped,
    }


def diagnostic_dict(d: Diagnostic) -> dict[str, Any]:
    return {"code": d.code, "level": d.level.value, "source": d.source, "line": d.line, "message": d.message}


class _Base:
    def __init__(self, out: TextIO, err: TextIO) -> None:
        self.out = out
        self.err = err
        self.closed = False

    def _write(self, stream: TextIO, text: str) -> None:
        """One write + flush per record (P-09). A closed pipe stops output quietly (P-10)."""
        if self.closed:
            return
        try:
            stream.write(text)
            stream.flush()
        except BrokenPipeError:
            self.closed = True


class JsonLinesReporter(_Base):
    def _record(self, kind: str, payload: dict[str, Any]) -> None:
        self._write(self.out, json.dumps({"type": kind, **payload}, ensure_ascii=False) + "\n")

    def run_started(self, meta: dict[str, Any]) -> None:
        self._record("run", {"schema_version": SCHEMA_VERSION, **meta})

    def finding(self, finding: Finding) -> None:
        self._record("finding", finding_dict(finding))

    def diagnostic(self, diag: Diagnostic) -> None:
        self._record("diagnostic", diagnostic_dict(diag))

    def incidents(self, incidents: list[Incident]) -> None:
        for inc in incidents:
            self._record("incident", incident_dict(inc))

    def summary(self, summary: dict[str, Any]) -> None:
        self._record("summary", summary)


class TextReporter(_Base):
    def _write(self, stream: TextIO, text: str) -> None:
        super()._write(stream, terminal_safe(text))

    def run_started(self, meta: dict[str, Any]) -> None:
        pass

    def finding(self, f: Finding) -> None:
        who = f.key if f.key_type == "ip" else f"user {f.key}"
        span = iso(f.first_seen) if f.first_seen == f.last_seen else f"{iso(f.first_seen)} -> {iso(f.last_seen)}"
        self._write(
            self.out,
            f"[{f.severity.name}] {f.rule_id}  {who}  {span}\n"
            f"    {f.summary}\n"
            f"    evidence: {format_evidence(f.evidence)}\n",
        )

    def diagnostic(self, d: Diagnostic) -> None:
        where = d.source or ""
        if d.source and d.line is not None:
            where += f":{d.line}"
        prefix = f"{d.level.value}: {where}: " if where else f"{d.level.value}: "
        self._write(self.err, f"{prefix}{d.message} [{d.code}]\n")

    def incidents(self, incidents: list[Incident]) -> None:
        lines = [f"\n== Incidents ({len(incidents)}) =="]
        for i in incidents:
            who = i.key if i.key_type == "ip" else (f"user {i.key}" if i.key_type == "user" else "-")
            esc = f" (base {i.base_severity.name}, escalated: {i.escalated_because})" if i.escalated_because else ""
            lines.append(f"{i.id} [{i.severity.name}] {who}{esc}")
            lines.append(
                f"    {iso(i.first_seen)} -> {iso(i.last_seen)}  logs: {', '.join(t.value for t in i.log_types)}"
            )
            for f in i.findings:
                extra = f", {f.suppressed} suppressed" if f.suppressed else ""
                lines.append(f"    - {f.id} [{f.severity.name}] {f.rule_id}: {f.summary}")
                noun = "line" if f.evidence_count == 1 else "lines"
                lines.append(f"      evidence: {format_evidence(f.evidence)} ({f.evidence_count} {noun}{extra})")
            if i.findings_dropped:
                lines.append(f"    ... {i.findings_dropped} more finding(s) not kept (max_findings_per_incident)")
        self._write(self.out, "\n".join(lines) + "\n")

    def summary(self, s: dict[str, Any]) -> None:
        sev = s["findings_by_severity"]
        text = (
            "\n== Summary ==\n"
            f"inputs: {s['inputs']} (failed: {s['inputs_failed']}, skipped: {s['inputs_skipped']})  "
            f"lines: {s['lines']}  parsed: {s['parsed']}  "
            f"malformed: {s['malformed']}  blank: {s['blank']}  unrecognised: {s['unrecognised']}\n"
            f"findings: {s['findings']} (critical {sev['critical']}, high {sev['high']}, "
            f"medium {sev['medium']}, low {sev['low']})  suppressed: {s['suppressed']}  "
            f"allowlisted: {s['allowlisted']}\n"
            f"incidents: {s['incidents']}  diagnostics: {s['diagnostics']}"
            f"{'  INTERRUPTED' if s['interrupted'] else ''}  exit code: {s['exit_code']}\n"
        )
        self._write(self.out, text)

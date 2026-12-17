"""The processing pipeline (DESIGN §3.1): inputs -> detection -> parsing -> time -> rules -> reports."""

from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, BinaryIO

from seclog import __version__
from seclog.config import Config
from seclog.correlate import Correlator
from seclog.formats import REGISTRY, detect, first_year
from seclog.formats.base import LogFormat, ParseContext
from seclog.inputs import FileSource, InputError, InputSource, StdinSource
from seclog.model import AuthEvent, AuthKind, DiagLevel, Diagnostic, Event, Finding, Incident, ParseError
from seclog.monitor import InputMonitor
from seclog.report import Reporter
from seclog.rules import RuleEngine
from seclog.timeutil import SyslogTimeResolver, YearChoice, parse_timezone, resolve_year


class Terminated(Exception):
    """Raised by the SIGTERM handler to stop reading (P-10)."""


class _StrictStop(Exception):
    pass


def _file_identity(name: str) -> tuple[object, ...]:
    """The file behind a path, for duplicate detection (I-15).

    Device and inode identify the file itself, so every way of naming it is the same input: `./x`, `a/../x`,
    absolute and relative paths, symlinks, hard links, and a different letter case on a case-insensitive file
    system. A path that can't be stat'ed (missing, no permission) falls back to its real path; reading it
    later reports the error. So does a file system without inode numbers (st_ino == 0).
    """
    try:
        st = os.stat(name)
    except OSError:
        return ("path", os.path.realpath(name))
    if st.st_ino == 0:
        return ("path", os.path.realpath(name))
    return ("inode", st.st_dev, st.st_ino)


def _other_format(fmt: LogFormat, text: str | None, source: str) -> str | None:
    """The name of another registered format that parses a line `fmt` rejected, if any (B-03, I-17).

    Only called for malformed lines, so a clean input pays nothing. The detection clock is used: the line is only
    identified, never analysed, so no time diagnostics are produced for it.
    """
    if text is None:
        return None
    ctx = ParseContext(source=source)
    for name, other in REGISTRY.items():
        if other is not fmt and isinstance(other.parse(text, 0, ctx), Event):
            return name
    return None


@dataclass
class Options:
    inputs: list[str]
    config: Config
    now: datetime
    format: str | None = None
    stdin_format: str | None = None
    year: int | None = None
    timezone: str | None = None
    strict: bool = False
    stdin: BinaryIO | None = None


@dataclass
class RunResult:
    findings_by_severity: Counter[str] = field(default_factory=Counter)  # counts only: bounded memory
    incidents: list[Incident] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    exit_code: int = 0

    @property
    def findings_count(self) -> int:
        return sum(self.findings_by_severity.values())

    @property
    def findings(self) -> list[Finding]:
        """Findings kept in incidents (bounded by T-18), in emission order."""
        return sorted((f for i in self.incidents for f in i.findings), key=lambda f: f.id)


@dataclass
class _Prepared:
    source: InputSource
    fmt: LogFormat


class Pipeline:
    def __init__(self, options: Options, reporter: Reporter) -> None:
        self.opt = options
        self.cfg = options.config
        self.reporter = reporter
        self.result = RunResult()
        self.errors = 0
        self.inputs_failed = 0
        self.inputs_skipped = 0  # duplicates (I-15, B-02)
        self.counts: Counter[str] = Counter()
        g = self.cfg.general
        self.engine = RuleEngine(self.cfg, self._on_finding)
        self.correlator = Correlator(
            g["correlation_window_seconds"], g["max_incidents"], g["max_findings_per_incident"], self.diag
        )

    # ---- reporting helpers -------------------------------------------------
    def diag(self, d: Diagnostic) -> None:
        if d.level == DiagLevel.ERROR:
            self.errors += 1
        self.result.diagnostics.append(d)
        self.reporter.diagnostic(d)

    def _on_finding(self, f: Finding) -> None:
        self.result.findings_by_severity[f.severity.label] += 1
        self.correlator.add(f)
        self.reporter.finding(f)

    # ---- preparation ---------------------------------------------------------
    def _prepare(self) -> tuple[list[_Prepared], list[tuple[int, str]]]:
        g = self.cfg.general
        files: list[_Prepared] = []
        stdin: list[_Prepared] = []
        year_refs: list[tuple[int, str]] = []
        seen: dict[tuple[object, ...], str] = {}  # file identity -> the input name that is processed (I-15)
        for name in self.opt.inputs:
            if name == "-":
                fmt_name = self.opt.format or self.opt.stdin_format
                if fmt_name is None:  # the CLI rejects this earlier; keep the pipeline safe
                    self._input_error("<stdin>", "UNKNOWN-FORMAT", "stdin requires --format or --stdin-format")
                    continue
                stdin.append(_Prepared(StdinSource(self.opt.stdin), REGISTRY[fmt_name]))
                continue
            identity = _file_identity(name)
            if identity in seen:
                self.inputs_skipped += 1
                # The same file twice would count every event twice: false threshold findings, duplicate
                # evidence and malformed-line reports (B-01). Process the first occurrence only.
                self.diag(
                    Diagnostic(
                        "DUPLICATE-INPUT",
                        DiagLevel.WARNING,
                        f"same file as input {seen[identity]}; skipped",
                        name,
                    )
                )
                continue
            seen[identity] = name
            source = FileSource(name)
            try:
                sample = source.head(g["detection_sample_lines"], g["max_line_bytes"])
            except InputError as exc:
                self._input_error(name, "INPUT-ERROR", str(exc))
                continue
            if not sample:
                self.diag(Diagnostic("EMPTY-INPUT", DiagLevel.WARNING, "input is empty", name))
                continue
            if self.opt.format:
                fmt: LogFormat | None = REGISTRY[self.opt.format]
            else:
                det = detect(sample, name, g["detection_min_ratio"])
                fmt = det.format
                if fmt is None:
                    self._input_error(name, "UNKNOWN-FORMAT", f"cannot detect log format: {det.reason}")
                    continue
            assert fmt is not None
            year = first_year(fmt, sample, name)
            if year is not None:
                year_refs.append((year, name))
            files.append(_Prepared(source, fmt))
        return files + stdin, year_refs  # stdin last (P-03)

    def _input_error(self, source: str, code: str, message: str) -> None:
        self.inputs_failed += 1
        self.diag(Diagnostic(code, DiagLevel.ERROR, message, source))

    # ---- processing ----------------------------------------------------------
    def run(self) -> RunResult:
        g = self.cfg.general
        self.reporter.run_started(
            {
                "tool_version": __version__,
                "started_at": self.opt.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "inputs": self.opt.inputs,
                "config_source": self.cfg.source,
            }
        )
        prepared, year_refs = self._prepare()
        tz_text = self.opt.timezone or g["timezone"]
        tz_origin = "--timezone" if self.opt.timezone else f"general.timezone in {self.cfg.source}"
        tz = parse_timezone(tz_text)
        year, year_diags = resolve_year(self.opt.year, year_refs, self.opt.now)
        if any(not p.fmt.has_full_timestamps for p in prepared):
            for d in year_diags:
                self.diag(d)
        interrupted = False
        try:
            for p in prepared:
                self._process(p, tz, tz_text, tz_origin, year)
        except (KeyboardInterrupt, Terminated):
            interrupted = True
        except _StrictStop:
            pass
        for rule_id, (evicted, late) in self.engine.window_stats().items():
            self.diag(
                Diagnostic(
                    "KEY-EVICTED" if evicted else "LATE-EVENTS",
                    DiagLevel.WARNING,
                    f"{rule_id}: {evicted} key(s) evicted (max_tracked_keys), {late} late event(s) ignored",
                )
            )
        self.result.incidents = self.correlator.build()
        self.reporter.incidents(self.result.incidents)
        self.result.exit_code = 2 if self.errors else (1 if self.result.findings_count else 0)
        self.result.summary = self._summary(interrupted)
        self.reporter.summary(self.result.summary)
        return self.result

    def _process(self, p: _Prepared, tz: Any, tz_text: str, tz_origin: str, year: YearChoice) -> None:
        g = self.cfg.general
        name = p.source.name
        clock = None
        if not p.fmt.has_full_timestamps:
            self.diag(
                Diagnostic(
                    "ASSUMPTION-TIMEZONE",
                    DiagLevel.WARNING,
                    f"log has no timezone; assuming {tz_text} ({tz_origin})",
                    name,
                )
            )
            self.diag(
                Diagnostic(
                    "ASSUMPTION-YEAR",
                    DiagLevel.WARNING,
                    f"log has no year; assuming {year.year} ({year.origin})",
                    name,
                )
            )
            clock = SyslogTimeResolver(name, tz, year, self.opt.now, self.diag)
        ctx = ParseContext(source=name, clock=clock) if clock else ParseContext(source=name)
        monitor = InputMonitor(name, g["time_gap_seconds"], self.diag)
        cap = g["max_malformed_reports_per_input"]
        malformed = unrecognised = 0
        other_formats: Counter[str] = Counter()  # malformed lines that parse as another format (I-17)
        try:
            lines = p.source.lines(g["max_line_bytes"])
            for raw in lines:
                self.counts["lines"] += 1
                if raw.text is not None and not raw.text.strip():
                    self.counts["blank"] += 1
                    continue
                result = (
                    ParseError(f"line longer than {g['max_line_bytes']} bytes")
                    if raw.text is None
                    else p.fmt.parse(raw.text, raw.line_no, ctx)
                )
                if isinstance(result, ParseError):
                    malformed += 1
                    other = _other_format(p.fmt, raw.text, name)
                    if other:
                        other_formats[other] += 1
                    self.counts["malformed"] += 1
                    if self.opt.strict:
                        self.diag(
                            Diagnostic(
                                "MALFORMED-LINE",
                                DiagLevel.ERROR,
                                f"malformed line ({result.reason}); stopping (--strict)",
                                name,
                                raw.line_no,
                            )
                        )
                        raise _StrictStop
                    if malformed <= cap:
                        self.diag(
                            Diagnostic(
                                "MALFORMED-LINE",
                                DiagLevel.WARNING,
                                f"malformed line skipped ({result.reason})",
                                name,
                                raw.line_no,
                            )
                        )
                    continue
                assert isinstance(result, Event)
                self.counts["parsed"] += 1
                if isinstance(result, AuthEvent) and result.kind == AuthKind.OTHER:
                    unrecognised += 1
                    self.counts["unrecognised"] += 1
                monitor.observe(result)
                self.engine.process(result)
        except InputError as exc:
            self._input_error(name, "INPUT-ERROR", str(exc))
        finally:
            if malformed > cap:
                self.diag(
                    Diagnostic(
                        "MALFORMED-LINE",
                        DiagLevel.WARNING,
                        f"{malformed} malformed lines in total; only the first {cap} were listed",
                        name,
                    )
                )
            if other_formats:
                found = ", ".join(f"{n} malformed line(s) are valid {fmt} lines" for fmt, n in other_formats.items())
                self.diag(
                    Diagnostic(
                        "MIXED-FORMAT",
                        DiagLevel.WARNING,
                        f"{found}; the input was read as {p.fmt.name} (one format per input), so those lines were "
                        "not analysed. Pass each log format as a separate input.",
                        name,
                    )
                )
            if unrecognised:
                self.diag(
                    Diagnostic(
                        "UNRECOGNISED-MESSAGE",
                        DiagLevel.WARNING,
                        f"{unrecognised} line(s) with a valid header but an unrecognised message "
                        "(not used by any rule)",
                        name,
                    )
                )
            if monitor.backwards > 1:
                self.diag(
                    Diagnostic(
                        "TIME-BACKWARDS",
                        DiagLevel.WARNING,
                        f"timestamps went backwards {monitor.backwards} times in total",
                        name,
                    )
                )

    def _summary(self, interrupted: bool) -> dict[str, Any]:
        by_sev = self.result.findings_by_severity
        return {
            "inputs": len(self.opt.inputs),
            "inputs_failed": self.inputs_failed,
            "inputs_skipped": self.inputs_skipped,
            "lines": self.counts["lines"],
            "parsed": self.counts["parsed"],
            "malformed": self.counts["malformed"],
            "blank": self.counts["blank"],
            "unrecognised": self.counts["unrecognised"],
            "findings": self.result.findings_count,
            "findings_by_severity": {s: by_sev.get(s, 0) for s in ("critical", "high", "medium", "low")},
            "suppressed": self.engine.suppressed,
            "allowlisted": self.engine.allowlisted_events + self.engine.rule_allowlisted,
            "incidents": len(self.result.incidents),
            "diagnostics": len(self.result.diagnostics),
            "errors": self.errors,
            "interrupted": interrupted,
            "exit_code": self.result.exit_code,
        }


def run(options: Options, reporter: Reporter) -> RunResult:
    return Pipeline(options, reporter).run()

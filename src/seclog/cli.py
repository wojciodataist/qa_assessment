"""Command-line interface (DESIGN §6.4). The only module that knows about sys.exit and signals."""

from __future__ import annotations

import argparse
import contextlib
import signal
import sys
from datetime import UTC, datetime
from typing import TextIO

from seclog import __version__
from seclog.config import ConfigError, default_text, load_config
from seclog.formats import REGISTRY
from seclog.pipeline import Options, Terminated, run
from seclog.report import JsonLinesReporter, TextReporter
from seclog.timeutil import parse_timezone

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    formats = sorted(REGISTRY)
    p = argparse.ArgumentParser(
        prog="seclog",
        description="Analyse web access and auth logs for security incidents.",
        epilog="Exit codes: 0 = no findings, 1 = findings, 2 = error (takes precedence).",
    )
    p.add_argument("inputs", nargs="*", metavar="INPUT", help='log file, or "-" for stdin (once)')
    p.add_argument("--format", choices=formats, help="override format detection for every input")
    p.add_argument("--stdin-format", choices=formats, help="format of stdin (required with - unless --format)")
    p.add_argument("--output", choices=["text", "json"], default="text", help="json = JSON Lines")
    p.add_argument("--config", metavar="PATH", help="TOML file merged over the built-in defaults")
    p.add_argument("--year", type=int, help="year for logs without one (syslog)")
    p.add_argument("--timezone", metavar="TZ", help="timezone for logs without one: UTC, +02:00, Europe/Warsaw")
    p.add_argument("--strict", action="store_true", help="stop with exit code 2 at the first malformed line")
    p.add_argument("--print-default-config", action="store_true", help="print the built-in defaults and exit")
    p.add_argument("--debug", action="store_true", help="show tracebacks for internal errors")
    p.add_argument("--version", action="version", version=f"seclog {__version__}")
    return p


def _validate(p: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if not args.inputs:
        p.error("at least one INPUT is required")
    if args.inputs.count("-") > 1:
        p.error('stdin ("-") can be given only once')
    if "-" in args.inputs and not (args.format or args.stdin_format):
        p.error("reading stdin requires --format or --stdin-format")
    if args.year is not None and not 1970 <= args.year <= 9999:
        p.error("--year must be between 1970 and 9999")
    if args.timezone:
        try:
            parse_timezone(args.timezone)
        except ValueError as exc:
            p.error(f"--timezone: {exc}")


def _on_sigterm(signum: int, frame: object) -> None:
    raise Terminated


def main(argv: list[str] | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.print_default_config:
        out.write(default_text())
        return EXIT_OK
    _validate(parser, args)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        err.write(f"seclog: config error: {exc}\n")
        return EXIT_ERROR
    reporter = JsonLinesReporter(out, err) if args.output == "json" else TextReporter(out, err)
    options = Options(
        inputs=args.inputs,
        config=config,
        now=datetime.now(UTC),
        format=args.format,
        stdin_format=args.stdin_format,
        year=args.year,
        timezone=args.timezone,
        strict=args.strict,
    )
    previous = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        return run(options, reporter).exit_code
    except Exception as exc:  # unexpected internal error
        if args.debug:
            raise
        err.write(f"seclog: internal error: {exc.__class__.__name__}: {exc} (use --debug for a traceback)\n")
        return EXIT_ERROR
    finally:
        signal.signal(signal.SIGTERM, previous)


def entrypoint() -> None:
    code = main()
    with contextlib.suppress(BrokenPipeError):
        sys.stdout.flush()
    sys.exit(code)

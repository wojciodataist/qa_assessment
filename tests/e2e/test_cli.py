"""End-to-end: the real command in a subprocess (DESIGN §10.1)."""

import json
import os
import select
import signal
import subprocess
import sys
import tomllib

import pytest

from tests.conftest import DATA, ROOT

WEB = str(DATA / "webserver.log")
AUTH = str(DATA / "auth.log")
ENV = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
BENIGN = '192.168.1.10 - - [03/Jul/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234\n'
SQLI = '10.0.0.88 - - [03/Jul/2025:10:00:14 +0000] "GET /search?q=1 or 1=1 HTTP/1.1" 200 54\n'
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX signals and select on pipes")


def seclog(*args, stdin=None, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "seclog", *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=ENV,
        timeout=60,
        cwd=cwd,
    )


def test_exit_0_without_findings(tmp_path):
    f = tmp_path / "ok.log"
    f.write_text(BENIGN)
    r = seclog(str(f))
    assert r.returncode == 0, r.stderr
    assert "findings: 0" in r.stdout


def test_same_file_twice_is_processed_once_b01():
    """B-01: `seclog data/webserver.log ./data/webserver.log` reported 9 findings (4 false positives)."""
    once = seclog("data/webserver.log", cwd=ROOT)
    twice = seclog("data/webserver.log", "./data/webserver.log", cwd=ROOT)
    assert twice.returncode == once.returncode == 1
    assert "inputs: 1 (failed: 0, skipped: 0)" in once.stdout
    assert twice.stdout == once.stdout.replace(
        "inputs: 1 (failed: 0, skipped: 0)", "inputs: 2 (failed: 0, skipped: 1)"
    ).replace("diagnostics: 1", "diagnostics: 2")
    assert "findings: 5 " in twice.stdout
    assert twice.stderr.count("[MALFORMED-LINE]") == 1
    assert "warning: ./data/webserver.log: " in twice.stderr and "[DUPLICATE-INPUT]" in twice.stderr


def test_exit_1_on_sample_with_text_output():
    r = seclog(WEB, AUTH)
    assert r.returncode == 1
    assert "[HIGH] WEB-BRUTE-SUCCESS  10.0.0.50" in r.stdout
    assert "INC-0001 [CRITICAL] 10.0.0.50" in r.stdout
    assert "malformed line skipped" in r.stderr and "webserver.log:26" in r.stderr  # diagnostics on stderr
    assert "warning" not in r.stdout


def test_json_lines_every_line_parses():
    r = seclog("--output", "json", WEB, AUTH)
    records = [json.loads(line) for line in r.stdout.splitlines()]
    assert all("type" in rec for rec in records)
    assert records[0]["type"] == "run" and records[-1]["type"] == "summary"
    assert r.stderr == ""


def test_missing_file_is_error_but_other_files_are_processed(tmp_path):
    r = seclog(str(tmp_path / "missing.log"), WEB)
    assert r.returncode == 2
    assert "no such file" in r.stderr
    assert "WEB-BRUTE-SUCCESS" in r.stdout


def test_unknown_format_is_error_for_that_file_only(tmp_path):
    f = tmp_path / "weird.log"
    f.write_text("hello\nworld\n")
    r = seclog(str(f), WEB)
    assert r.returncode == 2
    assert "cannot detect log format" in r.stderr
    assert "WEB-SQLI" in r.stdout


def test_format_override(tmp_path):
    r = seclog("--format", "syslog-auth", WEB)
    assert r.returncode == 0  # every line malformed: warnings only, no findings
    assert r.stderr.count("malformed line skipped") == 33


def test_empty_file_is_a_warning(tmp_path):
    f = tmp_path / "empty.log"
    f.write_text("")
    r = seclog(str(f))
    assert r.returncode == 0
    assert "EMPTY-INPUT" in r.stderr


def test_strict_stops_at_first_malformed_line():
    r = seclog("--strict", WEB, AUTH)
    assert r.returncode == 2
    assert "webserver.log:26" in r.stderr and "--strict" in r.stderr
    assert "SSH-BRUTE-SUCCESS" not in r.stdout  # auth.log was never processed
    assert "== Summary ==" in r.stdout


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["-"], "requires --format or --stdin-format"),
        (["--stdin-format", "clf", "-", "-"], "only once"),
        ([], "at least one INPUT"),
        (["--timezone", "Mars/Base", WEB], "--timezone"),
    ],
)
def test_usage_errors_exit_2(args, message):
    r = seclog(*args)
    assert r.returncode == 2
    assert message in r.stderr


def test_config_error_exit_2(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text("[rules.web_sqli]\ntreshold = 1\n")
    r = seclog("--config", str(cfg), WEB)
    assert r.returncode == 2
    assert "rules.web_sqli.treshold: unknown key" in r.stderr


def test_print_default_config_is_valid_toml():
    r = seclog("--print-default-config")
    assert r.returncode == 0
    assert tomllib.loads(r.stdout)["rules"]["web_brute_force"]["threshold"] == 5


def test_stdin_with_file_correlates(tmp_path):
    r = seclog("--stdin-format", "syslog-auth", WEB, "-", stdin=(DATA / "auth.log").read_text())
    assert r.returncode == 1
    assert "INC-0001 [CRITICAL] 10.0.0.50" in r.stdout
    assert "<stdin>" in r.stdout


def _read_line(proc, timeout=10.0):
    ready, _, _ = select.select([proc.stdout], [], [], timeout)
    assert ready, "no output within timeout"
    return proc.stdout.readline()


@posix
def test_findings_are_printed_before_stdin_closes():
    proc = subprocess.Popen(
        [sys.executable, "-m", "seclog", "--output", "json", "--stdin-format", "clf", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=ENV,
    )
    try:
        assert json.loads(_read_line(proc))["type"] == "run"
        proc.stdin.write(SQLI)
        proc.stdin.flush()
        record = json.loads(_read_line(proc))  # stdin is still open
        assert record["type"] == "finding" and record["rule_id"] == "WEB-SQLI"
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
    assert proc.returncode == 1


@posix
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_prints_incidents_and_summary(sig):
    proc = subprocess.Popen(
        [sys.executable, "-m", "seclog", "--output", "json", "--stdin-format", "clf", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=ENV,
    )
    _read_line(proc)
    proc.stdin.write(SQLI)
    proc.stdin.flush()
    _read_line(proc)
    proc.send_signal(sig)
    out, _ = proc.communicate(timeout=10)
    records = [json.loads(line) for line in out.splitlines()]
    assert [r["type"] for r in records] == ["incident", "summary"]
    assert records[-1]["interrupted"] is True
    assert proc.returncode == 1

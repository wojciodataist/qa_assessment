import io
import json
from datetime import timedelta

from seclog.correlate import Correlator
from seclog.model import AuthKind, EvidenceRef, Finding, LogType, Severity
from seclog.monitor import InputMonitor
from seclog.report import JsonLinesReporter, TextReporter, format_evidence
from tests.unit.helpers import T0, auth, web


def finding(n, key, log_type, sec=0, severity=Severity.MEDIUM, key_type="ip"):
    ts = T0 + timedelta(seconds=sec)
    return Finding(
        id=f"F-{n:04d}",
        rule_id="R",
        severity=severity,
        key=key,
        key_type=key_type,
        log_type=log_type,
        src_ip=key if key_type == "ip" else None,
        user=None,
        first_seen=ts,
        last_seen=ts,
        summary="s",
        evidence=[EvidenceRef("x", n)],
        evidence_count=1,
    )


def build(findings, window=600, max_groups=100, max_findings=100):
    diags = []
    c = Correlator(window, max_groups, max_findings, diags.append)
    for f in findings:
        c.add(f)
    return c.build(), diags


def test_groups_by_ip_and_escalates_only_with_findings_in_both_logs():
    incs, _ = build(
        [
            finding(1, "1.1.1.1", LogType.WEB, severity=Severity.HIGH),
            finding(2, "1.1.1.1", LogType.AUTH, 5),
            finding(3, "2.2.2.2", LogType.WEB, severity=Severity.HIGH),
            finding(4, "2.2.2.2", LogType.WEB, 1),
        ]
    )
    a, b = incs
    assert (a.key, a.base_severity, a.severity, a.escalated_because) == (
        "1.1.1.1",
        Severity.HIGH,
        Severity.CRITICAL,
        "findings in both web and auth logs",
    )
    assert (b.key, b.severity, b.escalated_because) == ("2.2.2.2", Severity.HIGH, None)
    assert [i.id for i in incs] == ["INC-0001", "INC-0002"]


def test_escalation_is_capped_at_critical():
    (inc,), _ = build([finding(1, "k", LogType.WEB, severity=Severity.CRITICAL), finding(2, "k", LogType.AUTH)])
    assert inc.severity == Severity.CRITICAL


def test_split_by_correlation_window_and_order():
    incs, _ = build(
        [
            finding(1, "k", LogType.WEB, 0),
            finding(2, "k", LogType.AUTH, 601),
            finding(3, "k", LogType.WEB, 1202, severity=Severity.HIGH),
        ]
    )
    assert [(i.severity, len(i.findings)) for i in incs] == [
        (Severity.HIGH, 1),
        (Severity.MEDIUM, 1),
        (Severity.MEDIUM, 1),
    ]
    assert all(i.escalated_because is None for i in incs)


def test_gap_exactly_at_window_stays_in_one_incident():
    (inc,), _ = build([finding(1, "k", LogType.WEB, 0), finding(2, "k", LogType.AUTH, 600)])
    assert inc.severity == Severity.HIGH and len(inc.findings) == 2


def test_user_key_and_ip_key_never_merge():
    incs, _ = build([finding(1, "eve", LogType.AUTH, key_type="user"), finding(2, "eve", LogType.WEB)])
    assert len(incs) == 2


def test_same_second_different_ips_stay_separate():
    """ANALYSIS 3.3 correlation trap: 172.16.0.20 and 192.168.1.100 at the same second."""
    incs, _ = build([finding(1, "172.16.0.20", LogType.WEB, 18), finding(2, "192.168.1.100", LogType.AUTH, 18)])
    assert len(incs) == 2 and all(i.escalated_because is None for i in incs)


def test_caps_are_counted():
    incs, diags = build([finding(i, f"10.0.0.{i}", LogType.WEB) for i in range(1, 4)], max_groups=2)
    assert len(incs) == 2 and [d.code for d in diags] == ["INCIDENT-EVICTED"]
    (inc,), _ = build([finding(i, "k", LogType.WEB) for i in range(1, 6)], max_findings=3)
    assert len(inc.findings) == 3 and inc.findings_dropped == 2


def test_monitor_gap_backwards_and_session():
    diags = []
    m = InputMonitor("a", 300, diags.append)
    m.observe(auth(0, AuthKind.ACCEPTED_PASSWORD))
    m.observe(auth(400, AuthKind.FAILED_PASSWORD))
    m.observe(auth(10, AuthKind.CONNECTION_CLOSED_PREAUTH))
    m.observe(auth(5, AuthKind.FAILED_PASSWORD))
    assert [d.code for d in diags] == ["TIME-GAP", "TIME-BACKWARDS", "SESSION-INCONSISTENT"]
    assert m.backwards == 2


def test_monitor_gap_disabled():
    diags = []
    m = InputMonitor("a", 0, diags.append)
    m.observe(web(0))
    m.observe(web(10_000))
    assert diags == []


def test_format_evidence_compresses_ranges():
    refs = [EvidenceRef("a", n) for n in (3, 4, 5, 9)] + [EvidenceRef("b", 1)]
    assert format_evidence(refs) == "a:3-5,9 b:1"


def test_json_lines_are_valid_and_typed():
    out = io.StringIO()
    r = JsonLinesReporter(out, io.StringIO())
    r.run_started({"x": 1})
    f = finding(1, "1.1.1.1", LogType.WEB)
    r.finding(f)
    incs, _ = build([f])
    r.incidents(incs)
    r.summary({"exit_code": 1})
    records = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [rec["type"] for rec in records] == ["run", "finding", "incident", "summary"]
    assert records[0]["schema_version"] == 1
    assert records[1]["first_seen"] == "2025-07-03T10:00:00Z"
    assert records[2]["findings"][0]["evidence"] == [{"source": "x", "line": 1}]


class _ClosedPipe(io.StringIO):
    def write(self, s):
        raise BrokenPipeError


def test_broken_pipe_stops_output_quietly():
    r = TextReporter(_ClosedPipe(), io.StringIO())
    r.finding(finding(1, "k", LogType.WEB))
    r.finding(finding(2, "k", LogType.WEB))
    assert r.closed

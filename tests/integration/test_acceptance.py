"""DESIGN §11: expected results on the sample data, with the default config (acceptance test)."""

import io
import json
from datetime import UTC, datetime

import pytest

from seclog.config import load_config
from seclog.pipeline import Options, run
from seclog.report import JsonLinesReporter
from tests.conftest import DATA

WEB = str(DATA / "webserver.log")
AUTH = str(DATA / "auth.log")
NOW = datetime(2026, 12, 16, tzinfo=UTC)


def analyse(inputs, config=None, **kw):
    out = io.StringIO()
    result = run(Options(inputs=inputs, config=config or load_config(), now=NOW, **kw), JsonLinesReporter(out, out))
    records = [json.loads(line) for line in out.getvalue().splitlines()]
    return result, records


def by_type(records, kind):
    return [r for r in records if r["type"] == kind]


def ev(refs):
    return [(r["source"].rsplit("/", 1)[-1], r["line"]) for r in refs]


# rule, key, severity, evidence when it fired, evidence at end of run, suppressed
EXPECTED_FINDINGS = [
    ("WEB-BRUTE-SUCCESS", "10.0.0.50", "high", [("webserver.log", n) for n in range(3, 8)], None, 0),
    ("WEB-PATH-TRAVERSAL", "203.0.113.5", "medium", [("webserver.log", 12)], None, 0),
    ("WEB-SQLI", "10.0.0.88", "high", [("webserver.log", 14)], [("webserver.log", 14), ("webserver.log", 16)], 1),
    (
        "WEB-SENSITIVE-PATH",
        "172.16.0.20",
        "low",
        [("webserver.log", 20)],
        [("webserver.log", n) for n in range(20, 25)],
        4,
    ),
    ("WEB-RATE-LIMITED", "10.0.0.99", "low", [("webserver.log", 32)], None, 0),
    ("SSH-BRUTE-SUCCESS", "10.0.0.50", "high", [("auth.log", n) for n in range(1, 6)], None, 0),
    ("SSH-USER-ENUM", "203.0.113.5", "medium", [("auth.log", n) for n in range(6, 9)], None, 0),
    ("SUDO-SENSITIVE-CMD", "johndoe", "high", [("auth.log", 9)], None, 0),
]

# id, key, key_type, base severity, final severity, log types, rule ids
EXPECTED_INCIDENTS = [
    ("INC-0001", "10.0.0.50", "ip", "high", "critical", ["web", "auth"], {"WEB-BRUTE-SUCCESS", "SSH-BRUTE-SUCCESS"}),
    ("INC-0002", "203.0.113.5", "ip", "medium", "high", ["web", "auth"], {"WEB-PATH-TRAVERSAL", "SSH-USER-ENUM"}),
    ("INC-0003", "10.0.0.88", "ip", "high", "high", ["web"], {"WEB-SQLI"}),
    ("INC-0004", "johndoe", "user", "high", "high", ["auth"], {"SUDO-SENSITIVE-CMD"}),
    ("INC-0005", "172.16.0.20", "ip", "low", "low", ["web"], {"WEB-SENSITIVE-PATH"}),
    ("INC-0006", "10.0.0.99", "ip", "low", "low", ["web"], {"WEB-RATE-LIMITED"}),
]

NOT_FIRING = {"WEB-BRUTE-FORCE", "SSH-BRUTE-FORCE", "WEB-FORBIDDEN-PROBE", "WEB-SCAN", "WEB-RATE"}


@pytest.fixture(scope="module")
def sample():
    return analyse([WEB, AUTH])


def test_findings_as_printed(sample):
    _, records = sample
    got = [(f["rule_id"], f["key"], f["severity"], ev(f["evidence"])) for f in by_type(records, "finding")]
    assert got == [(r, k, s, e) for r, k, s, e, _, _ in EXPECTED_FINDINGS]


def test_findings_complete_evidence_at_end_of_run(sample):
    _, records = sample
    final = {f["rule_id"]: f for i in by_type(records, "incident") for f in i["findings"]}
    for rule, _, _, first, end, suppressed in EXPECTED_FINDINGS:
        assert ev(final[rule]["evidence"]) == (end or first), rule
        assert final[rule]["suppressed"] == suppressed, rule


def test_rules_that_intentionally_do_not_fire(sample):
    result, _ = sample
    assert NOT_FIRING.isdisjoint(f.rule_id for f in result.findings)


def test_no_false_positives_on_benign_lines(sample):
    result, _ = sample
    evidence = {(r.source.rsplit("/", 1)[-1], r.line) for f in result.findings for r in f.evidence}
    assert ("webserver.log", 15) not in evidence  # O'Brien
    assert {("auth.log", 10), ("auth.log", 11)}.isdisjoint(evidence)  # deploy


def test_incidents(sample):
    _, records = sample
    got = [
        (
            i["id"],
            i["key"],
            i["key_type"],
            i["base_severity"],
            i["severity"],
            i["log_types"],
            {f["rule_id"] for f in i["findings"]},
        )
        for i in by_type(records, "incident")
    ]
    assert got == EXPECTED_INCIDENTS


def test_diagnostics(sample):
    _, records = sample
    got = [
        (d["code"], d["source"] and d["source"].rsplit("/", 1)[-1], d["line"]) for d in by_type(records, "diagnostic")
    ]
    assert got == [
        ("MALFORMED-LINE", "webserver.log", 26),
        ("ASSUMPTION-TIMEZONE", "auth.log", None),
        ("ASSUMPTION-YEAR", "auth.log", None),
        ("SESSION-INCONSISTENT", "auth.log", 12),
    ]
    year = next(d for d in by_type(records, "diagnostic") if d["code"] == "ASSUMPTION-YEAR")
    assert "2025" in year["message"] and "webserver.log" in year["message"]


def test_summary_and_exit_code(sample):
    result, records = sample
    (summary,) = by_type(records, "summary")
    assert result.exit_code == 1 == summary["exit_code"]
    assert (summary["lines"], summary["parsed"], summary["malformed"], summary["findings"], summary["incidents"]) == (
        45,
        44,
        1,
        8,
        6,
    )
    assert records[0]["type"] == "run" and records[-1]["type"] == "summary"


def test_order_independent_incidents():
    def shape(records):
        return [
            (
                i["key"],
                i["severity"],
                sorted((f["rule_id"], tuple(map(tuple, ev(f["evidence"])))) for f in i["findings"]),
            )
            for i in by_type(records, "incident")
        ]

    assert shape(analyse([WEB, AUTH])[1]) == shape(analyse([AUTH, WEB])[1])


def test_auth_alone_uses_current_year_with_warning():
    result, records = analyse([AUTH])
    year = next(d for d in by_type(records, "diagnostic") if d["code"] == "ASSUMPTION-YEAR")
    assert "2026" in year["message"] and "current year" in year["message"]
    assert result.findings[0].first_seen.year == 2026


def test_year_option_overrides():
    result, _ = analyse([AUTH, WEB], year=2024)
    auth = [f for f in result.findings if f.log_type.value == "auth"]
    assert {f.first_seen.year for f in auth} == {2024}


def test_custom_config_changes_results(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text("[rules.web_brute_force]\nthreshold = 4\n[rules.ssh_brute_force]\nthreshold = 3\n")
    result, _ = analyse([WEB, AUTH], config=load_config(str(cfg)))
    fired = {(f.rule_id, f.key) for f in result.findings}
    assert {
        ("WEB-BRUTE-FORCE", "10.0.0.50"),
        ("SSH-BRUTE-FORCE", "10.0.0.50"),
        ("SSH-BRUTE-FORCE", "203.0.113.5"),
    } <= fired


def test_timezone_shift_breaks_correlation_visibly():
    """A wrong timezone moves auth events by 2 h: correlation is lost, but the assumption is reported (D-04)."""
    result, records = analyse([WEB, AUTH], timezone="+02:00")
    incs = [i for i in result.incidents if i.key == "10.0.0.50"]
    assert len(incs) == 2 and all(i.escalated_because is None for i in incs)
    tz = [d for d in by_type(records, "diagnostic") if d["code"] == "ASSUMPTION-TIMEZONE"]
    assert "+02:00" in tz[0]["message"]

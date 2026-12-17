"""Pipeline-level counting and diagnostics for noisy input (ANALYSIS 4.1, 4.3; DESIGN §9, P-07)."""

import pytest

from seclog.config import load_config
from tests.integration.test_acceptance import analyse, by_type

GOOD_WEB = '192.168.1.10 - - [03/Jul/2025:10:00:{s:02d} +0000] "GET /index.html HTTP/1.1" 200 1234'
GOOD_AUTH = "Jul  3 10:00:{s:02d} server sshd[1234]: Failed password for admin from 10.0.0.50 port 52341 ssh2"
CAP = load_config().general["max_malformed_reports_per_input"]


def write(tmp_path, name, lines):
    path = tmp_path / name
    path.write_text("".join(f"{line}\n" for line in lines))
    return str(path)


def diags(records, code):
    return [d for d in by_type(records, "diagnostic") if d["code"] == code]


@pytest.mark.parametrize("extra", [0, 1, 50])
def test_malformed_reports_are_capped_but_all_are_counted(tmp_path, extra):
    total = CAP + extra
    path = write(tmp_path, "web.log", [GOOD_WEB.format(s=0), *(["garbage"] * total), GOOD_WEB.format(s=1)])
    result, records = analyse([path], format="clf")
    malformed = diags(records, "MALFORMED-LINE")
    per_line = [d for d in malformed if d["line"] is not None]
    totals = [d for d in malformed if d["line"] is None]
    # Line 1 is valid, so the malformed lines are 2 .. total + 1; only the first CAP are listed.
    assert [d["line"] for d in per_line] == list(range(2, CAP + 2))
    if extra:
        (note,) = totals
        assert f"{total} malformed lines in total" in note["message"] and f"first {CAP}" in note["message"]
    else:
        assert totals == [], "exactly at the cap: every line is listed, no total note"
    (summary,) = by_type(records, "summary")
    assert (summary["lines"], summary["parsed"], summary["malformed"]) == (total + 2, 2, total)
    assert result.exit_code == 0, "malformed lines are diagnostics, not findings"


def test_unrecognised_auth_messages_are_counted_and_reported_once(tmp_path):
    path = write(
        tmp_path,
        "auth.log",
        [
            GOOD_AUTH.format(s=1),
            "Jul  3 10:00:02 server CRON[99]: (root) CMD (true)",
            GOOD_AUTH.format(s=3),
            "Jul  3 10:00:04 server sshd[1]: Server listening on 0.0.0.0 port 22.",
            "garbage",
        ],
    )
    _, records = analyse([path], year=2025)
    (summary,) = by_type(records, "summary")
    assert (summary["lines"], summary["parsed"], summary["unrecognised"], summary["malformed"]) == (5, 4, 2, 1)
    (note,) = diags(records, "UNRECOGNISED-MESSAGE")
    assert note["source"] == path and note["line"] is None and note["message"].startswith("2 line(s)")
    assert [d["line"] for d in diags(records, "MALFORMED-LINE")] == [5], "unrecognised is not malformed"


def test_known_messages_produce_no_unrecognised_diagnostic(tmp_path):
    path = write(tmp_path, "auth.log", [GOOD_AUTH.format(s=1)])
    _, records = analyse([path], year=2025)
    assert diags(records, "UNRECOGNISED-MESSAGE") == []
    assert by_type(records, "summary")[0]["unrecognised"] == 0


def test_blank_lines_are_counted_not_malformed_and_keep_line_numbers(tmp_path):
    path = write(
        tmp_path,
        "web.log",
        [GOOD_WEB.format(s=0), "", "   ", "\t", GOOD_WEB.format(s=1), "", "garbage", GOOD_WEB.format(s=2)],
    )
    result, records = analyse([path])
    (summary,) = by_type(records, "summary")
    assert (summary["lines"], summary["blank"], summary["parsed"], summary["malformed"]) == (8, 4, 3, 1)
    assert [d["line"] for d in diags(records, "MALFORMED-LINE")] == [7], "blank lines still count for file:line"
    assert result.exit_code == 0

"""B-03: lines of another supported format in an input are explained, not only counted as malformed (DESIGN I-17)."""

import io

from tests.conftest import DATA
from tests.integration.test_acceptance import AUTH, WEB, analyse, by_type


def mixed(tmp_path, *parts):
    path = tmp_path / "mixed.log"
    path.write_bytes(b"".join((DATA / p).read_bytes() for p in parts))
    return str(path)


def warnings(records, code):
    return [d for d in by_type(records, "diagnostic") if d["code"] == code]


def test_web_then_auth_in_one_file_gives_one_mixed_format_warning(tmp_path):
    path = mixed(tmp_path, "webserver.log", "auth.log")  # E-02: cat webserver.log auth.log > mixed.log
    _, records = analyse([path])
    (warning,) = warnings(records, "MIXED-FORMAT")
    assert (warning["level"], warning["source"], warning["line"]) == ("warning", path, None)
    assert "12 malformed line(s) are valid syslog-auth lines" in warning["message"]
    assert "read as clf" in warning["message"]
    # The lines are still not analysed (one format per input); the counts don't change.
    (summary,) = by_type(records, "summary")
    assert (summary["parsed"], summary["malformed"]) == (32, 13)


def test_auth_then_web_names_the_other_format(tmp_path):
    path = mixed(tmp_path, "auth.log", "webserver.log")
    _, records = analyse([path], year=2025)
    (warning,) = warnings(records, "MIXED-FORMAT")
    assert "32 malformed line(s) are valid clf lines" in warning["message"]
    assert "read as syslog-auth" in warning["message"]


def test_mixed_stdin_is_reported_too(tmp_path):
    data = (DATA / "webserver.log").read_bytes() + (DATA / "auth.log").read_bytes()
    _, records = analyse(["-"], stdin_format="clf", stdin=io.BytesIO(data))
    (warning,) = warnings(records, "MIXED-FORMAT")
    assert warning["source"] == "<stdin>" and "12 malformed line(s)" in warning["message"]


def test_plain_garbage_is_not_mixed_format():
    _, records = analyse([WEB, AUTH])  # line 26 of the sample is not a line of any format
    assert warnings(records, "MIXED-FORMAT") == []


def test_overlong_line_is_malformed_but_not_mixed_format(tmp_path):
    """A line over max_line_bytes has no text to identify, so it can't count as another format."""
    path = tmp_path / "web.log"
    auth_line = (DATA / "auth.log").read_text().splitlines()[0]
    path.write_text((DATA / "webserver.log").read_text() + auth_line + " " + "x" * 70_000 + "\n")
    _, records = analyse([str(path)])
    assert warnings(records, "MIXED-FORMAT") == []
    assert by_type(records, "summary")[0]["malformed"] == 2  # line 26 and the overlong line

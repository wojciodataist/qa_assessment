"""B-01: the same file given more than once is processed once (DESIGN I-15)."""

import os
import shutil

import pytest

from tests.conftest import DATA, ROOT
from tests.integration.test_acceptance import AUTH, WEB, analyse, by_type

COUNTS = ("lines", "parsed", "malformed", "blank", "unrecognised", "findings", "suppressed", "incidents", "exit_code")


def outcome(records):
    """Everything a duplicate must not change: findings, incidents, counts and the other diagnostics."""
    findings = [{k: v for k, v in f.items() if k != "id"} for f in by_type(records, "finding")]
    incidents = by_type(records, "incident")
    diags = [d for d in by_type(records, "diagnostic") if d["code"] != "DUPLICATE-INPUT"]
    (summary,) = by_type(records, "summary")
    return findings, incidents, diags, {k: summary[k] for k in COUNTS}


def duplicates(records):
    return [d for d in by_type(records, "diagnostic") if d["code"] == "DUPLICATE-INPUT"]


@pytest.mark.parametrize(
    ("once", "twice"),
    [
        (["data/webserver.log"], ["data/webserver.log", "data/webserver.log"]),
        (["data/webserver.log"], ["data/webserver.log", "./data/webserver.log"]),
        (["data/webserver.log"], ["data/webserver.log", "data/../data/webserver.log"]),
        (["data/webserver.log", "data/auth.log"], ["data/webserver.log", "data/auth.log", "./data/webserver.log"]),
        (["data/auth.log", "data/webserver.log"], ["data/auth.log", "data/webserver.log", WEB, "./data/auth.log"]),
    ],
    ids=["same-path", "dot-slash", "dot-dot", "web-auth-web", "relative-and-absolute"],
)
def test_same_file_twice_gives_the_same_result_as_once(monkeypatch, once, twice):
    monkeypatch.chdir(ROOT)
    single, single_records = analyse(once)
    double, double_records = analyse(twice)
    assert outcome(double_records) == outcome(single_records)
    assert double.exit_code == single.exit_code, "the warning doesn't change the exit code"
    skipped = [name for name in twice[len(once) :]]
    assert [d["source"] for d in duplicates(double_records)] == skipped
    # B-02: the summary shows how many inputs were given and how many of them were skipped.
    (single_summary,) = by_type(single_records, "summary")
    (double_summary,) = by_type(double_records, "summary")
    assert (single_summary["inputs"], single_summary["inputs_skipped"]) == (len(once), 0)
    assert (double_summary["inputs"], double_summary["inputs_skipped"]) == (len(twice), len(skipped))
    for d in duplicates(double_records):
        assert d["level"] == "warning" and d["line"] is None
        assert "skipped" in d["message"]


def test_warning_names_the_input_that_was_processed(monkeypatch):
    monkeypatch.chdir(ROOT)
    _, records = analyse(["data/webserver.log", "./data/webserver.log"])
    (dup,) = duplicates(records)
    assert dup["source"] == "./data/webserver.log"
    assert "data/webserver.log" in dup["message"].replace("./data/webserver.log", "")
    # Line 26 is malformed: reported once, for the input that was processed.
    malformed = [(d["source"], d["line"]) for d in by_type(records, "diagnostic") if d["code"] == "MALFORMED-LINE"]
    assert malformed == [("data/webserver.log", 26)]


def test_symlink_to_the_same_file_is_a_duplicate(tmp_path):
    link = tmp_path / "link.log"
    link.symlink_to(DATA / "webserver.log")
    _, single = analyse([WEB])
    _, double = analyse([WEB, str(link)])
    assert outcome(double) == outcome(single)
    assert [d["source"] for d in duplicates(double)] == [str(link)]


def test_hard_link_to_the_same_file_is_a_duplicate(tmp_path):
    original = tmp_path / "webserver.log"  # hard links can't cross file systems, so link a copy in tmp_path
    shutil.copyfile(DATA / "webserver.log", original)
    link = tmp_path / "hard.log"
    os.link(original, link)
    assert os.path.realpath(link) != os.path.realpath(original), "a different path, the same file"
    _, single = analyse([str(original)])
    _, double = analyse([str(original), str(link)])
    assert outcome(double) == outcome(single)
    assert [d["source"] for d in duplicates(double)] == [str(link)]


def test_different_letter_case_on_a_case_insensitive_file_system_is_a_duplicate(tmp_path):
    original = tmp_path / "webserver.log"
    shutil.copyfile(DATA / "webserver.log", original)
    variant = tmp_path / "WEBSERVER.log"
    if not variant.exists():
        pytest.skip("case-sensitive file system: WEBSERVER.log is a different (missing) file")
    _, single = analyse([str(original)])
    _, double = analyse([str(original), str(variant)])
    assert outcome(double) == outcome(single)
    assert [d["source"] for d in duplicates(double)] == [str(variant)]


def test_missing_file_twice_is_one_error_and_one_duplicate(tmp_path):
    missing = str(tmp_path / "missing.log")
    result, records = analyse([missing, missing, AUTH])
    errors = [d for d in by_type(records, "diagnostic") if d["level"] == "error"]
    assert [(d["code"], d["source"]) for d in errors] == [("INPUT-ERROR", missing)]
    assert [d["source"] for d in duplicates(records)] == [missing]
    assert result.exit_code == 2


@pytest.mark.xfail(
    strict=True,
    reason="known limitation (DESIGN §12, I-15): overlapping content in different files, e.g. a rotated copy, "
    "is not detected and is counted twice",
)
def test_copy_of_a_file_is_counted_once(tmp_path):
    copy = tmp_path / "webserver.log.1"
    shutil.copyfile(DATA / "webserver.log", copy)
    assert os.path.realpath(copy) != os.path.realpath(WEB)
    _, single = analyse([WEB])
    _, double = analyse([WEB, str(copy)])
    assert outcome(double)[0] == outcome(single)[0]


def test_file_system_without_inode_numbers_falls_back_to_the_real_path(monkeypatch, tmp_path):
    """Some file systems report st_ino == 0 for every file; they must not all look like one file."""
    from seclog import pipeline

    a, b = tmp_path / "a.log", tmp_path / "b.log"
    a.write_text("x")
    b.write_text("y")
    real_stat = os.stat
    monkeypatch.setattr(pipeline.os, "stat", lambda p: os.stat_result((*real_stat(p)[:1], 0, *real_stat(p)[2:])))
    assert pipeline._file_identity(str(a)) != pipeline._file_identity(str(b))
    assert pipeline._file_identity(str(a)) == pipeline._file_identity(f"{tmp_path}/./a.log")

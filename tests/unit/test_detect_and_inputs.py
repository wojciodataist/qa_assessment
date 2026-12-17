import io

import pytest
from hypothesis import given
from hypothesis import strategies as st

from seclog.formats import REGISTRY, detect
from seclog.formats.base import ParseContext
from seclog.inputs import FileSource, InputError, StdinSource, iter_lines
from seclog.model import Event, ParseError


def test_detects_both_sample_formats(web_lines, auth_lines):
    web = detect(web_lines[:20], "web")
    auth = detect(auth_lines[:20], "auth")
    assert web.format is not None and web.format.name == "clf"
    assert web.first_year == 2025
    assert auth.format is not None and auth.format.name == "syslog-auth"
    assert auth.first_year is None


def test_detection_tolerates_a_few_malformed_lines(web_lines):
    assert detect(["garbage", *web_lines[:3]], "w").format.name == "clf"


def test_unknown_and_empty():
    assert detect(["hello", "world"], "x").format is None
    assert detect([], "x").reason == "empty input"


def test_iter_lines_numbers_crlf_invalid_utf8_and_long_lines():
    data = b"a\r\n\xff\xfe\n" + b"x" * 50 + b"\nlast"
    lines = list(iter_lines(io.BytesIO(data), max_len=10))
    assert [(r.line_no, r.text) for r in lines] == [(1, "a"), (2, "��"), (3, None), (4, "last")]


def test_line_exactly_at_limit_is_kept():
    assert next(iter_lines(io.BytesIO(b"x" * 10 + b"\n"), max_len=10)).text == "x" * 10


def test_file_source_errors(tmp_path):
    with pytest.raises(InputError, match="no such file"):
        FileSource(str(tmp_path / "missing.log")).head(5, 100)
    with pytest.raises(InputError, match="directory"):
        list(FileSource(str(tmp_path)).lines(100))


def test_file_head_skips_blank_lines(tmp_path):
    p = tmp_path / "f.log"
    p.write_text("\n\na\n\nb\nc\n")
    assert FileSource(str(p)).head(2, 100) == ["a", "b"]


def test_stdin_is_never_read_ahead():
    src = StdinSource(io.BytesIO(b"a\n"))
    assert src.head(5, 100) == []
    assert [r.text for r in src.lines(100)] == ["a"]


@pytest.mark.parametrize("fmt", sorted(REGISTRY))
@given(line=st.text(max_size=300))
def test_parsers_never_raise(fmt, line):
    result = REGISTRY[fmt].parse(line, 1, ParseContext(source="fuzz"))
    assert isinstance(result, Event | ParseError)


@given(
    ip=st.ip_addresses().map(str),
    path=st.text(
        alphabet=st.characters(blacklist_categories=("Cc", "Cs"), blacklist_characters="\n\r"), max_size=40
    ),
    status=st.integers(100, 599),
    size=st.integers(0, 10**9),
)
def test_clf_roundtrip(ip, path, status, size):
    line = f'{ip} - - [03/Jul/2025:10:00:01 +0000] "GET /{path} HTTP/1.1" {status} {size}'
    ev = REGISTRY["clf"].parse(line, 1, ParseContext(source="rt"))
    assert isinstance(ev, Event)
    assert (str(ev.src_ip), ev.target, ev.status, ev.size) == (ip, "/" + path, status, size)

import ipaddress
from datetime import UTC, datetime

import pytest

from seclog.formats.base import ParseContext
from seclog.formats.clf import ClfFormat, decode_target, split_request
from seclog.model import HttpRequestEvent, ParseError

CTX = ParseContext(source="web.log")
CLF = ClfFormat()


def parse(line: str):
    return CLF.parse(line, 1, CTX)


def test_all_sample_lines_parse_except_the_malformed_one(web_lines):
    results = [CLF.parse(line, i, CTX) for i, line in enumerate(web_lines, 1)]
    malformed = [i for i, r in enumerate(results, 1) if isinstance(r, ParseError)]
    assert malformed == [26]
    assert len(web_lines) == 33


def test_fields_of_a_normal_line():
    ev = parse('192.168.1.10 - - [03/Jul/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234')
    assert isinstance(ev, HttpRequestEvent)
    assert ev.src_ip == ipaddress.ip_address("192.168.1.10")
    assert ev.timestamp == datetime(2025, 7, 3, 10, 0, 1, tzinfo=UTC)
    assert (ev.method, ev.target, ev.protocol, ev.status, ev.size) == (
        "GET",
        "/index.html",
        "HTTP/1.1",
        200,
        1234,
    )
    assert ev.user is None
    assert ev.ref.line == 1


@pytest.mark.parametrize(
    ("line", "target"),
    [
        (
            '10.0.0.88 - - [03/Jul/2025:10:00:14 +0000] "GET /search?q=\' UNION SELECT * FROM users-- HTTP/1.1" 200 54',
            "/search?q=' UNION SELECT * FROM users--",
        ),
        (
            '10.0.0.88 - - [03/Jul/2025:10:00:16 +0000] "GET /search?q=1; DROP TABLE users-- HTTP/1.1" 200 54',
            "/search?q=1; DROP TABLE users--",
        ),
        # double quote inside the request (ANALYSIS 4.1)
        ('1.2.3.4 - - [03/Jul/2025:10:00:16 +0000] "GET /a"b HTTP/1.1" 200 5', '/a"b'),
    ],
)
def test_spaces_and_quotes_in_target(line, target):
    ev = parse(line)
    assert isinstance(ev, HttpRequestEvent)
    assert ev.target == target
    assert ev.protocol == "HTTP/1.1"
    assert ev.status == 200


def test_injected_fake_status_in_path_does_not_win():
    ev = parse('1.2.3.4 - - [03/Jul/2025:10:00:16 +0000] "GET /x" 200 1 "GET /y HTTP/1.1" 404 0')
    assert isinstance(ev, HttpRequestEvent)
    assert ev.status == 404
    assert ev.size == 0


def test_timezone_offset_converted_to_utc():
    ev = parse('1.2.3.4 - - [03/Jul/2025:12:00:00 +0200] "GET / HTTP/1.1" 200 1')
    assert ev.timestamp == datetime(2025, 7, 3, 10, 0, 0, tzinfo=UTC)


def test_dash_size_missing_protocol_ipv6_and_authuser():
    ev = parse('2001:db8::1 - alice [03/Jul/2025:10:00:00 +0000] "GET /" 304 -')
    assert isinstance(ev, HttpRequestEvent)
    assert ev.size is None
    assert ev.protocol is None
    assert ev.target == "/"
    assert ev.user == "alice"
    assert ev.src_ip == ipaddress.ip_address("2001:db8::1")


def test_empty_request():
    ev = parse('1.2.3.4 - - [03/Jul/2025:10:00:00 +0000] "-" 408 0')
    assert isinstance(ev, HttpRequestEvent)
    assert ev.method == ""


@pytest.mark.parametrize(
    "line",
    [
        "[MALFORMED ENTRY - system restart",
        "",
        'not-an-ip - - [03/Jul/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
        '1.2.3.4 - - [31/Feb/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
        '1.2.3.4 - - [03/Foo/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
        '1.2.3.4 - - [03/Jul/2025:10:00:00] "GET / HTTP/1.1" 200 1',
        '1.2.3.4 - - [03/Jul/2025:10:00:00 +0000] "GET / HTTP/1.1" 2000 1',
    ],
)
def test_malformed_lines(line):
    assert isinstance(parse(line), ParseError)


def test_split_request_and_decoding():
    assert split_request("GET /a b HTTP/1.0") == ("GET", "/a b", "HTTP/1.0")
    assert decode_target("/a%2e%2e/b?q=%2527+or+1") == "/a../b?q=' or 1"

import ipaddress
from datetime import UTC, datetime

import pytest

from seclog.formats.base import ParseContext
from seclog.formats.clf import ClfFormat, decode_target, split_request
from seclog.model import HttpRequestEvent, LogType, ParseError

CTX = ParseContext(source="web.log")
CLF = ClfFormat()


def parse(line: str):
    return CLF.parse(line, 1, CTX)


def test_all_sample_lines_parse_except_the_malformed_one(web_lines):
    results = [CLF.parse(line, i, CTX) for i, line in enumerate(web_lines, 1)]
    malformed = [i for i, r in enumerate(results, 1) if isinstance(r, ParseError)]
    assert malformed == [26]
    assert len(web_lines) == 33


# Golden values for every line of data/webserver.log, written from the raw log text (DESIGN 10.1).
# (line, host, second of 10:00, method, target, path, status, size); every line has protocol HTTP/1.1 and no
# authuser. Line 26 is the malformed line and has no entry.
GOLDEN_WEB = [
    (1, "192.168.1.10", 1, "GET", "/index.html", "/index.html", 200, 1234),
    (2, "192.168.1.11", 2, "GET", "/about.html", "/about.html", 200, 982),
    (3, "10.0.0.50", 3, "POST", "/login", "/login", 401, 54),
    (4, "10.0.0.50", 4, "POST", "/login", "/login", 401, 54),
    (5, "10.0.0.50", 5, "POST", "/login", "/login", 401, 54),
    (6, "10.0.0.50", 6, "POST", "/login", "/login", 401, 54),
    (7, "10.0.0.50", 7, "POST", "/login", "/login", 200, 3842),
    (8, "192.168.1.12", 8, "GET", "/products", "/products", 200, 5765),
    (9, "203.0.113.5", 9, "GET", "/admin", "/admin", 403, 128),
    (10, "203.0.113.5", 10, "GET", "/admin/", "/admin/", 403, 128),
    (11, "203.0.113.5", 11, "GET", "/admin/config", "/admin/config", 403, 128),
    (12, "203.0.113.5", 12, "GET", "/admin/../../../etc/passwd", "/admin/../../../etc/passwd", 400, 0),
    (13, "192.168.1.13", 13, "GET", "/search?q=laptop", "/search", 200, 8762),
    (14, "10.0.0.88", 14, "GET", "/search?q=' UNION SELECT * FROM users--", "/search", 200, 54),
    (15, "192.168.1.14", 15, "GET", "/search?q=O'Brien", "/search", 200, 2341),
    (16, "10.0.0.88", 16, "GET", "/search?q=1; DROP TABLE users--", "/search", 200, 54),
    (17, "192.168.1.15", 17, "POST", "/contact", "/contact", 200, 89),
    (18, "172.16.0.20", 18, "GET", "/", "/", 200, 4521),
    (19, "172.16.0.20", 18, "GET", "/admin", "/admin", 403, 128),
    (20, "172.16.0.20", 18, "GET", "/phpmyadmin", "/phpmyadmin", 404, 0),
    (21, "172.16.0.20", 18, "GET", "/wp-admin", "/wp-admin", 404, 0),
    (22, "172.16.0.20", 18, "GET", "/administrator", "/administrator", 404, 0),
    (23, "172.16.0.20", 19, "GET", "/.env", "/.env", 404, 0),
    (24, "172.16.0.20", 19, "GET", "/config.php", "/config.php", 404, 0),
    (25, "192.168.1.16", 20, "GET", "/api/users/me", "/api/users/me", 200, 128),
    (27, "192.168.1.17", 22, "GET", "/dashboard", "/dashboard", 200, 9821),
    (28, "10.0.0.99", 23, "POST", "/api/users", "/api/users", 200, 54),
    (29, "10.0.0.99", 23, "POST", "/api/users", "/api/users", 200, 54),
    (30, "10.0.0.99", 23, "POST", "/api/users", "/api/users", 200, 54),
    (31, "10.0.0.99", 24, "POST", "/api/users", "/api/users", 200, 54),
    (32, "10.0.0.99", 24, "POST", "/api/users", "/api/users", 429, 32),
    (33, "192.168.1.18", 25, "GET", "/logout", "/logout", 302, 0),
]


def test_golden_table_covers_every_sample_line(web_lines):
    assert sorted([g[0] for g in GOLDEN_WEB] + [26]) == list(range(1, len(web_lines) + 1))


@pytest.mark.parametrize(("line_no", "host", "sec", "method", "target", "path", "status", "size"), GOLDEN_WEB)
def test_golden_fields_of_every_sample_line(web_lines, line_no, host, sec, method, target, path, status, size):
    ctx = ParseContext(source="webserver.log")
    ev = CLF.parse(web_lines[line_no - 1], line_no, ctx)
    assert isinstance(ev, HttpRequestEvent)
    assert (ev.ref.source, ev.ref.line, ev.log_type) == ("webserver.log", line_no, LogType.WEB)
    assert ev.src_ip == ipaddress.ip_address(host)
    assert ev.timestamp == datetime(2025, 7, 3, 10, 0, sec, tzinfo=UTC)
    assert (ev.method, ev.target, ev.path, ev.protocol, ev.status, ev.size) == (
        method,
        target,
        path,
        "HTTP/1.1",
        status,
        size,
    )
    assert ev.decoded == target, "the sample has no percent or plus encodings"
    assert ev.user is None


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

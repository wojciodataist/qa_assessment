import pytest

from seclog.model import AuthKind, EvidenceRef, Severity
from seclog.rules.base import SlidingWindow
from tests.unit.helpers import T0, auth, config, ids, run, web

F = AuthKind.FAILED_PASSWORD
FI = AuthKind.FAILED_PASSWORD_INVALID_USER
OK = AuthKind.ACCEPTED_PASSWORD


def only(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


# ---------- sliding window (P-04) ----------


def test_window_is_inclusive_and_relative_to_newest_per_key():
    from datetime import timedelta

    w = SlidingWindow(10, maxlen=5, max_keys=10)
    w.add("a", T0, 1)
    assert len(w.add("a", T0 + timedelta(seconds=10), 2)) == 2  # exactly at window: kept
    assert len(w.add("a", T0 + timedelta(seconds=11), 3)) == 2  # first entry dropped
    assert w.add("a", T0, 4) is None and w.late == 1  # older than newest - window
    w.add("b", T0 - timedelta(days=1), 1)  # other key has its own clock
    assert len(w) == 2


def test_window_key_cap_evicts_least_recently_used():
    w = SlidingWindow(10, maxlen=5, max_keys=2)
    for k in "abc":
        w.add(k, T0, 1)
    assert len(w) == 2 and w.evicted == 1
    assert w.entries("a", T0) == []


# ---------- threshold rules: N-1, N, window boundary ----------

THRESHOLD_CASES = [
    # (rule id, config section, event factory taking (sec, i))
    ("WEB-BRUTE-FORCE", "web_brute_force", lambda s, i: web(s)),
    (
        "WEB-FORBIDDEN-PROBE",
        "web_forbidden_probe",
        lambda s, i: web(s, path=f"/p{i}", status=403, method="GET"),
    ),
    ("WEB-SCAN", "web_scan", lambda s, i: web(s, path=f"/p{i}", status=404, method="GET")),
    ("WEB-RATE", "web_rate", lambda s, i: web(s, path="/api/x", status=200)),
    ("SSH-BRUTE-FORCE", "ssh_brute_force", lambda s, i: auth(s, F)),
    ("SSH-USER-ENUM", "ssh_user_enum", lambda s, i: auth(s, FI, user=f"u{i}")),
]


@pytest.mark.parametrize(("rule_id", "section", "make"), THRESHOLD_CASES)
def test_threshold_boundaries(rule_id, section, make):
    cfg = config()
    n = cfg.rule(section)["threshold"]
    w = cfg.rule(section)["window_seconds"]
    below, _ = run([make(i * (w / n / 2), i) for i in range(n - 1)], cfg)
    assert rule_id not in ids(below)
    at, _ = run([make(0, 0), *[make(w, i) for i in range(1, n)]], cfg)  # last at exactly +window
    assert only(at, rule_id), "fires at threshold with events spanning exactly the window"
    past, _ = run([make(0, 0), *[make(w + 1, i) for i in range(1, n)]], cfg)  # first one fell out
    assert rule_id not in ids(past)


# Brute-success rules: min_failures failures, then a success from the same IP. The window is measured back
# from the success, inclusive.
SUCCESS_CASES = [
    # (rule id, config section, failure factory, success factory), each taking (sec, i)
    (
        "WEB-BRUTE-SUCCESS",
        "web_brute_success",
        lambda s, i: web(s),
        lambda s: web(s, status=302),
    ),
    (
        "SSH-BRUTE-SUCCESS",
        "ssh_brute_success",
        lambda s, i: auth(s, F),
        lambda s: auth(s, OK),
    ),
]


@pytest.mark.parametrize(("rule_id", "section", "fail", "success"), SUCCESS_CASES)
def test_brute_success_window_boundaries(rule_id, section, fail, success):
    cfg = config()
    n = cfg.rule(section)["min_failures"]
    w = cfg.rule(section)["window_seconds"]
    below, _ = run([*[fail(i, i) for i in range(n - 1)], success(n)], cfg)
    assert rule_id not in ids(below), "N-1 failures before the success"
    at, _ = run([fail(0, 0), *[fail(w, i) for i in range(1, n)], success(w)], cfg)
    assert only(at, rule_id), "first failure exactly one window before the success still counts"
    past, _ = run([fail(0, 0), *[fail(w + 1, i) for i in range(1, n)], success(w + 1)], cfg)
    assert rule_id not in ids(past), "first failure fell out of the window"


def test_threshold_uses_configured_value_not_default():
    found, _ = run([web(i) for i in range(4)], config(rules__web_brute_force__threshold=4))
    assert "WEB-BRUTE-FORCE" in ids(found)


def test_keys_do_not_mix():
    events = [web(i, ip=f"10.0.0.{i % 2}") for i in range(8)]  # 4 per IP, threshold 5
    found, _ = run(events)
    assert "WEB-BRUTE-FORCE" not in ids(found)


def test_scan_counts_distinct_paths_only():
    found, _ = run([web(i, path="/same", status=404, method="GET") for i in range(30)])
    assert "WEB-SCAN" not in ids(found)


ROTATED_METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD"]


def test_rate_counts_per_path_regardless_of_method():
    """B-05 (E-04): rotating HTTP methods must not split the count and evade WEB-RATE (T-10)."""
    cfg = config()
    n = cfg.rule("web_rate")["threshold"]
    events = [web(i * 0.5, path="/api/users", status=200, method=ROTATED_METHODS[i % 5]) for i in range(n)]
    (f,) = only(run(events, cfg)[0], "WEB-RATE")
    assert f.summary == f"{n} requests to /api/users (methods: GET, POST, PUT, DELETE, HEAD)"
    assert [r.line for r in f.evidence] == [e.ref.line for e in events]


def test_rate_with_one_method_names_it():
    cfg = config()
    n = cfg.rule("web_rate")["threshold"]
    (f,) = only(run([web(i * 0.5, path="/api/users", status=200) for i in range(n)], cfg)[0], "WEB-RATE")
    assert f.summary == f"{n} requests to POST /api/users"


def test_rate_never_combines_different_paths():
    """A page load fetches many assets: different paths are counted separately (T-10)."""
    events = [web(i * 0.1, path=f"/static/a{i}.js", status=200, method="GET") for i in range(50)]
    assert "WEB-RATE" not in ids(run(events)[0])


def test_rate_excluded_path():
    cfg = config(rules__web_rate__exclude_paths=["/poll"])
    found, _ = run([web(0.1 * i, path="/poll", status=200) for i in range(20)], cfg)
    assert "WEB-RATE" not in ids(found)


# ---------- brute force followed by success (T-03) ----------


def test_web_brute_success_needs_min_failures():
    two, _ = run([web(0), web(1), web(2, status=200)])
    assert "WEB-BRUTE-SUCCESS" not in ids(two)
    three, _ = run([web(0), web(1), web(2), web(3, status=302)])
    (f,) = only(three, "WEB-BRUTE-SUCCESS")
    assert f.severity == Severity.HIGH
    assert [r.line for r in f.evidence] == [1, 2, 3, 4]
    assert f.first_seen == T0


def test_web_brute_success_failures_outside_window_do_not_count():
    found, _ = run([web(0), web(1), web(2), web(603, status=200)])
    assert "WEB-BRUTE-SUCCESS" not in ids(found)


def test_web_success_on_non_login_path_is_ignored():
    found, _ = run([web(0), web(1), web(2), web(3, path="/home", status=200)])
    assert "WEB-BRUTE-SUCCESS" not in ids(found)


def test_ssh_brute_success_password_and_publickey():
    found, _ = run([auth(0, F), auth(1, F), auth(2, FI, user="x"), auth(3, AuthKind.ACCEPTED_PUBLICKEY)])
    (f,) = only(found, "SSH-BRUTE-SUCCESS")
    assert "publickey" in f.summary
    other_ip, _ = run([auth(0, F), auth(1, F), auth(2, F), auth(3, OK, ip="10.9.9.9")])
    assert "SSH-BRUTE-SUCCESS" not in ids(other_ip)


# ---------- signatures (corpus) ----------

SQLI_POSITIVE = [
    "/search?q=' UNION SELECT * FROM users--",
    "/search?q=1; DROP TABLE users--",
    "/search?q=%27%20union%20all%20select%201",
    "/search?q=%2527+UnIoN/**/SeLeCt+1",
    "/item?id=1' or '1'='1",
    "/item?id=1 or 1=1",
    "/x?id=1;waitfor delay '0:0:5'",
    "/x?id=sleep(5)",
    "/x?q=select * from information_schema.tables",
]
SQLI_NEGATIVE = ["/search?q=O'Brien", "/search?q=laptop", "/search?q=selection union", "/drop/table", "/a;b"]
TRAVERSAL_POSITIVE = [
    "/admin/../../../etc/passwd",
    "/a/..%2f..%2fetc",
    "/a/%252e%252e/b",
    "/x?f=..\\..\\boot.ini",
    "/x?f=a%00.png",
]
TRAVERSAL_NEGATIVE = ["/a/b.c", "/files/..hidden", "/etc"]


@pytest.mark.parametrize("target", SQLI_POSITIVE)
def test_sqli_positive(target):
    assert "WEB-SQLI" in ids(run([web(0, path="/s", target=target, status=200, method="GET")])[0])


@pytest.mark.parametrize("target", SQLI_NEGATIVE)
def test_sqli_negative(target):
    assert "WEB-SQLI" not in ids(run([web(0, target=target, status=200, method="GET")])[0])


@pytest.mark.xfail(strict=True, reason="known false positive (ANALYSIS 4.2): SQL words in a legitimate search")
def test_sqli_known_false_positive_search_about_sql():
    assert "WEB-SQLI" not in ids(run([web(0, target="/search?q=how to union select in sql", status=200)])[0])


@pytest.mark.parametrize("target", TRAVERSAL_POSITIVE)
def test_traversal_positive(target):
    assert "WEB-PATH-TRAVERSAL" in ids(run([web(0, target=target, status=404, method="GET")])[0])


@pytest.mark.parametrize("target", TRAVERSAL_NEGATIVE)
def test_traversal_negative(target):
    assert "WEB-PATH-TRAVERSAL" not in ids(run([web(0, target=target, status=200, method="GET")])[0])


@pytest.mark.parametrize(
    ("rule_id", "target", "status", "severity"),
    [
        ("WEB-SQLI", "/s?q=1 or 1=1", 200, Severity.HIGH),
        ("WEB-SQLI", "/s?q=1 or 1=1", 500, Severity.MEDIUM),
        ("WEB-SQLI", "/s?q=1 or 1=1", 302, Severity.MEDIUM),
        ("WEB-PATH-TRAVERSAL", "/../etc/passwd", 302, Severity.HIGH),
        ("WEB-PATH-TRAVERSAL", "/../etc/passwd", 400, Severity.MEDIUM),
        ("WEB-SENSITIVE-PATH", "/.env", 200, Severity.HIGH),
        ("WEB-SENSITIVE-PATH", "/.env", 404, Severity.LOW),
    ],
)
def test_severity_depends_on_status(rule_id, target, status, severity):
    (f,) = only(run([web(0, target=target, status=status, method="GET")])[0], rule_id)
    assert f.severity == severity


@pytest.mark.parametrize(
    ("path", "hit"),
    [("/.env", True), ("/.git/config", True), ("/wp-admin/", True), ("/wp-adminx", False), ("/admin", False)],
)
def test_sensitive_path_prefix_at_segment_boundary(path, hit):
    assert ("WEB-SENSITIVE-PATH" in ids(run([web(0, path=path, status=404, method="GET")])[0])) is hit


SUDO_POSITIVE = [
    "/bin/cat /etc/shadow",
    "/usr/sbin/visudo",
    "/usr/bin/passwd root",
    "/usr/sbin/useradd -m eve",
    "/bin/chmod u+s /tmp/x",
    "/bin/chmod 4755 /tmp/x",
    "/bin/bash",
    "/bin/su -",
    "/usr/bin/nc -l 4444",
    "/usr/bin/vim /etc/sudoers",
]
SUDO_NEGATIVE = [
    "/bin/systemctl restart nginx",
    "/bin/cat /etc/passwd",
    "/usr/bin/ssh-keygen",
    "/bin/chmod 644 f",
]


@pytest.mark.parametrize("command", SUDO_POSITIVE)
def test_sudo_watchlist_positive(command):
    (f,) = run([auth(0, AuthKind.SUDO_COMMAND, ip=None, user="eve", command=command)])[0]
    assert (f.rule_id, f.key, f.key_type, f.severity) == ("SUDO-SENSITIVE-CMD", "eve", "user", Severity.HIGH)


@pytest.mark.parametrize("command", SUDO_NEGATIVE)
def test_sudo_watchlist_negative(command):
    assert run([auth(0, AuthKind.SUDO_COMMAND, ip=None, user="eve", command=command)])[0] == []


def test_sudo_allowlist_exact_user_and_command():
    cfg = config(rules__sudo_sensitive_cmd__allow=[{"user": "ops", "command": "/bin/bash"}])
    found, engine = run(
        [
            auth(0, AuthKind.SUDO_COMMAND, ip=None, user="ops", command="/bin/bash"),
            auth(1, AuthKind.SUDO_COMMAND, ip=None, user="eve", command="/bin/bash"),
        ],
        cfg,
    )
    assert [f.user for f in found] == ["eve"]
    assert engine.rule_allowlisted == 1


# ---------- cooldown keeps evidence (P-02), allowlist (P-06) ----------


def test_cooldown_suppresses_but_keeps_evidence():
    events = [
        web(0, target="/s?q=1 or 1=1", status=200, line=14),
        web(2, target="/s?q=1; drop table x", status=200, line=16),
    ]
    found, engine = run(events)
    (f,) = only(found, "WEB-SQLI")
    assert f.suppressed == 1
    assert f.evidence == [EvidenceRef("web.log", 14), EvidenceRef("web.log", 16)]
    assert f.evidence_count == 2
    assert engine.suppressed == 1


def test_fires_again_after_cooldown():
    found, _ = run([web(0, path="/.env", status=404), web(301, path="/.env", status=404)])
    assert len(only(found, "WEB-SENSITIVE-PATH")) == 2


def test_more_severe_match_is_not_suppressed():
    found, _ = run([web(0, target="/s?q=1 or 1=1", status=500), web(1, target="/s?q=1 or 1=1", status=200)])
    assert [f.severity for f in only(found, "WEB-SQLI")] == [Severity.MEDIUM, Severity.HIGH]


def test_evidence_is_capped_but_counted():
    cfg = config(general__max_evidence_per_finding=3)
    found, _ = run([web(i, path="/.env", status=404) for i in range(10)], cfg)
    (f,) = only(found, "WEB-SENSITIVE-PATH")
    assert len(f.evidence) == 3 and f.evidence_count == 10 and f.suppressed == 9


def test_ip_allowlist_suppresses_findings_and_counts_events():
    cfg = config(general__allow_ips=["10.0.0.0/24"])
    found, engine = run([web(0, path="/.env", status=404), web(1, ip="10.0.1.1", path="/.env", status=404)], cfg)
    assert [f.src_ip for f in found] == ["10.0.1.1"]
    assert engine.allowlisted_events == 1


def test_disabled_rule_does_not_fire():
    found, _ = run([web(0, path="/.env", status=404)], config(rules__web_sensitive_path__enabled=False))
    assert found == []

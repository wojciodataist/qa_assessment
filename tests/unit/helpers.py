"""Synthetic event builders for rule tests."""

import copy
import ipaddress
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

from seclog.config import Config, load_config
from seclog.formats.clf import decode_target
from seclog.model import AuthEvent, AuthKind, HttpRequestEvent, LogType
from seclog.rules import RuleEngine

T0 = datetime(2025, 7, 3, 10, 0, 0, tzinfo=UTC)


def web(sec, ip="10.0.0.1", path="/login", status=401, method="POST", line=None, target=None):
    target = target if target is not None else path
    return HttpRequestEvent(
        source="web.log",
        line_no=line if line is not None else int(sec) + 1,
        timestamp=T0 + timedelta(seconds=sec),
        log_type=LogType.WEB,
        src_ip=ipaddress.ip_address(ip),
        user=None,
        raw="",
        method=method,
        target=target,
        path=unquote(target.partition("?")[0]),
        decoded=decode_target(target),
        protocol="HTTP/1.1",
        status=status,
        size=0,
    )


def auth(sec, kind, ip="10.0.0.1", user="admin", command=None, line=None):
    return AuthEvent(
        source="auth.log",
        line_no=line if line is not None else int(sec) + 1,
        timestamp=T0 + timedelta(seconds=sec),
        log_type=LogType.AUTH,
        src_ip=ipaddress.ip_address(ip) if ip else None,
        user=user,
        raw="",
        program="sudo" if kind == AuthKind.SUDO_COMMAND else "sshd",
        pid=None,
        kind=kind,
        message="",
        port=1,
        command=command,
        run_as="root" if command else None,
    )


def config(**overrides) -> Config:
    """overrides: 'rules.web_brute_force.threshold'=3 style (dots replaced by __)."""
    base = load_config()
    data = copy.deepcopy(base.data)
    for dotted, value in overrides.items():
        *parents, leaf = dotted.split("__")
        node = data
        for p in parents:
            node = node[p]
        node[leaf] = value
    return Config(data, "test")


def run(events, cfg=None):
    found = []
    engine = RuleEngine(cfg or load_config(), found.append)
    for ev in events:
        engine.process(ev)
    return found, engine


def ids(findings):
    return [f.rule_id for f in findings]

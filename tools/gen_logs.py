"""Generate synthetic logs for performance tests (DESIGN §10.1). Reproducible with --seed.

Mostly benign traffic with an attack burst every ~10 000 lines. --unique-ips gives every line a
different source address (to exercise the key caps, T-17).
"""

from __future__ import annotations

import argparse
import random
from datetime import UTC, datetime, timedelta

PATHS = ["/", "/index.html", "/about.html", "/products", "/search?q=laptop", "/api/users/me", "/dashboard"]
ATTACKS = [
    ("POST", "/login", 401),
    ("GET", "/search?q=1 or 1=1", 200),
    ("GET", "/admin/../../etc/passwd", 400),
    ("GET", "/.env", 404),
]


def web_lines(n: int, seed: int, unique_ips: bool):
    rnd = random.Random(seed)
    ts = datetime(2025, 7, 3, tzinfo=UTC)
    for i in range(n):
        if i % 20 == 0:
            ts += timedelta(seconds=1)
        stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
        if unique_ips:
            ip = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
            method, path, status = "GET", f"/missing/{i}", 404
        elif i % 10_000 < 6:  # short attack burst
            ip = "203.0.113.7"
            method, path, status = ATTACKS[(i // 10_000) % len(ATTACKS)]
        else:
            ip = f"192.168.{rnd.randrange(20)}.{rnd.randrange(1, 255)}"
            method, path, status = "GET", rnd.choice(PATHS), 200
        yield f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {rnd.randrange(100, 9000)}\n'


def auth_lines(n: int, seed: int):
    rnd = random.Random(seed)
    ts = datetime(2025, 7, 3, tzinfo=UTC)
    for i in range(n):
        if i % 5 == 0:
            ts += timedelta(seconds=1)
        stamp = f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S}"
        if i % 5_000 < 5:
            msg = f"Failed password for admin from 203.0.113.7 port {40000 + i % 1000} ssh2"
        else:
            ip = f"192.168.{rnd.randrange(20)}.{rnd.randrange(1, 255)}"
            msg = f"Accepted publickey for deploy from {ip} port {rnd.randrange(30000, 60000)} ssh2"
        yield f"{stamp} server sshd[{1000 + i % 500}]: {msg}\n"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kind", choices=["web", "auth"])
    p.add_argument("lines", type=int)
    p.add_argument("output")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--unique-ips", action="store_true")
    a = p.parse_args()
    gen = web_lines(a.lines, a.seed, a.unique_ips) if a.kind == "web" else auth_lines(a.lines, a.seed)
    with open(a.output, "w", encoding="ascii") as fh:
        fh.writelines(gen)


if __name__ == "__main__":
    main()

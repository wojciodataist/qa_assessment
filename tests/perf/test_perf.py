"""Performance on generated data (DESIGN §10.1). Not part of the default run: pytest -m perf -s"""

import json
import os
import subprocess
import sys

import pytest

from tests.conftest import ROOT

pytestmark = pytest.mark.perf
ENV = {**os.environ, "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{ROOT}"}


def generate(tmp_path, kind, lines, *extra):
    path = tmp_path / f"{kind}-{lines}{'-'.join(extra)}.log"
    subprocess.run(
        [sys.executable, str(ROOT / "tools" / "gen_logs.py"), kind, str(lines), str(path), *extra], check=True
    )
    return str(path)


def measure(*args):
    r = subprocess.run(
        [sys.executable, "-m", "tests.perf._measure", "--output", "json", *args],
        capture_output=True,
        text=True,
        env=ENV,
        cwd=ROOT,
        check=True,
    )
    return json.loads(r.stdout.splitlines()[-1])


def test_throughput_and_bounded_memory(tmp_path):
    small = measure(generate(tmp_path, "web", 100_000), generate(tmp_path, "auth", 25_000))
    large = measure(generate(tmp_path, "web", 400_000), generate(tmp_path, "auth", 100_000))
    rate = 500_000 / large["seconds"]
    print(f"\n125k lines: {small['seconds']:.1f}s, {small['rss_bytes'] / 2**20:.0f} MiB peak")
    print(f"500k lines: {large['seconds']:.1f}s, {large['rss_bytes'] / 2**20:.0f} MiB peak, {rate:,.0f} lines/s")
    assert large["summary"]["parsed"] == 500_000
    assert large["summary"]["findings"] > 0  # attack bursts are found
    # 4x the input must not mean noticeably more memory (bounded state, counts only)
    assert large["rss_bytes"] < small["rss_bytes"] * 1.25 + 10 * 2**20


def test_key_caps_hold_with_many_unique_ips(tmp_path):
    cfg = tmp_path / "caps.toml"
    cfg.write_text(
        "[general]\nmax_tracked_keys = 5000\nmax_incidents = 5000\n[rules.web_sensitive_path]\nenabled = false\n"
    )
    result = measure("--config", str(cfg), generate(tmp_path, "web", 200_000, "--unique-ips"))
    print(f"\n200k unique IPs: {result['seconds']:.1f}s, {result['rss_bytes'] / 2**20:.0f} MiB peak")
    print(f"evicted keys per rule: {result['evicted']}")
    assert result["summary"]["parsed"] == 200_000
    assert result["rss_bytes"] < 200 * 2**20
    # The cap is enforced by evicting keys, not by luck: with 200k distinct IPs and a cap of 5000 keys, a rule
    # that sees every IP must have evicted at least 195k keys.
    assert result["evicted"], "no KEY-EVICTED diagnostic: the eviction counter stayed at 0"
    assert max(result["evicted"].values()) >= 200_000 - 5000


def test_adversarial_lines_do_not_blow_up(tmp_path):
    path = tmp_path / "adv.log"
    long_target = "/x?q=" + "%25" * 20_000  # many encodings, ~60 KiB
    with open(path, "w") as fh:
        for i in range(200):
            fh.write(f'1.2.3.{i % 250} - - [03/Jul/2025:10:00:00 +0000] "GET {long_target} HTTP/1.1" 200 1\n')
        fh.write("A" * 200_000 + "\n")  # over the 64 KiB line limit
    result = measure(str(path))
    print(f"\nadversarial: {result['seconds']:.1f}s")
    assert result["summary"]["malformed"] == 1
    assert result["seconds"] < 30

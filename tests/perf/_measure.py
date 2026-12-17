"""Run seclog in this process and print wall time and peak RSS as JSON (used by the perf tests)."""

import io
import json
import re
import resource
import sys
import time

from seclog.cli import main

start = time.perf_counter()
out = io.StringIO()
code = main(sys.argv[1:], stdout=out, stderr=io.StringIO())
elapsed = time.perf_counter() - start
rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
rss_bytes = rss if sys.platform == "darwin" else rss * 1024
records = [json.loads(line) for line in out.getvalue().splitlines()] if "--output" in sys.argv else []
summary = records[-1] if records else {}
# KEY-EVICTED diagnostics carry the per-rule eviction counters ("RULE: N key(s) evicted ...").
evicted = {}
for r in records:
    if r["type"] == "diagnostic" and r["code"] == "KEY-EVICTED":
        m = re.match(r"(\S+): (\d+) key\(s\) evicted", r["message"])
        if m:
            evicted[m.group(1)] = int(m.group(2))
result = {"seconds": elapsed, "rss_bytes": rss_bytes, "exit_code": code, "summary": summary, "evicted": evicted}
print(json.dumps(result))

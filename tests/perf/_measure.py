"""Run seclog in this process and print wall time and peak RSS as JSON (used by the perf tests)."""

import io
import json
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
summary = json.loads(out.getvalue().splitlines()[-1]) if "--output" in sys.argv else {}
print(json.dumps({"seconds": elapsed, "rss_bytes": rss_bytes, "exit_code": code, "summary": summary}))

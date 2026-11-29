"""Trusted static-only subprocess. Receives no evaluator labels or split data."""
import json
import resource
import sys
import time

from .config import Budget
from .core import canonical
from .scanner import scan


def main():
    path, detector, config = sys.argv[1:]
    budget = Budget(**json.loads(config))
    # Output file is bounded by OS file-size limit, not an RSS limit.
    resource.setrlimit(resource.RLIMIT_FSIZE, (budget.max_output_bytes + 4096, budget.max_output_bytes + 4096))
    start = time.monotonic()
    report = scan(path, budget=budget, detector=None if detector == "structure" else detector)
    if len(canonical(report)) > budget.max_output_bytes:
        return 4
    result = {"report": report, "wall_seconds": time.monotonic()-start,
              "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    sys.stdout.buffer.write(canonical(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

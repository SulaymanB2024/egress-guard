"""Nightly learning run: record label history, then every later step that exists, in order.

launchd (dev.sulayman.egress-learn-nightly) runs `python3 -B -m learn.nightly` from the repository root once a night.
Each step is a module with main(argv) -> int. A missing or failing step is recorded as a failure without stopping
independent later steps. health.json preserves each step's last success and a bounded failure history.
"""
from __future__ import annotations

import importlib
import sys
import time
import traceback

from learn.health import RunHealth

STEPS = (
    "learn.record_labels",   # label history (required)
    "learn.metrics",         # weekly numbers and the report (labels-and-evaluation workstream)
    "learn.domain_nightly",  # domain risk scoring and feed publication (domain-risk workstream)
    "learn.browser_nightly", # browser telemetry rollups and compiled rules (browser workstream)
    "learn.exposure",        # what trackers got from this Mac yesterday (exposure lane)
    "learn.id_nightly",      # differential crawl of a rotating site slice, scored against the identifier model (learning lane)
)


def main(argv: list[str] | None = None) -> int:
    health = RunHealth(STEPS)
    print(f"== nightly {time.strftime('%Y-%m-%dT%H:%M:%S%z')}", flush=True)
    for name in STEPS:
        started = time.monotonic()
        health.start(name)
        error_type = None
        try:
            module = importlib.import_module(name)
            code = module.main([])
            if type(code) is not int:
                raise TypeError("Nightly steps must return an integer exit code")
        except Exception as exc:  # one step's failure is reported, the rest still run
            error_type = type(exc).__name__
            traceback.print_exc()
            code = 1
        except SystemExit as exc:
            code = exc.code if type(exc.code) is int else 1
            error_type = "SystemExit" if code else None
        health.finish(name, code, error_type)
        print(f"-- {name}: {'ok' if not code else f'failed ({code})'} in {time.monotonic() - started:.1f}s", flush=True)
    return int(health.complete())


if __name__ == "__main__":
    sys.exit(main())

"""Nightly learning run: record label history, then every later step that exists, in order.

launchd (dev.sulayman.egress-learn-nightly) runs `python3 -B -m learn.nightly` from the repository root once a night.
Each step is a module with main(argv) -> int. Steps that are not built yet are skipped, so workstreams add their
nightly work by adding a module name to STEPS; one failing step never stops the ones after it.
"""
from __future__ import annotations

import importlib
import sys
import time
import traceback

STEPS = (
    "learn.record_labels",   # label history (required)
    "learn.metrics",         # weekly numbers and the report (labels-and-evaluation workstream)
    "learn.domain_nightly",  # domain risk scoring and feed publication (domain-risk workstream)
    "learn.browser_nightly", # browser telemetry rollups and compiled rules (browser workstream)
)


def main(argv: list[str] | None = None) -> int:
    failures = 0
    print(f"== nightly {time.strftime('%Y-%m-%dT%H:%M:%S%z')}", flush=True)
    for name in STEPS:
        try:
            module = importlib.import_module(name)
        except ModuleNotFoundError as exc:
            if exc.name == name:
                print(f"-- {name}: not built yet, skipped", flush=True)
                continue
            raise
        started = time.monotonic()
        try:
            code = module.main([])
        except Exception:  # one step's failure is reported, the rest still run
            traceback.print_exc()
            code = 1
        failures += bool(code)
        print(f"-- {name}: {'ok' if not code else f'failed ({code})'} in {time.monotonic() - started:.1f}s", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

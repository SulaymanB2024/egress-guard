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

from learn.health import RunHealth, UNAVAILABLE, PARTIAL

STEPS = (
    "learn.retention",       # expire private evidence before any report reads it
    "learn.record_labels",   # label history (required)
    "learn.metrics",         # weekly numbers and the report (labels-and-evaluation workstream)
    "learn.domain_nightly",  # frozen: no training, no predicted-feed publication
    "learn.browser_nightly", # rollups only while the model pipeline is frozen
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
        status = None
        try:
            if name == "learn.domain_nightly":
                code, status = 0, "frozen"
            else:
                module = importlib.import_module(name)
                code = module.main(["--rollup-only"] if name == "learn.browser_nightly" else [])
                if name == "learn.browser_nightly" and code == 0:
                    status = "frozen"
                if name in {"learn.id_nightly", "learn.retention"}:
                    status = {UNAVAILABLE: "unavailable", PARTIAL: "partial"}.get(code)
                if name == "learn.id_nightly" and code:
                    error_type = getattr(module, "last_reason", None)  # fixed reason code, shown by the dashboard
            if type(code) is not int:
                raise TypeError("Nightly steps must return an integer exit code")
        except Exception as exc:  # one step's failure is reported, the rest still run
            error_type = type(exc).__name__
            # Exception details can contain owner browsing addresses or request
            # payloads. They must not escape the private evidence boundary.
            print(f"learning step error ({error_type})", flush=True)
            code = 1
        except SystemExit as exc:
            code = exc.code if type(exc.code) is int else 1
            error_type = "SystemExit" if code else None
        health.finish(name, code, error_type, status=status)
        print(f"-- {name}: {status or ('ok' if not code else f'failed ({code})')} in {time.monotonic() - started:.1f}s", flush=True)
    failed = health.complete()
    for name in STEPS:
        step = health.data["steps"][name]
        if step["status"] == "unavailable":
            print(f"NIGHTLY FAILED: {name} collected nothing ({step['error_type'] or 'no reason given'}); "
                  f"{step['runs_without_data']} run(s) in a row", flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

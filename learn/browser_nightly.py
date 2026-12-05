"""Nightly browser step (learn.nightly STEPS), run by the owner-approved 04:30 job under the system Python.

1. Roll up yesterday's and today's companion telemetry into daily `browser.*` metrics (the Mac dashboard reads them).
2. Retrain the offline URL classifier and record tonight's predictions. Training needs scikit-learn, kept out of the
   shipped package in the uv environment under learn/browser, so it runs there as a subprocess; without uv it is skipped.
3. Publish learned-browser-T1/T2 through store.write_feed: only addresses predicted for 7+ nights with no breakage
   feedback (the store-side shadow gate), each change recorded in the promotions table.
Steps 1 and 3 use the standard library only. New rules reach Chrome only after a companion rebuild and the owner's
extension reload, and every entry starts in shadow again there (browser/core/tiers.js).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def find_uv() -> str | None:
    found = shutil.which("uv")
    if found:
        return found
    for candidate in ("~/.local/bin/uv", "~/.cargo/bin/uv", "/opt/homebrew/bin/uv", "/usr/local/bin/uv"):
        path = Path(candidate).expanduser()
        if path.exists():
            return str(path)
    return None


def train() -> int:
    uv = find_uv()
    if not uv:
        print("browser classifier: uv not found; training skipped (install uv to train)", flush=True)
        return 0
    cmd = [uv, "run", "--quiet", "--project", str(ROOT / "learn" / "browser"), "python", "-B", "-m", "learn.browser_classifier", "train"]
    try:
        return subprocess.run(cmd, cwd=ROOT, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, timeout=3600).returncode
    except subprocess.TimeoutExpired:
        print("browser classifier: training took over an hour; stopped", flush=True)
        return 1


def main(argv: list[str] | None = None) -> int:
    from learn import browser_classifier as bc, store

    db = store.connect()
    try:
        for day, m in bc.rollup(db).items():
            print(f"browser rollup {day}: " + ", ".join(f"{k.split('.', 1)[1]} {v:g}" for k, v in sorted(m.items()) if v), flush=True)
        if argv == ["--rollup-only"]:
            # Preserve aggregate readback, and never change the installed feeds
            # while ML work is frozen by the deterministic-stack gate.
            print("browser model: frozen (rollups only)", flush=True)
            return 0
        trained = train()
        result = bc.publish(db)
        print(f"browser feeds: T1 {result['T1']}, T2 {result['T2']} published; {result['held']} held in shadow, "
              f"{result['broken']} dropped after breakage, {result['stale']} no longer predicted", flush=True)
    finally:
        db.close()
    return trained


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

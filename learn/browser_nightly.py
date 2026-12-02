"""Nightly browser step (learn.nightly STEPS): retrain the companion's URL classifier and republish learned-browser-T2.

Training needs scikit-learn, kept out of the shipped package in the uv environment under learn/browser. This step runs the
classifier there; without uv it says so and does nothing. The companion picks the new feed up at its next build
(scripts/build-browser.mjs reads learned-browser-T1/T2); every entry still starts in shadow in the browser.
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


def main(argv: list[str] | None = None) -> int:
    uv = find_uv()
    if not uv:
        print("browser classifier: uv not found; skipped (install uv to train)", flush=True)
        return 0
    cmd = [uv, "run", "--quiet", "--project", str(ROOT / "learn" / "browser"), "python", "-B", "-m", "learn.browser_classifier", "train", *(argv or [])]
    return subprocess.run(cmd, cwd=ROOT, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, timeout=3600).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

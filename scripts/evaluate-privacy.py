#!/usr/bin/env python3
"""Run explicit source-owned privacy evaluations; see docs/privacy-evaluation.md."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from egress_guard.evaluations import main

if __name__ == "__main__":
    raise SystemExit(main())

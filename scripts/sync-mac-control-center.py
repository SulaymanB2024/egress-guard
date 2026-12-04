#!/usr/bin/env python3
"""Install only the reviewed control-center adapter into an existing legacy runtime.

Does not activate routing, change filters, restart services, or install a job.
The portable package uses its own dashboard API; this adapter preserves Mac-only
scanner/maintenance/learning features while versioning their source in Git.
"""
from __future__ import annotations
import argparse
import ast
import os
from pathlib import Path
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path, help="Existing Mac runtime directory containing guard.py")
    parser.add_argument("--install", action="store_true", help="Copy reviewed source; default only checks for drift")
    args = parser.parse_args()
    runtime = args.runtime.expanduser().resolve()
    if not (runtime / "guard.py").is_file() or not (runtime / "dashboard_insights.py").is_file():
        parser.error("Choose the existing Mac runtime; this is not a new installation tool")
    adapter = ROOT / "macos/control-center"
    mapping = [(adapter / name, runtime / name) for name in
               ("dashboard_core.py", "dashboard_server.py", "dashboard_overview.py", "input_shaper.py")]
    mapping += [(adapter / "dashboard" / name, runtime / "dashboard" / name) for name in
                ("index.html", "app.js", "app.css", "monitor.js", "workspace.css", "fingerprint-lab.js", "PRODUCT.md", "DESIGN_REFERENCES.md")]
    mapping += [(ROOT / "src/egress_guard/evaluation_status.py", runtime / "evaluation_status.py"),
                (ROOT / "src/egress_guard/evaluation_outcome.py", runtime / "evaluation_outcome.py"),
                (ROOT / "src/egress_guard/fingerprint_report.py", runtime / "fingerprint_report.py"),
                (ROOT / "src/egress_guard/bounded_json.py", runtime / "bounded_json.py"),
                (ROOT / "src/egress_guard/connection_observations.py", runtime / "connection_observations.py"),
                (ROOT / "learn/store.py", runtime / "learn_store.py")]
    # Preflight every source before any write. Secrets and installation state have no mapping.
    for source, target in mapping:
        if not source.is_file() or source.is_symlink():
            parser.error(f"Missing regular source: {source.relative_to(ROOT)}")
        if target.is_symlink():
            parser.error(f"Refusing symlink destination: {target.name}")
        if source.suffix == ".py":
            ast.parse(source.read_text(), filename=str(source))
    changed = [(source, target) for source, target in mapping
               if not target.exists() or source.read_bytes() != target.read_bytes()]
    if args.install:
        for source, target in changed:
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".control-center-", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(source.read_bytes()); handle.flush(); os.fsync(handle.fileno())
                os.chmod(temporary, 0o644)
                os.replace(temporary, target)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
    print(f"{len(changed)} changed source files; " + ("installed (service restart separate)" if args.install else "check only"))
    return 0 if args.install or not changed else 1

if __name__ == "__main__":
    raise SystemExit(main())

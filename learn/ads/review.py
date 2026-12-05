#!/usr/bin/env python3
"""List local rendered crops for a HUMAN reviewer; never assign a label."""
from __future__ import annotations
import argparse
import csv
import json
from pathlib import Path
from train import read_rows, score, require_local_output, FEATURES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--evaluation", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--heldout-only", action="store_true")
    a = parser.parse_args()
    require_local_output(a.out)
    report = json.loads(a.evaluation.read_text(encoding="utf8"))
    model = report["chosen"]
    forbidden = set(report["splits"]["train"]) | set(report["splits"]["dev"])
    rows = [r for r in read_rows([a.data]) if r["kind"] == "public" and r.get("arm") == "standard" and score(model,r) >= model["threshold"] and (not a.heldout_only or r["group"] not in forbidden)]
    parent = a.data.resolve().parent
    a.out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with a.out.open("w",encoding="utf8",newline="") as f:
        writer = csv.writer(f, delimiter="\t")
        writer.writerow(("candidate_id","public_site","rank","guarded","native_reference_match","trial_layout_verified","local_crop","human_label"))
        available = 0
        for r in rows:
            crop = (parent / (r.get("reviewImage") or "missing")).resolve()
            location = str(crop) if crop.is_relative_to(parent) and crop.is_file() else "unavailable — do not infer"
            available += int(crop.is_relative_to(parent) and crop.is_file())
            writer.writerow((r["id"],r["host"],round(score(model,r),4),r.get("guard"),r.get("listMatch"),r.get("layoutVerified"),location,""))
    a.out.chmod(0o600)
    print(f"{len(rows)} shadow candidates, {available} local crops; no labels generated")

if __name__ == "__main__":
    main()

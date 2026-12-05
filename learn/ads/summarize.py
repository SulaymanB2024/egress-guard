#!/usr/bin/env python3
"""Read the local corpus/trial records; never treat an unavailable arm as zero."""
from __future__ import annotations
import argparse
import json
from collections import Counter
from pathlib import Path


def ok(p):
    return p and p["status"] == "ok" and p.get("loaded") is True and p.get("coverage", {}).get("truncated") is False and p.get("coverage", {}).get("queryErrors") == 0 and p.get("metrics", {}).get("candidateCount", 0) > 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect", type=Path, required=True)
    parser.add_argument("--trial", type=Path)
    args = parser.parse_args()
    collection = json.loads(args.collect.read_text(encoding="utf8"))
    pairs = {}
    for p in collection["pages"]:
        pairs.setdefault(p["index"], {})[p["arm"]] = p["result"]
    totals = Counter(); valid = 0
    print("site\tChrome reference / gap-like\tStandard reference / gap-like\tcoverage")
    for i, arms in sorted(pairs.items()):
        a, b = arms.get("chrome"), arms.get("standard")
        def view(r):
            if not r or r["status"] != "ok": return "unavailable"
            return f"{r['metrics']['visibleAds']} / {r['metrics']['gapLike']}"
        good = ok(a) and ok(b)
        if good:
            valid += 1
            for arm, result in (("chrome", a), ("standard", b)):
                totals[f"{arm}Reference"] += result["metrics"]["visibleAds"]
                totals[f"{arm}Gaps"] += result["metrics"]["gapLike"]
        host = (a or {}).get("host") or (b or {}).get("host") or "unavailable"
        print(f"{i} {host}\t{view(a)}\t{view(b)}\t{'compared' if good else 'not comparable'}")
    print(f"Comparable pairs {valid}/{len(pairs)}: {dict(totals)}")
    ocr = Counter()
    for p in collection["pages"]:
        if p["result"].get("ocr"): ocr.update(p["result"]["ocr"])
    if ocr: print("Local OCR:", dict(ocr))
    if not args.trial: return
    record = json.loads(args.trial.read_text(encoding="utf8"))
    print("\nsite\tStandard reference / gap-like before→after\tguarded collapsed / residual (native-ref unmatched)\tfull-height reclaims\tcontrol/restore")
    trial = Counter()
    for p in record["pages"]:
        r = p["result"]
        if not r.get("trial") or not ok(r):
            print(f"{p['index']}\tuncertain/unavailable");trial["unavailable"] += 1;continue
        t = r["trial"]
        if t["afterCoverage"].get("truncated") or t["afterCoverage"].get("queryErrors"):
            trial["unavailable"] += 1; print(f"{p['index']}\tpost-trial coverage incomplete");continue
        selected = {s["id"]:s for s in t["selected"]}
        novel = sum(1 for i in t["applied"] if selected[i]["listMatch"] is False)
        verified = sum(c["verified"] for c in t["collapses"])
        preserved = t["controlsBefore"] == t["controlsAfter"] and t["restored"]["visible"] == t["restored"]["total"] == len(t["applied"])
        trial.update({"pairs":1,"selected":len(selected),"guardedApplied":len(t["applied"]),"nativeReferenceUnmatchedApplied":novel,"fullHeightReclaims":verified,"controlOrUndoFailures":int(not preserved),"referenceBefore":r["metrics"]["visibleAds"],"referenceAfter":t["after"]["visibleAds"],"gapsBefore":r["metrics"]["gapLike"],"gapsAfter":t["after"]["gapLike"]})
        print(f"{p['index']}\t{r['metrics']['visibleAds']} / {r['metrics']['gapLike']}→{t['after']['visibleAds']} / {t['after']['gapLike']}\t{len(t['applied'])} / {novel}\t{verified}\t{'pass' if preserved else 'FAIL'}")
    print("Controlled Standard trials:", dict(trial))
    print("Counts are weak reference ad-like units, not adjudicated paid ads; unmatched candidates are not proof that all lists miss them.")

if __name__ == "__main__":
    main()

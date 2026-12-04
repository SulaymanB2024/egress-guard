"""Nightly differential crawl: a rotating slice of the real-sites sample, labelled by behaviour, scored as fresh data.

Each night learn/idcrawl/crawl.mjs visits SLICE sites (lab/data/real-sites.json, then learn/idcrawl/sites.txt, one site
per registrable domain, the slice moving on by SLICE every night so the whole sample comes round every few nights). Each
site is loaded in profile A, revisited in A and loaded in profile B, and every value its requests carried is labelled
persistent, constant or ephemeral (see the crawl). The run lands in <learn dir>/idcrawl/<date>/ next to earlier runs, so
the identifier model's training set (learn/id_model.py) grows every night.

Before that night's data is ever trained on, it is a held-out test of the shipped model: the night's precision, recall
and F1 for the model (browser/core/id-model.js MODEL) and for the hand rules are written to the metrics table as
idmodel.* (a daily trend). Retraining and shipping a new model stays a reviewed change, not a nightly write into the
repository.

Guards: skipped (exit 0) with under 5 GB free or without node; the crawl gets MINUTES and stops starting new sites after
that, and a hard timeout backs it up; a failure here is this step's alone (learn/nightly.py runs the others).
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from learn import names, store

ROOT = Path(__file__).resolve().parent.parent
CRAWL = ROOT / "learn" / "idcrawl" / "crawl.mjs"
SAMPLES = (ROOT / "lab" / "data" / "real-sites.json", ROOT / "learn" / "idcrawl" / "sites.txt")
MODEL_JS = ROOT / "browser" / "core" / "id-model.js"
SLICE, MINUTES, MIN_FREE_GB = 25, 40, 5.0


def find_node() -> str | None:
    found = shutil.which("node")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/node", "/usr/local/bin/node", "~/.local/bin/node"):
        p = Path(candidate).expanduser()
        if p.exists():
            return str(p)
    return None


def sample(paths=SAMPLES) -> list[str]:
    """Every site in the samples, in order, one per registrable domain."""
    urls: list[str] = []
    for p in paths:
        if not p.exists():
            continue
        if p.suffix == ".json":
            urls += [s["url"] for s in json.loads(p.read_text()).get("sites", [])]
        else:
            urls += [line.strip() for line in p.read_text().splitlines() if line.strip() and not line.startswith("#")]
    seen, out = set(), []
    for u in urls:
        host = re.sub(r"^https?://", "", u).split("/")[0].lower()
        key = names.registrable(host) or host
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out


def tonight(sites: list[str], day: datetime.date, size: int = SLICE) -> list[str]:
    """The slice for `day`: SLICE consecutive sites, starting where the previous night stopped, wrapping round."""
    if not sites:
        return []
    size = min(size, len(sites))
    start = (day.toordinal() * size) % len(sites)
    return [sites[(start + i) % len(sites)] for i in range(size)]


def shipped_model(path: Path = MODEL_JS) -> dict | None:
    m = re.search(r"// <model>[^\n]*\n\s*const MODEL = (.*?);\n\s*// </model>", path.read_text(), flags=re.S)
    if not m or m.group(1).strip() == "null":
        return None
    return json.loads(m.group(1))


def score_run(run: Path, model: dict | None, min_len: int = 10) -> dict:
    """Precision, recall and F1 on one run's labelled values (persistent = identifier; constant and ephemeral = not)."""
    rows = []
    for line in (run / "tokens.jsonl").read_text().split("\n"):
        if not line:
            continue
        r = json.loads(line)
        if r["kind"] in ("persistent", "constant", "ephemeral") and r.get("len", min_len) >= min_len:
            rows.append(r)
    y = [r["kind"] == "persistent" for r in rows]

    def prf(pred):
        tp = sum(a and b for a, b in zip(pred, y))
        fp = sum(a and not b for a, b in zip(pred, y))
        fn = sum(b and not a for a, b in zip(pred, y))
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}

    out = {"rows": len(rows), "identifiers": sum(y),
           "identifier_parties": len({r["party"] for r in rows if r["kind"] == "persistent" and r["third"]}),
           "rule": prf([bool(r["heur"]) for r in rows])}
    if model and model.get("features") == json.loads((run / "run.json").read_text()).get("features"):
        from learn import id_model
        out["model"] = prf(id_model.predicted(rows, id_model.fitted_scores(model, rows), model["threshold"]))
    return out


def record_metrics(day: str, result: dict) -> None:
    values = [(day, "idmodel.rows", result["rows"]), (day, "idmodel.identifiers", result["identifiers"]),
              (day, "idmodel.identifier_parties", result["identifier_parties"])]
    for who in ("rule", "model"):
        for k, v in result.get(who, {}).items():
            values.append((day, f"idmodel.{who}_{k}", v))
    db = store.connect()
    try:
        with db:
            db.executemany("INSERT OR REPLACE INTO metrics(day, name, value) VALUES(?,?,?)", values)
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    free = store.free_gb()
    if free < MIN_FREE_GB:
        print(f"id crawl: {free:.1f} GB free, under {MIN_FREE_GB} GB; skipped", flush=True)
        return 0
    node = find_node()
    if not node:
        print("id crawl: node not found; skipped", flush=True)
        return 0
    day = datetime.date.today()
    sites = tonight(sample(), day)
    out = store.learn_dir() / "idcrawl" / day.isoformat()
    if (out / "tokens.jsonl").exists():
        print(f"id crawl: {out} already done", flush=True)
        return 0
    out.mkdir(parents=True, exist_ok=True)
    slice_file = out / "sites.txt"
    slice_file.write_text("\n".join(sites) + "\n")
    cmd = [node, str(CRAWL), "--sites", str(slice_file), "--shards", "3", "--minutes", str(MINUTES), "--out", str(out)]
    print(f"id crawl: {len(sites)} sites from {sites[0] if sites else '-'}", flush=True)
    try:
        code = subprocess.run(cmd, cwd=ROOT, timeout=(MINUTES + 15) * 60).returncode
    except subprocess.TimeoutExpired:
        print("id crawl: timed out", flush=True)
        return 1
    if code or not (out / "tokens.jsonl").exists():
        return code or 1
    result = score_run(out, shipped_model())
    record_metrics(day.isoformat(), result)
    print(f"id crawl: {json.dumps(result)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

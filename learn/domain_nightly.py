"""Nightly domain-risk run (a learn.nightly step): refresh reference data, gather this Mac's hosts, resolve what is
new, build point-in-time features, train and score in the uv training environment, apply the promotion policy and
record the numbers. Standard library only; the model step runs as a subprocess in learn/env.

    python3 -B -m learn.domain_nightly [--no-network] [--no-enrichment] [--evaluate CUTOFF] [--resolve-limit N]
"""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn import domain_features, domain_infra, domain_policy, domain_sources, store  # noqa: E402
from learn.domain_names import ancestors  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / "learn" / "env"
KEEP_RUNS = 7
SAMPLE_SIZE = 6000
SAMPLE_MAX_AGE = 7 * 86400


def uv_binary() -> str | None:
    for cand in (shutil.which("uv"), str(Path("~/.local/bin/uv").expanduser()), "/opt/homebrew/bin/uv",
                 "/usr/local/bin/uv"):
        if cand and Path(cand).exists():
            return cand
    return None


def run_model(args: list[str], timeout: int = 3600) -> int:
    uv = uv_binary()
    if not uv:
        print("uv not found; model step skipped", flush=True)
        return 1
    cmd = [uv, "run", "--quiet", "--project", str(ENV), "python", "-m", "learn.domain_model", *args]
    return subprocess.run(cmd, cwd=ROOT, timeout=timeout, stdout=subprocess.DEVNULL).returncode


def malware_sample(db, hosts: dict, now: float) -> list[str]:
    """List-only malware/phishing names the malware head learns from: kept for a week, then redrawn. Names the lists
    added recently (label history) come first, since they look most like tomorrow's new threats."""
    path = domain_sources.domain_dir() / "malware-sample.txt"
    if path.exists() and now - path.stat().st_mtime < SAMPLE_MAX_AGE:
        return [h for h in path.read_text().split() if h]
    kinds = domain_sources.MALWARE_KINDS
    recent = [d for (d,) in db.execute(
        "SELECT DISTINCT c.domain FROM list_changes c JOIN list_sources s ON s.source = c.source "
        f"WHERE c.change='add' AND s.kind IN ({','.join('?' * len(kinds))}) ORDER BY c.date DESC LIMIT ?",
        (*kinds, SAMPLE_SIZE // 2))]
    rest = domain_sources.sample_listed(domain_sources.label_sources(db), kinds, SAMPLE_SIZE - len(recent),
                                        seed=int(time.strftime("%Y%m%d", time.localtime(now))), exclude=hosts,
                                        prefer=domain_sources.nrd_snapshots())
    sample = sorted(set(recent) | set(rest))
    path.write_text("\n".join(sample) + "\n")
    return sample


def lead_times(db, report: dict) -> dict:
    """Days between the first night a candidate scored at or above its head's threshold and the day a list added it
    (from label history). Lead time against the lists is the measure of what learning adds."""
    out = {}
    for head, model in domain_policy.MODEL.items():
        thr = (report.get("heads", {}).get(head) or {}).get("threshold")
        if not thr:
            continue
        first = dict(db.execute("SELECT host, min(version) FROM predictions WHERE model=? AND score>=? GROUP BY host",
                                (model, thr["score"])).fetchall())
        leads = []
        for host, day in first.items():
            names = [host] + ancestors(host)
            row = db.execute(f"SELECT min(date) FROM list_changes WHERE change='add' AND date>? AND domain IN "
                             f"({','.join('?' * len(names))})", (day, *names)).fetchone()
            if row and row[0]:
                leads.append(float((date.fromisoformat(row[0]) - date.fromisoformat(day[:10])).days))
        leads.sort()
        out[head] = {"flagged": len(first), "later_listed": len(leads),
                     "median_lead_days": leads[len(leads) // 2] if leads else None,
                     "p10_lead_days": leads[len(leads) // 10] if leads else None}
    return out


def record_metrics(db, day: str, values: dict) -> None:
    with db:
        db.executemany("INSERT OR REPLACE INTO metrics(day, name, value) VALUES(?,?,?)",
                       [(day, k, float(v)) for k, v in values.items() if isinstance(v, (int, float)) and v == v])


def prune(directory: Path, pattern: str, keep: int) -> None:
    items = sorted(directory.glob(pattern))
    for old in items[:-keep] if keep else items:
        if old.is_dir():
            shutil.rmtree(old, ignore_errors=True)
        else:
            old.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--no-network", action="store_true", help="use cached reference data and resolutions only")
    ap.add_argument("--no-enrichment", action="store_true", help="disable external hostname enrichment even if configured")
    ap.add_argument("--enrichment-config", type=Path, help="local enrichment policy (default: domain/enrichment.json; absent = off)")
    ap.add_argument("--resolve-limit", type=int, default=20_000, help="new lookups per night")
    ap.add_argument("--evaluate", metavar="CUTOFF", help="also run the time-split evaluation at this date")
    ap.add_argument("--skip-model", action="store_true")
    args = ap.parse_args(argv)
    with closing(store.connect()) as db, closing(domain_sources.side_connect()) as side:
        return _run(args, db, side)


def _run(args, db, side) -> int:
    now = time.time()
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    work = domain_sources.domain_dir()
    # Never train from a leftover snapshot when today's input failed. A unique,
    # self-contained copy is read and retired before reference downloads begin.
    with tempfile.TemporaryDirectory(prefix=".ledger-input-", dir=work) as temporary:
        copy = Path(temporary) / "ledger.sqlite3"
        try:
            domain_sources.backup_sqlite(domain_sources.LEDGER, copy)
        except (sqlite3.Error, OSError, TimeoutError) as error:
            print(f"ledger snapshot unavailable ({type(error).__name__}); using DNS logs and learning store", flush=True)
            copy = None
        hosts = domain_sources.collect_hosts(copy, domain_sources.dns_log_paths(), db, side)
    if not args.no_network:
        for step in (domain_sources.refresh_nrd, domain_sources.refresh_tranco, domain_sources.refresh_ip2asn):
            try:
                print(f"{step.__name__}: {step(now)}", flush=True)
            except Exception as exc:  # noqa: BLE001 - stale reference data is better than no run
                print(f"{step.__name__} failed: {exc}", flush=True)
    sample = malware_sample(db, hosts, now)
    policy = domain_infra.EnrichmentPolicy()
    if not args.no_network and not args.no_enrichment:
        try:
            policy = domain_infra.load_enrichment_policy(args.enrichment_config or work / "enrichment.json")
        except (OSError, ValueError):
            # Fail closed without disabling local features/training or logging names, paths or resolver credentials.
            print("DNS enrichment disabled: invalid or unreadable local policy", flush=True)
    print("resolve:", domain_infra.resolve_batch(side, list(hosts) + sample, policy=policy, local_hosts=hosts,
                                                limit=args.resolve_limit, log=None), flush=True)
    tranco = domain_sources.load_tranco(work / "tranco-top-1m.csv.zip")
    asn = domain_infra.AsnDb(work / "ip2asn-combined.tsv.gz")
    sources = domain_sources.label_sources(db)
    listed_regs = set()
    index = domain_sources.ListIndex(sources, hosts)
    from learn.domain_names import psl
    for h in hosts:
        if index.listed_by(h):
            listed_regs.add(psl().registrable(h))
    brands = domain_features.protected_brands(hosts, listed_regs)
    brands_file = work / "brands.txt"  # local only: the sites this Mac uses are private
    brands_file.write_text("\n".join(brands) + "\n")
    brands_file.chmod(0o600)

    rows = domain_features.build_rows(hosts, sample, db=db, side=side, tranco=tranco, asn=asn, now=now, brands=brands)
    features = domain_features.write_rows(rows, work / f"features-{day}.jsonl.gz")
    candidates = sum(1 for r in rows if not r["sample"] and not r["sources"] and not r["enforced"] and not r["allowed"])
    print(f"features: {len(rows)} rows, {candidates} candidates", flush=True)
    metrics = {"domain_hosts": len(hosts), "domain_candidates": candidates}
    if not args.skip_model:
        out = work / f"model-{day}"
        if run_model(["score", "--features", str(features), "--out", str(out)]) != 0:
            print("model step failed", flush=True)
            record_metrics(db, day, metrics)
            return 1
        report = json.loads((out / "report.json").read_text())
        domain_policy.main(["--features", str(features), "--scores", str(out / "scores.json"),
                            "--report", str(out / "report.json"), "--brands", str(brands_file)])
        for head, info in report["heads"].items():
            oof = info.get("oof") or {}
            for key in ("pr_auc", "roc_auc", "recall_at_fpr_1%"):
                if key in oof:
                    metrics[f"domain_{head}_{key}"] = oof[key]
            if info.get("threshold"):
                metrics[f"domain_{head}_threshold"] = info["threshold"]["score"]
        for head, lt in lead_times(db, report).items():
            for key, value in lt.items():
                if value is not None:
                    metrics[f"domain_{head}_{key}"] = value
        metrics["domain_t3_hosts"] = len(store.read_feed("dns", "T3"))
        if args.evaluate:
            cut = time.mktime(time.strptime(args.evaluate, "%Y-%m-%d"))
            eval_rows = domain_features.build_rows(hosts, sample, db=db, side=side, tranco=tranco, asn=asn, now=now,
                                                   brands=brands, cutoff=cut)
            eval_file = domain_features.write_rows(eval_rows, work / f"features-eval-{args.evaluate}.jsonl.gz")
            run_model(["evaluate", "--features", str(eval_file), "--cutoff", args.evaluate, "--out", str(out),
                       "--per-list"], timeout=7200)
            eval_file.unlink(missing_ok=True)
    record_metrics(db, day, metrics)
    prune(work, "features-20??-??-??.jsonl.gz", KEEP_RUNS)
    prune(work, "model-20??-??-??", KEEP_RUNS)
    print(json.dumps(metrics), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

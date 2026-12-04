"""Weekly learning numbers and the local HTML report.

    python3 -B -m learn.metrics [--day YYYY-MM-DD] [--report PATH] [--no-report]

Runs nightly after learn.record_labels (learn/nightly.py). Each run writes rolling seven-day numbers for `day` into the
`metrics` table (one row per name, replaced on re-run), so the report can draw a weekly trend, and renders
<learn dir>/report.html (self-contained, no scripts, no network). The numbers answer the four questions of
docs/learning-system.md:

  getting through  weekly.unlisted_identifier_hosts / _requests: hosts no current list covers that received requests
                   carrying an identifier (from `observations`; a row counts when its features hold a positive number under
                   an identifier key, see IDENTIFIER_KEYS, and it was not all blocked)
  blocks by layer  weekly.blocks.<layer>, weekly.requests.<layer>
  what broke       weekly.feedback.<signal>
  lead time        weekly.promoted.*: for hosts our learned feeds promoted and still hold, how many days before (or after)
                   any list added them; hosts a list already carried when promoted claim no lead
  label history    labels.<source>.entries / .added_7d / .removed_7d for each live feed

and the latest saved backtests (python3 -B -m learn.backtest --save) are shown in the report with its caveats. Lead time of
a model against the lists comes from the backtest; the promoted-feed numbers are the live, forward-looking version of it
and fill in as promotions accumulate. Standard library only.
"""
from __future__ import annotations

import argparse
import html
import json
import sqlite3
import statistics
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from learn import labels as labels_mod
from learn import exposure, names, store
from learn.backtest import percentile

IDENTIFIER_KEYS = {"cookie_id", "cookie_ids", "id_cookie", "ids", "id_params", "identifiers", "identifier_count", "shared_id", "uid"}


def identifiers(features: dict | None) -> float:
    """How many identifier-carrying requests a feature blob records (0 when it records none)."""
    if not features:
        return 0.0
    total = 0.0
    for key, value in features.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        if key in IDENTIFIER_KEYS or key.startswith("id_") or key.endswith("_id"):
            total += max(value, 0)
    return total


def _since(day: str, days: int = 7) -> str:
    return (date.fromisoformat(day) - timedelta(days=days - 1)).isoformat()


def _covered(hosts: set[str], sources: list[str], lab: labels_mod.Labels, today: str) -> set[str]:
    """Hosts (of `hosts`) that any of the sources lists today, or whose parent it lists. One source in memory at a time."""
    covered: set[str] = set()
    for source in sources:
        if not lab.known_at(source, today):
            continue
        members = lab.membership(source, today)
        for host in hosts - covered:
            if any(p in members for p in names.parents(host)):
                covered.add(host)
    return covered


def live_sources(lab: labels_mod.Labels) -> list[str]:
    return [s for s in lab.sources(exclude_kinds=("benign",)) if not s.startswith("hist:")]


def getting_through(db: sqlite3.Connection, lab: labels_mod.Labels, day: str) -> dict:
    """Unlisted hosts that received identifiers in the seven days to `day`."""
    start = _since(day)
    per_host: dict[str, dict] = {}
    for host, actor, site, count, blocked, features in db.execute(
            "SELECT host, actor, site, count, blocked, features FROM observations WHERE day>=? AND day<=?", (start, day)):
        ids = identifiers(json.loads(features) if features else None)
        if ids <= 0 or count - blocked <= 0:
            continue
        h = per_host.setdefault(host, {"requests": 0, "identifiers": 0.0, "actors": set(), "sites": set()})
        h["requests"] += count - blocked
        h["identifiers"] += ids
        h["actors"].add(actor)
        if site:
            h["sites"].add(site)
    unlisted = set(per_host) - _covered(set(per_host), live_sources(lab), lab, day) if per_host else set()
    rows = sorted(({"host": h, **{k: (len(v) if isinstance(v, set) else v) for k, v in per_host[h].items()}} for h in unlisted),
                  key=lambda r: (-r["requests"], r["host"]))
    return {"hosts": len(unlisted), "requests": sum(r["requests"] for r in rows), "top": rows[:20], "observed": len(per_host)}


def by_layer(db: sqlite3.Connection, day: str) -> dict[str, dict[str, int]]:
    out = {layer: {"requests": 0, "blocks": 0} for layer in store.LAYERS}
    for layer, count, blocked in db.execute("SELECT layer, sum(count), sum(blocked) FROM observations WHERE day>=? AND day<=? GROUP BY layer", (_since(day), day)):
        out[layer] = {"requests": int(count or 0), "blocks": int(blocked or 0)}
    return out


def feedback_counts(db: sqlite3.Connection, day: str) -> dict[str, int]:
    start = datetime.combine(date.fromisoformat(_since(day)), datetime.min.time()).timestamp()
    end = datetime.combine(date.fromisoformat(day) + timedelta(days=1), datetime.min.time()).timestamp()
    out = {signal: 0 for signal in store.SIGNALS}
    for signal, n in db.execute("SELECT signal, count(*) FROM feedback WHERE ts>=? AND ts<? GROUP BY signal", (start, end)):
        out[signal] = n
    return out


def promoted_lead(db: sqlite3.Connection, lab: labels_mod.Labels) -> dict:
    """Lead of our promotions over the lists, for hosts whose latest action in a layer is a promotion."""
    latest: dict[tuple[str, str], tuple[float, str]] = {}
    for ts, host, layer, action in db.execute("SELECT ts, host, layer, action FROM promotions WHERE action IN ('promote','demote') ORDER BY ts"):
        latest[(host, layer)] = (ts, action)
    first_promoted: dict[str, float] = {}
    for (host, layer), (ts, action) in latest.items():
        if action == "promote":
            earliest = db.execute("SELECT min(ts) FROM promotions WHERE host=? AND layer=? AND action='promote'", (host, layer)).fetchone()[0]
            first_promoted[host] = min(first_promoted.get(host, earliest), earliest)
    out = {"hosts": len(first_promoted), "listed_later": 0, "already_listed": 0, "not_listed_yet": 0, "leads": []}
    if not first_promoted:
        return {**out, "median_days": None, "p10_days": None}
    live = live_sources(lab)
    chains = {host: names.parents(host) for host in first_promoted}
    idx = lab.index({p for chain in chains.values() for p in chain}, live)
    for host, ts in first_promoted.items():
        promoted_on = datetime.fromtimestamp(ts).date().isoformat()
        if any(idx.listed(p, promoted_on) for p in chains[host]):
            out["already_listed"] += 1
            continue
        later = [d for p in chains[host] if (d := idx.first_listed_after(p, promoted_on))]
        if later:
            out["listed_later"] += 1
            out["leads"].append((date.fromisoformat(min(later)) - date.fromisoformat(promoted_on)).days)
        else:
            out["not_listed_yet"] += 1
    leads = sorted(out["leads"])
    out["median_days"] = statistics.median(leads) if leads else None
    out["p10_days"] = percentile([float(v) for v in leads], 0.1)
    return out


def label_history(db: sqlite3.Connection, lab: labels_mod.Labels, day: str) -> list[dict]:
    start = _since(day)
    out = []
    for source in live_sources(lab):
        added, removed = db.execute("SELECT coalesce(sum(change='add'),0), coalesce(sum(change='remove'),0) FROM list_changes WHERE source=? AND date>=? AND date<=?",
                                    (source, start, day)).fetchone()
        row = db.execute("SELECT kind, baseline_date, last_snapshot, entries FROM list_sources WHERE source=?", (source,)).fetchone()
        out.append({"source": source, "kind": row[0], "since": row[1], "last": row[2], "entries": row[3], "added": added, "removed": removed})
    return out


def collect(db: sqlite3.Connection, day: str, lab: labels_mod.Labels | None = None) -> dict:
    lab = lab or labels_mod.Labels(db)
    layers, feedback = by_layer(db, day), feedback_counts(db, day)
    through, lead, history = getting_through(db, lab, day), promoted_lead(db, lab), label_history(db, lab, day)
    values: dict[str, float] = {"weekly.unlisted_identifier_hosts": through["hosts"], "weekly.unlisted_identifier_requests": through["requests"],
                                "weekly.promoted.hosts": lead["hosts"], "weekly.promoted.listed_later": lead["listed_later"],
                                "weekly.promoted.already_listed": lead["already_listed"], "weekly.promoted.not_listed_yet": lead["not_listed_yet"]}
    if lead["median_days"] is not None:
        values["weekly.promoted.lead_median_days"] = float(lead["median_days"])
    for layer, v in layers.items():
        values[f"weekly.blocks.{layer}"], values[f"weekly.requests.{layer}"] = v["blocks"], v["requests"]
    for signal, n in feedback.items():
        values[f"weekly.feedback.{signal}"] = n
    for h in history:
        values[f"labels.{h['source']}.entries"] = h["entries"] or 0
        values[f"labels.{h['source']}.added_7d"], values[f"labels.{h['source']}.removed_7d"] = h["added"], h["removed"]
    return {"day": day, "values": values, "through": through, "layers": layers, "feedback": feedback, "lead": lead, "labels": history}


def write_metrics(db: sqlite3.Connection, data: dict) -> None:
    with db:
        db.executemany("INSERT OR REPLACE INTO metrics(day, name, value) VALUES(?,?,?)", [(data["day"], k, float(v)) for k, v in data["values"].items()])


def trend(db: sqlite3.Connection, name: str, day: str, weeks: int = 8) -> list[tuple[str, float | None]]:
    out = []
    for i in range(weeks - 1, -1, -1):
        d = (date.fromisoformat(day) - timedelta(days=7 * i)).isoformat()
        row = db.execute("SELECT value FROM metrics WHERE day=? AND name=?", (d, name)).fetchone()
        out.append((d, row[0] if row else None))
    return out


def latest_backtests(directory: Path | None = None) -> list[dict]:
    """The newest readable saved backtest for each target set, newest first."""
    directory = directory or store.learn_dir() / "backtests"
    out, seen = [], set()
    for path in sorted(directory.glob("*.json"), reverse=True) if directory.is_dir() else []:
        try:
            result = {**json.loads(path.read_text()), "_file": path.name}
        except (OSError, ValueError):
            continue
        key = tuple(result.get("targets", ()))
        if key not in seen:
            seen.add(key)
            out.append(result)
    return out


# --- the page ----------------------------------------------------------------------------------------------------

CSS = """
:root{--paper:#f5f5ef;--raised:#fbfbf7;--ink:#182721;--muted:#56645d;--line:#dcddd3;--forest:#19382e;--protected:#235843;--reduced:#82521d;--threat:#913f37;
--sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",system-ui,sans-serif;--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--paper:#0f1713;--raised:#17221d;--ink:#e6e8df;--muted:#9aa69f;--line:#26332c;--forest:#9fd3bb;--protected:#7fc9a3;--reduced:#d9a45f;--threat:#e08a7f;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:14px/20px var(--sans)}
main{max-width:960px;margin:0 auto;padding:24px 16px 48px}
.eyebrow{font:12px/16px var(--mono);letter-spacing:.04em;text-transform:uppercase;color:var(--muted);margin:0 0 4px}
h1{font-size:24px;line-height:30px;margin:0 0 4px}h3{font-size:14px;line-height:20px;margin:16px 0 0}h2{font-size:16px;line-height:22px;margin:32px 0 4px}p{margin:4px 0}.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:20px 0 0}
.card{background:var(--raised);border-radius:10px;padding:14px 16px;box-shadow:0 0 0 .5px var(--line)}
.card b{display:block;font-size:28px;line-height:36px;font-weight:600}.card span{color:var(--muted)}
.table{overflow-x:auto;margin-top:8px}table{border-collapse:collapse;width:100%;min-width:520px}
th,td{text-align:left;padding:6px 10px 6px 0;border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600;color:var(--muted);font-size:12px}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.host{font-family:var(--mono);font-size:13px;word-break:break-all}
.good{color:var(--protected)}.warn{color:var(--reduced)}.bad{color:var(--threat)}
"""


def _n(value, digits: int = 0) -> str:
    return "—" if value is None else f"{value:,.{digits}f}"


def render(db: sqlite3.Connection, data: dict, backtests: list[dict] | None) -> str:
    e = html.escape
    day, through, lead = data["day"], data["through"], data["lead"]
    blocks = sum(v["blocks"] for v in data["layers"].values())
    requests = sum(v["requests"] for v in data["layers"].values())
    feedback_total = sum(data["feedback"].values())
    watching = requests > 0
    cards = [
        ("Unlisted hosts receiving identifiers", _n(through["hosts"]) if watching else "—",
         f"{_n(through['requests'])} requests in 7 days" if watching else "no layer is writing observations yet"),
        ("Blocked in 7 days", _n(blocks) if watching else "—", f"of {_n(requests)} requests" if watching else "waiting for observations"),
        ("Breakage signals", _n(feedback_total), "allow, undo, pause, relax and the rest, 7 days"),
        ("Promoted hosts ahead of the lists", _n(lead["median_days"], 0) + " days" if lead["median_days"] is not None else "—",
         f"median over {lead['listed_later']} listed later" if lead["listed_later"] else f"{lead['hosts']} promoted, none listed yet"),
    ]
    out = ["<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>",
           f"<title>Egress Guard learning report {e(day)}</title><style>{CSS}</style><main>",
           f"<p class=eyebrow>Egress Guard · learning · local only</p><h1>Learning report</h1><p class=muted>Week ending {e(day)}. "
           f"Generated {e(datetime.now().strftime('%Y-%m-%d %H:%M'))} from the store on this Mac; nothing here leaves it.</p>",
           "<div class=cards>" + "".join(f"<div class=card><span>{e(t)}</span><b>{e(v)}</b><span>{e(s)}</span></div>" for t, v, s in cards) + "</div>"]
    out.append(exposure.report_section())

    out.append("<h2>Still getting through</h2><p class=muted>Hosts no current list covers that received requests carrying an identifier.</p>")
    if through["top"]:
        out.append("<div class=table><table><tr><th>Host<th class=n>Requests<th class=n>Identifiers<th class=n>Apps / sites</tr>" + "".join(
            f"<tr><td class=host>{e(r['host'])}<td class=n>{r['requests']:,}<td class=n>{r['identifiers']:,.0f}<td class=n>{r['actors']} / {r['sites']}</tr>" for r in through["top"]) + "</table></div>")
    else:
        out.append(f"<p>{'Nothing: every identifier-carrying host seen this week is already on a list.' if watching else 'No observations yet.'}</p>")

    out.append("<h2>Blocks by layer</h2><div class=table><table><tr><th>Layer<th class=n>Requests<th class=n>Blocked<th class=n>Share</tr>" + "".join(
        f"<tr><td>{e(layer)}<td class=n>{v['requests']:,}<td class=n>{v['blocks']:,}<td class=n>{(v['blocks'] / v['requests'] if v['requests'] else 0):.1%}</tr>"
        for layer, v in data["layers"].items()) + "</table></div>")

    seen = {k: v for k, v in data["feedback"].items() if v}
    out.append("<h2>What broke</h2>" + (
        "<div class=table><table><tr><th>Signal<th class=n>7 days</tr>" + "".join(f"<tr><td>{e(k)}<td class=n>{v:,}</tr>" for k, v in seen.items()) + "</table></div>"
        if seen else "<p>No feedback signals this week.</p>"))

    out.append("<h2>Lead over the lists, promoted feeds</h2>")
    if lead["hosts"]:
        out.append(f"<p>{lead['hosts']:,} hosts promoted and held: {lead['listed_later']:,} listed later, {lead['already_listed']:,} already listed when promoted "
                   f"(no lead claimed), {lead['not_listed_yet']:,} not listed yet. Median lead {_n(lead['median_days'])} days, p10 {_n(lead['p10_days'])}.</p>")
    else:
        out.append("<p>No host has been promoted yet. This fills in as shadow decisions are promoted to the learned feeds.</p>")

    backtests = backtests or []
    if backtests:
        out.append("<h2>Backtest lead time</h2><p class=muted>Lead is days between the first flag and the list adding the domain, over domains a list added "
                   "in the 90 days after each date (overlapping windows). The conservative pair counts only flags made before the snapshot preceding the "
                   "add, so it is the safer claim where snapshots are far apart.</p>")
    for backtest in backtests:
        out.append(f"<h3>{e(', '.join(backtest['targets']))}</h3><p class=muted>{backtest['fpr_target']:.1%} false positives on the benign set "
                   f"{e(backtest['benign_set'])}, {len(backtest['dates'])} dates, {e(backtest['_file'])}. Visibility: {e(backtest.get('visibility', ''))}.</p>")
        rows = []
        for name, p in backtest["pooled"].items():
            ld, lc, nv = p["lead_days"], p["lead_days_conservative"], p["novel_owner"]
            pct = lambda x: "—" if x is None else f"{x:.1%}"  # noqa: E731
            rows.append(f"<tr><td>{e(name)}<td class=n>{p['test']:,}<td class=n>{pct(p['recall'])}<td class=n>{pct(p['fpr'])}<td class=n>{_n(ld['median'])} / {_n(ld['p10'])}"
                        f"<td class=n>{pct(p['recall_conservative'])}<td class=n>{_n(lc['median'])} / {_n(lc['p10'])}<td class=n>{pct(nv['recall'])}</tr>")
        out.append("<div class=table><table><tr><th>Scorer<th class=n>New domains<th class=n>Recall<th class=n>FPR<th class=n>Lead median / p10<th class=n>Conservative recall<th class=n>Conservative lead<th class=n>New-owner recall</tr>"
                   + "".join(rows) + "</table></div>")
        for item in backtest.get("unavailable", []):
            out.append(f"<p class=muted>Not available: {e(item)}</p>")
    if not backtests:
        out.append("<h2>Backtest lead time</h2><p>No backtest saved yet: <code>python3 -B -m learn.backtest --save</code>.</p>")

    out.append("<h2>Label history</h2><div class=table><table><tr><th>Feed<th>Kind<th class=n>Entries<th class=n>Added 7 d<th class=n>Removed 7 d<th>Since</tr>" + "".join(
        f"<tr><td>{e(h['source'])}<td>{e(h['kind'])}<td class=n>{h['entries'] or 0:,}<td class=n>{h['added']:,}<td class=n>{h['removed']:,}<td>{e(h['since'] or '')}</tr>"
        for h in data["labels"]) + "</table></div>")
    weeks = trend(db, "weekly.unlisted_identifier_hosts", day)
    if any(v is not None for _, v in weeks):
        out.append("<h2>Weekly trend</h2><div class=table><table><tr><th>Week ending" + "".join(f"<th class=n>{e(d[5:])}" for d, _ in weeks) + "</tr><tr><td>Unlisted hosts with identifiers"
                   + "".join(f"<td class=n>{_n(v)}" for _, v in weeks) + "</tr></table></div>")
    out.append("</main>")
    return "".join(out)


def write_report(path: Path, page: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(page)
    tmp.replace(path)
    path.chmod(0o600)
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--day", default=store.today(), help="the week ends on this date (default: today)")
    parser.add_argument("--report", type=Path, default=None, help="where to write the HTML report (default: <learn dir>/report.html)")
    parser.add_argument("--no-report", action="store_true")
    args = parser.parse_args(argv)
    db = store.connect()
    data = collect(db, args.day)
    write_metrics(db, data)
    print(f"metrics {args.day}: {len(data['values'])} values; unlisted hosts with identifiers {data['through']['hosts']}, "
          f"blocks {sum(v['blocks'] for v in data['layers'].values())}, feedback {sum(data['feedback'].values())}, promoted {data['lead']['hosts']}")
    if not args.no_report:
        print(write_report(args.report or store.learn_dir() / "report.html", render(db, data, latest_backtests())))
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Point-in-time feature rows for every host this Mac contacted (plus a sample of list-only names for the heads with
few local positives). Standard library only; the model step reads the rows from a gzip JSON-lines file.

Each row holds
  f   model features: name shape, DGA-likeness, registration age at first sight, popularity, look-alikes,
      infrastructure and same-owner siblings. Nothing that depends on whether a layer already blocked the host
      (blocked hosts behave differently because they are blocked; a model would learn the blocking, not the host).
  ev  evidence for the promotion policy's second signal (behaviour, infrastructure neighbours, NRD + look-alike).
  y_* labels from today's lists (or the lists on a past date, for backtests), and the enforcement state.
"""
from __future__ import annotations

import gzip
import json
import math
import time
from pathlib import Path
from typing import Iterable

from learn import domain_infra, domain_names, domain_sources
from learn.domain_names import BigramModel, LookalikeIndex, lexical, psl

DAY = 86400.0
NRD_HORIZON = 35  # the oldest NRD window, in days
BROWSER_HINTS = ("chrome", "firefox", "safari", "webkit", "system proxy", "arc", "brave", "edge")
# Major banks, cards and payment services; matched against what this Mac actually uses, so only the owner's own
# show up as protected brands. Generic on purpose: the owner's choices are never written into the code.
FINANCE = frozenset("""chase.com bankofamerica.com wellsfargo.com citi.com citibank.com capitalone.com usbank.com pnc.com
truist.com tdbank.com schwab.com fidelity.com vanguard.com americanexpress.com discover.com paypal.com venmo.com ally.com
sofi.com robinhood.com coinbase.com etrade.com morganstanley.com goldmansachs.com marcus.com usaa.com navyfederal.org
regions.com key.com huntington.com citizensbank.com fifththird.com mtb.com bmo.com santander.com hsbc.com barclays.com
barclaycardus.com synchrony.com mysynchrony.com chime.com cash.app squareup.com stripe.com wise.com zellepay.com
apple.com icloud.com google.com microsoft.com live.com amazon.com""".split())


def protected_brands(hosts: dict, excluded: set[str], top: int = 150, min_days: int = 4) -> list[str]:
    """Registrable domains this Mac uses most (distinct days, then contacts) plus the finance brands it uses."""
    days: dict[str, set] = {}
    count: dict[str, int] = {}
    for h, r in hosts.items():
        reg = psl().registrable(h)
        if reg in excluded:
            continue
        days.setdefault(reg, set()).update(r["days"])
        count[reg] = count.get(reg, 0) + r["count"]
    ranked = sorted((reg for reg in days if len(days[reg]) >= min_days),
                    key=lambda reg: (-len(days[reg]), -count[reg], reg))
    used = [reg for reg in ranked[:top]]
    used += sorted(reg for reg in days if reg in FINANCE and reg not in used)
    return used


def dga_model(tranco: dict[str, int], hosts: Iterable[str], limit: int = 100_000) -> BigramModel:
    """Bigram model of ordinary labels: Tranco's top registrable labels, else this Mac's own registrable labels."""
    labels = [psl().split(d)[1] for d, rank in tranco.items() if rank <= limit]
    if len(labels) < 1000:
        labels = [psl().split(h)[1] for h in hosts]
    return BigramModel.fit(x for x in labels if x)


def _days_between(a: float, b_date: str) -> float:
    return (a - time.mktime(time.strptime(b_date, "%Y-%m-%d"))) / DAY


def sibling_features(hosts: Iterable[str], index) -> dict[str, dict]:
    """Same-owner siblings: share of other hosts under the same registrable domain that a list names by an entry
    that does not also cover this host (so a listed parent domain doesn't make every child trivially 'sibling-listed')."""
    by_reg: dict[str, list[str]] = {}
    for h in hosts:
        by_reg.setdefault(psl().registrable(h), []).append(h)
    out = {}
    for reg, members in by_reg.items():
        entries = {}
        for h in members:
            covering = [a for a in [h] + domain_names.ancestors(h) if a in index.found]
            entries[h] = covering
        for h in members:
            mine = set([h] + domain_names.ancestors(h))
            n = len(members) - 1
            t = m = 0
            for s in members:
                if s == h:
                    continue
                if any(e not in mine for e in entries[s]):  # listed by an entry that doesn't cover h
                    hs = {src for e in entries[s] if e not in mine for src in index.found[e]}
                    kinds = {index.sources[x] for x in hs}
                    t += any(k in domain_sources.TRACKER_KINDS for k in kinds)
                    m += any(k in domain_sources.MALWARE_KINDS for k in kinds)
            out[h] = {"sib_n": n, "sib_listed_tracker": t / n if n else float("nan"),
                      "sib_listed_malware": m / n if n else float("nan"), "sib_any_tracker": int(t > 0),
                      "sib_any_malware": int(m > 0)}
    return out


def behaviour_evidence(rec: dict | None) -> dict:
    """Signals of tracking behaviour seen on this Mac. Used by the promotion policy only, never as model input."""
    if not rec:
        return {"days": 0, "processes": 0, "sites": 0, "http_n": 0, "http_beacon": 0.0, "obs_beacon": 0.0,
                "browser": 0}
    http = rec["http"]
    n = http["n"]
    beacon_http = (http["beacon_path"] + http["s204"] + http["tiny"]) / (3 * n) if n else 0.0
    obs = rec["obs"]
    return {
        "days": len(rec["days"]), "processes": len(rec["processes"]), "sites": len(rec["sites"]),
        "http_n": n, "http_beacon": round(beacon_http, 3), "http_post": round(http["post"] / n, 3) if n else 0.0,
        "obs_beacon": round(obs["beacon"] / obs["requests"], 3) if obs["requests"] else 0.0,
        "obs_requests": obs["requests"],
        "browser": int(any(any(b in p.lower() for b in BROWSER_HINTS) for p in rec["processes"])),
    }


def build_rows(hosts: dict, sample: Iterable[str], *, db, side, tranco: dict[str, int], asn: domain_infra.AsnDb,
               now: float | None = None, label_date: str | None = None, cutoff: float | None = None,
               compiled: Path | None = None, allowed: Path | None = None, brands: list[str] | None = None) -> list[dict]:
    """Feature rows for this Mac's hosts and the list-only sample.

    label_date: label the rows with the lists as they were on that date (baseline plus recorded changes).
    cutoff: for a time split, neighbour and sibling features only use the labels of hosts first seen before it."""
    now = now or time.time()
    sample = [h for h in dict.fromkeys(sample) if h not in hosts]
    universe = list(hosts) + sample
    sources = domain_sources.label_sources(db)
    index = domain_sources.ListIndex(sources, universe, as_of=label_date, db=db)
    infra = domain_infra.load_infra(side)
    targets = {c for h in universe for c in infra.get(h, {}).get("cnames", [])}
    target_index = domain_sources.ListIndex(sources, targets, as_of=label_date, db=db)
    enforced = domain_sources.CompiledList(compiled or domain_sources.DNS_LISTS / "blocked-names.txt", universe)
    allow = domain_sources.CompiledList(allowed or domain_sources.DNS_LISTS / "allowed-names.txt", universe)
    heads = {h: index.heads(h) for h in universe}

    regs = {h: psl().registrable(h) for h in universe}
    domain_sources.match_registration(side, set(regs.values()))
    reg_est = {r: (lo, hi, dga) for r, lo, hi, dga in side.execute("SELECT registrable, reg_lo, reg_hi, dga FROM reg_estimate")}
    coverage = domain_sources.nrd_coverage_start()
    coverage_ts = time.mktime(time.strptime(coverage, "%Y-%m-%d")) if coverage else None

    listed_regs = {regs[h] for h in universe if heads[h]["sources"]}
    brand_set = brands if brands is not None else protected_brands(hosts, listed_regs)
    looks = LookalikeIndex(brand_set)
    bigram = dga_model(tranco, hosts)

    def first_seen(h):
        r = hosts.get(h)
        return r["first_seen"] if r else now

    known = {h: {"tracker": heads[h]["tracker"], "malware": heads[h]["malware"]} for h in universe
             if cutoff is None or first_seen(h) < cutoff or h not in hosts}

    def cname_listed(h):
        hops = infra.get(h, {}).get("cnames", [])
        out = {"tracker": 0, "malware": 0}
        for c in hops:
            hd = target_index.heads(c)
            out["tracker"] |= hd["tracker"]
            out["malware"] |= hd["malware"]
        return out

    neigh = domain_infra.neighbour_features(universe, infra, asn, psl().registrable, known, cname_listed)

    class _Known:  # sibling features see only labels known at the cutoff
        def __init__(self):
            self.sources = index.sources
            keep = set(known)
            self.found = {k: v for k, v in index.found.items()
                          if k in keep or k not in hosts or cutoff is None}
    sib = sibling_features(universe, _Known() if cutoff is not None else index)

    rows = []
    for h in universe:
        rec = hosts.get(h)
        seen = first_seen(h)
        reg = regs[h]
        sub, sld, suffix = psl().split(h)
        f = lexical(h)
        f["dga_bigram"] = bigram.score(sld)
        f["sub_bigram"] = bigram.score(sub.split(".")[0]) if sub else float("nan")
        est = reg_est.get(reg)
        covered = coverage_ts is not None and seen - NRD_HORIZON * DAY >= coverage_ts
        age = float("nan")
        if est and est[1]:
            mid = (time.mktime(time.strptime(est[0], "%Y-%m-%d")) + time.mktime(time.strptime(est[1], "%Y-%m-%d"))) / 2
            if mid <= seen + DAY:
                age = max(0.0, (seen - mid) / DAY)
        # No "unknown" state in the model: whether the NRD snapshots reach back far enough differs between the
        # list-only sample and this Mac's older hosts, so a missing-value pattern would identify the sample.
        young = int(age == age and age < 30)
        f.update({"nrd_age": age if young else float("nan"), "nrd_young": young,
                  "hagezi_dga": int(bool(est and est[2])) if young else 0})
        rank = tranco.get(reg)
        f["tranco_log_rank"] = math.log10(rank) if rank else float("nan")
        f["tranco_host"] = int(h in tranco)
        lk = looks.match(h)
        brand = lk.pop("lookalike_brand")
        f.update(lk)
        f.update({k: v for k, v in neigh.get(h, {"resolved": 0}).items() if k != "asn"})
        f.update(sib.get(h, {}))
        hd = heads[h]
        ev = behaviour_evidence(rec)
        nb = neigh.get(h, {})
        ev.update({"nrd_young": bool(young), "nrd_covered": bool(covered), "lookalike": bool(lk["lookalike"]), "brand": brand,
                   "cname_hop_tracker": nb.get("cname_hop_listed_tracker", 0),
                   "cname_hop_malware": nb.get("cname_hop_listed_malware", 0),
                   "ip_listed_tracker": nb.get("ip_listed_tracker"), "ip_listed_malware": nb.get("ip_listed_malware"),
                   "ip_peers": nb.get("ip_peers", 0), "asn": nb.get("asn", 0), "sinkholed": nb.get("sinkholed", 0),
                   "rcode": nb.get("rcode"),
                   "tranco_rank": rank or 0})
        rows.append({
            "host": h, "reg": reg, "first_seen": seen, "sample": rec is None,
            "channels": sorted(rec["sources"]) if rec else [],
            "y_tracker": hd["tracker"], "y_malware": hd["malware"], "sources": hd["sources"],
            "enforced": int(enforced.match(h)), "allowed": int(allow.match(h)),
            "f": f, "ev": ev,
        })
    return rows


def write_rows(rows: list[dict], path: Path) -> Path:
    tmp = path.with_name(path.name + ".tmp")
    with gzip.open(tmp, "wt") as out:
        for row in rows:
            out.write(json.dumps(row, separators=(",", ":"), allow_nan=True) + "\n")
    tmp.replace(path)
    return path


def read_rows(path: Path) -> list[dict]:
    with gzip.open(path, "rt") as handle:
        return [json.loads(line) for line in handle]

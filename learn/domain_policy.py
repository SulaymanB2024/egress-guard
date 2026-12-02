"""Promotion policy for the domain learner: shadow every scored candidate (T0), and publish the DNS learned feed
(T3) only for hosts that clear the head's calibrated threshold AND show a second, independent signal, and that no
safety rule protects. Standard library only.

Second signals (any one):
  behaviour      seen third-party on 3+ sites, or beacon-type traffic (store observations or plain-HTTP requests)
  infrastructure a CNAME hop the lists name, or an address shared mostly with listed hosts on small infrastructure
  nrd+lookalike  registered less than 30 days before this Mac first saw it AND a look-alike of a site this Mac uses

Never promoted: sign-in, payment, OS-update, certificate and fraud-check hosts; the registrable domains this Mac uses
most and its banks (first-party infrastructure); anything allowed, excepted, demoted or with user feedback; popular
registrable domains (Tranco top 10k). A head with no threshold that reaches the target precision promotes nothing.
The first promotion waits for a person to review the would-block list (--approve).
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn import store  # noqa: E402
from learn.domain_names import ancestors, psl  # noqa: E402

MODEL = {"tracker": "domain-tracker", "malware": "domain-malware"}
SHADOW_FLOOR = 0.10         # T0 rows are written for candidates at or above this calibrated score
MAX_NEW_PER_RUN = 100       # new T3 hosts a single run may add
HYSTERESIS = 0.8            # a promoted host stays while its score is at least this share of the threshold
POPULAR_RANK = 10_000
SMALL_INFRA = 50            # an address shared by more hosts than this is shared hosting/CDN, not a neighbourhood

SENSITIVE = re.compile(
    r"(?:^|[.\-_])(?:log-?in|sign-?in|signon|sso|auth\w*|oauth\d?|openid|idp|identity|id|accounts?|passport|okta|duo|"
    r"onelogin|mfa|2fa|otp|verify|pay|payments?|checkout|billing|invoice|wallet|card|cards|bank|banking|stripe|paypal|"
    r"braintree|adyen|klarna|affirm|afterpay|plaid|update|updates|swupdate|softwareupdate|upgrade|download|dl|"
    r"ocsp\d?|crl\d?|pki|certs?|acme|captcha|recaptcha|hcaptcha|turnstile|challenges?|arkoselabs|funcaptcha|"
    r"perimeterx|px-cdn|px-cloud|datadome|kount|sift|siftscience|forter|riskified|signifyd|threatmetrix|"
    r"online-metrix|iovation|seon|fraud|antifraud|risk|riskid|fingerprintjs|bot-?detect\w*|px-client|humansecurity|"
    r"consent|cmp|cookielaw|onetrust|cookiebot|cookieyes|trustarc|didomi|usercentrics|privacy-mgmt|sourcepoint|"
    r"osano|termly|hs-banner|privacy)(?:$|[.\-_\d])")
SENSITIVE_REGISTRABLES = frozenset("""
apple.com icloud.com mzstatic.com cdn-apple.com apple-cloudkit.com microsoft.com windowsupdate.com live.com
microsoftonline.com msftauth.net msauth.net office.com google.com gstatic.com googleapis.com gvt1.com gvt2.com
mozilla.org mozilla.net digicert.com letsencrypt.org lencr.org sectigo.com globalsign.com entrust.net identrust.com
usertrust.com comodoca.com godaddy.com pki.goog amazontrust.com stripe.com stripe.network paypal.com paypalobjects.com
braintreegateway.com adyen.com klarna.com plaid.com okta.com auth0.com duosecurity.com onelogin.com 1password.com
hcaptcha.com recaptcha.net arkoselabs.com funcaptcha.com perimeterx.net px-cloud.net datadome.co kount.net sift.com
forter.com riskified.com signifyd.com online-metrix.net iovation.com seon.io cloudflare.com challenges.cloudflare.com
px-client.net px-cdn.net perimeterx.com humansecurity.com cookielaw.org onetrust.com cookiebot.com trustarc.com
consensu.org privacy-mgmt.com usercentrics.eu didomi.io
""".split())


def safety_hosts() -> frozenset:
    """The DNS builder's built-in safety hosts, when its checkout is present."""
    try:
        sys.path.insert(0, str(Path("~/Projects/CodexWork/egress-guard-dns").expanduser()))
        import build_lists  # type: ignore
        return frozenset(build_lists.SAFETY_HOSTS)
    except Exception:  # noqa: BLE001 - optional; the patterns above cover the same hosts
        return frozenset()
    finally:
        sys.path.pop(0)


def sensitive(host: str) -> bool:
    reg = psl().registrable(host)
    return reg in SENSITIVE_REGISTRABLES or bool(SENSITIVE.search(host))


def feedback_hosts(db: sqlite3.Connection) -> set[str]:
    return {h for (h,) in db.execute("SELECT DISTINCT host FROM feedback")}


def demoted_hosts(db: sqlite3.Connection) -> set[str]:
    return {h for (h,) in db.execute("SELECT DISTINCT host FROM promotions WHERE action='demote'")}


def promoted_hosts(db: sqlite3.Connection, layer: str = "dns", tier: str = "T3") -> set[str]:
    """Hosts whose latest promotion row for this layer and tier is a promote."""
    latest: dict[str, str] = {}
    for host, action in db.execute("SELECT host, action FROM promotions WHERE layer=? AND tier=? ORDER BY ts",
                                   (layer, tier)):
        latest[host] = action
    return {h for h, a in latest.items() if a == "promote"}


def raw_allow(state: Path) -> set[str]:
    out: set[str] = set()
    for name in ("allow.txt",):
        try:
            out |= {ln.strip().lower().lstrip("=").rstrip(".") for ln in (state / name).read_text().splitlines()
                    if ln.strip() and not ln.startswith("#")}
        except OSError:
            pass
    try:
        data = json.loads((state / "tracker-exceptions.json").read_text())
        items = data.get("exceptions", data) if isinstance(data, dict) else data
        if isinstance(items, dict):
            out |= {str(k).lower() for k in items}
        elif isinstance(items, list):
            out |= {str(x.get("host") if isinstance(x, dict) else x).lower() for x in items}
    except (OSError, ValueError, AttributeError):
        pass
    return out


def covered(host: str, names: set[str]) -> bool:
    return host in names or any(a in names for a in ancestors(host))


def second_signal(head: str, ev: dict) -> str | None:
    """The independent evidence a promotion needs, or None."""
    if ev.get("sites", 0) >= 3:
        return f"behaviour: third-party on {ev['sites']} sites"
    if ev.get("obs_requests", 0) >= 5 and ev.get("obs_beacon", 0) >= 0.5:
        return f"behaviour: beacon-type share {ev['obs_beacon']:.2f}"
    if ev.get("http_n", 0) >= 3 and ev.get("http_beacon", 0) >= 0.5:
        return f"behaviour: beacon-like plain-HTTP requests ({ev['http_n']})"
    if ev.get(f"cname_hop_{head}"):
        return "infrastructure: CNAME to a listed name"
    share = ev.get(f"ip_listed_{head}")
    if share is not None and share == share and share >= 0.5 and 2 <= ev.get("ip_peers", 0) <= SMALL_INFRA:
        return f"infrastructure: shares addresses with listed hosts ({share:.0%} of {ev['ip_peers']})"
    if ev.get("nrd_young") and ev.get("lookalike"):
        return f"nrd+lookalike: new domain resembling {ev.get('brand') or 'a used site'}"
    return None


def decide(rows: list[dict], scores: dict, report: dict, *, brands: set[str], allow: set[str], feedback: set[str],
           demoted: set[str], promoted: set[str], safety: frozenset = frozenset()) -> dict:
    """Pure decision: shadow rows, hosts to keep or add in T3, and why each candidate was held back."""
    thresholds = {h: (report["heads"].get(h) or {}).get("threshold") for h in MODEL}
    shadow, keep, new, held = [], [], [], {}
    for row in rows:
        host = row["host"]
        if row["sample"]:
            continue
        candidate = not row["sources"] and not row["enforced"] and not row["allowed"]
        s = scores.get(host, {})
        best = None
        for head in MODEL:
            p = (s.get(head) or {}).get("p")
            if p is None or not candidate:
                continue
            if p >= SHADOW_FLOOR:
                shadow.append((head, host, p, s[head].get("why", "")))
            thr = thresholds[head]
            if not thr:
                continue
            bar = thr["score"] * (HYSTERESIS if host in promoted else 1.0)
            if p >= bar and (best is None or p > best[1]):
                best = (head, p)
        if host in promoted and (best is None or not candidate):
            held[host] = "dropped: " + ("now on a list or allowed" if not candidate else "score fell below threshold")
            continue
        if best is None:
            continue
        head, p = best
        reason = None
        if host in feedback or covered(host, feedback):
            reason = "user feedback"
        elif host in demoted:
            reason = "demoted before"
        elif covered(host, allow) or host in safety:
            reason = "allowed"
        elif sensitive(host):
            reason = "sign-in, payment, update, certificate or fraud-check host"
        elif row["reg"] in brands:
            reason = "first-party infrastructure of a site this Mac uses"
        elif 0 < row["ev"].get("tranco_rank", 0) <= POPULAR_RANK:
            reason = "popular registrable domain"
        elif row["ev"].get("rcode") == 3:
            reason = "no longer resolves (nothing to block)"
        signal = second_signal(head, row["ev"])
        if reason is None and signal is None:
            reason = "no second signal"
        if reason:
            held[host] = f"dropped: {reason}" if host in promoted else reason
            continue
        entry = {"host": host, "head": head, "p": p, "signal": signal, "why": s[head].get("why", "")}
        (keep if host in promoted else new).append(entry)
    new.sort(key=lambda e: -e["p"])
    return {"shadow": shadow, "keep": keep, "new": new[:MAX_NEW_PER_RUN], "held": held,
            "over_cap": max(0, len(new) - MAX_NEW_PER_RUN), "thresholds": thresholds}


def apply(db: sqlite3.Connection, decision: dict, *, version: str, approve: bool) -> dict:
    """Write T0 predictions and promotion rows; publish learned-dns-T3. New promotions need a prior approved run."""
    now = time.time()
    first = not db.execute("SELECT 1 FROM promotions WHERE layer='dns' AND tier='T3' AND action='promote' LIMIT 1").fetchone()
    may_promote = approve or not first
    with db:
        db.executemany("INSERT OR REPLACE INTO predictions(model, version, host, score, tier, reasons, created) "
                       "VALUES(?,?,?,?,?,?,?)",
                       [(MODEL[h], version, host, round(p, 5), "T0", why, now) for h, host, p, why in decision["shadow"]])
        promoted_now = {e["host"] for e in decision["keep"]}
        if may_promote:
            for e in decision["new"]:
                db.execute("INSERT INTO promotions(ts, host, layer, tier, action, model, why) VALUES(?,?,?,?,?,?,?)",
                           (now, e["host"], "dns", "T3", "promote", MODEL[e["head"]],
                            f"p={e['p']:.3f} >= threshold; {e['signal']}"))
                db.execute("INSERT OR REPLACE INTO predictions(model, version, host, score, tier, reasons, created) "
                           "VALUES(?,?,?,?,?,?,?)", (MODEL[e["head"]], version, e["host"], round(e["p"], 5), "T3",
                                                      f"{e['why']}; {e['signal']}", now))
                promoted_now.add(e["host"])
        for host, why in decision["held"].items():
            if why.startswith("dropped"):
                db.execute("INSERT INTO promotions(ts, host, layer, tier, action, model, why) VALUES(?,?,?,?,?,?,?)",
                           (now, host, "dns", "T3", "demote", "domain-policy", why))
    path = store.write_feed("dns", "T3", sorted(promoted_now), model=f"domain-risk {version}",
                            why="score >= calibrated threshold (precision >= 0.99 held out) and a second signal")
    return {"feed": str(path), "hosts": len(promoted_now), "added": len(decision["new"]) if may_promote else 0,
            "waiting_for_review": (not may_promote) and bool(decision["new"])}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--features", type=Path, required=True)
    ap.add_argument("--scores", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--brands", type=Path, help="protected registrable domains, one per line (local file)")
    ap.add_argument("--state", type=Path, default=Path("~/Library/Application Support/egress-guard").expanduser())
    ap.add_argument("--allowed-names", type=Path,
                    default=Path("/Library/Application Support/egress-guard-dns/lists/allowed-names.txt"))
    ap.add_argument("--dry-run", action="store_true", help="print the decision, write nothing")
    ap.add_argument("--approve", action="store_true", help="allow the first promotion (after reviewing --dry-run)")
    args = ap.parse_args(argv)
    from learn.domain_features import read_rows
    rows = read_rows(args.features)
    scores = json.loads(args.scores.read_text())
    report = json.loads(args.report.read_text())
    brands = set(args.brands.read_text().split()) if args.brands and args.brands.exists() else set()
    allow = raw_allow(args.state)
    try:
        allow |= {ln.strip().lstrip("=") for ln in args.allowed_names.read_text().splitlines()
                  if ln.strip() and not ln.startswith("#")}
    except OSError:
        pass
    db = store.connect()
    decision = decide(rows, scores, report, brands=brands, allow=allow, feedback=feedback_hosts(db),
                      demoted=demoted_hosts(db), promoted=promoted_hosts(db), safety=safety_hosts())
    held = {}
    for why in decision["held"].values():
        held[why] = held.get(why, 0) + 1
    summary = {"thresholds": decision["thresholds"], "shadow": len(decision["shadow"]), "keep": len(decision["keep"]),
               "new": len(decision["new"]), "over_cap": decision["over_cap"], "held": held}
    if args.dry_run:
        summary["would_block"] = [{k: e[k] for k in ("host", "head", "p", "signal", "why")}
                                  for e in decision["keep"] + decision["new"]]
        print(json.dumps(summary, indent=1))
        return 0
    summary.update(apply(db, decision, version=time.strftime("%Y-%m-%d"), approve=args.approve))
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

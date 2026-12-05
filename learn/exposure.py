"""One daily number: tracking companies that got an identifier from this Mac, in Chrome and in other apps.

    python3 -B -m learn.exposure [--day YYYY-MM-DD] [--days 14] [--no-write]

Offline, from data already on this Mac; nothing runs per request and nothing leaves it. The last step of
learn.nightly.

  Chrome   the companion's rows in the learning store (per top site and third party): a party counts on a day when
           requests that were not blocked carried an identifier (in the address, or an identifying cookie Chrome
           held for the party) and the party is a tracker for that page.
  Apps     the proxy's rows for apps it captures one by one: a connection that reached a host a live tracker or ad
           list names. HTTPS is not opened, so the identifier itself is not seen; analytics endpoints get an install
           or device ID by design.
  Apart    fraud checks, sign-in, payment, consent and the page's or app's own company are never counted. Hosts the
           owner allowed on purpose, tracker connections on the shared system proxy that no app can be named for, and
           what was stopped are reported beside the number, not in it. A name the DNS filter refused that day did not
           receive anything through Chrome or the system proxy.

A third party is a tracker when a live tracker, ad or mixed list names the party or a host it used, Disconnect files it
under a tracking category, or the companion's tracker lists blocked some of its requests. Every day in the window is
classified with today's lists, so the trend moves with traffic, not with list growth. A day a source did not cover is
marked, never read as zero.

Writes <learn dir>/exposure.json and exposure.* rows in `metrics` for finished days only (never today, so readers of
the newest metrics day are not disturbed). report_section() renders the part of report.html that shows it. Standard
library only.
"""
from __future__ import annotations

import argparse
import gzip
import html
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from learn import labels as labels_mod
from learn import names, store

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = 1
WINDOW = 14
LIST_KINDS = ("tracker", "ad", "mixed")
# learner.js NEVER_LEARN comment headings -> what the party does. These never count as trackers.
SECTIONS = {"bot and fraud checks": "fraud check", "payments": "payment", "sign-in": "sign-in",
            "consent managers": "consent"}
# Disconnect categories that mean tracking when the party is a third party; "Content" overrides them (as in the guard).
TRACKING_CATEGORIES = {"Advertising", "Analytics", "Email", "EmailAggressive", "FingerprintingInvasive",
                       "FingerprintingGeneral", "Social", "Cryptomining"}
# Script runtimes and test browsers: their traffic is whatever script ran, not the owner's day.
SCRIPTS = re.compile(
    r"^(?:node|nodejs|deno|bun|python[0-9.]*|ruby|perl|php|java|osascript|bash|zsh|sh|curl|wget|dig|nslookup|host|"
    r"ssh|git|git-.+|rsync|workerd|headless.*|chrome-headless-shell)$|explicit proxy|process unverified|^\?$", re.I)
# Apps whose maker's domains do not carry the process name.
APP_OWNERS = {
    "codex": ("openai.com", "chatgpt.com"),
    "firefox": ("mozilla.org", "mozilla.com", "mozilla.net"),
    "notes": ("apple.com", "icloud.com"),
    "language_server": ("google.com", "googleapis.com"),
}
# A day's Chrome data is called partial when the companion started or stopped this long before or after the proxy did.
PARTIAL_GAP = 3 * 3600


def classifier():
    """The companion's classifier, loaded when first used: learn.metrics imports this module to render the weekly
    report, and loading the report must not depend on the classifier loading."""
    from learn import browser_classifier

    return browser_classifier


@dataclass
class Paths:
    learn_db: Path = field(default_factory=store.db_path)
    guard_state: Path = field(default_factory=lambda: Path(os.environ.get(
        "EGRESS_GUARD_STATE", "~/Library/Application Support/egress-guard")).expanduser())
    dns_dir: Path = field(default_factory=lambda: Path(os.environ.get(
        "EGRESS_DNS_DIR", "/Library/Application Support/egress-guard-dns")))
    chrome_dir: Path = field(default_factory=lambda: Path(os.environ.get(
        "EGRESS_CHROME_DIR", "~/Library/Application Support/Google/Chrome")).expanduser())
    learner_js: Path = ROOT / "browser" / "core" / "learner.js"
    verdicts: Path = ROOT / "lab" / "data" / "real-sites-id-hosts.json"

    @property
    def out(self) -> Path:
        return self.learn_db.parent / "exposure.json"

    @property
    def profiles(self) -> Path:
        """Chrome's profiles as read by the last run that could read them."""
        return self.learn_db.parent / "chrome-profiles.json"


# ---- who a party is ----------------------------------------------------------------------------------------------

def functional_parties(text: str) -> dict[str, str]:
    """party -> function, from learner.js NEVER_LEARN and the comment heading each entry sits under."""
    block = text[text.index("const NEVER_LEARN = new Set(["):]
    block = block[:block.index("]);")]
    out, current = {}, None
    for line in block.splitlines()[1:]:
        stripped = line.strip()
        if stripped.startswith("//"):
            current = SECTIONS.get(stripped[2:].strip(), current)
            continue
        for party in re.findall(r'"([a-z0-9.-]+\.[a-z]+)"', stripped):
            out[party] = current or "needed to work"
    return out


def lab_verdicts(path: Path) -> dict[str, tuple[str, frozenset[str]]]:
    """party -> (function, sites) for parties the real-sites study decided to leave. A fraud check, sign-in, payment or
    consent verdict holds everywhere. Any other holds only on the sites the verdict names: one without sites was about
    one page (a site's own image server, say), so it must not excuse the same party elsewhere."""
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))["parties"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    out = {}
    for row in rows:
        if row.get("verdict") != "leave":
            continue
        reason = str(row.get("reason", "")).lower()
        function = ("fraud check" if re.search(r"\b(?:bot|fraud)\b", reason) else "sign-in" if "sign-in checking" in reason
                    else "payment" if "payment" in reason else "consent" if "consent" in reason else None)
        if function:
            out[row["party"]] = (function, frozenset())
        elif row.get("sites"):
            out[row["party"]] = ("needed to work", frozenset(row["sites"]))
    return out


class Catalog:
    """Disconnect's company and category metadata, from the copy the guard keeps. Empty when there is none."""

    def __init__(self, path: Path | None = None):
        self.owners: dict[str, str] = {}
        self.categories: dict[str, set[str]] = defaultdict(set)
        try:
            data = json.loads(path.read_text(encoding="utf-8")) if path else None
        except (OSError, ValueError):
            data = None
        if not data:
            return
        for owner, record in data.get("entities", {}).get("entities", {}).items():
            for key in ("properties", "resources"):
                for domain in record.get(key, ()):
                    self.owners.setdefault(domain.lower(), owner)
        for category, rows in data.get("services", {}).get("categories", {}).items():
            for row in rows:
                for owner, sources in row.items():
                    for key, domains in sources.items():
                        if not key.startswith(("http://", "https://")):
                            continue
                        for domain in domains:
                            self.owners.setdefault(domain.lower(), owner)
                            self.categories[domain.lower()].add(category)

    def owner(self, host: str) -> str | None:
        return next((self.owners[p] for p in names.parents(host) if p in self.owners), None)

    def category(self, host: str) -> set[str]:
        return next((self.categories[p] for p in names.parents(host) if p in self.categories), set())


class Allowed:
    """What the owner allows on purpose, in the DNS filter's formats: a suffix, =exact, or prefix.*"""

    def __init__(self, lines):
        self.exact, self.suffix, self.prefix = set(), set(), []
        for raw in lines:
            value = raw.split("#", 1)[0].strip().lower()
            if not value or " " in value:
                continue
            if value.startswith("="):
                self.exact.add(value[1:])
            elif value.endswith(".*"):
                self.prefix.append(value[:-1])
            else:
                self.suffix.add(value.removeprefix("*.").rstrip("."))

    @classmethod
    def read(cls, paths: Paths) -> "Allowed":
        lines = []
        for file in (paths.dns_dir / "lists" / "allowed-names.txt", paths.guard_state / "allow.txt"):
            try:
                lines += file.read_text(encoding="utf-8").splitlines()
            except OSError:
                pass
        return cls(lines)

    def __call__(self, host: str) -> bool:
        return (host in self.exact or any(p in self.suffix for p in names.parents(host))
                or any(host.startswith(p) for p in self.prefix))


def listed_hosts(db: sqlite3.Connection, hosts: set[str], day: str) -> set[str]:
    """Hosts (of `hosts`) a live tracker, ad or mixed list names, itself or through a parent."""
    lab = labels_mod.Labels(db)
    left, found = set(hosts), set()
    for source in lab.sources(kinds=LIST_KINDS):
        if source.startswith("hist:") or not lab.known_at(source, day) or not left:
            continue
        members = lab.membership(source, day)
        hit = {h for h in left if any(p in members for p in names.parents(h))}
        found |= hit
        left -= hit
    return found


def app_owns(process: str, host: str, catalog: Catalog) -> bool:
    """Is `host` the app maker's own?"""
    app = re.sub(r"[^a-z0-9_]", "", process.lower())
    party = names.registrable(host)
    if party in APP_OWNERS.get(app, ()):
        return True
    label = party.split(".")[0].replace("-", "")
    owner = re.sub(r"[^a-z0-9]", "", (catalog.owner(host) or "").lower())
    return len(app) >= 4 and any(len(name) >= 4 and (app.startswith(name) or name.startswith(app)) for name in (label, owner))


class Judge:
    def __init__(self, *, listed: set[str], catalog: Catalog, functions: dict, verdicts: dict, allowed: Allowed,
                 groups: dict[str, int], own_sites: set[str]):
        self.listed, self.catalog, self.functions, self.verdicts = listed, catalog, functions, verdicts
        self.allowed, self.groups, self.own_sites = allowed, groups, own_sites

    def same_company(self, site: str, party: str) -> bool:
        if site == party:
            return True
        entity_of = classifier().entity_of
        group = entity_of(site, self.groups)
        if group is not None and group == entity_of(party, self.groups):
            return True
        owner = self.catalog.owner(site)
        return owner is not None and owner == self.catalog.owner(party)

    def function(self, party: str, hosts=(), site: str | None = None) -> str | None:
        for host in (party, *hosts):
            for name in names.parents(host):
                if name in self.functions:
                    return self.functions[name]
                if name in self.verdicts:
                    function, sites = self.verdicts[name]
                    if not sites or site in sites:
                        return function
        categories = set().union(*(self.catalog.category(h) for h in (party, *hosts)))
        if "Anti-fraud" in categories:
            return "fraud check"
        if categories == {"ConsentManagers"}:
            return "consent"
        return None

    def tracks(self, host: str) -> bool:
        """Is `host`, as a third party, a tracker by the public lists?"""
        if host in self.listed:
            return True
        categories = self.catalog.category(host)
        return "Content" not in categories and bool(categories & TRACKING_CATEGORIES)

    def tracking_hosts(self, party: str, features: dict) -> list[str] | None:
        """The tracking hosts that requests which went out may have reached, or None when there is no such host.

        A row counts requests per host name, blocked and passed together. A tracking party is one the lists name
        outright; otherwise only some of its hosts may be tracking (a sign-in service's log host, a shop's metrics
        host), and what passed reached one only if those hosts took more requests than were blocked."""
        hosts = features.get("hosts") or {}
        if self.tracks(party):
            return list(hosts) or [party]
        listed = {h: n for h, n in hosts.items() if self.tracks(h)}
        blocked = sum((features.get("blocked_by") or {}).values())
        return list(listed) if sum(listed.values()) > blocked else None

    def chrome(self, site: str, party: str, features: dict) -> str:
        """own | fraud check | sign-in | payment | consent | needed to work | allowed | tracker | own site | unlisted"""
        if self.same_company(site, party):
            return "own"
        function = self.function(party, tuple(features.get("hosts") or ()), site)
        if function:
            return function
        hosts = self.tracking_hosts(party, features)
        if hosts is not None:
            return "allowed" if all(self.allowed(h) for h in hosts) else "tracker"
        return "own site" if party in self.own_sites else "unlisted"

    def app(self, process: str, host: str) -> str | None:
        """For one captured app and host: scripts | a function | allowed | own telemetry | tracker, or None (ordinary)."""
        if SCRIPTS.search(process):
            return "scripts" if host in self.listed else None
        function = self.function(names.registrable(host), (host,))
        if function:
            return function
        if host not in self.listed:
            return None
        if self.allowed(host):
            return "allowed"
        return "own telemetry" if app_owns(process, host, self.catalog) else "tracker"


# ---- reading --------------------------------------------------------------------------------------------------------

def day_of(ts: float) -> str:
    return datetime.fromtimestamp(ts).date().isoformat()


def start_of(day: str) -> float:
    return datetime.combine(date.fromisoformat(day), datetime.min.time()).timestamp()


def read_observations(db: sqlite3.Connection, since: str, until: str) -> tuple[dict, dict]:
    browser, proxy = defaultdict(list), defaultdict(list)
    companion = classifier().COMPANION_HOST
    for day, layer, actor, host, count, blocked, features in db.execute(
            "SELECT day, layer, actor, host, count, blocked, features FROM observations "
            "WHERE layer IN ('browser', 'proxy') AND day>=? AND day<=?", (since, until)):
        if layer == "proxy":
            proxy[day].append((actor, names.normalize(host), count, blocked))
        elif host != companion:
            browser[day].append((actor, host, count, blocked, json.loads(features or "{}")))
    return browser, proxy


def read_system_proxy(ledger: Path, since: str, until: str) -> tuple[dict, dict]:
    """From a backup copy of the proxy ledger: day -> {host: connections passed on the shared system proxy}, and
    day -> (first, last) time the proxy counted anything."""
    passed, window = defaultdict(lambda: defaultdict(int)), {}
    if not ledger.is_file():
        return passed, window
    with tempfile.TemporaryDirectory(prefix="egress-exposure-") as temp:
        source = sqlite3.connect("file:" + urllib.parse.quote(str(ledger)) + "?mode=ro", uri=True, timeout=10)
        copy = sqlite3.connect(Path(temp) / "ledger.sqlite3")
        try:
            source.backup(copy)
        finally:
            source.close()
        try:
            rows = copy.execute(
                "SELECT w.started_at, w.ended_at, c.host, c.decision, c.count FROM domain_windows w "
                "LEFT JOIN domain_counts c ON c.window_id=w.id WHERE w.ended_at>=? AND w.ended_at<?",
                (start_of(since), start_of(until) + 86400))
            for started, ended, host, decision, count in rows:
                day = day_of(ended)
                first, last = window.get(day, (started, ended))
                window[day] = (min(first, max(started, start_of(day))), max(last, ended))
                if host and decision == "passed":
                    passed[day][names.normalize(host)] += count
        except sqlite3.OperationalError:  # a guard older than the domain rollups
            pass
        finally:
            copy.close()
    return passed, window


def read_dns_blocks(dns_dir: Path, since: str, until: str) -> dict:
    """day -> {name: lookups the DNS filter refused}."""
    out = defaultdict(lambda: defaultdict(int))
    folder = dns_dir / "log"
    try:
        files = sorted(folder.glob("blocked-names*.log*"))
    except OSError:
        return out
    for file in files:
        try:
            opener = gzip.open if file.suffix == ".gz" else open
            with opener(file, "rt", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    parts = line.split("\t")
                    day = parts[0][1:11]
                    if len(parts) >= 3 and since <= day <= until:
                        out[day][names.normalize(parts[2])] += 1
        except (OSError, EOFError):
            continue
    return out


def chrome_profiles(chrome_dir: Path, now: float, days: int = 7) -> dict:
    """Chrome profiles used in the last `days`, split by whether the companion is installed: only profiles with it are
    measured. Profile folder names only. "unreadable" when Chrome's folder is there and may not be read: macOS keeps
    other apps' data from the scheduled run."""
    unreadable = {"measured": [], "unmeasured": [], "unreadable": True}
    try:
        folders = sorted(n for n in os.listdir(chrome_dir) if n == "Default" or n.startswith("Profile "))
    except FileNotFoundError:
        return {"measured": [], "unmeasured": []}
    except OSError:
        return unreadable
    measured, unmeasured = [], []
    for profile in (chrome_dir / name for name in folders):
        try:
            if now - (profile / "History").stat().st_mtime > days * 86400:
                continue
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return unreadable
        found = False
        for name in ("Secure Preferences", "Preferences"):
            try:
                settings = json.loads((profile / name).read_text(encoding="utf-8"))["extensions"]["settings"]
            except PermissionError:
                return unreadable
            except (OSError, ValueError, KeyError, TypeError):
                continue
            found = found or any("egress guard/companion" in str(v.get("path", "")).lower() and not v.get("disable_reasons")
                                 for v in settings.values() if isinstance(v, dict))
        (measured if found else unmeasured).append(profile.name)
    return {"measured": measured, "unmeasured": unmeasured}


def profile_reading(paths: Paths, companion_reported: bool) -> dict:
    """This run's reading of Chrome's profiles. A run that cannot read them passes on the last reading one could, marked
    "unreadable" and dated "checked": no profile listed must never look like no profile missed."""
    reading = chrome_profiles(paths.chrome_dir, time.time())
    nothing = not (reading["measured"] or reading["unmeasured"])
    # The companion reported this week, so some profile was in use: finding none means the folder was not really read.
    if not (reading.get("unreadable") or (nothing and companion_reported and os.path.isdir(paths.chrome_dir))):
        return reading
    try:
        saved = json.loads(paths.profiles.read_text(encoding="utf-8"))
        last = {"measured": list(saved["measured"]), "unmeasured": list(saved["unmeasured"]), "checked": saved["checked"]}
    except (OSError, ValueError, KeyError, TypeError):
        last = {"measured": [], "unmeasured": [], "checked": None}
    return {**last, "unreadable": True}


def tracker_pause(guard_state: Path) -> float | None:
    """When the last "pause tracker blocking" ends or ended. The guard keeps only the latest."""
    try:
        value = json.loads((guard_state / "filter-controls.json").read_text(encoding="utf-8")).get("tracker_pause_until")
    except (OSError, ValueError, AttributeError):
        return None
    return float(value) if isinstance(value, (int, float)) else None


# ---- the number ---------------------------------------------------------------------------------------------------

def chrome_day(rows: list, judge: Judge, refused: dict = {}) -> dict:
    trackers: dict[str, dict] = {}
    apart: dict[str, set] = defaultdict(set)
    stopped = 0
    tracker_lists = classifier().TRACKER_LISTS
    for site, party, count, blocked, features in rows:
        stopped += sum(n for name, n in (features.get("blocked_by") or {}).items() if name in tracker_lists)
        passed = count - blocked
        in_address, by_cookie = features.get("id_query", 0), features.get("id_cookie", 0)
        ids = min(passed, in_address + by_cookie)
        if ids <= 0:
            continue
        kind = judge.chrome(site, party, features)
        if kind == "tracker" and all(h in refused for h in judge.tracking_hosts(party, features)):
            kind = "refused by DNS"
        if kind != "tracker":
            if kind != "own":
                apart[kind].add(party)
            continue
        t = trackers.setdefault(party, {"requests": 0, "sites": set(), "in_address": False})
        t["requests"] += ids
        t["sites"].add(site)
        t["in_address"] |= in_address > 0
    return {"trackers": trackers, "apart": apart, "stopped": stopped}


def apps_day(rows: list, judge: Judge) -> dict:
    trackers: dict[tuple[str, str], int] = defaultdict(int)
    apart: dict[str, set] = defaultdict(set)
    stopped = 0
    for process, host, count, blocked in rows:
        if blocked and host in judge.listed:
            stopped += blocked
        if count - blocked <= 0:
            continue
        kind = judge.app(process, host)
        if kind == "tracker":
            trackers[(process, host)] += count - blocked
        elif kind:
            apart[kind].add(f"{process} → {host}")
    return {"trackers": trackers, "apart": apart, "stopped": stopped}


def system_day(passed: dict, chrome_rows: list, judge: Judge, refused: dict = {}) -> dict:
    """Tracker connections on the shared system proxy that Chrome's companion does not account for. The proxy cannot
    tell which app made them, so they are shown beside the number."""
    seen = {party for _, party, *_ in chrome_rows}
    sites = {site for site, *_ in chrome_rows}
    out: dict[str, int] = defaultdict(int)
    allowed: dict[str, int] = defaultdict(int)
    for host, count in passed.items():
        if host not in judge.listed or host in refused:
            continue
        party = names.registrable(host)
        if judge.function(party, (host,)):
            continue
        if judge.allowed(host):
            allowed[host] += count
        elif party not in seen and party not in sites:
            out[host] += count
    return {"hosts": out, "allowed": allowed}


def coverage(rows: list, window: tuple[float, float] | None, finished: bool, day: str) -> dict:
    """What the companion covered on a day: none, partial or full, and its first and last times."""
    firsts = [f.get("first_ts_min") for *_, f in rows if f.get("first_ts_min")]
    lasts = [f.get("last_ts_max") for *_, f in rows if f.get("last_ts_max")]
    if not rows:
        return {"state": "none", "from": None, "to": None}
    first, last = (min(firsts) if firsts else None), (max(lasts) if lasts else None)
    state = "full" if finished else "partial"
    if window and first and last and (first - window[0] > PARTIAL_GAP or window[1] - last > PARTIAL_GAP):
        state = "partial"
    # A row can start before the day it is filed under; then both times say their date, or "23:57–12:47" reads backwards.
    dated = any(day_of(ts) != day for ts in (first, last) if ts)

    def clock(ts):
        if not ts:
            return None
        at = datetime.fromtimestamp(ts)
        return f"{at:%b} {at.day} {at:%H:%M}" if dated else f"{at:%H:%M}"

    return {"state": state, "from": clock(first), "to": clock(last)}


def compute(paths: Paths, last_day: str, days: int = WINDOW, *, today: str | None = None) -> dict:
    """Everything for the `days` finished days up to `last_day`, plus today so far."""
    today = today or store.today()
    first_day = (date.fromisoformat(last_day) - timedelta(days=days - 1)).isoformat()
    window_days = [(date.fromisoformat(first_day) + timedelta(days=i)).isoformat() for i in range(days)]
    read_days = window_days + ([today] if today > last_day else [])
    db = store.connect_readonly(paths.learn_db)
    try:
        history_start = (date.fromisoformat(first_day) - timedelta(days=16)).isoformat()
        browser, proxy = read_observations(db, history_start, today)
        passed, window = read_system_proxy(paths.guard_state / "ledger.sqlite3", first_day, today)
        dns = read_dns_blocks(paths.dns_dir, first_day, today)

        hosts: set[str] = set()
        for day in read_days:
            for _, party, _, _, features in browser.get(day, ()):
                hosts.add(party)
                hosts.update(features.get("hosts") or ())
            hosts.update(h for _, h, _, _ in proxy.get(day, ()))
            hosts.update(passed.get(day, ()))
            hosts.update(dns.get(day, ()))
        listed = listed_hosts(db, hosts, today)
        sources = [s for s in labels_mod.Labels(db).sources(kinds=LIST_KINDS) if not s.startswith("hist:")]
    finally:
        db.close()

    seen_days = defaultdict(set)
    for day, rows in browser.items():
        for site, *_ in rows:
            seen_days[site].add(day)
    catalog = Catalog(paths.guard_state / "tracker-attribution.json")
    judge = Judge(listed=listed, catalog=catalog,
                  functions=functional_parties(paths.learner_js.read_text(encoding="utf-8")),
                  verdicts=lab_verdicts(paths.verdicts), allowed=Allowed.read(paths), groups=classifier().entities(),
                  own_sites={site for site, seen in seen_days.items() if len(seen) >= 2})

    pause = tracker_pause(paths.guard_state)
    per_day, by_party, by_app = {}, {}, {}
    for day in read_days:
        finished = day < today
        chrome_rows, app_rows = browser.get(day, []), proxy.get(day, [])
        refused = dns.get(day, {})
        chrome, apps = chrome_day(chrome_rows, judge, refused), apps_day(app_rows, judge)
        system = system_day(passed.get(day, {}), chrome_rows, judge, refused)
        covered = coverage(chrome_rows, window.get(day), finished, day)
        chrome_parties = set(chrome["trackers"])
        app_parties = {names.registrable(host) for _, host in apps["trackers"]}
        apart = defaultdict(set)
        for part in (chrome["apart"], apps["apart"]):
            for kind, values in part.items():
                apart[kind] |= values
        apart["allowed"] |= set(system["allowed"])
        per_day[day] = {
            "day": day, "finished": finished,
            # Without Chrome's rows there is no whole-Mac number, only the apps' own.
            "parties": len(chrome_parties | app_parties) if chrome_rows else None,
            "chrome": len(chrome_parties) if chrome_rows else None,
            "chrome_by_cookie_only": sum(not t["in_address"] for t in chrome["trackers"].values()),
            "chrome_requests": sum(t["requests"] for t in chrome["trackers"].values()),
            "apps": len(app_parties) if app_rows else None,
            "app_connections": sum(apps["trackers"].values()),
            "coverage": covered,
            "paused_until": datetime.fromtimestamp(pause).strftime("%H:%M") if pause and day_of(pause) == day else None,
            "apart": {kind: sorted(values) for kind, values in sorted(apart.items()) if values},
            "unnamed": len({names.registrable(h) for h in system["hosts"]} - chrome_parties - app_parties) if day in window else None,
            "system_unnamed": dict(sorted(system["hosts"].items(), key=lambda kv: (-kv[1], kv[0]))[:20]),
            "stopped": {"chrome_requests": chrome["stopped"], "app_connections": apps["stopped"],
                        "dns_lookups": sum(n for name, n in dns.get(day, {}).items() if name in listed)},
        }
        if day not in window_days:
            continue
        for party, t in chrome["trackers"].items():
            row = by_party.setdefault(party, {"days": set(), "requests": 0, "sites": set(), "where": set(), "in_address": False})
            row["days"].add(day)
            row["requests"] += t["requests"]
            row["sites"] |= t["sites"]
            row["where"].add("Chrome")
            row["in_address"] |= t["in_address"]
        for (process, host), n in apps["trackers"].items():
            party = names.registrable(host)
            row = by_party.setdefault(party, {"days": set(), "requests": 0, "sites": set(), "where": set(), "in_address": False})
            row["days"].add(day)
            row["requests"] += n
            row["where"].add(process)
            app = by_app.setdefault(process, {"days": set(), "connections": 0, "hosts": defaultdict(int)})
            app["days"].add(day)
            app["connections"] += n
            app["hosts"][host] += n

    top_parties = sorted(by_party.items(), key=lambda kv: (-len(kv[1]["sites"]), -len(kv[1]["days"]), -kv[1]["requests"], kv[0]))
    top_apps = sorted(by_app.items(), key=lambda kv: (-kv[1]["connections"], kv[0]))
    measured = [per_day[d] for d in window_days[-7:] if per_day[d]["parties"] is not None]
    full = [d for d in measured if d["coverage"]["state"] == "full"]
    basis = full or measured
    return {
        "schema": SCHEMA, "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
        "day": last_day, "latest": per_day[last_day], "today": per_day.get(today) if today > last_day else None,
        "chrome_profiles": profile_reading(paths, any(browser.get(d) for d in read_days[-8:])),
        "trend": [{k: per_day[d][k] for k in ("day", "parties", "chrome", "apps", "unnamed")} | {"coverage": per_day[d]["coverage"]["state"]}
                  for d in window_days],
        "week": {"average": round(sum(d["parties"] for d in basis) / len(basis), 1) if basis else None,
                 "days_measured": len(measured), "days_full": len(full)},
        "top_parties": [{"party": party, "company": catalog.owner(party), "days": len(r["days"]), "requests": r["requests"],
                         "sites": len(r["sites"]), "where": sorted(r["where"]),
                         "by_cookie_only": r["where"] == {"Chrome"} and not r["in_address"]} for party, r in top_parties[:10]],
        "top_apps": [{"app": app, "days": len(r["days"]), "connections": r["connections"], "parties": len({names.registrable(h) for h in r["hosts"]}),
                      "hosts": [h for h, _ in sorted(r["hosts"].items(), key=lambda kv: (-kv[1], kv[0]))[:5]]} for app, r in top_apps[:10]],
        "lists": sources,
    }


def metric_rows(data: dict, per_day: list[dict]) -> list[tuple[str, str, float]]:
    rows = []
    for d in per_day:
        if d["parties"] is d["apps"] is d["unnamed"] is None:
            continue
        values = {"exposure.parties": d["parties"], "exposure.chrome.parties": d["chrome"], "exposure.apps.parties": d["apps"],
                  "exposure.unnamed.parties": d["unnamed"],
                  "exposure.chrome.coverage": {"none": 0, "partial": 0.5, "full": 1}[d["coverage"]]}
        rows += [(d["day"], name, float(v)) for name, v in values.items() if v is not None]
    if data["week"]["average"] is not None:
        rows.append((data["day"], "weekly.exposure.parties_average", float(data["week"]["average"])))
        rows.append((data["day"], "weekly.exposure.days_measured", float(data["week"]["days_measured"])))
    return rows


def save(path: Path, data: dict) -> None:
    """Private and whole: a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    temp.chmod(0o600)
    temp.replace(path)


def write(paths: Paths, data: dict) -> None:
    save(paths.out, data)
    if not data["chrome_profiles"].get("unreadable"):
        save(paths.profiles, {**data["chrome_profiles"], "checked": data["generated"][:10]})
    db = store.connect(paths.learn_db)
    try:
        coverage_of = {t["day"]: t for t in data["trend"]}
        with db:
            db.executemany("DELETE FROM metrics WHERE day=? AND name LIKE 'exposure.%'", [(d,) for d in coverage_of])
            db.executemany("INSERT OR REPLACE INTO metrics(day, name, value) VALUES(?,?,?)", metric_rows(data, data["trend"]))
    finally:
        db.close()


# ---- showing it -----------------------------------------------------------------------------------------------------

def profile_note(reading: dict) -> str:
    """What to say about Chrome profiles the number does not cover; empty when every profile in use has the companion."""
    missed = ", ".join(reading["unmeasured"])
    if not reading.get("unreadable"):
        return f"Chrome profiles used this week without the companion are not measured: {missed}." if missed else ""
    if not reading.get("checked"):
        return ("This run could not read Chrome’s folder, so a profile in use without the companion is missing from the "
                "number and cannot be named.")
    found = (f"these profiles were in use without the companion and are not measured: {missed}" if missed
             else "every profile in use had the companion")
    return f"This run could not read Chrome’s folder. When it was last read, on {reading['checked']}, {found}."


def summary(data: dict) -> list[str]:
    d = data["latest"]
    show = lambda v: "no data" if v is None else str(v)  # noqa: E731
    lines = [f"exposure {d['day']}: {show(d['parties'])} tracking companies got an identifier or a connection from this Mac "
             f"(Chrome {show(d['chrome'])}, other apps {show(d['apps'])}; Chrome data {d['coverage']['state']}); "
             f"{show(d['unnamed'])} more were reached by software the proxy cannot name"
             + (f"; tracker blocking was paused until {d['paused_until']}" if d["paused_until"] else "")]
    note = profile_note(data["chrome_profiles"])
    if note:
        lines.append("exposure not measured: " + note)
    if data["week"]["average"] is not None:
        lines.append(f"exposure week to {data['day']}: {data['week']['average']} a day on average, "
                     f"{data['week']['days_measured']} of 7 days measured, {data['week']['days_full']} of them fully")
    if data["top_parties"]:
        lines.append("exposure top parties: " + ", ".join(p["party"] for p in data["top_parties"]))
    if data["top_apps"]:
        lines.append("exposure top apps: " + ", ".join(f"{a['app']} ({a['connections']})" for a in data["top_apps"]))
    return lines


def report_section(paths: Paths | None = None) -> str:
    """The exposure part of report.html, which learn.metrics renders. The nightly runs this module's own step after
    that, so a saved run that stops short of yesterday is worked out again here without writing anything. Empty before
    the first run, and on any error: the weekly report has to render without it."""
    try:
        paths = paths or Paths()
        if not paths.out.exists():
            return ""
        data = json.loads(paths.out.read_text(encoding="utf-8"))
        if data["schema"] != SCHEMA:
            return ""
        yesterday = (date.fromisoformat(store.today()) - timedelta(days=1)).isoformat()
        if data["day"] < yesterday:
            data = compute(paths, yesterday)
        return _section(data)
    except Exception as exc:  # the class name only: a message may name sites or paths
        print(f"exposure section left out of the report: {type(exc).__name__}", file=sys.stderr)
        return ""


def _section(data: dict) -> str:
    """The number, its trend, the top ten, and what is shown beside it."""
    e = html.escape
    n = lambda v: "—" if v is None else f"{v:,}"  # noqa: E731
    d, week, today = data["latest"], data["week"], data["today"]
    cover = d["coverage"]
    note = {"full": "Chrome covered all day", "none": "no Chrome data that day",
            "partial": f"Chrome data only {cover['from']}–{cover['to']}, so this is a floor"}[cover["state"]]
    if d["paused_until"]:
        note += f". Tracker blocking was paused until {d['paused_until']}"
    out = ["<h2>What trackers got from this Mac</h2><p class=muted>Tracking companies that received an identifier in Chrome, "
           "or a connection from another app, per day. Fraud checks, sign-in, payment, consent and a site’s or app’s own "
           "company never count.</p>",
           f"<div class=cards><div class=card><span>Tracking companies, {e(d['day'])}</span><b>{n(d['parties'])}</b>"
           f"<span>Chrome {n(d['chrome'])} · other apps {n(d['apps'])}. {e(note)}.</span></div>"
           f"<div class=card><span>Reached, app unknown</span><b>{n(d['unnamed'])}</b>"
           f"<span>more companies on the shared system proxy: other Chrome profiles, apps or scripts</span></div>"
           f"<div class=card><span>Average, week to {e(data['day'])}</span><b>{'—' if week['average'] is None else week['average']}</b>"
           f"<span>{week['days_measured']} of 7 days measured, {week['days_full']} fully</span></div>"]
    if today and today["parties"] is not None:
        out.append(f"<div class=card><span>Today so far</span><b>{n(today['parties'])}</b><span>Chrome {n(today['chrome'])} · "
                   f"other apps {n(today['apps'])}</span></div>")
    out.append(f"<div class=card><span>Stopped, {e(d['day'])}</span><b>{n(d['stopped']['chrome_requests'])}</b>"
               f"<span>tracker requests in Chrome; the DNS filter refused {n(d['stopped']['dns_lookups'])} tracker lookups</span></div></div>")
    out.append("<h3>Last 14 days</h3><div class=table><table><tr><th>Day<th class=n>Companies<th class=n>Chrome<th class=n>Other apps<th class=n>App unknown<th>Chrome data</tr>"
               + "".join(f"<tr><td>{e(t['day'])}<td class=n>{n(t['parties'])}<td class=n>{n(t['chrome'])}<td class=n>{n(t['apps'])}<td class=n>{n(t['unnamed'])}<td>{e(t['coverage'])}</tr>"
                         for t in reversed(data["trend"]) if not (t["parties"] is t["apps"] is t["unnamed"] is None)) + "</table></div>")
    quiet = sum(t["parties"] is t["apps"] is t["unnamed"] is None for t in data["trend"])
    if quiet:
        out.append(f"<p class=muted>{quiet} of the 14 days have no measurement and are left out.</p>")
    if data["top_parties"]:
        out.append("<h3>Top ten companies, 14 days</h3><div class=table><table><tr><th>Company<th>Domain<th class=n>Sites<th class=n>Days<th class=n>Requests<th>Where</tr>"
                   + "".join(f"<tr><td>{e(p['company'] or '—')}<td class=host>{e(p['party'])}<td class=n>{p['sites']}<td class=n>{p['days']}"
                             f"<td class=n>{p['requests']:,}<td>{e(', '.join(p['where']))}{' (cookie only)' if p['by_cookie_only'] else ''}</tr>"
                             for p in data["top_parties"]) + "</table></div>")
    out.append("<h3>Apps that reached trackers, 14 days</h3>")
    out.append("<div class=table><table><tr><th>App<th class=n>Connections<th class=n>Companies<th>Hosts</tr>"
               + "".join(f"<tr><td>{e(a['app'])}<td class=n>{a['connections']:,}<td class=n>{a['parties']}<td class=host>{e(', '.join(a['hosts']))}</tr>"
                         for a in data["top_apps"]) + "</table></div>" if data["top_apps"]
               else "<p>None of the apps the proxy captures one by one reached a listed tracker.</p>")
    beside = []
    for kind, label in (("allowed", "Allowed on purpose by you"), ("own telemetry", "App makers’ own telemetry"),
                        ("refused by DNS", "Refused by the DNS filter"),
                        ("unlisted", "Other third parties no list calls trackers"), ("fraud check", "Fraud checks"),
                        ("sign-in", "Sign-in"), ("payment", "Payment"), ("consent", "Consent")):
        values = d["apart"].get(kind)
        if values:
            beside.append(f"<tr><td>{e(label)}<td class=n>{len(values)}<td class=host>{e(', '.join(values[:6]))}{'…' if len(values) > 6 else ''}</tr>")
    if d["system_unnamed"]:
        values = list(d["system_unnamed"])
        beside.append(f"<tr><td>Tracker hosts on the system proxy, app unknown<td class=n>{len(values)}<td class=host>{e(', '.join(values[:6]))}{'…' if len(values) > 6 else ''}</tr>")
    if beside:
        out.append(f"<h3>Beside the number, {e(d['day'])}</h3><div class=table><table><tr><th>Kind<th class=n>Count<th>Examples</tr>" + "".join(beside) + "</table></div>")
    cookie = d["chrome_by_cookie_only"]
    profiles = profile_note(data["chrome_profiles"])
    out.append("<p class=muted>Chrome figures come from the companion; when local learning is not connected in the Mac app they are "
               "missing, not zero." + (f" {e(profiles)}" if profiles else "") + (f" {cookie} of the Chrome companies are counted on an identifying cookie alone, which a profile "
               "that blocks third-party cookies does not send." if cookie else "")
               + " For apps the proxy sees the connection, not the identifier inside it.</p>")
    return "".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    yesterday = (date.fromisoformat(store.today()) - timedelta(days=1)).isoformat()
    parser.add_argument("--day", default=yesterday, help="the last finished day (default: yesterday)")
    parser.add_argument("--days", type=int, default=WINDOW)
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)
    if args.day >= store.today():
        parser.error("--day must be a finished day")
    paths = Paths()
    data = compute(paths, args.day, args.days)
    if not args.no_write:
        write(paths, data)
    print("\n".join(summary(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

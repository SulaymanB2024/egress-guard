"""Plain-language summaries for the dashboard: protection layers, today's blocks and the learning loop.

Everything here reads local files and databases. The one live probe asks the Mac's own resolver for the DNS filter's
control name, which the filter answers itself with 0.0.0.0, so it never reaches the network. Results are cached so the
dashboard's 20-second refresh costs a few file reads, not a scan.
"""
from __future__ import annotations

from contextlib import closing
from datetime import date, datetime, timedelta
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import threading
import time

DNS_STATUS = Path("/Library/Application Support/egress-guard-dns/lists/status.json")
COMPANION = Path.home() / "Library/Application Support/egress-guard-telemetry/chrome-companion.json"
# The telemetry collector reads the DNS filter's own query log, so it counts every lookup the filter refused (the
# ledger only sees the ones the proxy noticed). The Mac app's "blocked today" uses the same rows.
TELEMETRY = Path.home() / "Library/Application Support/egress-guard-telemetry/telemetry.sqlite3"
DNS_CONTROL = "02teste.cc"  # Listed by the DNS filter's threat feeds; see egress-guard-dns README.
CAPTURE_RESTARTS = "capture-restarts.json"
MULLVAD = "/usr/local/bin/mullvad"
# The safety guard's record of the settings the owner wants. An empty Mullvad DNS list means the owner turned the
# DNS filter off on purpose, so the dashboard must not report it as a failure.
DESIRED_STATE = Path.home() / "Projects/CodexWork/egress-guard-dns/safety/desired-state.json"
PROXY_LAYERS = ("tls", "connect", "http", "dns")
# Every status a nightly step can report, as the dashboard's step states. A frozen step was left out on purpose.
STEP_STATES = {"failed": "failed", "ok": "ok", "running": "running", "skipped": "waiting", "pending": "pending",
               "frozen": "skipped", "partial": "partial", "unavailable": "unavailable"}
# Until the guard's Dec 1, 2026 19:10 fix, a connection refused at the TLS hello was logged at both 'tls' and 'connect'.
# Days before this one may hold doubled rows, so they count the larger of the two; later days add them up.
SINGLE_COUNT_FROM = "2026-12-02"
DNS_LAYERS = ("dns-filter",)
LIST_STALE_SECONDS = 48 * 3600
COMPANION_STALE_SECONDS = 3 * 86400
NIGHTLY_HOUR, NIGHTLY_MINUTE = 4, 30
REASONS = (
    ("threats", "Malware and phishing", "Known dangerous sites"),
    ("trackers", "Ads and trackers", "On public block lists"),
    ("cloaked", "Disguised trackers", "Hidden behind a site's own name"),
    ("learned", "Learned on this Mac", "Found by Egress Guard, not yet on a list"),
    ("yours", "Your rules", "Domains you blocked"),
    ("dns", "DNS filter lists", "Names only the DNS filter lists"),
    ("other", "Rules since changed", "Blocked earlier today; no rule matches now"),
)
SOURCE_REASONS = {
    "threat-intel": "threats", "tracker-feed": "trackers", "configured-tracker": "trackers",
    "cname-feed": "cloaked", "local-block": "yours",
}
FEEDBACK_LABELS = {
    "allow": "allowed by you", "undo": "undone", "pause": "paused", "relax": "relaxed", "exception": "excepted",
    "user_block": "blocked by you", "retry_storm": "retry storms", "reload_after_block": "reloads after a block",
    "blocked_still_working": "worked while blocked",
}
COMPANION_METRICS = {
    "learned_trackers": "browser.learned_trackers",
    "consent_rejected": "browser.consent_rejected",
    "consent_verified": "browser.consent_verified",
    "email_direct": "browser.email_links_direct",
    "email_stopped": "browser.email_trackers_stopped",
}
APP_NAMES = {"system proxy": "Apps using the system proxy"}


def _read_json(path):
    try:
        with open(path, "rb") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _iso_ts(value):
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _int(value):
    return value if type(value) is int and value >= 0 else None


def app_name(process):
    """A readable app name from the ledger's process label ("Google Chrome Helper (Aperitif)" -> "Google Chrome")."""
    if not isinstance(process, str) or not process.strip():
        return "Unknown app"
    name = process.split(";", 1)[0].split(" (", 1)[0].strip()
    if name in APP_NAMES:
        return APP_NAMES[name]
    name = re.sub(r" Helper$", "", name)
    return name[:60] or "Unknown app"


class Cached:
    """Bounded values with per-entry expiry. Errors are not cached."""

    def __init__(self, clock, max_entries=64):
        self.clock = clock
        self.lock = threading.Lock()
        self.values = {}
        self.max_entries = max_entries

    def _expire(self, now):
        for key, (expires, _) in list(self.values.items()):
            if expires <= now:
                del self.values[key]

    def get(self, key, ttl, compute):
        now = self.clock()
        with self.lock:
            self._expire(now)
            hit = self.values.get(key)
            if hit:
                return hit[1]
        value = compute()
        with self.lock:
            self._expire(self.clock())
            self.values.pop(key, None)
            while len(self.values) >= self.max_entries:
                del self.values[next(iter(self.values))]
            self.values[key] = (self.clock() + ttl, value)
        return value


class Overview:
    def __init__(self, state, classifier, *, clock=time.time, dns_status=DNS_STATUS, companion=COMPANION,
                 telemetry=TELEMETRY, resolve=None, running=None, mullvad=None, desired_state=DESIRED_STATE):
        self.state = Path(state)
        self.classifier = classifier  # returns a host -> rule source function for the current policy
        self.clock = clock
        self.dns_status = Path(dns_status)
        self.companion_file = Path(companion)
        self.telemetry = Path(telemetry) if telemetry else None
        self.resolve = resolve or self._resolve
        self.running = running or self._running
        self.mullvad = mullvad or self._mullvad
        self.desired_state = Path(desired_state)
        self.cache = Cached(clock)

    # ---------- Probes ----------

    @staticmethod
    def _resolve(name, timeout=1.0):
        """Addresses the Mac's resolver returns for `name`, or None if it did not answer in time."""
        result = {}

        def run():
            try:
                result["addresses"] = sorted({row[4][0] for row in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
            except OSError:
                result["addresses"] = []

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(timeout)
        return result.get("addresses")

    @staticmethod
    def _running(pattern, exact=False):
        try:
            found = subprocess.run(["/usr/bin/pgrep", "-x" if exact else "-f", pattern], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=2, check=False)
            return found.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return None

    @staticmethod
    def _mullvad():
        """Tunnel status from the Mullvad CLI: None if it is not installed, {} if it did not answer."""
        if not os.access(MULLVAD, os.X_OK):
            return None
        try:
            def ask(*args):
                return subprocess.run([MULLVAD, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      timeout=4, check=True, text=True).stdout
            status = json.loads(ask("status", "--json"))
            if not isinstance(status, dict):
                return {}
            if status.get("state") == "disconnected":
                setting = ask("lockdown-mode", "get").strip().lower()
                status["lockdown"] = {"on": True, "off": False}.get(setting.rsplit(" ", 1)[-1])
            return status
        except (OSError, ValueError, subprocess.SubprocessError):
            return {}

    def _ledger(self):
        path = self.state / "ledger.sqlite3"
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=.5)
        deadline = time.monotonic() + 1.5
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 5000)
        return closing(db)

    def _today_counts(self, day):
        """{(process, host, layer): count} for one local day."""
        try:
            with self._ledger() as db:
                rows = db.execute("SELECT process, host, layer, count FROM blocks WHERE day = ?", (day,)).fetchall()
        except sqlite3.Error:
            return None
        return [(p, h, l, c) for p, h, l, c in rows if isinstance(h, str) and type(c) is int and c > 0]

    def _capture(self, now):
        """(running, restarts in the last hour, holding) for the proxy's local capture."""
        running = self.running("mitmdump --mode local:")
        restarts = []
        data = None
        try:
            data = json.loads((self.state / CAPTURE_RESTARTS).read_text())
        except (OSError, ValueError):
            pass
        if isinstance(data, list):
            restarts = [t for t in data if type(t) in (int, float) and 0 <= now - t < 3600]
        holding = False
        try:
            with self._ledger() as db:
                row = db.execute("SELECT ts, blocked FROM risks WHERE kind = 'capture_down' AND ts > ? "
                                 "ORDER BY ts DESC LIMIT 1", (now - 86400,)).fetchone()
            holding = bool(row) and row[1] == 0 and now - row[0] < 3600
        except sqlite3.Error:
            pass
        return running, len(restarts), holding

    # ---------- Layers ----------

    def _companion_layer(self, now):
        data = _read_json(self.companion_file)
        layer = {"id": "companion", "name": "Browser companion", "role": "Chrome pages", "value": None,
                 "value_label": "Chrome profiles covered"}
        if not data or data.get("status") not in ("ok", "denied", "no_chrome"):
            return {**layer, "state": "neutral", "word": "Not checked",
                    "detail": "Open the Egress Guard Mac app once to check Chrome profiles."}
        checked = data.get("checked_at") if type(data.get("checked_at")) in (int, float) else None
        layer["checked_at"] = checked
        if data["status"] == "denied":
            return {**layer, "state": "neutral", "word": "Not checked",
                    "detail": "The Mac app needs permission to read Chrome's profile list."}
        if data["status"] == "no_chrome":
            return {**layer, "state": "neutral", "word": "No Chrome", "detail": "Chrome is not installed."}
        profiles = [p for p in data.get("profiles", []) if isinstance(p, dict) and isinstance(p.get("dir"), str)]
        browse = set(d for d in data.get("browse", []) if isinstance(d, str)) or {p["dir"] for p in profiles}
        used = [p for p in profiles if p["dir"] in browse]
        covered = [p for p in used if p.get("present") is True and p.get("enabled") is True]
        missing = [str(p.get("name") or p["dir"])[:40] for p in used if p not in covered]
        stale = checked is None or now - checked > COMPANION_STALE_SECONDS
        if not used:
            state, word = "neutral", "Not checked"
        elif len(covered) == len(used):
            state, word = "protected", "On"
        elif covered:
            state, word = "reduced", "Partial"
        else:
            state, word = "unprotected", "Off"
        if missing:
            names = ", ".join(missing[:2]) + (f" and {len(missing) - 2} more" if len(missing) > 2 else "")
            detail = f"Missing in {names}"
        else:
            detail = "In every profile you browse in"
        return {**layer, "state": state, "word": word, "value": f"{len(covered)} of {len(used)}",
                "detail": detail, "stale": stale, "covered": len(covered), "profiles": len(used)}

    def _proxy_layer(self, proxy, now, blocked_today):
        capture_running, restarts, holding = self._capture(now)
        layer = {"id": "proxy", "name": "Filtering proxy", "role": "Connections routed through the proxy",
                 "value": blocked_today, "value_label": "blocked today", "restarts": restarts}
        if not proxy.get("system_ok"):
            return {**layer, "state": "unprotected", "word": "Off", "detail": "The proxy is not answering."}
        if not proxy.get("route_ok"):
            return {**layer, "state": "reduced", "word": "Partial",
                    "detail": "macOS is not sending web traffic through it."}
        if proxy.get("paused"):
            return {**layer, "state": "reduced", "word": "Paused",
                    "detail": "Ads and trackers pass until the pause ends. Malware is still blocked."}
        if capture_running is False or holding:
            return {**layer, "state": "reduced", "word": "Partial",
                    "detail": "Local capture is down; apps outside the system proxy rely on DNS."}
        if restarts:
            times = "once" if restarts == 1 else f"{restarts} times"
            return {**layer, "state": "protected", "word": "On",
                    "detail": f"Local capture restarted itself {times} in the last hour"}
        return {**layer, "state": "protected", "word": "On",
                "detail": "System proxy and local capture both on" if capture_running else "System proxy on"}

    def _vpn_layer(self):
        status = self.mullvad()
        if status is None:
            return None
        details = status.get("details") if isinstance(status.get("details"), dict) else {}
        layer = {"id": "vpn", "name": "Mullvad VPN", "role": "Traffic leaving this Mac", "value": None,
                 "value_label": ""}

        def blocking(word, headline, detail):
            # Nothing gets out, so nothing leaks. The dashboard's headline says who is blocking and why.
            return {**layer, "state": "reduced", "word": word, "headline": headline, "blocking": True,
                    "detail": detail}

        state = status.get("state")
        if state == "connected":
            place = details.get("location")
            city = place.get("city") if isinstance(place, dict) else None
            detail = f"Leaving through {city}" if city else "Leaving through the tunnel"
            return {**layer, "state": "protected", "word": "On", "detail": detail}
        if state == "connecting":
            return blocking("Connecting", "Reconnecting", "Mullvad is blocking traffic until its tunnel is back up.")
        if state == "error":
            if details.get("block_failure"):
                return {**layer, "state": "unprotected", "word": "Not blocking",
                        "detail": "Mullvad hit an error and could not block traffic. Your own IP may be exposed."}
            cause = details.get("cause")
            reason = cause.get("reason") if isinstance(cause, dict) else cause
            if reason == "is_offline":
                return blocking("Offline", "Offline",
                                "This Mac has no network. Mullvad blocks everything until Wi-Fi is back.")
            if reason == "auth_failed":
                return blocking("Blocking", "Blocked by Mullvad",
                                "Mullvad could not sign in, so it is blocking everything. Check the account in Mullvad.")
            return blocking("Blocking", "Blocked by Mullvad",
                            "Mullvad could not open its tunnel, so it is blocking everything.")
        if state == "disconnected" and status.get("lockdown") is True:
            return blocking("Blocking", "Blocked by Mullvad",
                            "Mullvad is disconnected and lockdown mode blocks everything. Connect it to get back online.")
        if state == "disconnected" and status.get("lockdown") is False:
            return {**layer, "state": "unprotected", "word": "Off",
                    "detail": "Disconnected. Traffic leaves from your own IP address."}
        return {**layer, "state": "neutral", "word": "Not checked", "detail": "Mullvad did not give a clear answer."}

    def _filter_off_by_choice(self):
        wanted = (_read_json(self.desired_state) or {}).get("mullvad")
        return isinstance(wanted, dict) and wanted.get("dns") == []

    def _dns_layer(self, now, vpn=None):
        status = _read_json(self.dns_status) or {}
        names = _int(status.get("blocked_total"))
        generated = _iso_ts(status.get("generated_at"))
        layer = {"id": "dns", "name": "DNS filter", "role": "Lookups sent to the local resolver", "value": names,
                 "value_label": "names blocked", "lists_at": generated}
        process = self.running("dnscrypt-proxy", exact=True)
        answers = self.resolve(DNS_CONTROL)
        if answers is None:
            filtered = None
        else:
            filtered = bool(answers) and all(a in ("0.0.0.0", "::") for a in answers)
        if process is not False and filtered is not True and vpn:
            if vpn.get("blocking"):
                return {**layer, "state": "neutral", "word": "Not checked", "value": None,
                        "detail": "It cannot be checked while Mullvad is blocking traffic."}
            if filtered is False and vpn["state"] == "protected" and self._filter_off_by_choice():
                return {**layer, "state": "chosen", "word": "Off by choice", "value": None,
                        "detail": "Your safety settings keep Mullvad's unfiltered DNS. The proxy still filters."}
        if process is False or filtered is False:
            detail = "Lookups are not going through the filter." if process is not False else "The filter is not running."
            return {**layer, "state": "unprotected", "word": "Off", "detail": detail}
        if filtered is None:
            return {**layer, "state": "neutral", "word": "Checking", "detail": "The filter did not answer the check in time."}
        if generated is None or now - generated > LIST_STALE_SECONDS:
            age = "" if generated is None else f" ({int((now - generated) // 86400)} days old)"
            return {**layer, "state": "reduced", "word": "Stale", "detail": f"Block lists need a refresh{age}"}
        return {**layer, "state": "protected", "word": "On", "detail": "The Mac's resolver check is filtered"}

    def layers(self, proxy):
        now = self.clock()
        today = self.today()
        blocked = today.get("by_layer", {}).get("proxy") if today.get("available") else None
        # Probe health by routing state, not by a monotonically increasing count.
        state = {key: bool(proxy.get(key)) for key in ("system_ok", "route_ok", "paused")}
        def probe():
            vpn = self._vpn_layer()
            rows = [self._companion_layer(now), self._proxy_layer(state, now, None), self._dns_layer(now, vpn)]
            return rows + [vpn] if vpn else rows

        layers = self.cache.get(("layers", json.dumps(state, sort_keys=True)), 20, probe)
        # A fresh count must not mutate the cached probe result.
        return [{**row, "value": blocked} if row["id"] == "proxy" else dict(row) for row in layers]

    # ---------- Today ----------

    def _learned_hosts(self):
        hosts = set()
        for path in sorted((self.state / "learn" / "feeds").glob("learned-*.txt")):
            try:
                hosts.update(line.strip().lower() for line in path.read_text().splitlines()
                             if line.strip() and not line.startswith("#"))
            except OSError:
                continue
        return hosts

    @staticmethod
    def _reason(host, process, layer, learned, classify):
        suffix = host
        while suffix:
            if suffix in learned:
                return "learned"
            suffix = suffix.partition(".")[2]
        try:
            source = classify(host, process) if classify else None
        except Exception:
            source = None
        reason = SOURCE_REASONS.get(source)
        if reason:
            return reason
        return "dns" if layer in DNS_LAYERS else "other"

    def _dns_counts(self, day):
        """(refused lookups, of which threat-listed) the DNS filter logged on `day`, or None without telemetry."""
        if not self.telemetry or not self.telemetry.exists():
            return None
        try:
            db = sqlite3.connect(self.telemetry.resolve().as_uri() + "?mode=ro", uri=True, timeout=.5)
            with closing(db):
                rows = dict(db.execute("SELECT key, SUM(value) FROM day_counts WHERE day = ? AND key IN "
                                       "('dns_blocked', 'threat_dns_blocked') GROUP BY key", (day,)).fetchall())
        except sqlite3.Error:
            return None
        if "dns_blocked" not in rows:
            return None
        return int(rows["dns_blocked"] or 0), int(rows.get("threat_dns_blocked") or 0)

    @staticmethod
    def _dedupe(rows, day=SINGLE_COUNT_FROM):
        """(process, host, side, count): one count per blocked connection.

        Before SINGLE_COUNT_FROM the guard counted one refused connection at the TLS hello and again at the upstream
        connect for apps under local capture, so those days take the larger of the two per app and host.
        """
        doubled = day < SINGLE_COUNT_FROM
        proxy, out = {}, []
        for process, host, layer, count in rows:
            if layer in DNS_LAYERS:
                out.append((process, host, "dns", count))
            elif layer in PROXY_LAYERS:
                slot = proxy.setdefault((process, host), {"tls": 0, "connect": 0, "other": 0})
                slot[layer if layer in ("tls", "connect") else "other"] += count
        for (process, host), slot in proxy.items():
            pair = max(slot["tls"], slot["connect"]) if doubled else slot["tls"] + slot["connect"]
            out.append((process, host, "proxy", pair + slot["other"]))
        return out

    def _compute_today(self):
        now = datetime.fromtimestamp(self.clock())
        day, yesterday = now.date().isoformat(), (now.date() - timedelta(days=1)).isoformat()
        rows = self._today_counts(day)
        if rows is None:
            return {"available": False, "day": day}
        before = self._today_counts(yesterday) or []
        dns = self._dns_counts(day)
        learned = self._learned_hosts()
        try:
            classify = self.classifier()
        except Exception:
            classify = None
        reasons = {key: {"count": 0, "hosts": set()} for key, _, _ in REASONS}
        hosts, apps = {}, {}
        by_layer = {"proxy": 0, "dns": 0}
        memo = {}
        for process, host, side, count in self._dedupe(rows, day):
            # Filter telemetry replaces the ledger's partial DNS observations in
            # every breakdown, not just the layer total.
            if side == "dns" and dns is not None:
                continue
            by_layer[side] += count
            key = (host, side, process)
            if key not in memo:
                memo[key] = self._reason(host.lower(), process, "dns-filter" if side == "dns" else "tls", learned, classify)
            reason = memo[key]
            reasons[reason]["count"] += count
            reasons[reason]["hosts"].add(host)
            entry = hosts.setdefault(host, {"host": host, "count": 0, "reason": reason})
            entry["count"] += count
            if side == "proxy":  # the DNS filter cannot tell which app asked
                name = app_name(process)
                apps[name] = apps.get(name, 0) + count
        if dns is not None:
            # Replace the ledger's partial DNS rows with the filter's own count: threats first, the rest as DNS lists.
            refused, threats = dns
            reasons["threats"]["count"] += threats
            reasons["dns"]["count"] = max(0, refused - threats)
            by_layer["dns"] = refused
        total = by_layer["proxy"] + by_layer["dns"]
        if before:
            before_dns = self._dns_counts(yesterday)
            previous = sum(c for _, _, side, c in self._dedupe(before, yesterday) if side == "proxy" or before_dns is None)
            previous += before_dns[0] if before_dns else 0
        else:
            previous = None
        return {
            "available": True, "day": day, "blocked": total, "yesterday": previous, "by_layer": by_layer,
            "reasons": [{"key": key, "label": label, "detail": detail, "count": reasons[key]["count"],
                         "hosts": len(reasons[key]["hosts"])} for key, label, detail in REASONS],
            "apps": [{"name": n, "count": c} for n, c in sorted(apps.items(), key=lambda kv: (-kv[1], kv[0]))[:6]],
            "top": sorted(hosts.values(), key=lambda row: (-row["count"], row["host"]))[:8],
            "distinct_hosts": len(hosts), "reasons_known": classify is not None, "dns_source": "filter" if dns is not None else "ledger",
        }

    def today(self):
        return self.cache.get("today", 60, self._compute_today)

    # ---------- Learning ----------

    def _learn_db(self):
        path = self.state / "learn" / "learn.sqlite3"
        if not path.exists():
            return None
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=.5)
        deadline = time.monotonic() + 3
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
        return closing(db)

    @staticmethod
    def _tables(db):
        return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}

    def _nightly(self, now):
        # Prefer the bounded, structured run state over parsing an unbounded log.
        from evaluation_status import read_learning_health
        runtime = read_learning_health(self.state, now=now)
        if runtime["status"] != "unavailable":
            current = datetime.fromtimestamp(now)
            upcoming = current.replace(hour=NIGHTLY_HOUR, minute=NIGHTLY_MINUTE, second=0, microsecond=0)
            if upcoming <= current:
                upcoming += timedelta(days=1)
            return {"last_run": runtime["last_run"], "next_run": upcoming.timestamp(),
                    "status": runtime["status"], "stale": runtime["stale"], "structured": True,
                    "steps": [{"step": name.removeprefix("learn."),
                               "state": STEP_STATES.get(step["status"], "failed"),
                               "detail": step["error_type"] or step["status"],
                               "last_success_at": step["last_success_at"]}
                              for name, step in runtime["steps"].items()]}
        path = self.state / "learn" / "nightly.log"
        runs = []
        try:
            with path.open("rb") as handle:
                handle.seek(0, 2)
                handle.seek(max(0, handle.tell() - 64 * 1024))
                lines = handle.read(64 * 1024).decode(errors="replace").splitlines()[-400:]
        except OSError:
            lines = []
        for line in lines:
            if line.startswith("== nightly "):
                runs.append({"started": _iso_ts(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", line[11:].strip())), "steps": []})
            elif line.startswith("-- ") and runs:
                match = re.match(r"-- ([\w.]+): (.+)$", line)
                if match:
                    name, outcome = match.groups()
                    word = outcome.split(" ", 1)[0]
                    state = ("waiting" if "not built yet" in outcome
                             else "failed" if word == "failed" else STEP_STATES.get(word, "failed"))
                    runs[-1]["steps"].append({"step": name.removeprefix("learn."), "state": state, "detail": outcome[:120]})
        current = datetime.fromtimestamp(now)
        upcoming = current.replace(hour=NIGHTLY_HOUR, minute=NIGHTLY_MINUTE, second=0, microsecond=0)
        if upcoming <= current:
            upcoming += timedelta(days=1)
        last = runs[-1] if runs else None
        return {"last_run": last["started"] if last else None, "steps": last["steps"] if last else [],
                "next_run": upcoming.timestamp()}

    def _feeds(self):
        folder = self.state / "learn" / "feeds"
        feeds = []
        for path in sorted(folder.glob("learned-*.txt")):
            match = re.fullmatch(r"learned-(dns|proxy|browser)-(T[0-3])\.txt", path.name)
            if not match:
                continue
            try:
                hosts = [line for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")]
                updated = path.stat().st_mtime
            except OSError:
                continue
            feeds.append({"layer": match[1], "tier": match[2], "hosts": len(hosts), "updated": updated})
        return feeds, (folder / "OFF").exists()

    def _compute_learning(self):
        now = self.clock()
        feeds, kill_switch = self._feeds()
        result = {
            "available": False, "checked_at": now, "nightly": self._nightly(now), "kill_switch": kill_switch,
            "feeds": feeds, "on": {"total": sum(f["hosts"] for f in feeds if f["tier"] != "T0"),
                                   "by_layer": {layer: sum(f["hosts"] for f in feeds if f["layer"] == layer and f["tier"] != "T0")
                                                for layer in ("dns", "proxy", "browser")}},
        }
        handle = self._learn_db()
        if handle is None:
            return result
        week = (date.fromtimestamp(now) - timedelta(days=7)).isoformat()
        try:
            with handle as db:
                tables = self._tables(db)
                result["available"] = True
                if {"list_sources", "list_changes"} <= tables:
                    sources = db.execute("SELECT source, kind, baseline_date, entries FROM list_sources").fetchall()
                    live = [s for s in sources if not s[0].startswith("hist:")]
                    history = [s for s in sources if s[0].startswith("hist:")]
                    first = db.execute("SELECT min(date) FROM list_changes").fetchone()[0]
                    total = db.execute("SELECT max(rowid) FROM list_changes").fetchone()[0] or 0
                    result["labels"] = {
                        "lists": len(live), "history_lists": len(history),
                        "watching_since": min((s[2] for s in live if s[2]), default=None),
                        "history_since": first, "changes": total,
                        "kinds": sorted({s[1] for s in live if s[1]}),
                    }
                if "observations" in tables:
                    rows = db.execute("SELECT layer, count(DISTINCT host), coalesce(sum(count), 0), min(day) FROM observations "
                                      "WHERE day >= ? AND host != 'companion.invalid' GROUP BY layer", (week,)).fetchall()
                    result["observed"] = {layer: {"hosts": hosts, "contacts": contacts, "since": since}
                                          for layer, hosts, contacts, since in rows}
                if "observations" in tables:
                    browser = self._browser_counts(db, week)
                    if browser:
                        result["browser"] = browser
                if "predictions" in tables:
                    rows = db.execute("SELECT tier, count(DISTINCT host) FROM predictions GROUP BY tier").fetchall()
                    result["scored"] = {tier: n for tier, n in rows}
                    result["trial"] = result["scored"].get("T0", 0)
                if "promotions" in tables:
                    since = now - 30 * 86400
                    rows = db.execute("SELECT action, count(*) FROM promotions WHERE ts >= ? GROUP BY action", (since,)).fetchall()
                    result["changes_30d"] = {action: n for action, n in rows}
                    demoted = db.execute("SELECT ts, host, layer, why FROM promotions WHERE action = 'demote' "
                                         "ORDER BY ts DESC LIMIT 5").fetchall()
                    result["demotions"] = [{"at": ts, "host": host, "layer": layer, "why": (why or "")[:160]}
                                           for ts, host, layer, why in demoted]
                if "feedback" in tables:
                    rows = db.execute("SELECT signal, count(*) FROM feedback WHERE ts >= ? GROUP BY signal",
                                      (now - 7 * 86400,)).fetchall()
                    result["feedback_7d"] = [{"signal": s, "label": FEEDBACK_LABELS.get(s, s), "count": n} for s, n in rows]
                if "metrics" in tables:
                    latest = db.execute("SELECT max(day) FROM metrics").fetchone()[0]
                    values = dict(db.execute("SELECT name, value FROM metrics WHERE day = ?", (latest,)).fetchall()) if latest else {}
                    week_rows = db.execute("SELECT name, sum(value) FROM metrics WHERE day >= ? AND name LIKE 'browser.%' "
                                           "GROUP BY name", (week,)).fetchall()
                    browser = dict(week_rows)
                    result["lead"] = {
                        "median_days": values.get("weekly.promoted.lead_median_days"),
                        "promoted": values.get("weekly.promoted.hosts"),
                        "listed_later": values.get("weekly.promoted.listed_later"),
                        "not_listed_yet": values.get("weekly.promoted.not_listed_yet"),
                        "day": latest,
                    }
                    result["getting_through"] = values.get("weekly.unlisted_identifier_hosts")
                    result["companion"] = {key: (int(browser[name]) if name in browser else None)
                                           for key, name in COMPANION_METRICS.items()}
                    for key, value in (result.get("browser") or {}).items():
                        if key in result["companion"] and value is not None:
                            result["companion"][key] = value
                    result["companion"]["reported"] = any(v is not None for v in result["companion"].values())
        except sqlite3.Error:
            result["available"] = False
            result["error"] = "The learning store could not be read just now."
        return result

    @staticmethod
    def _browser_counts(db, week):
        """Same-day companion numbers from its own reports (browser/core/telemetry.js), last 7 days.

        Consent and email outcomes are on the site's and the tracker's rows; the companion's snapshot row
        (actor = host = companion.invalid) carries how many learned decisions are acting.
        """
        try:
            rows, rejected, confirmed, direct, stopped = db.execute(
                "SELECT count(*), sum(json_extract(features, '$.consent.rejected')), "
                "sum(coalesce(json_extract(features, '$.consent.stored_rejected'), 0) + "
                "coalesce(json_extract(features, '$.consent.stored_accept_fixed'), 0)), "
                "sum(json_extract(features, '$.email.direct')), sum(json_extract(features, '$.email.stopped')) "
                "FROM observations WHERE layer = 'browser' AND day >= ?", (week,)).fetchone()
            if not rows:
                return None
            snapshot = db.execute(
                "SELECT json_extract(features, '$.decisions_active_max') FROM observations WHERE layer = 'browser' "
                "AND actor = 'companion.invalid' AND host = 'companion.invalid' ORDER BY day DESC LIMIT 1").fetchone()
            if snapshot and snapshot[0] is not None:
                learned = snapshot[0]
            else:
                learned = db.execute(
                    "SELECT count(DISTINCT o.host) FROM observations o, json_each(o.features, '$.learned') j "
                    "WHERE o.layer = 'browser' AND o.day >= ? AND (j.key LIKE '%T1' OR j.key LIKE '%T2')", (week,)).fetchone()[0]
        except sqlite3.Error:
            return None
        out = {"consent_rejected": int(rejected or 0), "consent_verified": int(confirmed or 0), "learned_trackers": int(learned or 0)}
        if snapshot is not None:  # a build that reports email outcomes: none yet is a real zero
            out.update(email_direct=int(direct or 0), email_stopped=int(stopped or 0))
        return out

    def learning(self):
        return self.cache.get("learning", 300, self._compute_learning)

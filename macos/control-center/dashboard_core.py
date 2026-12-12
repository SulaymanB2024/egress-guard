"""Read Mac Protection's local health and apply scoped user-level filter controls."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

import guard
from publicsuffix2 import get_tld
from status import health
import update_blocklists
from scanner_service import ScannerController
from dashboard_insights import HealthCache, Insights
from dashboard_overview import Overview
from connection_observations import ConnectionObservations
try:
    from input_shaper import InputShaper
except ImportError:  # a runtime installed before the input shaper adapter
    InputShaper = None

HERE = Path(__file__).resolve().parent
CANARY_STATE = Path.home() / "Library/Application Support/mac-canary-guard"
DURATIONS = (5, 15, 30)
CONTROL_FILE = "filter-controls.json"
EXCEPTION_FILE = "tracker-exceptions.json"
MANUAL_FILE = "block.txt"
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# Lowercase DNS records with a letter-led final label cannot be IP literals.
# Keep policy inputs and all other spellings on the normal IDNA validation path.
_ACTIVITY_DOMAIN = re.compile(rf"(?:{DOMAIN_LABEL.pattern}\.)+(?=[a-z]){DOMAIN_LABEL.pattern}")
_OPAQUE_LABEL = re.compile(r"[a-z0-9]{24,}")
LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa", ".invalid", ".test")
CANARY_DOMAINS = {"canarytokens.org", "canarytokens.com", "canarytokens.net"}
FILTER_REASONS = {
    "threat-intel": "Matched the malware and phishing feed.",
    "local-block": "Matched a local blocking rule.",
    "configured-tracker": "Matched a configured ad or tracker rule.",
    "tracker-feed": "Matched the ad and tracker feed.",
    "cname-feed": "Matched the feed of known first-party tracker aliases.",
    "analytics-exception": "This hostname is preserved for an analytics dashboard.",
    "local-allow": "Matched the local allowlist.",
    "temporary-exception": "This hostname has a temporary allow.",
    "tracker-paused": "Ad and tracker filtering is paused for the system proxy.",
    "process-exception": "The system proxy is exempt by policy.",
    "no-match": "No hostname blocking rule matched.",
}
FEED_STATES = {
    "current": ("fresh", ""),
    "stale": ("stale", "The last successful refresh is stale."),
    "using-previous": ("degraded", "The latest refresh failed. The previous list is still in use."),
    "unverified": ("unknown", "A local copy is present. Its last successful refresh is unverified."),
    "missing": ("offline", "The local feed file is missing."),
}
MAINTENANCE_STATES = {
    "current": "fresh", "installed": "installed", "pending": "pending",
    "restart_required": "restart_required", "admin_required": "admin_required", "blocked": "maintenance_blocked",
}


def read_json(path, default):
    try:
        with path.open("rb") as handle:
            data = handle.read(512 * 1024 + 1)
        value = json.loads(data) if len(data) <= 512 * 1024 else default
    except (OSError, ValueError):
        return default
    return value if type(value) is type(default) else default


def read_control_json(path):
    """Refuse to replace an existing malformed control file."""
    try:
        with path.open("rb") as handle:
            data = handle.read(64 * 1024 + 1)
    except FileNotFoundError:
        return {}
    value = json.loads(data) if len(data) <= 64 * 1024 else None
    if not isinstance(value, dict):
        raise ValueError("The local filtering settings could not be read.")
    return value


def atomic_write(path, content):
    folder = path.parent.lstat()
    if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.getuid() or folder.st_mode & 0o077:
        raise ValueError("The local protection directory must be private.")
    try:
        previous = path.lstat()
    except FileNotFoundError:
        previous = None
    if previous and (not stat.S_ISREG(previous.st_mode) or previous.st_uid != os.getuid()):
        raise ValueError("The local protection file could not be verified.")
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".dashboard-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def timestamp(value):
    if type(value) in (int, float) and 0 < value < 4_102_444_800 and math.isfinite(value):
        return value
    return None


def count(value):
    return value if type(value) is int and value >= 0 else 0


def text(value, limit=180):
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def dns_host(value):
    """Normalize a hostname without performing any DNS or network lookup."""
    if not isinstance(value, str) or not 1 <= len(value) <= 254 or any(c.isspace() for c in value):
        raise ValueError("Enter a public hostname such as example.com.")
    try:
        host = value.removesuffix(".").encode("idna").decode("ascii").lower()
        labels = host.split(".")
        valid = (len(host) <= 253 and len(labels) >= 2 and not labels[-1].isdigit()
                 and all(DOMAIN_LABEL.fullmatch(label) for label in labels))
    except UnicodeError:
        valid = False
    if not valid or host.endswith(LOCAL_SUFFIXES):
        raise ValueError("Enter a public hostname such as example.com.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError("Enter a public hostname such as example.com.")


def intersects(host, protected):
    return any(host == item or host.endswith("." + item) or item.endswith("." + host) for item in protected)


def activity_host(value):
    if isinstance(value, str) and len(value) <= 253 and _ACTIVITY_DOMAIN.fullmatch(value):
        if value.endswith(LOCAL_SUFFIXES):
            return None
        host = value
    else:
        try:
            host = dns_host(value)
        except ValueError:
            return None
    # Thinkst's DNS canary label is itself a secret. Other long opaque
    # subdomains can also contain credentials, even when syntactically valid.
    if intersects(host, CANARY_DOMAINS) and host not in CANARY_DOMAINS:
        return None
    if any(_OPAQUE_LABEL.fullmatch(label) for label in host.split(".")[:-1]):
        return None
    return host


def run_system(program, *args):
    try:
        result = subprocess.run([program, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, timeout=2, check=False)
        return result.stdout.lower()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def check_row(name, state, detail="", **fields):
    return {"name": name, "state": state, "detail": detail, **fields}


def manual_pattern(line):
    return guard.norm_host(line.split("#", 1)[0])


class Application:
    def __init__(self, state=None, policy_path=None, canary_state=None):
        self.state = Path(state) if state is not None else guard.STATE
        self.policy_path = Path(policy_path) if policy_path is not None else guard.POLICY
        self.canary_state = Path(canary_state) if canary_state is not None else CANARY_STATE
        self.lock = threading.RLock()
        # Large feed parses must not hold the lock used by settings and controls.
        self.policy_build_lock = threading.Lock()
        self.policy = None
        self.policy_stamp = None
        self.protected = set(CANARY_DOMAINS)
        self.security_at = -300
        self.security_rows = []
        self.feed_job = None
        self.scanner = ScannerController(state=self.state / "clamav")
        self.security_refreshing = False
        self.health_cache = HealthCache(lambda port: health(port, include_unready=True))
        self.insights = Insights(self.state, activity_host, self.health_cache.read)
        self.board = Overview(self.state, self._classifier)
        self.connection_observations = ConnectionObservations(self.state)
        self.input_shaper = InputShaper(self.state) if InputShaper else None

    def _policy(self):
        # Serialize builders separately: a refresh can parse millions of names.
        # Callers acquire the control lock only after this method returns.
        with self.policy_build_lock:
            stamp = self._policy_files_stamp()
            if self.policy is None or self.policy_stamp != stamp:
                if not hasattr(guard.Policy, "filter_decision"):
                    raise ValueError("Domain controls need the updated filtering service.")
                data = tomllib.loads(self.policy_path.read_text())
                policy = guard.Policy(data, self.state)
                allowed = data.get("block", {})
                protected = {
                    *CANARY_DOMAINS, "githubusercontent.com", "apple.com", "oneleet.com",
                    *map(guard.norm_host, allowed.get("allow", [])),
                    *map(guard.norm_host, allowed.get("system_proxy_allow", [])),
                }
                with self.lock:
                    self.policy = policy
                    self.policy_stamp = stamp
                    self.protected = protected - {""}
            return self.policy

    def _policy_files_stamp(self):
        # Only list/policy edits trigger a full parse. TTL controls are small.
        paths = [self.policy_path, *(self.state / name for name in ("allow.txt", MANUAL_FILE, "approved.txt"))]
        lists = self.state / "blocklists"
        paths.extend(sorted([*lists.glob("*.txt"), *lists.glob("*.exact")]))
        # Match Policy's actual learning-store location, including an explicit
        # EGRESS_LEARN_DB override; this need not be under self.state.
        feeds = guard.learn_store.feeds_dir()
        paths.extend(feeds / name for name in ("learned-proxy-T2.txt", "OFF"))
        stamp = []
        for path in paths:
            try:
                info = path.stat()
                stamp.append((path, info.st_mtime_ns, info.st_size, info.st_ino))
            except FileNotFoundError:
                stamp.append((path, None, None, None))
        return stamp

    def _manual_lines(self):
        try:
            return (self.state / MANUAL_FILE).read_text().splitlines(keepends=True)
        except FileNotFoundError:
            return []

    def _domain(self, host, policy):
        # Settings are tiny and refreshed while the caller holds the control lock.
        policy.reload_filter_settings(self.state)
        verdict = policy.filter_decision(host, guard.SYSTEM_PROXY_PROCESS)
        source = verdict.get("source")
        manually_configured = any(manual_pattern(line) == host for line in self._manual_lines())
        safe_to_block = (not intersects(host, self.protected) and get_tld(host) != host and
                         source not in {"local-allow", "analytics-exception", "process-exception"})
        return {
            "host": host, "decision": verdict["decision"],
            "source": source or "unknown",
            "reason": FILTER_REASONS.get(source, "No reason was reported."),
            "can_allow": verdict.get("can_allow") is True,
            "can_block": safe_to_block and verdict["decision"] == "allowed" and not manually_configured,
            "can_unblock": manually_configured,
            "expires_at": timestamp(policy.tracker_exceptions.get(host)) if source == "temporary-exception" else None,
            "attribution": self.insights.lookup(host),
        }

    def domain(self, hostname):
        host = dns_host(hostname)
        policy = self._policy()
        with self.lock:
            return self._domain(host, policy)

    def connection(self, hostname):
        host = dns_host(hostname)
        if activity_host(host) is None:
            raise ValueError("This destination cannot be displayed safely.")
        current = self.domain(host)
        return {"host": host,
                "policy": {key: current[key] for key in
                           ("decision", "source", "reason", "can_block", "can_unblock", "can_allow")}
                          | {"checked_at": time.time(), "scope": "Current system-proxy policy",
                             "can_remove_allow": current.get("expires_at") is not None,
                             "expires_at": current.get("expires_at")},
                "observation": self.connection_observations.read(host),
                "attribution": current.get("attribution", {}),
                "scope": {"content_inspected": False, "counts_unit": "system-proxy hostname decisions",
                          "source": "local ledger", "policy_is_saved_state": True}}

    def _proxy_checks(self):
        system = self.health_cache.read(17982)
        dedicated = self.health_cache.read(17981)
        try:
            import _scproxy
            configured = _scproxy._get_proxies()
            from urllib.parse import urlsplit
            effective = []
            for protocol in ("http", "https"):
                value = configured.get(protocol, "")
                parsed = urlsplit(value if "://" in value else "//" + value)
                if parsed.hostname == "127.0.0.1" and parsed.port == 17982:
                    effective.append(protocol.upper())
            route_ok = len(effective) == 2
            route_detail = "HTTP and HTTPS use the system proxy." if route_ok else "macOS routes " + (", ".join(effective) if effective else "neither HTTP nor HTTPS") + " through this listener."
            route_state = "healthy" if route_ok else "degraded"
        except (ImportError, OSError, ValueError):
            route_ok = False
            route_detail = "The current macOS proxy route could not be verified."
            route_state = "unknown"
        rows = [
            check_row("System proxy listener", "healthy" if system.get("ready") else "offline",
                      "Port 17982 · HTTPS stays encrypted." if system.get("ready") else "Port 17982 did not report ready."),
            check_row("Dedicated Oneleet listener", "healthy" if dedicated.get("ready") else "offline",
                      "Port 17981 · narrow API inspection." if dedicated.get("ready") else "Port 17981 did not report ready."),
            check_row("macOS proxy route", route_state, route_detail),
        ]
        return rows, bool(system.get("ready")), bool(dedicated.get("ready")), route_ok

    def _canaries(self, now):
        job = run_system("/bin/launchctl", "print", f"gui/{os.getuid()}/local.mac-canary-guard")
        running = bool(re.search(r"^\s*state = running\s*$", job, re.MULTILINE))
        known = {"release-backup": "Release backup credentials", "asset-export": "Asset export credentials",
                 "preview-settings": "Preview endpoint settings"}
        tokens = read_json(self.canary_state / "tokens.json", [])
        cursors = read_json(self.canary_state / "status.json", {})
        rows = []
        for token in tokens:
            placement = token.get("placement") if isinstance(token, dict) else None
            if not isinstance(placement, str):
                continue
            cursor = cursors.get(placement, {})
            if not isinstance(cursor, dict):
                cursor = {}
            last = timestamp(cursor.get("last_success"))
            failures = count(cursor.get("failures"))
            healthy = running and not failures and last is not None and now - last <= 300
            if not running:
                detail = "The local alert monitor is not running."
            elif failures:
                detail = f"{failures} consecutive polling failures."
            elif not healthy:
                detail = "No successful poll recorded in the last five minutes."
            else:
                detail = "Polling normally."
            history_truncated = cursor.get("history_truncated") is True
            if history_truncated:
                detail += " Only the newest 1,024 provider events are retained; event totals may exclude older history."
            rows.append(check_row(known.get(placement, "Configured canary"), "active" if healthy and not history_truncated else "degraded",
                                  detail, checked_at=last, alerts=count(cursor.get("notifications")),
                                  alert_count_includes_setup_tests=placement in known, history_truncated=history_truncated))
        if not rows:
            return [check_row("Local alert monitor", "unknown", "No canary configuration could be read.")]
        return rows

    def _filters(self):
        if not hasattr(update_blocklists, "read_feed_status"):
            return []
        rows = []
        for item in update_blocklists.read_feed_status(self.state).values():
            state, detail = FEED_STATES.get(item.get("status"), ("unknown", "Feed status could not be verified."))
            checked = timestamp(item.get("last_attempt")) or timestamp(item.get("last_success"))
            published = timestamp(item.get("published_at"))
            rows.append(check_row(item["name"], state, detail, entries=item.get("entries"),
                                  checked_at=checked, published_at=published,
                                  updated_at=timestamp(item.get("file_updated")) if not checked and not published else None))
        if self.feed_job is not None:
            result = self.feed_job.poll()
            if result is None:
                rows.insert(0, check_row("Feed refresh", "pending", "Checking the configured sources."))
            elif result:
                rows.insert(0, check_row("Feed refresh", "degraded", "The last manual refresh finished with an error."))
        return rows

    def _security(self):
        with self.lock:
            now = time.monotonic()
            if now - self.security_at >= 300 and not self.security_refreshing:
                self.security_refreshing = True
                threading.Thread(target=self._refresh_security, daemon=True).start()
            return self.security_rows

    def _refresh_security(self):
        # Native checks can be slow under load. Keep them off request/control locks.
        rows = []
        try:
            checks = [
                ("FileVault", "/usr/bin/fdesetup", ("status",), "filevault is on", "filevault is off"),
                ("System Integrity Protection", "/usr/bin/csrutil", ("status",), "status: enabled", "status: disabled"),
                ("Authenticated system volume", "/usr/bin/csrutil", ("authenticated-root", "status"), "status: enabled", "status: disabled"),
                ("Gatekeeper", "/usr/sbin/spctl", ("--status",), "assessments enabled", "assessments disabled"),
                ("Firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw", ("--getglobalstate",), "enabled", "disabled"),
                ("Firewall stealth mode", "/usr/libexec/ApplicationFirewall/socketfilterfw", ("--getstealthmode",), "enabled", "disabled"),
            ]
            for name, program, args, enabled, disabled in checks:
                output = run_system(program, *args)
                state = "enabled" if enabled in output else "disabled" if disabled in output else "unknown"
                rows.append(check_row(name, state, checked_at=time.time()))
        finally:
            with self.lock:
                self.security_rows = rows
                self.security_at = time.monotonic()
                self.security_refreshing = False

    def _maintenance(self):
        report = read_json(self.state / "security-updates.json", {})
        items = report.get("items")
        if not isinstance(items, list):
            return []
        rows = []
        for item in items:
            if not isinstance(item, dict) or not text(item.get("name")):
                continue
            state = MAINTENANCE_STATES.get(item.get("state"), "unknown")
            installed, available = text(item.get("installed"), 40), text(item.get("available"), 40)
            version = f"Installed {installed} · Available {available}. " if installed and available and installed != available else (f"Installed {installed}. " if installed else "")
            rows.append(check_row(text(item["name"]), state, version + text(item.get("detail")),
                                  checked_at=text(item.get("checked_at") or report.get("checked_at"), 40)))
        launcher = text(report.get("admin_launcher"), 300)
        if launcher and any(item["state"] == "admin_required" for item in rows):
            rows.append(check_row("Administrator launcher", "admin_required", "Open in Finder: " + launcher))
        return rows

    def status(self):
        now = time.time()
        proxies, system_ok, dedicated_ok, route_ok = self._proxy_checks()
        controls = hasattr(guard.Policy, "filter_decision")
        with self.lock:
            settings = read_json(self.state / CONTROL_FILE, {})
            filters = self._filters()
            exceptions = read_json(self.state / EXCEPTION_FILE, {})
            manual_blocks = sorted({host for line in self._manual_lines()
                                    if (host := activity_host(manual_pattern(line)))})
        pause_until = timestamp(settings.get("tracker_pause_until")) if controls else None
        pause_until = pause_until if pause_until and now < pause_until <= now + 86400 else None
        missing_feeds = any(row["state"] == "offline" for row in filters)
        if not (system_ok and dedicated_ok and route_ok) or missing_feeds:
            protection = ("degraded", "Check proxy health and filter feeds below.")
            if pause_until:
                protection = ("degraded", "Ad filtering is paused, and a proxy or feed needs attention.")
        elif pause_until:
            protection = ("paused", "Ads and trackers can load through the system proxy. Malware rules still apply.")
        else:
            protection = ("active", "The system proxy applies configured ad, tracker, and malware rules.")
        allows = []
        for host, expiry in exceptions.items():
            expiry = timestamp(expiry)
            if activity_host(host) and expiry and now < expiry <= now + 86400:
                allows.append({"host": host, "expires_at": expiry})
        return {
            "checked_at": now,
            "protection": {"state": protection[0], "message": protection[1], "pause_expires_at": pause_until},
            "proxies": proxies, "canaries": self._canaries(now), "filters": filters,
            "maintenance": self._maintenance(), "security": self._security(),
            "scanner": self.scanner.status(),
            "controls": {
                "pause_minutes": DURATIONS if controls and system_ok and route_ok and not pause_until else [],
                "allow_minutes": DURATIONS if controls and system_ok and route_ok else [],
                "resume": bool(controls and pause_until), "remove_allow": controls,
                "block": controls and system_ok and route_ok, "unblock": controls,
                "refresh_filters": controls and (self.feed_job is None or self.feed_job.poll() is not None),
                "pause_canaries": False, "resume_canaries": False,
            },
            "input_shaper": self.input_shaper.status() if self.input_shaper else None,
            "temporary_allows": sorted(allows, key=lambda row: row["expires_at"]),
            "manual_blocks": manual_blocks[:500],
            "manual_blocks_truncated": len(manual_blocks) > 500,
        }

    def activity(self, limit=50):
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("Choose between 1 and 200 activity records.")
        path = self.state / "ledger.sqlite3"
        process = guard.SYSTEM_PROXY_PROCESS
        since = time.time() - 7 * 86400
        try:
            with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=.5)) as db:
                deadline = time.monotonic() + .5
                db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 5000)
                requests = db.execute(
                    "SELECT ts, host, decision FROM requests WHERE ts >= ? AND process = ? "
                    "AND decision IN ('blocked', 'allowed') ORDER BY ts DESC LIMIT ?",
                    (since, process, limit),
                ).fetchall()
                observations = db.execute(
                    "SELECT last_ts, host FROM destinations WHERE process = ? AND last_ts >= ? "
                    "ORDER BY last_ts DESC LIMIT ?", (process, since, limit),
                ).fetchall()
                blocks = db.execute(
                    "SELECT day, host, GROUP_CONCAT(DISTINCT layer) FROM blocks WHERE day >= ? AND process = ? "
                    "AND layer IN ('tls', 'connect', 'http', 'dns') GROUP BY day, host "
                    "ORDER BY day DESC, host ASC LIMIT ?", (datetime.fromtimestamp(since).date().isoformat(), process, limit),
                ).fetchall()
        except sqlite3.Error:
            return {"events": [], "limit": limit, "available": False}

        recent = []
        requested = set()
        for at, host, decision in requests:
            host = activity_host(host)
            if host and timestamp(at):
                requested.add(host)
                reason = "HTTP request passed" if decision == "allowed" else "Request refused by proxy policy"
                recent.append({"at": at, "host": host, "decision": decision, "reason": reason})
        for at, host in observations:
            host = activity_host(host)
            if host and host not in requested and timestamp(at):
                recent.append({"at": at, "host": host, "decision": "observed", "reason": "Destination observed"})
        grouped = []
        for day, host, layers in blocks:
            host = activity_host(host)
            try:
                at = datetime.fromisoformat(day).timestamp()
            except (TypeError, ValueError):
                continue
            if host and timestamp(at):
                reason = "HTTP hostname rule" if layers == "http" else "Connection hostname rule"
                if layers == "dns":
                    reason = "DNS hostname rule"
                grouped.append({"at": at, "host": host, "decision": "blocked", "day_only": True,
                                "reason": reason})
        grouped = grouped[:max(1, limit // 3)]
        recent.sort(key=lambda row: row["at"], reverse=True)
        events = sorted(recent[:limit - len(grouped)] + grouped, key=lambda row: row["at"], reverse=True)
        return {"events": events, "limit": limit, "available": True}

    def _classifier(self):
        policy = self._policy()
        with self.lock:
            policy.reload_filter_settings(self.state)
        # Rules differ by app (an analytics exception can cover the system proxy but not an agent), so each block is
        # explained with the app label the guard recorded it under.
        return lambda host, process=guard.SYSTEM_PROXY_PROCESS: policy.filter_decision(host, process or guard.SYSTEM_PROXY_PROCESS).get("source")

    def overview(self):
        now = time.time()
        _, system_ok, _, route_ok = self._proxy_checks()
        with self.lock:
            settings = read_json(self.state / CONTROL_FILE, {})
        pause_until = timestamp(settings.get("tracker_pause_until"))
        paused = bool(pause_until and now < pause_until <= now + 86400)
        proxy = {"system_ok": system_ok, "route_ok": route_ok, "paused": paused}
        return {"checked_at": now, "layers": self.board.layers(proxy), "today": self.board.today()}

    def learning(self):
        return self.board.learning()

    def evaluations(self):
        from evaluation_status import read_evaluations
        return read_evaluations(self.state)

    def intelligence(self, hours=24):
        return self.insights.intelligence(hours)

    def performance(self):
        return self.insights.performance()

    def _refresh_feeds(self):
        if self.feed_job is not None and self.feed_job.poll() is None:
            raise ValueError("A feed refresh is already running.")
        self.feed_job = subprocess.Popen(
            [sys.executable, "-B", str(HERE / "update_blocklists.py"), "--with-attribution"],
            env={**os.environ, "EGRESS_GUARD_STATE": str(self.state), "EGRESS_GUARD_POLICY": str(self.policy_path)},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return {"message": "Feed refresh started. The feed checks update as each list finishes."}

    def action(self, payload):
        allowed_fields = {
            "pause": {"action", "minutes"}, "resume": {"action"}, "allow": {"action", "host", "minutes"},
            "remove_allow": {"action", "host"}, "block": {"action", "host"},
            "unblock": {"action", "host"}, "refresh_filters": {"action"},
            "scan_file": {"action"}, "update_signatures": {"action"},
            "input_shaper_on": {"action"}, "input_shaper_off": {"action"},
        }
        action = payload.get("action") if isinstance(payload, dict) else None
        if not isinstance(action, str) or action not in allowed_fields or set(payload) != allowed_fields[action]:
            raise ValueError("Unknown or incomplete protection action.")
        if action in {"input_shaper_on", "input_shaper_off"}:
            if not self.input_shaper:
                raise ValueError("Install the input shaper adapter first.")
            with self.lock:
                return self.input_shaper.set_enabled(action == "input_shaper_on")
        if action in {"scan_file", "update_signatures"}:
            result = self.scanner.start(action)
            if not result.get("ok"):
                raise ValueError(result.get("message", "The scanner could not start."))
            return result
        if not hasattr(guard.Policy, "filter_decision"):
            raise ValueError("These controls need the updated filtering service.")
        minutes = payload.get("minutes")
        if "minutes" in payload and (type(minutes) is not int or minutes not in DURATIONS):
            raise ValueError("Choose a duration displayed in Mac Protection.")
        host = dns_host(payload["host"]) if "host" in payload else None
        policy = self._policy() if action in {"allow", "block"} else None
        with self.lock:
            if action == "refresh_filters":
                return self._refresh_feeds()
            if action in {"pause", "resume"}:
                path = self.state / CONTROL_FILE
                settings = read_control_json(path)
                if action == "pause":
                    settings["tracker_pause_until"] = time.time() + minutes * 60
                    message = f"Ad filtering paused for {minutes} minutes. Malware filtering stays active."
                else:
                    settings.pop("tracker_pause_until", None)
                    message = "Ad filtering resumed."
                atomic_write(path, json.dumps(settings) + "\n")
                return {"message": message}

            if action in {"allow", "remove_allow"}:
                path = self.state / EXCEPTION_FILE
                settings = read_control_json(path)
                if action == "allow":
                    if intersects(host, CANARY_DOMAINS) or not self._domain(host, policy)["can_allow"]:
                        raise PermissionError("This hostname is not eligible for a temporary allow.")
                    now = time.time()
                    settings = {name: expiry for name, expiry in settings.items() if timestamp(expiry) and now < expiry <= now + 86400}
                    if len(settings) >= 128:
                        raise ValueError("Remove an existing temporary allow before adding another.")
                    settings[host] = now + minutes * 60
                    message = f"Temporary allow added for {minutes} minutes."
                else:
                    settings.pop(host, None)
                    message = "Temporary allow removed."
                atomic_write(path, json.dumps(settings) + "\n")
                return {"message": message}

            lines = self._manual_lines()
            if action == "block":
                if not self._domain(host, policy)["can_block"]:
                    raise PermissionError("This hostname cannot be manually blocked here.")
                content = "".join(lines)
                separator = "\n" if content and not content.endswith("\n") else ""
                atomic_write(self.state / MANUAL_FILE, content + separator + host + "\n")
                return {"message": "Manual block added. The rule covers this domain and its subdomains."}

            restored = []
            for line in lines:
                if manual_pattern(line) != host:
                    restored.append(line)
                elif "#" in line:
                    restored.append("#" + line.split("#", 1)[1])
            if restored != lines:
                atomic_write(self.state / MANUAL_FILE, "".join(restored))
            return {"message": "Manual block removed."}

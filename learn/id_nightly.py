"""Existing 04:30 differential evidence job: queue missed public slices, not private destinations.

A completed run manifest, not the presence of a token file, qualifies A1/A2/B1
triplets. ML training/admission remains frozen. The shipped detector can be
*evaluated* on independently qualified labels; undefined metrics are absent,
not fabricated zeroes. Cross-day evidence carries only endpoint shapes and
counts (the HMAC secret and digests never cross runs).
"""
from __future__ import annotations

from contextlib import closing
import datetime
import ctypes
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit

from learn import health, names, store
from learn.health import PARTIAL, UNAVAILABLE

ROOT = Path(__file__).resolve().parent.parent
CRAWL = ROOT / "learn" / "idcrawl" / "crawl.mjs"
SAMPLES = (ROOT / "lab" / "data" / "real-sites.json", ROOT / "learn" / "idcrawl" / "sites.txt")
MODEL_JS = ROOT / "browser" / "core" / "id-model.js"
SLICE, MINUTES, MIN_FREE_GB = 25, 40, 5.0
ARMS = ("A1", "A2", "B1")
MAX_QUEUE = 512
MAX_WITNESS_AGE = 120
MIN_UNRELATED, MIN_DAYS = 5, 2
# Why the last main() collected nothing: a fixed reason code, never a host or path.
last_reason: str | None = None


def find_node() -> str | None:
    found = shutil.which("node")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/node", "/usr/local/bin/node", "~/.local/bin/node"):
        p = Path(candidate).expanduser()
        if p.exists():
            return str(p)
    return None


def public_site(url: str) -> str | None:
    try:
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
            return None
        return names.registrable(u.hostname)
    except (ValueError, TypeError):
        return None


def sample(paths=SAMPLES) -> list[str]:
    """Existing public roster only; one address per registrable domain."""
    urls = []
    for p in paths:
        if not p.exists():
            continue
        if p.suffix == ".json":
            urls += [s["url"] for s in json.loads(p.read_text()).get("sites", [])]
        else:
            urls += [line.strip() for line in p.read_text().splitlines() if line.strip() and not line.startswith("#")]
    seen, out = set(), []
    for u in urls:
        key = public_site(u)
        if key and key not in seen:
            seen.add(key); out.append(u)
    return out


def tonight(sites: list[str], day: datetime.date, size: int = SLICE) -> list[str]:
    if not sites:
        return []
    size = min(size, len(sites))
    start = (day.toordinal() * size) % len(sites)
    return [sites[(start + i) % len(sites)] for i in range(size)]


def atomic_json(path: Path, data: dict | list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, pending = tempfile.mkstemp(prefix=".evidence-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, separators=(",", ":"), allow_nan=False)
            f.write("\n"); f.flush(); os.fsync(f.fileno())
        os.replace(pending, path)
    finally:
        Path(pending).unlink(missing_ok=True)


def fresh_online_receipt(data, now, *, boot_id, wake_id, continuous_s, sleep_offset_s) -> bool:
    """A stale/unknown legacy process-liveness sample is not availability proof."""
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data.get("schema") != 1 or data.get("state") != "FULL" or data.get("availability") != "online":
        return False
    observed, expires = data.get("observed_at"), data.get("expires_at")
    if not all(type(x) in (float, int) and math.isfinite(x) for x in (observed, expires)):
        return False
    if not (observed <= now < expires and 0 < expires - observed <= MAX_WITNESS_AGE and now - observed <= MAX_WITNESS_AGE):
        return False
    if not boot_id or not wake_id or data.get("boot_id") != boot_id or data.get("wake_id") != wake_id:
        return False
    start, end, offset = (data.get(k) for k in ("observed_continuous_s", "expires_continuous_s", "sleep_offset_s"))
    if not all(type(x) in (int, float) and math.isfinite(x) for x in (start, end, offset, continuous_s, sleep_offset_s)):
        return False
    if not (start <= continuous_s < end and 0 < end - start <= MAX_WITNESS_AGE and abs(offset - sleep_offset_s) <= 2
            and abs((continuous_s - start) - (now - observed)) <= 5):
        return False
    layers = data.get("layers")
    return isinstance(layers, dict) and all(isinstance(layers.get(k), dict) and all(
        layers[k].get(flag) is True for flag in ("alive", "ready", "route_effective")) for k in ("dns", "proxy"))


def mac_clocks() -> tuple[float, float]:
    class Timebase(ctypes.Structure):
        _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]
    lib = ctypes.CDLL(None)
    tb = Timebase()
    if lib.mach_timebase_info(ctypes.byref(tb)) or not tb.denom:
        raise OSError("timebase unavailable")
    lib.mach_continuous_time.restype = lib.mach_absolute_time.restype = ctypes.c_uint64
    scale = tb.numer / tb.denom / 1e9
    continuous = lib.mach_continuous_time() * scale
    return continuous, continuous - lib.mach_absolute_time() * scale


def availability() -> str:
    """Read the uptime lane's local witness only; no active probes or setting changes."""
    root = Path(os.environ.get("EGT_DIR", "~/Library/Application Support/egress-guard-telemetry")).expanduser()
    try:
        p = root / "protection-state.json"
        st = p.lstat()  # absent file: witness_missing
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return "witness_unavailable"
        with p.open("rb") as f:
            raw = f.read(16385)
        if len(raw) > 16384:
            return "witness_unavailable"
        data = json.loads(raw)
        boot = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], capture_output=True, text=True, timeout=2, check=True).stdout.strip()
        wake = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.waketime"], capture_output=True, text=True, timeout=2, check=True).stdout
        match = re.search(r"sec\s*=\s*(\d+),\s*usec\s*=\s*(\d+)", wake)
        wake_id = f"{match[1]}:{match[2]}" if match else None
        continuous, offset = mac_clocks()
        return "online" if fresh_online_receipt(data, time.time(), boot_id=boot, wake_id=wake_id,
            continuous_s=continuous, sleep_offset_s=offset) else "witness_not_full_or_fresh"
    except FileNotFoundError:
        # Nothing has published a receipt: the witness service is not set up, so
        # waiting for another night cannot help.
        return "witness_missing"
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        return "witness_unavailable"


def read_manifest(run: Path) -> dict | None:
    try:
        meta = json.loads((run / "run.json").read_text())
        if (meta.get("schema") != 2 or not isinstance(meta.get("matrix"), list) or len(meta["matrix"]) > MAX_QUEUE * 2
                or meta.get("profilesRemoved") is not True or meta.get("rejectOnly") is not True):
            return None
        uuid.UUID(meta["runId"])
        date = datetime.date.fromisoformat(meta["day"])
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", run.name) and date.isoformat() != run.name:
            return None
        keys = set()
        for row in meta["matrix"]:
            key = (row["publisher"], row["page"])
            if (not isinstance(key[0], str) or type(key[1]) is not int or key in keys or set(row["arms"]) != set(ARMS)
                    or not all(isinstance(x, str) for x in row["arms"].values())):
                return None
            keys.add(key)
        qualified = qualified_cells(meta)
        if len(qualified) != meta.get("qualifiedTriplets") or len(keys) != meta.get("plannedTriplets"):
            return None
        if not all((run / f).is_file() for f in ("tokens.jsonl", "requests.jsonl", "shadow-endpoints.jsonl")):
            return None
        return meta
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def qualified_cells(meta: dict) -> set[tuple]:
    return {(row["publisher"], row["page"]) for row in meta["matrix"] if all(row["arms"].get(a) == "ok" for a in ARMS)}


def hard_refusal(status: str) -> bool:
    return status.startswith("http_") or status in {"challenge", "redirected_off_site"}


def legacy_pending(root: Path, roster: dict[str, str], state: dict, today: datetime.date) -> list[str]:
    """Recover old dated slices whose old file-exists gate never proved completion.

    Only public roster IDs enter the queue. The Dec 5 empty artifact also
    supplies unambiguous evidence that its zero precision/recall was invalid.
    """
    invalid = []
    seeded = set(state.get("legacy_seeded", ()))
    for run in sorted(root.glob("????-??-??")):
        try:
            day = datetime.date.fromisoformat(run.name)
        except ValueError:
            continue
        if not today - datetime.timedelta(days=30) <= day <= today or run.name in seeded:
            continue
        if read_manifest(run) is not None or not (run / "sites.txt").is_file():
            continue
        try:
            meta = json.loads((run / "run.json").read_text())
        except (OSError, ValueError):
            meta = {}
        if meta.get("schema") == 2:
            continue  # its durable pending state was written before the crawl
        # The legacy schema never recorded a complete page/arm matrix. Do not
        # invent missing B1 success from a request file or use it for new labels.
        for line in (run / "sites.txt").read_text().splitlines():
            key = public_site(line)
            if key:
                state["pending"].setdefault(key, {"since": run.name, "reason": "legacy_unqualified" if key in roster else "retired_from_roster",
                                                   "retry": key in roster})
        token_file = run / "tokens.jsonl"
        if token_file.is_file() and token_file.stat().st_size <= 1:
            invalid.append(run.name)
        seeded.add(run.name)
    state["legacy_seeded"] = sorted(seeded)[-30:]
    return invalid


def load_pending(path: Path) -> dict:
    if not path.exists():
        return {"schema": 1, "pending": {}, "last_scheduled": None, "legacy_seeded": []}
    data = json.loads(path.read_text())
    if data.get("schema") != 1 or not isinstance(data.get("pending"), dict) or len(data["pending"]) > MAX_QUEUE:
        raise ValueError("invalid missed-slice queue")
    if any(not isinstance(v, dict) or type(v.get("retry")) is not bool or not isinstance(v.get("since"), str) for v in data["pending"].values()):
        raise ValueError("invalid missed-slice entry")
    return data


def make_plan(state: dict, roster: dict[str, str], day: datetime.date, size: int = SLICE) -> list[str]:
    pending = state["pending"]
    scheduled = [public_site(u) for u in tonight(list(roster.values()), day, size)]
    for site in scheduled:
        pending.setdefault(site, {"since": day.isoformat(), "reason": "scheduled", "retry": True})
    if len(pending) > MAX_QUEUE:
        raise ValueError("missed-slice queue full; retain for review")
    retry = sorted((p for p, detail in pending.items() if p in roster and detail["retry"]), key=lambda p: (pending[p]["since"], p))
    # Prioritize old misses but reserve capacity for the current rotating slice.
    capacity = state.get("capacity", size)
    capacity = min(size, max(5, capacity)) if type(capacity) is int else size
    plan = list(dict.fromkeys(retry[:capacity // 2] + [p for p in scheduled if p in retry] + retry))[:capacity]
    return plan


def finish_plan(state: dict, planned: list[str], meta: dict | None) -> None:
    if meta is None:
        for p in planned:
            state["pending"][p]["reason"] = "unavailable"
        return
    completed = 0
    budget_limited = False
    for p in planned:
        cells = [r for r in meta["matrix"] if r["publisher"] == p]
        if cells and all(all(r["arms"].get(a) == "ok" for a in ARMS) for r in cells):
            state["pending"].pop(p, None)
            completed += 1
        else:
            statuses = [s for r in cells for s in r["arms"].values()]
            budget_limited |= any(s in {"skipped_budget", "capture_limited"} for s in statuses)
            refused = any(hard_refusal(s) for s in statuses)
            state["pending"][p].update(reason="refused" if refused else "incomplete", retry=not refused)
    # Outages/refusals don't estimate browser capacity. A genuine budget hit
    # reduces the next planned batch; a fully completed one can grow again.
    if budget_limited:
        state["capacity"] = min(SLICE, max(5, completed + 2))
    elif planned and completed == len(planned):
        state["capacity"] = min(SLICE, max(5, len(planned) + 3))


def shipped_model(path: Path = MODEL_JS) -> dict | None:
    m = re.search(r"// <model>[^\n]*\n\s*const MODEL = (.*?);\n\s*// </model>", path.read_text(), flags=re.S)
    return None if not m or m.group(1).strip() == "null" else json.loads(m.group(1))


def empty_result(status="unavailable", planned=0, qualified=0) -> dict:
    return {"status": status, "rows": 0, "identifiers": 0, "identifier_parties": 0, "shadow_parties": 0,
            "planned_triplets": planned, "qualified_triplets": qualified, "labelled_fields": 0}


def score_run(run: Path, model: dict | None, min_len: int = 10) -> dict:
    """Only labels from complete, clean triplets; undefined denominators stay null."""
    meta = read_manifest(run)
    if meta is None:
        return empty_result()
    cells = qualified_cells(meta)
    planned, qualified = meta["plannedTriplets"], len(cells)
    result = empty_result(planned=planned, qualified=qualified)
    if not qualified:
        return result
    rows, all_labels, shadow_parties = [], 0, set()
    try:
        for line in (run / "tokens.jsonl").read_text().splitlines():
            if not line:
                continue
            r = json.loads(line)
            if (r.get("site"), r.get("page")) not in cells or r.get("kind") not in ("persistent", "constant", "ephemeral"):
                continue
            all_labels += 1
            if r["kind"] == "persistent" and r.get("third"):
                shadow_parties.add(r["party"])
            if r.get("surface") in ("query", "cookie", "body") and r.get("len", 0) >= min_len and type(r.get("heur")) is bool:
                rows.append(r)
    except (OSError, ValueError, KeyError, TypeError):
        return result
    if not all_labels:
        return result
    y = [r["kind"] == "persistent" for r in rows]

    def prf(pred):
        tp = sum(a and b for a, b in zip(pred, y))
        fp = sum(a and not b for a, b in zip(pred, y))
        fn = sum(b and not a for a, b in zip(pred, y))
        p = tp / (tp + fp) if tp + fp else None
        r = tp / (tp + fn) if tp + fn else None
        return {"precision": None if p is None else round(p, 4), "recall": None if r is None else round(r, 4),
                "f1": None if p is None or r is None else round(2 * tp / (2 * tp + fp + fn), 4)}

    result.update(rows=len(rows), identifiers=sum(y), shadow_parties=len(shadow_parties), labelled_fields=all_labels,
                  status="partial" if planned != qualified else "ok")
    if type(meta.get("labelled")) is not int or meta["labelled"] != all_labels:
        result["status"] = "partial"  # an incomplete artifact can't silently refresh full quality
    if not rows:
        result["status"] = "partial"  # differential discovery, no classifier sample
        return result
    result["rule"] = prf([r["heur"] for r in rows])
    if model and model.get("features") == meta.get("features") and all(isinstance(r.get("f"), list)
            and len(r["f"]) == len(model["features"]) and all(type(x) in (int, float) and math.isfinite(x) for x in r["f"]) for r in rows):
        from learn import id_model
        result["model"] = prf(id_model.predicted(rows, id_model.fitted_scores(model, rows), model["threshold"]))
    elif model:
        result["status"] = "partial"
    if any(v is None for who in ("rule", "model") for v in result.get(who, {}).values()) or any(
        result.get(who, {}).get("precision") == result.get(who, {}).get("recall") == 0 for who in ("rule", "model")):
        result["status"] = "partial"
    return result


def shadow_summary(root: Path, day: datetime.date) -> list[dict]:
    """Aggregate only structural evidence. Same value across days is neither
    stored nor inferred; require a new >=5-unrelated-publisher same-run transfer
    on at least two different days for a cross-site-repeated shadow flag.
    """
    shapes = {}
    seen_runs = set()
    for run in sorted(root.glob("????-??-??")):
        try:
            date = datetime.date.fromisoformat(run.name)
            meta = read_manifest(run)
            if not day - datetime.timedelta(days=29) <= date <= day or not meta or not meta["qualifiedTriplets"] or not meta.get("labelled", 0):
                continue
            if meta["runId"] in seen_runs:
                continue
            seen_runs.add(meta["runId"])
            rows = [json.loads(line) for line in (run / "shadow-endpoints.jsonl").read_text().splitlines() if line]
        except (ValueError, OSError):
            continue
        for r in rows:
            fields = ("host", "party", "path", "method", "type", "surface", "key")
            if not all(isinstance(r.get(k), str) for k in fields) or r.get("shadowOnly") is not True:
                continue
            if not r["path"].startswith("/") or any(x not in {"", "{num}", "{hex}", "{uuid}", "{word}", "{other}"} for x in r["path"].split("/")):
                continue
            key = tuple(r[k] for k in fields)
            item = shapes.setdefault(key, {**dict(zip(fields, key)), "days": set(), "crossSiteDays": set(),
                                           "maxUnrelatedSharedPublishers": 0, "responseObserved": 0,
                                           "attemptOnly": 0, "firstParty": 0, "thirdParty": 0})
            item["days"].add(run.name)
            for k in ("responseObserved", "attemptOnly", "firstParty", "thirdParty"):
                if type(r.get(k)) is int and r[k] >= 0:
                    item[k] += r[k]
            n = r.get("maxUnrelatedSharedPublishers", 0)
            if type(n) is int and n >= 0:
                item["maxUnrelatedSharedPublishers"] = max(item["maxUnrelatedSharedPublishers"], n)
                if n >= MIN_UNRELATED and r.get("crossSiteDay") is True:
                    item["crossSiteDays"].add(run.name)
    out = []
    for item in shapes.values():
        days, shared = len(item["days"]), len(item["crossSiteDays"])
        out.append({**item, "days": days, "crossSiteDays": shared, "crossSiteRepeated": shared >= MIN_DAYS,
                    "shadowOnly": True})
    return sorted(out, key=lambda r: (-r["crossSiteDays"], -r["days"], r["host"], r["path"], r["surface"], r["key"]))


def record_metrics(day: str, result: dict) -> None:
    counts = ("rows", "identifiers", "identifier_parties", "shadow_parties", "planned_triplets", "qualified_triplets", "labelled_fields",
              "cross_site_repeated_parties_30d")
    values = [(day, f"idmodel.{k}", result.get(k, 0)) for k in counts]
    values += [(day, "idmodel.quality_unavailable", int(result["status"] == "unavailable")),
               (day, "idmodel.quality_partial", int(result["status"] == "partial"))]
    for who in ("rule", "model"):
        for k, v in result.get(who, {}).items():
            if v is not None:
                values.append((day, f"idmodel.{who}_{k}", v))
    with closing(store.connect()) as db, db:
        # Correct only this derived evaluation's undefined same-day readings;
        # preserve raw observations, historical valid metrics and other steps.
        stale = [f"idmodel.{who}_{m}" for who in ("rule", "model") for m in ("precision", "recall", "f1")]
        db.executemany("DELETE FROM metrics WHERE day=? AND name=?", [(day, name) for name in stale])
        db.executemany("INSERT OR REPLACE INTO metrics(day,name,value) VALUES(?,?,?)", values)


def reconcile_legacy_health(day: str) -> None:
    """Correct a proven empty legacy run, never an in-progress nightly record."""
    current = health.read_health()
    step = current.get("steps", {}).get("learn.id_nightly")
    completed = current.get("completed_at")
    if (current.get("status") not in {"ok", "degraded"} or not step or step.get("status") != "ok"
            or type(completed) not in (int, float) or datetime.datetime.fromtimestamp(completed).date().isoformat() != day):
        return
    last = step.get("last_success_at")
    if type(last) in (float, int) and datetime.datetime.fromtimestamp(last).date().isoformat() == day:
        step["last_success_at"] = None  # no verified success in this empty artifact
    step.update(status="unavailable", exit_code=UNAVAILABLE, error_type="EmptyLegacyEvidence")
    current["status"] = "degraded"
    current["failures"] = (current.get("failures", []) + [{"step": "learn.id_nightly", "at": completed,
        "error_type": "EmptyLegacyEvidence", "exit_code": UNAVAILABLE}])[-health.MAX_FAILURES:]
    current.pop("age_seconds", None); current.pop("stale", None)
    health.write_health(current)


def run_crawl(node, slice_file, out) -> int:
    # Parent owns a disposable private scratch root even if Node is killed. The
    # whole process group is ours; never kill an unrelated Chrome or profile.
    with tempfile.TemporaryDirectory(prefix=".idcrawl-profile-", dir=out.parent) as profiles:
        cmd = [node, str(CRAWL), "--sites", str(slice_file), "--minutes", str(MINUTES), "--profiles", profiles, "--out", str(out)]
        proc = subprocess.Popen(cmd, cwd=ROOT, start_new_session=True)
        try:
            return proc.wait(timeout=(MINUTES + 1) * 60)
        except subprocess.TimeoutExpired:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try: os.killpg(proc.pid, sig)
                except ProcessLookupError: break
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: continue
                if sig == signal.SIGKILL: break
            return UNAVAILABLE


def main(argv: list[str] | None = None) -> int:
    global last_reason
    last_reason = None
    if argv == ["--availability-check"]:
        return 0 if availability() == "online" else UNAVAILABLE
    if argv:
        return UNAVAILABLE
    day = datetime.date.today()
    root = store.learn_dir() / "idcrawl"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    queue = root / "pending.json"
    out = root / day.isoformat()
    try:
        roster = {public_site(u): u for u in sample()}
        state = load_pending(queue)
        invalid = legacy_pending(root, roster, state, day)
        for previous in invalid:
            record_metrics(previous, empty_result())
            reconcile_legacy_health(previous)
        # Finalization is idempotent. An interrupted run keeps its plan, but
        # cannot create a second crawl or credit the same date twice.
        if state.get("finalized_day") == day.isoformat():
            last_reason = state.get("finalized_reason")
            return {"ok": 0, "partial": PARTIAL, "unavailable": UNAVAILABLE}[state["finalized_status"]]
        attempted = state.get("last_scheduled") == day.isoformat()
        plan = state.get("last_plan", []) if attempted else make_plan(state, roster, day)
        state.update(last_scheduled=day.isoformat(), last_plan=plan)
        atomic_json(queue, state)  # preserve missed slices even on process failure
        if attempted or (out / "run.json").is_file():
            # A legacy artifact today was attempted, not completed. Do not recrawl it
            # merely because a new implementation is installed mid-day.
            meta = read_manifest(out)
            result = score_run(out, shipped_model()) if meta else empty_result(planned=len(plan))
        else:
            meta = None
            why = availability()
            node = find_node()
            if store.free_gb() < MIN_FREE_GB or not node or not plan or why != "online":
                result = empty_result(planned=len(plan))
                last_reason = why if why != "online" else "budget_or_runtime"
                print(f"id crawl unavailable: {last_reason}", flush=True)
            else:
                out.mkdir(parents=True, exist_ok=True, mode=0o700)
                slice_file = out / "sites.txt"
                # These are exactly the already-public roster URLs; no owner URLs.
                fd = os.open(slice_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write("\n".join(roster[p] for p in plan) + "\n")
                run_crawl(node, slice_file, out)
                meta = read_manifest(out)
                result = score_run(out, shipped_model()) if meta else empty_result(planned=len(plan))
        if result["status"] == "unavailable" and last_reason is None:
            last_reason = "crawl_not_completed" if meta is None else "no_page_qualified"
        finish_plan(state, plan, meta)
        shadow = shadow_summary(root, day)
        atomic_json(root / "shadow-endpoints.json", shadow)
        # Only repeated cross-site evidence gets the stronger party count; the
        # first-party and all other differential shapes remain shadow review.
        repeated = {tuple(r[k] for k in ("host", "party", "path", "method", "type", "surface", "key")) for r in shadow if r["crossSiteRepeated"]}
        result["cross_site_repeated_parties_30d"] = len({r[1] for r in repeated})
        if meta and result["status"] != "unavailable":
            today_rows = [json.loads(line) for line in (out / "shadow-endpoints.jsonl").read_text().splitlines() if line]
            result["identifier_parties"] = len({r["party"] for r in today_rows if r.get("crossSiteDay") is True and
                tuple(r[k] for k in ("host", "party", "path", "method", "type", "surface", "key")) in repeated})
        record_metrics(day.isoformat(), result)
        state.update(finalized_day=day.isoformat(), finalized_status=result["status"], finalized_reason=last_reason)
        atomic_json(queue, state)
        print(f"id crawl: {json.dumps(result, sort_keys=True)}; pending {len(state['pending'])}; shadow shapes {len(shadow)}", flush=True)
        return {"ok": 0, "partial": PARTIAL, "unavailable": UNAVAILABLE}[result["status"]]
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, subprocess.SubprocessError):
        last_reason = "evidence_job_error"
        print("id crawl unavailable (evidence job)", flush=True)
        return UNAVAILABLE


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

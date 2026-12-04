"""Explicit, bounded privacy evaluations; no scheduler or production policy changes.

The packaged runner orchestrates source-owned test harnesses, rather than claiming
unit tests establish browser anonymity. Run with a matching source checkout.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

PROFILES = ("quick", "core", "browser", "fingerprint")
STATUSES = ("PASS", "FAIL", "LEAK", "ERROR", "NOT_TESTED")
MAX_REPORT = 1024 * 1024


def check(identifier, profile, name, status, detail, *, duration_ms=0, findings=None):
    if status not in STATUSES:
        raise ValueError("Unknown evaluation status")
    return {"id": identifier, "profile": profile, "name": name, "status": status,
            "duration_ms": duration_ms, "detail": detail, "findings": findings or []}


def summarize(checks):
    counts = Counter(row["status"] for row in checks)
    status = ("FAIL" if counts["FAIL"] or counts["ERROR"] else "ATTENTION" if counts["LEAK"]
              else "INCOMPLETE" if counts["NOT_TESTED"] or not checks else "PASS")
    return status, {key.lower(): counts[key] for key in STATUSES}


def run_command(command, root, *, timeout=120):
    """Drain bounded output, enforce a deadline, terminate only this test group."""
    started = time.monotonic()
    env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(root / "src"), str(root / "tests"), str(root))),
           "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        process = subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, start_new_session=True)
    except OSError:
        return {"exit_code": None, "timeout": False, "output": "", "duration_ms": 0, "spawn_error": True}
    tail = bytearray()
    def drain():
        while True:
            chunk = process.stdout.read(8192)
            if not chunk:
                break
            tail.extend(chunk)
            if len(tail) > 65536:
                del tail[:-65536]
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
    reader.join(timeout=5)
    if reader.is_alive():
        # A child retaining the pipe is part of this test group, not a user job.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        reader.join(timeout=2)
    process.stdout.close()
    return {"exit_code": process.returncode, "timeout": timed_out,
            "output": bytes(tail).decode("utf-8", errors="replace"),
            "duration_ms": round((time.monotonic() - started) * 1000), "spawn_error": False}


def outcome(result):
    if result["spawn_error"] or result["timeout"]:
        return "ERROR", "Could not start the check." if result["spawn_error"] else "The check exceeded its deadline; no protection credit was given."
    return ("PASS", "All required controls passed.") if result["exit_code"] == 0 else ("FAIL", f"The check exited with status {result['exit_code']}; rerun it for diagnostics.")


def read_json(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_REPORT + 1)
    if len(raw) > MAX_REPORT:
        raise ValueError("Report too large")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("Expected report object")
    return value


def publish(report, directory):
    """Replace only our private report; never mutate learning or filtering state."""
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Evaluation directory must be a real directory")
    os.chmod(directory, 0o700)
    payload = (json.dumps(report, indent=2, allow_nan=False) + "\n").encode()
    if len(payload) > MAX_REPORT:
        raise ValueError("Report too large")
    latest = directory / "latest.json"
    if latest.is_file() and not latest.is_symlink():
        try:
            prior = read_json(latest)
            if prior.get("schema") == 1:
                _atomic(directory / "previous.json", (json.dumps(prior, allow_nan=False) + "\n").encode())
                old = {row["id"]: row["status"] for row in prior.get("checks", [])}
                report["changes"] = [{"id": row["id"], "before": old[row["id"]], "after": row["status"]}
                                     for row in report["checks"] if row["id"] in old and old[row["id"]] != row["status"]]
                payload = (json.dumps(report, indent=2, allow_nan=False) + "\n").encode()
        except (OSError, ValueError, KeyError, TypeError):
            pass
    _atomic(latest, payload)
    return latest


def _atomic(target, payload):
    fd, name = tempfile.mkstemp(prefix=".evaluation-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, target)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def evaluate(root, profiles, *, python=sys.executable, chrome=None, extension=None, creepjs=None):
    root = Path(root).resolve()
    if not (root / "tests/privacy_lab.py").is_file() or not (root / "scripts/qualify-channel-lab.py").is_file():
        raise ValueError("Use a matching Egress Guard source checkout")
    profiles = list(dict.fromkeys(profiles))
    if not profiles or any(p not in PROFILES for p in profiles):
        raise ValueError("Unknown evaluation profile")
    revision = run_command(["git", "rev-parse", "HEAD"], root, timeout=5)
    dirty = run_command(["git", "status", "--porcelain", "--untracked-files=no"], root, timeout=5)
    report = {"schema": 1, "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
              "run_id": uuid.uuid4().hex, "profiles": profiles,
              "untested_profiles": [p for p in PROFILES if p not in profiles],
              "source": {"revision": revision["output"].strip() if revision["exit_code"] == 0 else None,
                         "dirty": bool(dirty["output"].strip()) if dirty["exit_code"] == 0 else None},
              "checks": [], "exposures": [],
              "interpretation": "Controlled development evaluations. Passing a check is not proof of anonymity, complete tracker coverage, or the current Mac's routing. Unselected profiles and unavailable surfaces remain untested."}
    rows = report["checks"]
    cache = root / ".cache"
    cache.mkdir(exist_ok=True)
    node = shutil.which("node")
    def command(identifier, profile, name, argv, timeout=120):
        result = run_command(argv, root, timeout=timeout)
        state, detail = outcome(result)
        row = check(identifier, profile, name, state, detail, duration_ms=result["duration_ms"])
        rows.append(row)
        return row
    with tempfile.TemporaryDirectory(prefix="evaluations-", dir=cache) as work:
        work = Path(work)
        if "quick" in profiles:
            command("policy-controls", "quick", "Rule precedence and private accounting controls",
                    [python, "-B", "-m", "unittest", "test_policy", "test_privacy_accounting", "test_address_guard"])
            if node:
                command("browser-contracts", "quick", "Browser protocol and fingerprint measurement controls",
                        [node, "--test", "tests/browser/protocol-benchmark.test.cjs", "tests/browser/gpc.test.cjs",
                         "tests/browser/privacy-hardening.test.cjs", "tests/browser/fingerprint-lab.test.mjs"])
            else:
                rows.append(check("browser-contracts", "quick", "Browser contracts", "NOT_TESTED", "Node is unavailable."))
        if "core" in profiles:
            for identifier, script, name in (("collector", "qualify-collector-lab.py", "Original-TLS collector delivery"),
                                           ("channels", "qualify-channel-lab.py", "Channel leakage and idle revocation")):
                output = work / (identifier + ".json")
                row = command(identifier, "core", name, [python, "-B", "scripts/" + script, "--out", str(output)], 180)
                if row["status"] != "PASS":
                    continue
                try:
                    result = read_json(output)
                    if result.get("status") != "PASS":
                        raise ValueError("Qualification absent")
                    residual = result.get("residual", "")
                    if residual:
                        rows.append(check(identifier + "-residual", "core", "First-party identity survives the proxy", "LEAK", residual))
                        report["exposures"].append({"id": identifier + "-residual", "surface": "First-party encrypted identifiers",
                                                    "status": "EXPOSED", "detail": residual})
                except (OSError, ValueError):
                    row.update(status="ERROR", detail="The harness did not produce a valid qualification report.")
        for profile in ("browser", "fingerprint"):
            if profile not in profiles:
                continue
            if not node or not chrome or not Path(chrome).is_file() or not extension or not (Path(extension) / "manifest.json").is_file():
                rows.append(check(profile, profile, "Native " + profile + " evaluation", "NOT_TESTED",
                                  "Provide an existing Chrome executable and built extension; no dependencies or artifacts are downloaded automatically."))
                continue
            if profile == "browser":
                command("browser-behaviors", "browser", "Native companion behavior and functional controls",
                        [node, "tests/browser/chrome-headless.mjs", "--chrome", str(Path(chrome).absolute())], 240)
            output = work / (profile + ".json")
            script = "chrome-collector-lab.mjs" if profile == "browser" else "fingerprint-lab.mjs"
            argv = [node, "tests/browser/" + script, "--chrome", str(Path(chrome).resolve()),
                    "--extension", str(Path(extension).resolve()), "--out", str(output)]
            if profile == "browser":
                # A venv executable is commonly a symlink. Resolving it to the
                # base interpreter loses pyvenv.cfg and the pinned dependencies.
                argv += ["--python", str(Path(python).absolute())]
            elif creepjs:
                argv += ["--creepjs", str(Path(creepjs).resolve())]
            result = run_command(argv, root, timeout=660 if profile == "browser" else 180)
            if result["timeout"] or result["spawn_error"]:
                state, detail = outcome(result)
                rows.append(check(profile, profile, "Native " + profile + " evaluation", state, detail, duration_ms=result["duration_ms"]))
                continue
            try:
                native = read_json(output)
                native_checks = native.get("checks", [])
                if not native.get("nativeExecuted") or not native_checks:
                    raise ValueError("No native checks")
                if profile == "browser" and isinstance(native.get("artifact"), dict):
                    report["browser_artifact"] = native["artifact"]
                    attestation = native.get("nativeRegex", {})
                    report["browser_regex"] = {key: attestation.get(key) for key in
                                               ("browserProduct", "status", "expected", "checked", "rejected", "inventorySha256")}
                for index, row in enumerate(native_checks):
                    status = row.get("status")
                    state = "NOT_TESTED" if status == "NOT COVERED" else status
                    if state not in STATUSES:
                        raise ValueError("Invalid check status")
                    rows.append(check(f"{profile}-{index}", profile, str(row.get("name", row.get("id", "Native control")))[:160],
                                      state, str(row.get("detail", "Native control result"))[:1200]))
                report["exposures"].extend(native.get("exposures", []))
                if profile == "fingerprint" and native.get("creepjsSource"):
                    report["tools"] = {"creepjs": native["creepjsSource"]}
                if result["exit_code"] not in (0, 2) and native.get("qualification") != "FAIL":
                    rows.append(check(profile + "-process", profile, "Native process exit", "ERROR", "The native process failed after producing its report."))
                if native.get("qualification") == "FAIL" and not any(row["profile"] == profile and row["status"] in ("FAIL", "ERROR") for row in rows):
                    rows.append(check(profile + "-completion", profile, "Native evaluation completion", "ERROR", "The native harness did not complete."))
            except (OSError, ValueError, TypeError):
                rows.append(check(profile, profile, "Native " + profile + " evaluation", "ERROR", "No complete native result was produced; no protection credit was given."))
    report["status"], report["summary"] = summarize(rows)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", choices=(*PROFILES, "all"), action="append")
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--state", type=Path, default=Path.home() / "Library/Application Support/egress-guard")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--chrome", default="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    parser.add_argument("--extension", type=Path)
    parser.add_argument("--creepjs", type=Path, help="Optional local built CreepJS directory; public fingerprint uploads are blocked")
    args = parser.parse_args(argv)
    profiles = list(PROFILES) if "all" in (args.profile or []) else args.profile or ["quick"]
    try:
        report = evaluate(args.source, profiles, python=args.python, chrome=args.chrome, extension=args.extension, creepjs=args.creepjs)
        path = publish(report, args.state / "evaluations")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evaluation could not complete: {error}\n")
    print(json.dumps({"status": report["status"], "summary": report["summary"], "report": str(path)}))
    return 1 if report["status"] == "FAIL" else 2 if report["status"] in ("ATTENTION", "INCOMPLETE") else 0


if __name__ == "__main__":
    raise SystemExit(main())

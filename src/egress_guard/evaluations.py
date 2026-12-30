"""Explicit, bounded privacy evaluations; no scheduler or production policy changes.

The packaged runner orchestrates source-owned test harnesses, rather than claiming
unit tests establish browser anonymity. Run with a matching source checkout.
"""
from __future__ import annotations

import argparse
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
from .evaluation_outcome import PROFILES, STATUSES, complete_checks, summarize
from .fingerprint_report import summarize_fingerprint
from .evaluation_store import read_json, publish



# Native profiles: each script takes --chrome, --extension and --out and writes {nativeExecuted, checks, exposures}.
# "tracking" is the lab (lab/README.md): tracker-judged tracking cases and fingerprint linking at every Protection level.
NATIVE = {"browser": ("tests/browser/native/chrome-collector-lab.mjs", 660), "fingerprint": ("tests/browser/native/fingerprint-lab.mjs", 180),
          "tracking": ("lab/run.mjs", 900)}


def check(identifier, profile, name, status, detail, *, duration_ms=0, findings=None):
    if status not in STATUSES:
        raise ValueError("Unknown evaluation status")
    return {"id": identifier, "profile": profile, "name": name, "status": status,
            "duration_ms": duration_ms, "detail": detail, "findings": findings or []}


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


def evaluate(root, profiles, *, python=sys.executable, chrome=None, extension=None, creepjs=None):
    root = Path(root).resolve()
    if not (root / "tests/privacy_lab.py").is_file() or not (root / "scripts/qualify-channel-lab.py").is_file():
        raise ValueError("Use a matching Flypaper source checkout")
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
        def native_challenge(identifier, script, name, *, minimum_checks, baseline=False):
            output = work / (identifier + ".json")
            argv = [node, "tests/browser/native/" + script, "--chrome", str(Path(chrome).absolute()),
                    "--extension", str(Path(extension).resolve()), "--out", str(output)]
            if baseline:
                # Repeatability compares the supplied artifact with itself;
                # historical before/after gains remain separate evidence.
                argv += ["--baseline", str(Path(extension).resolve())]
            result = run_command(argv, root, timeout=180)
            if result["timeout"] or result["spawn_error"]:
                state, detail = outcome(result)
            else:
                try:
                    native = read_json(output)
                    controls = native.get("checks")
                    if (type(native.get("schema")) is not int or native.get("schema") != 1 or native.get("nativeExecuted") is not True
                            or native.get("qualification") not in ("PASS", "FAIL")
                            or not isinstance(controls, list) or not minimum_checks <= len(controls) <= 100
                            or any(not isinstance(row, dict) or row.get("status") not in ("PASS", "FAIL") for row in controls)):
                        raise ValueError("Incomplete native challenge")
                    failures = [row for row in controls if row["status"] == "FAIL"]
                    if failures:
                        state, detail = "FAIL", f"{len(failures)}/{len(controls)} native controls failed against the supplied artifact."
                    elif native["qualification"] != "PASS" or result["exit_code"] != 0:
                        state, detail = "ERROR", "Native qualification and process completion disagree; no passing credit was given."
                    else:
                        state, detail = "PASS", f"{len(controls)} native controls passed against the supplied artifact."
                        if baseline:
                            detail += " The same artifact was the no-regression baseline; no new historical improvement was claimed."
                except (OSError, ValueError, TypeError):
                    state, detail = "ERROR", "No complete native challenge qualification was produced; no passing credit was given."
            rows.append(check(identifier, "browser", name, state, detail, duration_ms=result["duration_ms"]))
        if "quick" in profiles:
            command("policy-controls", "quick", "Rule precedence and private accounting controls",
                    [python, "-B", "-m", "unittest", "test_policy", "test_privacy_accounting", "test_address_guard"])
            if node:
                command("browser-contracts", "quick", "Browser protocol and fingerprint measurement controls",
                        [node, "--test", "tests/browser/protocol-benchmark.test.cjs", "tests/browser/gpc.test.cjs",
                         "tests/browser/privacy-hardening.test.cjs", "tests/browser/fingerprint-lab.test.mjs",
                         "tests/browser/fingerprint-registry.test.mjs", "tests/browser/fingerprint-render-control.test.mjs"])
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
                                                    "status": "EXPOSED", "detail": residual, "profile": "core"})
                except (OSError, ValueError):
                    row.update(status="ERROR", detail="The harness did not produce a valid qualification report.")
        for profile, (script, timeout) in NATIVE.items():
            if profile not in profiles:
                continue
            if not node or not chrome or not Path(chrome).is_file() or not extension or not (Path(extension) / "manifest.json").is_file():
                rows.append(check(profile, profile, "Native " + profile + " evaluation", "NOT_TESTED",
                                  "Provide an existing Chrome executable and built extension; no dependencies or artifacts are downloaded automatically."))
                continue
            if profile == "browser":
                command("browser-behaviors", "browser", "Native companion behavior and functional controls",
                        [node, "tests/browser/native/chrome-headless.mjs", "--chrome", str(Path(chrome).absolute())], 240)
                command("browser-hygiene", "browser", "Popup names, nested referrers and redirect cookie identities",
                        [node, "tests/browser/native/chrome-hygiene.mjs", "--chrome", str(Path(chrome).absolute())], 120)
                if sys.platform == "darwin":
                    command("browser-local-learning", "browser", "Chrome native pipe and isolated learning store",
                            [node, "tests/browser/native/native-learning.mjs", "--chrome", str(Path(chrome).absolute()),
                             "--python", str(Path(python).absolute())], 90)
                else:
                    rows.append(check("browser-local-learning", "browser", "Chrome native pipe and isolated learning store",
                                      "NOT_TESTED", "The native learning fixture currently qualifies macOS Chrome only."))
                native_challenge("browser-ga4", "ga4-encoding-native.mjs", "Native GA4 encoded-field delivery and functional controls",
                                 minimum_checks=9, baseline=True)
                native_challenge("browser-gpc", "gpc-native.mjs", "Native GPC receiver and realm controls", minimum_checks=12)
            output = work / (profile + ".json")
            argv = [node, script, "--chrome", str(Path(chrome).resolve()),
                    "--extension", str(Path(extension).resolve()), "--out", str(output)]
            if profile == "browser":
                # A venv executable is commonly a symlink. Resolving it to the
                # base interpreter loses pyvenv.cfg and the pinned dependencies.
                argv += ["--python", str(Path(python).absolute())]
            elif creepjs:
                argv += ["--creepjs", str(Path(creepjs).resolve())]
            result = run_command(argv, root, timeout=timeout)
            if result["timeout"] or result["spawn_error"]:
                state, detail = outcome(result)
                rows.append(check(profile, profile, "Native " + profile + " evaluation", state, detail, duration_ms=result["duration_ms"]))
                continue
            try:
                native = read_json(output)
                native_checks = native.get("checks", [])
                if not native.get("nativeExecuted") or not native_checks:
                    raise ValueError("No native checks")
                if profile == "fingerprint" and native.get("lab"):
                    report["fingerprint_lab"] = summarize_fingerprint(native)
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
                report["exposures"].extend({**row, "profile": profile} for row in native.get("exposures", []) if isinstance(row, dict))
                if profile == "fingerprint" and native.get("creepjsSource"):
                    report["tools"] = {"creepjs": native["creepjsSource"]}
                if result["exit_code"] not in (0, 2) and native.get("qualification") != "FAIL":
                    rows.append(check(profile + "-process", profile, "Native process exit", "ERROR", "The native process failed after producing its report."))
                if native.get("qualification") == "FAIL" and not any(row["profile"] == profile and row["status"] in ("FAIL", "ERROR") for row in rows):
                    rows.append(check(profile + "-completion", profile, "Native evaluation completion", "ERROR", "The native harness did not complete."))
            except (OSError, ValueError, TypeError):
                rows.append(check(profile, profile, "Native " + profile + " evaluation", "ERROR", "No complete native result was produced; no protection credit was given."))
    rows[:] = complete_checks(rows)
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

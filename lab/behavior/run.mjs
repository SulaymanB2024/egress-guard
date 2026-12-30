// node lab/run.mjs --behavior: what a page can measure about input timing, with and without the macOS input shaper.
//
// The raw arm replays a fixed session (a 1000 Hz mouse, trackpad swipes with inertia, a typed phrase) into a local
// fixture page in headless Chrome through the DevTools Input domain, with each event's original timestamp. The
// shaped arm first runs the same session through the shaper's own schedule (`egress-input-shaper simulate`, the
// code the daemon uses) and replays what it would post. Headless Chrome has no window for real HID input, so the
// event tap itself is checked by hand with the same page: see macos/input-shaper/README.md.
import {spawnSync} from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {fileURLToPath, pathToFileURL} from "node:url";
import {launch, sleep, waitFor} from "../../tests/browser/support/cdp.mjs";
import {rawSession} from "./streams.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
export const PAGE = path.join(HERE, "page.html");
export const SHAPER = path.join(REPO, "macos/input-shaper/build/egress-input-shaper");

const VIRTUAL_KEYS = (code) => code === "Space" ? 32 : code.startsWith("Key") ? code.charCodeAt(3) : 0;

/** The shaper's schedule for these records, or null when the binary is not built. */
export function shape(records, {binary = SHAPER, seed = 7} = {}) {
  if (!fs.existsSync(binary)) return null;
  const run = spawnSync(binary, ["simulate", "--seed", String(seed)], {input: JSON.stringify(records), encoding: "utf8", maxBuffer: 64 << 20});
  if (run.status !== 0) throw new Error(`egress-input-shaper simulate failed: ${run.stderr}`);
  return JSON.parse(run.stdout);
}

async function dispatch(cdp, sessionId, r, base) {
  const timestamp = base + r.t / 1000;
  switch (r.type) {
    case "move":
      return cdp("Input.dispatchMouseEvent", {type: "mouseMoved", x: r.x, y: r.y, button: r.buttons ? "left" : "none", buttons: r.buttons || 0, timestamp}, sessionId);
    case "down": case "up":
      return cdp("Input.dispatchMouseEvent", {type: r.type === "down" ? "mousePressed" : "mouseReleased", x: r.x, y: r.y, button: "left",
        buttons: r.type === "down" ? 1 : 0, clickCount: 1, timestamp}, sessionId);
    case "wheel":
      if (!r.deltaX && !r.deltaY) return;                          // phase-only events carry nothing for the page
      return cdp("Input.dispatchMouseEvent", {type: "mouseWheel", x: r.x || 300, y: r.y || 620, deltaX: r.deltaX, deltaY: r.deltaY, timestamp}, sessionId);
    case "keydown":
      return cdp("Input.dispatchKeyEvent", {type: "keyDown", key: r.key, code: r.code, text: r.text, unmodifiedText: r.text,
        windowsVirtualKeyCode: VIRTUAL_KEYS(r.code), timestamp}, sessionId);
    case "keyup":
      return cdp("Input.dispatchKeyEvent", {type: "keyUp", key: r.key, code: r.code, windowsVirtualKeyCode: VIRTUAL_KEYS(r.code), timestamp}, sessionId);
  }
}

/** Replay records into a fresh headless profile and return the page's own report. */
export async function measure(records, {chrome}) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "eg-behavior-"));
  const browser = launch({bin: chrome, profile, args: ["--window-size=1280,900", "--allow-file-access-from-files"]});
  try {
    const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true});
    await browser.cdp("Emulation.setDeviceMetricsOverride", {width: 1280, height: 900, deviceScaleFactor: 1, mobile: false}, sessionId);
    await browser.cdp("Page.navigate", {url: pathToFileURL(PAGE).href}, sessionId);
    await waitFor(() => browser.evaluate(sessionId, "!!window.__behavior"));
    await browser.evaluate(sessionId, "window.__behavior.reset()");
    // Chrome stamps each event with the timestamp given here (it must fall after the page loaded), so the page sees
    // the recorded spacing exactly. Dispatch is paced roughly in real time so scrolling and typing run as they would.
    const base = Date.now() / 1000 + 0.2;
    for (const r of records) {
      const ahead = base + r.t / 1000 - Date.now() / 1000;
      if (ahead > 0.02) await sleep((ahead - 0.01) * 1000);
      await dispatch(browser.cdp, sessionId, r, base);
    }
    await sleep(1500);                                              // let smooth scrolling settle
    return await browser.evaluate(sessionId, "window.__behavior.report()");
  } finally {
    await browser.close();
    fs.rmSync(profile, {recursive: true, force: true});
  }
}

/** The pass conditions for the shaped arm, given both reports. */
export function verdict(raw, shaped) {
  const s = shaped.sanity;
  const checks = {
    "every event trusted": s.trusted === true,
    "no input before its keydown": s.inputAfterKeydown === true,
    "no keyup before its keydown": s.keyupAfterKeydown === true,
    "clicks land inside the target": s.clicksInside === true,
    "scrollY change matches the wheel deltas": s.scrollMatchesWheel === true,
    "pointer at 60 Hz (±3)": Math.abs(shaped.pointer.rateHz - 60) <= 3,
    "pointer tick jitter under 1 ms (sd)": shaped.pointer.jitterMs <= 1,
    "wheel steps carry less entropy than raw": shaped.wheel.bits < raw.wheel.bits,
    "no sideways drift in vertical scroll": shaped.wheel.drift === 0,
    "key dwell spread is not smaller than raw": shaped.keys.dwellMs.sd >= raw.keys.dwellMs.sd * 0.9,
  };
  return {checks, pass: Object.values(checks).every(Boolean)};
}

const row = (label, a, b) => `  ${label.padEnd(34)} ${String(a ?? "—").padStart(16)} ${String(b ?? "—").padStart(16)}`;

export async function runBehavior({chrome, out = path.join(REPO, ".cache/lab/behavior"), seed = 7, log = console.log}) {
  const raw = rawSession();
  const shapedRecords = shape(raw, {seed});
  log(`behavior: replaying ${raw.length} raw events${shapedRecords ? ` and ${shapedRecords.length} shaped events` : ""} into ${path.relative(REPO, PAGE)}`);
  const result = {started: new Date().toISOString(), seed, raw: await measure(raw, {chrome})};
  if (!shapedRecords) {
    log(`behavior: ${path.relative(REPO, SHAPER)} is not built; run macos/input-shaper/build.sh for the shaped arm`);
  } else {
    result.shaped = await measure(shapedRecords, {chrome});
    result.verdict = verdict(result.raw, result.shaped);
  }
  const r = result.raw, s = result.shaped || {pointer: {intervalMs: {}}, wheel: {}, keys: {dwellMs: {}, flightMs: {}}, sanity: {}};
  log(row("", "raw", "shaped"));
  log(row("pointer rate (Hz)", r.pointer.rateHz, s.pointer.rateHz));
  log(row("pointer interval sd (ms)", r.pointer.intervalMs.sd, s.pointer.intervalMs.sd));
  log(row("pointer tick jitter sd (ms)", r.pointer.jitterMs, s.pointer.jitterMs));
  log(row("pointer intervals under 4 ms", r.pointer.underFourMs, s.pointer.underFourMs));
  log(row("wheel step entropy (bits)", r.wheel.bits, s.wheel.bits));
  log(row("wheel step sizes", r.wheel.distinct, s.wheel.distinct));
  log(row("vertical steps with drift", r.wheel.drift, s.wheel.drift));
  log(row("key dwell median / sd (ms)", `${r.keys.dwellMs.median} / ${r.keys.dwellMs.sd}`, s.keys.dwellMs.median != null ? `${s.keys.dwellMs.median} / ${s.keys.dwellMs.sd}` : null));
  log(row("key flight median / sd (ms)", `${r.keys.flightMs.median} / ${r.keys.flightMs.sd}`, s.keys.flightMs.median != null ? `${s.keys.flightMs.median} / ${s.keys.flightMs.sd}` : null));
  for (const k of ["trusted", "inputAfterKeydown", "keyupAfterKeydown", "clicksInside", "scrollMatchesWheel"]) log(row(k, r.sanity[k], s.sanity[k]));
  log(row("scrolled / wheel total (px)", `${r.sanity.scrolled} / ${r.sanity.wheelTotal}`, s.sanity.scrolled != null ? `${s.sanity.scrolled} / ${s.sanity.wheelTotal}` : null));
  fs.mkdirSync(out, {recursive: true});
  const file = path.join(out, `behavior-${result.started.replace(/[:.]/g, "-")}.json`);
  fs.writeFileSync(file, JSON.stringify(result, null, 1), {mode: 0o600});
  log(`behavior: saved ${path.relative(REPO, file)}`);
  if (result.verdict) {
    for (const [name, ok] of Object.entries(result.verdict.checks)) log(`  ${ok ? "pass" : "FAIL"}  ${name}`);
    return result.verdict.pass ? 0 : 1;
  }
  return 0;
}

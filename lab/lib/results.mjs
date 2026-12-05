// Where runs are kept and how they are compared. A run's raw attribute values describe this machine, so they stay
// in a private folder (0700/0600). Anything meant to be shared (the summary, the report) carries attribute
// names, stability and entropy, plus values sealed with a local HMAC key: equal values compare equal across
// runs, but the sealed form cannot be reversed by guessing (a time zone, a GPU name).
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_DIR = path.join(os.homedir(), "Library/Application Support/egress-guard/learn/lab");
// Small, non-identifying values that are safe and useful to show as they are.
const SHOWN = new Set(["navigator.globalPrivacyControl", "navigator.webdriver", "navigator.doNotTrack", "http.secGpc", "http.dnt",
  "devices.adBlockDetected", "canvas.repeatable", "canvas.solidReadsBack", "audio.repeatable", "audio.copyAgrees", "gpu.imageRepeatable",
  "display.deviceSizeAgrees", "webrtc.addressKinds", "webrtc.candidateTypes", "engine.crossOriginIsolated", "engine.performanceResolution"]);

function privateDir(dir) {
  fs.mkdirSync(path.join(dir, "runs"), {recursive: true, mode: 0o700});
  fs.chmodSync(dir, 0o700);
  return dir;
}

function key(dir) {
  const file = path.join(dir, "key");
  if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32), {mode: 0o600, flag: "wx"});
  return fs.readFileSync(file);
}

/** Seal a value: a short keyed hash, or the value itself for the few shown attributes. */
export function sealer(secret) {
  return (attribute, value) => SHOWN.has(attribute) ? value : crypto.createHmac("sha256", secret).update(JSON.stringify(value ?? null)).digest("hex").slice(0, 10);
}

/** Write the full run privately; returns {file, summary}. */
export function saveRun(run, dir = DEFAULT_DIR) {
  privateDir(dir);
  const stamp = run.started.replace(/[:.]/g, "-");
  const file = path.join(dir, "runs", `${stamp}-${run.source.commit.slice(0, 7)}${run.source.dirty ? "-dirty" : ""}.json`);
  fs.writeFileSync(file, JSON.stringify(run), {mode: 0o600});
  const summary = summarize(run, sealer(key(dir)));
  fs.writeFileSync(path.join(dir, "runs", path.basename(file, ".json") + ".summary.json"), JSON.stringify(summary, null, 1), {mode: 0o600});
  return {file, summary};
}

/** Save a page-load cost study (timings only, nothing identifying); returns the file. */
export function saveStudy(record, dir = DEFAULT_DIR) {
  privateDir(dir);
  // Per-change decisions must not replace the card's Chrome-vs-companion baseline.
  const suffix = record.study.pairedBuilds ? "cost-gate" : "cost";
  const file = path.join(dir, "runs", `${record.started.replace(/[:.]/g, "-")}-${record.source.commit.slice(0, 7)}${record.source.dirty ? "-dirty" : ""}.${suffix}.json`);
  fs.writeFileSync(file, JSON.stringify(record, null, 1), {mode: 0o600});
  return file;
}

/** Save a real-sites record (lab/lib/realsites.mjs) next to the runs; returns its path. */
export function saveReal(record, dir = DEFAULT_DIR) {
  privateDir(dir);
  const file = path.join(dir, "runs", `${record.started.replace(/[:.]/g, "-")}-${record.source.commit.slice(0, 7)}${record.source.dirty ? "-dirty" : ""}.real.json`);
  fs.writeFileSync(file, JSON.stringify(record), {mode: 0o600});
  return file;
}

/** The most recent real-sites record, or null. */
export function latestReal(dir = DEFAULT_DIR) {
  const runs = path.join(dir, "runs");
  const names = fs.existsSync(runs) ? fs.readdirSync(runs).filter((n) => n.endsWith(".real.json")).sort() : [];
  return names.length ? JSON.parse(fs.readFileSync(path.join(runs, names.at(-1)), "utf8")) : null;
}

/** The most recent cost study, or null. */
export function latestStudy(dir = DEFAULT_DIR) {
  const runs = path.join(dir, "runs");
  const names = fs.existsSync(runs) ? fs.readdirSync(runs).filter((n) => n.endsWith(".cost.json")).sort() : [];
  return names.length ? JSON.parse(fs.readFileSync(path.join(runs, names.at(-1)), "utf8")) : null;
}

/** The most recent earlier summary, or null. */
export function previousSummary(dir = DEFAULT_DIR, before) {
  const runs = path.join(dir, "runs");
  if (!fs.existsSync(runs)) return null;
  const names = fs.readdirSync(runs).filter((n) => n.endsWith(".summary.json")).sort();
  const earlier = names.filter((n) => !before || n < before);
  return earlier.length ? JSON.parse(fs.readFileSync(path.join(runs, earlier.at(-1)), "utf8")) : null;
}

/** The shareable view of a run. */
export function summarize(run, seal) {
  const configs = {};
  for (const [name, c] of Object.entries(run.configs)) {
    const rows = {};
    for (const [attr, s] of Object.entries(c.detail.rows || {})) rows[attr] = {...s, value: seal(attr, c.observations.first?.[attr])};
    configs[name] = {label: c.label, card: c.card, error: c.error || null, tests: c.suite.map(({id, title, category, tracked, evidence, journey, listed, mechanism}) => ({id, title, category, tracked, evidence, journey, listed, mechanism})),
      rows, lies: c.detail.lies || [], groups: c.detail.groups || {}, linkability: c.detail.linkability || null};
  }
  return {schema: 1, started: run.started, source: run.source, chrome: run.chrome, configs};
}

/**
 * What changed between two summaries, as readable lines grouped by configuration. A value that also changed in
 * plain Chrome is the machine drifting (battery, network, a Chrome update), not Egress Guard, so it is left out.
 */
export function diff(before, after) {
  if (!before) return [];
  const out = [];
  const baseline = before.configs.chrome && after.configs.chrome ? "chrome" : null;
  const drifted = new Set(baseline ? Object.keys(after.configs.chrome.rows).filter((a) => before.configs.chrome.rows[a]?.value !== after.configs.chrome.rows[a].value) : []);
  for (const [name, now] of Object.entries(after.configs)) {
    const was = before.configs[name];
    if (!was) { out.push({config: name, change: "new configuration"}); continue; }
    const a = was.card, b = now.card;
    if (!a || !b) continue;
    const num = (label, x, y, unit = "") => { if (x !== y && x != null && y != null) out.push({config: name, change: `${label}: ${x}${unit} → ${y}${unit}`, better: label === "page load" ? null : y < x}); };
    num("fingerprint bits exposed", a.fingerprint.bits, b.fingerprint.bits);
    num("tracking tests tracked", a.tracking.tracked, b.tracking.tracked);
    num("lies detected", a.fingerprint.lies, b.fingerprint.lies);
    if (a.fingerprint.linksSites !== b.fingerprint.linksSites) out.push({config: name, change: `fingerprint links sites: ${a.fingerprint.linksSites} → ${b.fingerprint.linksSites}`, better: !b.fingerprint.linksSites});
    const lies = (c) => new Set((c.lies || []).flatMap((l) => l.checks.map((check) => `${l.api} ${check}`)));
    const liesWas = lies(was), liesNow = lies(now);
    for (const l of liesNow) if (!liesWas.has(l)) out.push({config: name, change: `new lie: ${l}`, better: false});
    for (const l of liesWas) if (!liesNow.has(l)) out.push({config: name, change: `lie gone: ${l}`, better: true});
    const tests = new Map(was.tests.map((t) => [t.id, t]));
    for (const t of now.tests) {
      const prior = tests.get(t.id);
      if (prior && prior.tracked !== t.tracked) out.push({config: name, change: `${t.title} (${t.id.split(":")[1]}): ${label(prior.tracked)} → ${label(t.tracked)}`, better: t.tracked === false});
    }
    for (const [attr, row] of Object.entries(now.rows)) {
      const prior = was.rows[attr];
      if (name === baseline || drifted.has(attr)) continue;
      if (prior && prior.value !== row.value && row.reload !== false) out.push({config: name, change: `${attr} value changed`, better: null});
    }
  }
  return out;
}
const label = (tracked) => tracked === null ? "inconclusive" : tracked ? "tracked" : "protected";

// Actual Chrome native-message -> Python receiver -> isolated SQLite qualification. Run:
//   node tests/browser/native/native-learning.mjs [--chrome PATH] [--python PATH]
// The fixture alone makes nativeMessaging required; this does not qualify the production optional-permission prompt.
// No HTTP server, owner profile/database, or production native registration is used.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../../scripts/build-browser.mjs";
import {launch, attachWorker, waitForBackground, DEFAULT_CHROME} from "../support/cdp.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const argv = process.argv.slice(2);
const option = (flag, fallback) => argv.includes(flag) ? argv[argv.indexOf(flag) + 1] : fallback;
const chrome = option("--chrome", DEFAULT_CHROME), python = option("--python", path.join(root, ".venv/bin/python"));
const fixtureHost = "org.egress_guard.learning_fixture";
assert.equal(process.platform, "darwin", "this fixture qualifies macOS Chrome user-level native messaging");
const nativeDirectory = path.join(os.homedir(), "Library/Application Support/Google/Chrome/NativeMessagingHosts");
const globalManifest = path.join(nativeDirectory, `${fixtureHost}.json`);
assert(!fs.existsSync(globalManifest), "an existing fixture registration must be preserved; choose another run after its owner clears it");
const base = path.join(root, ".cache/currentturn/native-learning");
fs.mkdirSync(base, {recursive: true, mode: 0o700});
const work = fs.mkdtempSync(path.join(base, "run-"));
const profile = path.join(work, "profile"), state = path.join(work, "state"), database = path.join(work, "learn.sqlite3");
fs.mkdirSync(profile, {mode: 0o700});
const runPython = (source, args = []) => execFileSync(python, ["-I", "-B", "-c", source, ...args], {
  cwd: root, encoding: "utf8", timeout: 15000, stdio: "pipe",
});
const results = [];
const pass = name => { results.push(name); console.log(`PASS ${name}`); };
let browser, createdManifest, createdDirectory;
try {
  build({out: path.join(work, "extension"), lists: loadLists(path.join(root, "tests/browser/fixtures/feeds"),
    {allowSmall: true, allowMissing: true})});
  const extension = path.join(work, "extension/chrome"), manifestFile = path.join(extension, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestFile, "utf8"));
  assert(manifest.optional_permissions.includes("nativeMessaging"));
  manifest.optional_permissions = manifest.optional_permissions.filter(permission => permission !== "nativeMessaging");
  manifest.permissions = [...new Set([...manifest.permissions, "nativeMessaging"])];
  fs.writeFileSync(manifestFile, JSON.stringify(manifest));
  // Keep any autonomous fixture worker activity on the fixture host, even if a production host already exists.
  const learningFile = path.join(extension, "background.js"), learningSource = fs.readFileSync(learningFile, "utf8");
  assert(learningSource.includes('"org.egress_guard.learning"'));
  fs.writeFileSync(learningFile, learningSource.replaceAll('"org.egress_guard.learning"', JSON.stringify(fixtureHost)));
  const extensionId = [...crypto.createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest().subarray(0, 16)]
    .map(byte => String.fromCharCode(97 + (byte >> 4), 97 + (byte & 15))).join("");

  const registered = JSON.parse(runPython(`
import json, os, sys
from pathlib import Path
from unittest.mock import patch
from egress_guard import native_host
work, state, database, extension = sys.argv[1:]
with patch.object(native_host.Path, "home", return_value=Path(work) / "registration-home"), patch.dict(os.environ, {
    "EGRESS_GUARD_DATA": state, "EGRESS_LEARN_DB": database, "EGRESS_GUARD_CONFIG": str(Path(state) / "config.toml")}):
    result = native_host.register(extension, learning=True)
    print(json.dumps(json.loads(Path(result["manifest"]).read_text())))
`, [work, state, database, extensionId]));
  registered.name = fixtureHost;
  registered.description = "Egress Guard disposable native learning qualification";
  assert.equal(fs.statSync(registered.path).mode & 0o777, 0o700);
  assert.deepEqual(registered.allowed_origins, [`chrome-extension://${extensionId}/`]);
  const body = Buffer.from(JSON.stringify(registered) + "\n");
  // Also expose the same host inside the disposable user-data root; no production profile is opened or changed.
  const profileHosts = path.join(profile, "NativeMessagingHosts");
  fs.mkdirSync(profileHosts, {mode: 0o700});
  fs.writeFileSync(path.join(profileHosts, `${fixtureHost}.json`), body, {mode: 0o600, flag: "wx"});
  if (!fs.existsSync(nativeDirectory)) {
    fs.mkdirSync(nativeDirectory, {mode: 0o700});
    createdDirectory = fs.lstatSync(nativeDirectory);
  }
  const directory = fs.lstatSync(nativeDirectory);
  assert(directory.isDirectory() && directory.uid === process.getuid() && !(directory.mode & 0o022),
    "native messaging directory must be owned and not writable by other users");
  const descriptor = fs.openSync(globalManifest, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL |
    fs.constants.O_NOFOLLOW, 0o600);
  try {
    createdManifest = {stat: fs.fstatSync(descriptor), body};
    fs.writeFileSync(descriptor, body);
    fs.fsyncSync(descriptor);
  } finally { fs.closeSync(descriptor); }
  assert.equal(fs.lstatSync(globalManifest).mode & 0o777, 0o600);
  pass("fixture-only exact-origin registration uses private launcher and manifest");

  browser = launch({bin: chrome, profile, timeout: 20000, args: ["--no-proxy-server",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost"]});
  console.log((await browser.cdp("Browser.getVersion")).product);
  const loaded = await browser.cdp("Extensions.loadUnpacked", {path: extension});
  assert.equal(loaded.id, extensionId);
  const worker = await attachWorker(browser.cdp, extensionId, {tries: 75});
  assert(worker, "the fixture companion service worker must start");
  await waitForBackground(browser, worker.sessionId);
  const send = request => browser.evaluate(worker.sessionId,
    `chrome.runtime.sendNativeMessage(${JSON.stringify(fixtureHost)}, ${JSON.stringify(request)})`);
  const capabilities = await send({schema: 1, command: "capabilities"});
  assert.deepEqual(capabilities, {schema: 1, ok: true, product: "egress-guard", transport: "native", learning: true});
  assert(!fs.existsSync(database), "a capabilities request must not create a learning store");
  pass("Chrome dispatches a real native capabilities frame without creating a database");

  const batch = {schema: 1, observations: [{layer: "browser", actor: "site.example", host: "tracker.example",
    count: 3, blocked: 1, features: {first_ts_min: 100, last_ts_max: 200, types: {image: 3}, paths: {
      ":account:alice_2540example.com": 1, ":p:550e8400-e29b-41d4-a716-446655440000:events": 1, ":collect": 1,
    }}}], feedback: [{host: "tracker.example", signal: "pause", site: "site.example", detail: "alice@example.com"}]};
  assert.deepEqual(await send({schema: 1, command: "ingest", batch}),
    {schema: 1, ok: true, accepted: {observations: 1, feedback: 1}});
  const snapshot = () => JSON.parse(runPython(`
import json, sqlite3, sys, urllib.parse
from learn.path_privacy import decode_key
with sqlite3.connect("file:" + urllib.parse.quote(sys.argv[1]) + "?mode=ro", uri=True) as db:
    rows = db.execute("SELECT day,layer,actor,host,count,blocked,features FROM observations ORDER BY day,actor,host").fetchall()
    feedback = db.execute("SELECT ts,layer,site,host,signal,detail FROM feedback ORDER BY ts").fetchall()
    paths = sorted(decode_key(k)[0] for row in rows for k in json.loads(row[6]).get("paths", {}))
    print(json.dumps({"rows": rows, "feedback": feedback, "paths": paths, "dump": "\\n".join(db.iterdump())}))
`, [database]));
  const saved = snapshot();
  assert.equal(saved.rows.length, 1);
  assert.deepEqual(saved.rows[0].slice(1, 6), ["browser", "site.example", "tracker.example", 3, 1]);
  assert.deepEqual(saved.paths, ["/{other}/{other}", "/{other}/{uuid}/{word}", "/{word}"]);
  assert.equal(saved.feedback.length, 1);
  assert.equal(saved.feedback[0][5], null);
  for (const privateValue of ["alice", "550e8400-e29b-41d4-a716-446655440000"]) assert(!saved.dump.includes(privateValue));
  assert.equal(fs.statSync(database).mode & 0o777, 0o600);
  pass("Chrome native ingestion reaches temporary SQLite with email/UUID paths redacted and feedback prose discarded");

  const malformed = structuredClone(batch);
  malformed.observations.push({...malformed.observations[0], count: 0, blocked: 1});
  assert.deepEqual(await send({schema: 1, command: "ingest", batch: malformed}), {schema: 1, ok: false, error: "invalid-batch"});
  assert.deepEqual(snapshot(), saved, "whole-batch validation must precede every persistent effect");
  pass("Chrome-delivered malformed batch is refused without changing the stored observations or feedback");
  // Exercise the bundled browser producer as well as the receiver's legacy input path.
  const fromWorker = await browser.evaluate(worker.sessionId, `(() => {
    const T = globalThis.EGTelemetry, agg = T.create();
    const item = {site: "paper.example", party: "metrics.example", type: "image"};
    T.request(agg, {...item, path: "/groups/joanne"});
    T.request(agg, {...item, path: "/groups/charlie"});
    T.blocked(agg, {...item, path: "/users/123", category: "trackers"});
    T.feedback(agg, {host: item.party, site: item.site, signal: "undo", detail: "private free text"});
    return JSON.parse(T.drain(agg));
  })()`);
  assert.doesNotMatch(JSON.stringify(fromWorker), /joanne|charlie|groups|users|private free text/);
  assert.deepEqual(fromWorker.observations[0].features.paths, {":_7bother_7d:_7bother_7d": 2});
  assert.deepEqual(fromWorker.observations[0].features.blocked_paths, {":_7bword_7d:_7bnum_7d": 1});
  assert.equal(fromWorker.feedback[0].detail, null);
  assert.deepEqual(await send({schema: 1, command: "ingest", batch: fromWorker}),
    {schema: 1, ok: true, accepted: {observations: 1, feedback: 1}});
  const updated = snapshot();
  const produced = updated.rows.find(row => row[2] === "paper.example");
  assert.deepEqual(produced.slice(0, 6), [fromWorker.observations[0].day, "browser", "paper.example", "metrics.example", 3, 1]);
  assert.deepEqual(JSON.parse(produced[6]), fromWorker.observations[0].features);
  assert.equal(updated.feedback.length, 2);
  assert.doesNotMatch(updated.dump, /joanne|charlie|private free text/);
  pass("Bundled Chrome producer reduces paths and feedback before native delivery and preserves dated counts in SQLite");
  console.log(`${results.length}/${results.length} native learning checks passed (fixture required permission; production prompt unqualified)`);
} finally {
  if (browser) await browser.close();
  let preserved = false;
  if (createdManifest && fs.existsSync(globalManifest)) {
    const current = fs.lstatSync(globalManifest);
    if (current.isFile() && current.dev === createdManifest.stat.dev && current.ino === createdManifest.stat.ino &&
        fs.readFileSync(globalManifest).equals(createdManifest.body)) fs.unlinkSync(globalManifest);
    else preserved = true;
  }
  if (createdDirectory && !preserved && fs.existsSync(nativeDirectory)) {
    const current = fs.lstatSync(nativeDirectory);
    if (current.isDirectory() && current.dev === createdDirectory.dev && current.ino === createdDirectory.ino &&
        fs.readdirSync(nativeDirectory).length === 0) fs.rmdirSync(nativeDirectory);
  }
  if (!preserved) fs.rmSync(work, {recursive: true, force: true});
  else throw new Error("Fixture registration changed during the run; changed registration and its temporary launcher were preserved");
}

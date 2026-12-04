import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {startServer, send} from "../lib/server.mjs";
import {dnsBlocked} from "../lib/dns.mjs";
import {sealer, saveRun, previousSummary, diff, summarize} from "../lib/results.mjs";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "eg-lab-"));

test("one port answers HTTPS and HTTP for any host name; plain.* hosts get the untrusted certificate", async () => {
  const dir = tmp();
  const server = await startServer({certDir: dir, handle: (req, res, url) => send(res, 200, "text/plain", `${url.protocol}//${url.hostname}`)});
  try {
    const get = (mod, opts) => new Promise((resolve, reject) => mod.get({host: "127.0.0.1", port: server.port, rejectUnauthorized: false, agent: false, ...opts}, (res) => {
      const cert = res.socket.getPeerCertificate?.();
      let body = ""; res.on("data", (c) => body += c); res.on("end", () => resolve({body, cert}));
    }).on("error", reject));
    const secure = await get(https, {headers: {host: "tracker.test"}, servername: "tracker.test"});
    assert.equal(secure.body, "https://tracker.test");
    const pin = crypto.createHash("sha256").update(new crypto.X509Certificate(secure.cert.raw).publicKey.export({type: "spki", format: "der"})).digest("base64");
    assert.equal(pin, server.spki, "the pinned SPKI is the certificate served");
    assert.equal((await get(http, {headers: {host: "site-a.test"}})).body, "http://site-a.test");
    const plain = await get(https, {headers: {host: "plain.site-a.test"}, servername: "plain.site-a.test"});
    assert.notEqual(plain.cert.fingerprint256, secure.cert.fingerprint256);
  } finally { await server.close(); fs.rmSync(dir, {recursive: true, force: true}); }
});

test("the DNS simulation blocks listed names and their subdomains, and exact CNAME entries only exactly", () => {
  const feeds = tmp();
  fs.mkdirSync(path.join(feeds, "blocklists"));
  fs.writeFileSync(path.join(feeds, "blocklists/hagezi-pro.plus.txt"), "# header\nadnxs.com\ntracker.example\n");
  fs.writeFileSync(path.join(feeds, "blocklists/adguard-cname-trackers.exact"), "metrics.shop.example\n");
  try {
    assert.deepEqual(dnsBlocked(["ib.adnxs.com", "site-a.test", "metrics.shop.example", "www.shop.example", "a.b.tracker.example"], feeds),
      ["ib.adnxs.com", "metrics.shop.example", "a.b.tracker.example"]);
    assert.equal(dnsBlocked(["x.test"], tmp()), null, "missing lists are reported, not guessed");
  } finally { fs.rmSync(feeds, {recursive: true, force: true}); }
});

const fakeConfig = (label, tracked, value, battery) => ({label, card: {fingerprint: {bits: 80, linksSites: true, lies: 0}, tracking: {tracked: tracked ? 1 : 0}, cost: {loadMs: 20}},
  suite: [{id: "x:y", title: "X", category: "C", tracked, evidence: "e", journey: "single", listed: false, mechanism: "m"}],
  detail: {rows: {"locale.timeZone": {reload: true}, "navigator.globalPrivacyControl": {reload: true}, "devices.battery": {reload: true}}, lies: [], groups: {}},
  observations: {first: {"locale.timeZone": value, "navigator.globalPrivacyControl": true, "devices.battery": battery}}});
// Chrome keeps its time zone and only its battery drifts; Egress Guard's time zone changes with `value`.
const fakeRun = (tracked, value, battery = 0.5) => ({schema: 1, started: new Date().toISOString(), source: {commit: "a".repeat(40), dirty: null}, chrome: "Chrome/158",
  configs: {chrome: fakeConfig("Chrome", true, "A", battery), standard: fakeConfig("Standard", tracked, value, battery)}});

test("raw values stay private: summaries seal them, except the few harmless flags", () => {
  const seal = sealer(Buffer.alloc(32, 1));
  const summary = summarize(fakeRun(true, "America/Chicago"), seal);
  const rows = summary.configs.standard.rows;
  assert.notEqual(rows["locale.timeZone"].value, "America/Chicago");
  assert.match(rows["locale.timeZone"].value, /^[0-9a-f]{10}$/);
  assert.equal(rows["navigator.globalPrivacyControl"].value, true);
  assert.ok(!JSON.stringify(summary).includes("Chicago"));
});

test("runs are saved privately and compared with the previous one", () => {
  const dir = tmp();
  try {
    const first = saveRun(fakeRun(true, "A"), dir);
    const second = saveRun({...fakeRun(false, "B", 0.4), started: new Date(Date.now() + 1000).toISOString()}, dir);
    assert.equal(fs.statSync(first.file).mode & 0o777, 0o600);
    assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
    const before = previousSummary(dir, path.basename(second.file, ".json") + ".summary.json");
    const changes = diff(before, second.summary).map((c) => c.change);
    assert.ok(changes.includes("X (y): tracked → protected"), changes.join("\n"));
    const lines = diff(before, second.summary).map((c) => `${c.config} ${c.change}`);
    assert.ok(lines.includes("standard locale.timeZone value changed"), lines.join("\n"));
    assert.ok(!lines.some((l) => l.includes("devices.battery")), "drift that plain Chrome shares is not a change");
    const third = {...second.summary, configs: {...second.summary.configs, standard: {...second.summary.configs.standard, lies: [{api: "Navigator.x", checks: ["toString is not native"]}]}}};
    assert.ok(diff(second.summary, third).some((c) => c.change === "new lie: Navigator.x toString is not native" && c.better === false));
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});

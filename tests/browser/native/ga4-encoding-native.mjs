// Owned-origin delivery challenge: raw, existing artifact, candidate artifact.
// No OS routing, live extension, user profile or account is changed.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitFor, waitForBackground} from "../support/cdp.mjs";
import {readArtifactRegexInventory, attestNativeRegexes, artifactRegexesUnchanged} from "../support/native-regex-attestation.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const option = name => { const index = process.argv.indexOf(name); return index < 0 ? null : process.argv[index + 1]; };
const extension = option("--extension"), baseline = option("--baseline"), output = option("--out");
const chrome = option("--chrome");
assert(extension && baseline && output, "Use --extension /candidate/chrome --baseline /existing/chrome --out /new/result.json");
const challengeBytes = fs.readFileSync(path.join(ROOT, "tests/browser/fixtures/ga4-encoding-v1.json"));
const challenge = JSON.parse(challengeBytes);
const report = {schema: 1, nativeExecuted: false, qualification: "FAIL", checks: [], arms: {},
  corpusSha256: crypto.createHash("sha256").update(challengeBytes).digest("hex"),
  scope: "Controlled URL-field delivery, functional controls and exact endpoint repair. No opaque-body discrimination or population coverage claim."};
const fd = fs.openSync(output, "wx", 0o600), work = fs.mkdtempSync(path.join(ROOT, ".cache/ga4-native-"));
const HOST = "publisher.test", hits = [];
const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://fixture");
  if (url.pathname === "/page") { res.setHeader("Content-Type", "text/html"); res.end("<!doctype html><title>Owned GA4 delivery fixture</title><p id='ready'>ready</p>"); return; }
  if (url.searchParams.has("challenge_case")) {
    hits.push({id: url.searchParams.get("challenge_case"), query: url.search, method: req.method});
  }
  res.writeHead(204, {"Cache-Control": "no-store"}); res.end();
});
let browser;
const record = (name, ok, detail) => report.checks.push({name, status: ok ? "PASS" : "FAIL", detail});
try {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://${HOST}:${server.address().port}`, pageUrl = origin + "/page";
  const cases = [...challenge.tracking.map(row => ({...row, tracking: true})), ...challenge.functional.map(row => ({...row, tracking: false}))];
  for (const arm of ["raw", "current", "candidate"]) {
    const profile = path.join(work, arm); fs.mkdirSync(profile);
    browser = launch({profile, ...(chrome ? {bin: chrome} : {}), detached: false,
      args: ["--no-proxy-server", "--disable-quic", `--host-resolver-rules=MAP ${HOST} 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`]});
    const version = await browser.cdp("Browser.getVersion"); report.nativeExecuted = true;
    let loaded, worker, inventory, newRuleIds = [];
    if (arm !== "raw") {
      const artifact = path.resolve(arm === "current" ? baseline : extension);
      inventory = readArtifactRegexInventory(artifact);
      loaded = await browser.cdp("Extensions.loadUnpacked", {path: artifact});
      worker = await attachWorker(browser.cdp, loaded.id); assert(worker, "Companion worker missing");
      await waitForBackground(browser, worker.sessionId);
      if (arm === "candidate") {
        newRuleIds = JSON.parse(fs.readFileSync(path.join(artifact, "rules/fp-trackers.json"))).filter(rule => rule.condition.regexFilter?.includes("%76")).map(rule => rule.id);
        report.nativeRegex = await attestNativeRegexes({inventory, evaluate: expression => browser.evaluate(worker.sessionId, expression),
          recheck: () => artifactRegexesUnchanged(artifact, inventory), browserProduct: version.product});
        record("Every candidate artifact regex accepted natively", report.nativeRegex.status === "PASS", `${report.nativeRegex.passed}/${report.nativeRegex.expected}; rejected ${report.nativeRegex.rejected}.`);
      }
    }
    const target = await browser.cdp("Target.createTarget", {url: "about:blank", background: true});
    const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId: target.targetId, flatten: true});
    await browser.cdp("Page.navigate", {url: pageUrl}, sessionId);
    assert(await waitFor(() => browser.evaluate(sessionId, "document.getElementById('ready')?.textContent==='ready'"), 10000));
    const rows = [];
    async function attempt(row, suffix = "") {
      const id = row.id + suffix, url = `${origin}${row.path || "/eg-route/bridge"}?${row.query}&challenge_case=${encodeURIComponent(id)}`;
      const replied = await browser.evaluate(sessionId, `fetch(${JSON.stringify(url)},{cache:'no-store'}).then(r=>r.status===204,()=>false)`);
      const received = hits.find(hit => hit.id === id);
      let newRuleMatched = null;
      if (arm === "candidate" && !suffix && row.tracking && row.id !== "literal") {
        const matches = await browser.evaluate(worker.sessionId, `chrome.declarativeNetRequest.testMatchOutcome(${JSON.stringify({url, type: "xmlhttprequest", method: "get", initiator: origin, topUrl: pageUrl})})`);
        newRuleMatched = matches.matchedRules.some(rule => rule.rulesetId === "fp-trackers" && newRuleIds.includes(rule.ruleId));
      }
      return {id: row.id, tracking: row.tracking, received: Boolean(received), replied, queryPreserved: received ? received.query === new URL(url).search : null, newRuleMatched};
    }
    hits.length = 0;
    for (const row of cases) rows.push(await attempt(row));
    report.arms[arm] = {browser: version.product, rows, sourceInventory: inventory ? inventory.inventorySha256 : null};
    const functional = rows.filter(row => !row.tracking);
    record(`${arm}: functional and signed/auth controls`, functional.length === challenge.functional.length && functional.every(row => row.received && row.replied && row.queryPreserved), `${functional.filter(row => row.received && row.replied).length}/${functional.length} delivered unchanged.`);
    if (arm === "raw") record("Raw positive delivery control for every tracking case", rows.filter(row => row.tracking).every(row => row.received && row.replied), `${challenge.tracking.length} tracking requests actually reached the owned receiver.`);
    if (arm === "candidate") {
      const tracking = rows.filter(row => row.tracking);
      record("Candidate blocks every declared encoded/literal case before receiver delivery", tracking.length === challenge.tracking.length && tracking.every(row => !row.received && !row.replied), `${tracking.filter(row => !row.received).length}/${tracking.length} declared cases stopped.`);
      record("Encoded delivery failures match the new native protocol rules", tracking.filter(row => row.id !== "literal").every(row => row.newRuleMatched === true), "Native match outcomes attribute the receiver-visible change to the new protocol rules, separately from existing feed differences.");
      const query = `chrome.tabs.query({}).then(tabs=>tabs.find(tab=>tab.url===${JSON.stringify(pageUrl)}).id)`;
      const tabId = await browser.evaluate(worker.sessionId, query);
      const sender = {id: loaded.id, url: `chrome-extension://${loaded.id}/popup.html`};
      const granted = await browser.evaluate(worker.sessionId, `__EGBackground.handle(${JSON.stringify({type: "add-exception", tabId, tabUrl: pageUrl, host: HOST, path: "/eg-route/bridge", resourceType: "xmlhttprequest", minutes: 1})},${JSON.stringify(sender)})`);
      const repaired = await attempt({...challenge.tracking.find(row => row.id === "all-required-encoded"), tracking: true}, "-repair");
      record("Explicit exact endpoint repair retains user authority", granted.ok === true && repaired.received && repaired.replied && repaired.queryPreserved, "Only the existing tab/type/path-scoped repair was used; no production state changed.");
    }
    await browser.close(); browser = null;
  }
  report.improvedCases = report.arms.current.rows.filter(row => row.tracking && row.received && !report.arms.candidate.rows.find(next => next.id === row.id).received).map(row => row.id);
  report.regressions = report.arms.candidate.rows.filter(row => row.tracking && row.received && !report.arms.current.rows.find(previous => previous.id === row.id).received).map(row => row.id);
  record("Protection does not regress against supplied baseline", report.regressions.length === 0, `${report.improvedCases.length} receiver-visible escape cases newly stopped; ${report.regressions.length} regressions. Cases already stopped receive no new improvement credit.`);
  report.qualification = report.checks.every(row => row.status === "PASS") ? "PASS" : "FAIL";
} catch (error) { record("Native challenge completion", false, String(error.message).slice(0, 400)); }
finally {
  if (browser) await browser.close().catch(() => {});
  await new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });
  fs.rmSync(work, {recursive: true, force: true});
  fs.writeFileSync(fd, JSON.stringify(report, null, 2) + "\n"); fs.closeSync(fd);
}
console.log(JSON.stringify({qualification: report.qualification, improvedCases: report.improvedCases, checks: report.checks}));
process.exitCode = report.qualification === "PASS" ? 0 : 1;

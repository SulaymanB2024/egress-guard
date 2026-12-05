// Native guaranteed list-bank qualification. Run separately in the shared Chrome slot:
//   node tests/browser/chrome-dynamic-bank.mjs [--extension FULL/chrome] [--chrome PATH] [--update]
// No public browsing. Default builds an independent loopback fixture (block/allow/regex, actual receiver + log).
// --extension copies a full packaged artifact and verifies every native bank rule and a hypothetical native match.
// --update additionally qualifies a same-ID unpacked extension update in the synthetic (disposable) profile.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists, FILTER_LISTS} from "../../scripts/build-browser.mjs";
import {DEFAULT_CHROME, launch, attachWorker, waitForBackground, waitFor, stockProfile, removeProfile} from "./cdp.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const args = process.argv.slice(2), option = name => args.includes(name) ? args[args.indexOf(name) + 1] : null;
const input = option("--extension"), bin = option("--chrome") || DEFAULT_CHROME, update = args.includes("--update");
if (input && update) throw Error("--update is supported only by the synthetic fixture");
const cache = path.join(root, ".cache"); fs.mkdirSync(cache, {recursive: true});
const disk = fs.statfsSync(cache); if (disk.bavail * disk.bsize < 5 * 1024 ** 3) throw Error("Need 5 GiB free disk for Chrome bank qualification");
const work = fs.mkdtempSync(path.join(cache, "chrome-bank-"));
const ext = path.join(work, "dist", "chrome"), profile = path.join(work, "profile");
const PUBLISHER = "bank-publisher.test", ADS = "bank-ads.test";
const BASE = 100000000, LIMIT = BASE + 25000;
const bankId = n => n >= BASE && n < LIMIT;
const canonical = (v) => JSON.stringify(v, (_key, x) => x && typeof x === "object" && !Array.isArray(x)
  ? Object.fromEntries(Object.keys(x).sort().map(k => [k, x[k]])) : x);
const hash = v => crypto.createHash("sha256").update(v).digest("hex");
const fixture = next => ["||bank-ads.test/eg-bank-ad^$xhr", ...(next ? ["||bank-ads.test/eg-bank-new^$xhr"] : ["@@||bank-ads.test/eg-bank-ad/allowed^$xhr"]),
  "/\\/eg-bank-rare-[0-9]+\\.json$/$xhr,domain=bank-publisher.test"].join("\n") + "\n";
function makeFixture(next = false, destination = ext) {
  const text = fixture(next), spec = FILTER_LISTS.find(f => f.id === "easylist");
  return build({out: path.dirname(destination), lists: loadLists(path.join(root, "tests/browser/fixtures/feeds"), {allowSmall: true, allowMissing: true}),
    filters: {easylist: {text, source: {...spec, name: "Synthetic guaranteed-bank fixture", url: "fixture://bank", stale: false,
      version: next ? "fixture-2" : "fixture-1", fetched_at: Date.now() / 1000, sha256: hash(text)}}}});
}
function metadata(directory = ext) {
  const body = fs.readFileSync(path.join(directory, "rules/dynamic-bank.json"));
  const bank = JSON.parse(body), report = JSON.parse(fs.readFileSync(path.join(directory, "rules/build.json"))),
    manifest = JSON.parse(fs.readFileSync(path.join(directory, "manifest.json")));
  assert.ok(bank.length > 0, "native bank test must exercise a nonempty bank");
  assert.equal(report.coverage.dynamicBank.rules, bank.length);
  assert.equal(report.coverage.dynamicBank.version, hash(body));
  assert.equal(report.coverage.globalPool.optionalStaticRules, 0);
  assert.deepEqual(report.coverage.globalPool.rulesets, []);
  const staticCount = report.coverage.globalPool.guaranteedStaticRules;
  assert.ok(staticCount <= 30000);
  return {body, bank, report, staticCount, enabled: manifest.declarative_net_request.rule_resources.filter(r => r.enabled).map(r => r.id)};
}
const hits = [];
const server = http.createServer((req, res) => {
  const host = req.headers.host.split(":")[0], pathname = new URL(req.url, `http://${host}`).pathname;
  hits.push({host, pathname});
  res.writeHead(200, {"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*", "Content-Type": pathname === "/eg-bank-page" ? "text/html" : "text/plain"});
  res.end(pathname === "/eg-bank-page" ? "<!doctype html><title>Guaranteed bank test</title><p id='ready'>ready</p>" : "received");
});
let browser, loaded, worker, page, tabId, popupTarget;
let checks = 0;
const pass = name => { checks++; console.log(`PASS ${name}`); };
try {
  if (input) fs.cpSync(path.resolve(input), ext, {recursive: true, mode: fs.constants.COPYFILE_FICLONE, filter: p => path.basename(p) !== "_metadata"});
  else makeFixture();
  let expected = metadata();
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  fs.mkdirSync(profile, {recursive: true}); stockProfile(profile);
  const port = server.address().port;
  const launchProfile = () => launch({bin, profile, args: ["--no-proxy-server", `--host-resolver-rules=MAP ${PUBLISHER} 127.0.0.1:${port}, MAP ${ADS} 127.0.0.1:${port}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`]});
  browser = launchProfile();
  const cdp = (...args) => browser.cdp(...args), evaluate = (...args) => browser.evaluate(...args);
  const attach = async () => {
    worker = await attachWorker(cdp, loaded.id, {tries: 150}); assert.ok(worker, "MV3 worker did not start");
    await waitForBackground(browser, worker.sessionId, {timeout: 60000});
  };
  const sw = expression => evaluate(worker.sessionId, expression);
  const evalPage = expression => evaluate(page, expression);
  const userRule = {kind: "request", action: "block", site: PUBLISHER, host: PUBLISHER, path: "/eg-bank-user", types: ["xmlhttprequest"]};
  async function proof(label, wantUser) {
    // Native-bridge degraded-state reconciliation can start immediately
    // after initial ready; wait for the independently applied policy instead
    // of sampling its normal transient pending state.
    let current;
    assert.ok(await waitFor(async () => {
      current = await sw(`(async()=>{await __EGBackground.ready;const D=chrome.declarativeNetRequest, all=await D.getDynamicRules(),bank=all.filter(r=>r.id>=${BASE}&&r.id<${LIMIT}).sort((a,b)=>a.id-b.id);
      const canon=${canonical.toString()};const bytes=new TextEncoder().encode(canon(bank)),digest=[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(x=>x.toString(16).padStart(2,'0')).join('');
      return {state:__EGBackground.policy.state,error:__EGBackground.policy.error,status:__EGBackground.policy.bank,version:EGLists.dynamicBank.version,
        rules:bank.length,regex:bank.filter(r=>r.condition.regexFilter).length,digest,policy:all.length-bank.length,enabled:await D.getEnabledRulesets(),available:await D.getAvailableStaticRuleCount(),
        receipt:(await chrome.storage.session.get('egressGuardDynamicBank')).egressGuardDynamicBank?.phase,user:__EGBackground.store.rules.length};})()`);
      return current.state === "applied";
    }, 20000), JSON.stringify(current));
    assert.equal(current.state, "applied", JSON.stringify(current));
    assert.equal(current.version, hash(expected.body));
    assert.equal(current.rules, expected.bank.length);
    assert.equal(current.regex, expected.bank.filter(r => r.condition.regexFilter).length);
    assert.equal(current.digest, hash(canonical([...expected.bank].sort((a,b)=>a.id-b.id))), "all installed native bank rules must exactly match packaged conditions/actions/priorities");
    assert.equal(current.status.observedRules, current.rules);
    assert.equal(current.status.state, "applied");
    assert.equal(current.status.policyRules, current.policy);
    assert.ok(current.status.freeDynamicRules >= 5000);
    assert.ok(current.available >= 30000 - expected.staticCount);
    assert.ok(expected.enabled.every(id => current.enabled.includes(id)), "all packaged enabled rulesets load without a shared pool dependency");
    assert.equal(current.receipt, "verified");
    if (wantUser !== undefined) assert.equal(current.user, wantUser);
    pass(`${label}: ${current.rules} native bank rules (${current.regex} regex), ${current.policy} policy, ${current.status.freeDynamicRules} dynamic headroom, ${expected.staticCount} guaranteed static, Chrome ${current.available} static slots available`);
  }
  loaded = await cdp("Extensions.loadUnpacked", {path: ext}); await attach();
  await proof("install exact native readback", 0);
  const target = await cdp("Target.createTarget", {url: "about:blank", background: true});
  page = (await cdp("Target.attachToTarget", {targetId: target.targetId, flatten: true})).sessionId;
  await cdp("Page.enable", {}, page);
  await cdp("Page.navigate", {url: `http://${PUBLISHER}/eg-bank-page`}, page);
  assert.ok(await waitFor(() => evalPage("document.getElementById('ready')?.textContent==='ready'"), 30000));
  tabId = await sw(`chrome.tabs.query({}).then(t=>t.find(x=>x.url==='http://${PUBLISHER}/eg-bank-page')?.id)`);
  assert.ok(Number.isInteger(tabId));
  if (!input) {
    const fetchPage = (host, endpoint) => evalPage(`fetch(${JSON.stringify(`http://${host}${endpoint}`)},{cache:'no-store'}).then(r=>r.text()).catch(()=> 'blocked')`);
    for (const [host, endpoint, verdict] of [[ADS, "/eg-bank-ad", "blocked"], [ADS, "/eg-bank-ad/allowed", "received"], [PUBLISHER, "/eg-bank-rare-42.json", "blocked"], [PUBLISHER, "/eg-bank-rare-control.json", "received"]]) {
      assert.equal(await fetchPage(host, endpoint), verdict, endpoint);
      assert.equal(hits.some(h => h.host === host && h.pathname === endpoint), verdict === "received", `${endpoint}: actual receiver proof`);
    }
    assert.ok(await waitFor(async () => {
      const {items} = await sw(`__EGBackground.tabLog(${tabId})`);
      return items.some(r => r.path === "/eg-bank-ad" && r.list === "easylist") && items.some(r => r.path === "/eg-bank-rare-42.json" && r.list === "easylist") && !items.some(r => r.path === "/eg-bank-ad/allowed");
    }, 10000), "native block hits retain source category; allow not counted");
    pass("actual loopback receiver: block, allow, regex and control; log attribution remains easylist");
  } else {
    // Hypothetical native matching is entirely local in Chrome; never contact a public list destination.
    const probes = [];
    for (const r of expected.bank) {
      const c = r.condition, m = /^\|\|([a-z0-9][a-z0-9.-]+)(?:\^|\/[a-z0-9._/-]+\^?)$/i.exec(c.urlFilter || "");
      if (r.action.type !== "block" || !m || c.regexFilter || c.topDomains || c.excludedTopDomains || c.requestMethods || c.excludedRequestMethods || c.responseHeaders || c.excludedResponseHeaders) continue;
      const suffix = c.urlFilter.slice(2 + m[1].length).replace(/\^$/, "") || "/eg-bank-native-probe";
      const type = (c.resourceTypes || ["xmlhttprequest"]).find(t => ["script", "xmlhttprequest", "image", "media", "sub_frame", "stylesheet"].includes(t));
      if (!type) continue;
      probes.push({url: `https://${m[1]}${suffix}`, initiator: `https://${c.initiatorDomains?.[0] || PUBLISHER}`, type});
      if (probes.length >= 150) break;
    }
    const matched = await sw(`(async()=>{for(const request of ${JSON.stringify(probes)}){try{const out=await chrome.declarativeNetRequest.testMatchOutcome(request),rule=out.matchedRules.find(r=>r.rulesetId==='_dynamic'&&r.ruleId>=${BASE}&&r.ruleId<${LIMIT});if(!rule)continue;const list=EGLists.dynamicBank.ranges.find(r=>rule.ruleId>=r.first&&rule.ruleId<=r.last)?.list;if(list)return{request,rule,list};}catch{}}return null;})()`);
    assert.ok(matched, "a representative compact public-list rule must match natively (hypothetical URL; no network)");
    const category = await sw(`(async()=>{const m=${JSON.stringify(matched)};await __EGBackground.onMatched({rule:m.rule,request:{...m.request,tabId:${tabId}}});return (await __EGBackground.tabLog(${tabId})).items.at(-1)?.list;})()`);
    assert.equal(category, matched.list, "native match attribution must preserve the bank source category");
    pass(`full artifact: hypothetical native list match in Chrome attributed as ${category}`);
  }
  await sw(`(async()=>{await __EGBackground.store.addRule(${JSON.stringify(userRule)});await __EGBackground.sync();return true;})()`);
  await proof("user-policy change preserves bank", 1);
  // Stop and wake the disposable worker; persisted DNR remains available independently of its service worker.
  await cdp("Target.detachFromTarget", {sessionId: worker.sessionId});
  await cdp("Target.closeTarget", {targetId: worker.targetId});
  assert.ok(await waitFor(async () => !(await cdp("Target.getTargets")).targetInfos.some(t => t.targetId === worker.targetId), 15000), "worker did not stop");
  popupTarget = (await cdp("Target.createTarget", {url: `chrome-extension://${loaded.id}/popup.html`, background: true})).targetId;
  await attach(); await proof("worker restart exact native readback", 1);
  if (update) {
    // Test a distinct immutable unpacked package with the same manifest key
    // and incremented version. Overwriting a live directory can expose old
    // cached service-worker code to new bank bytes; that is not an atomic update.
    const oldId = loaded.id, nextExt = path.join(work, "next", "chrome");
    makeFixture(true, nextExt);
    const manifestPath = path.join(nextExt, "manifest.json"), manifest = JSON.parse(fs.readFileSync(manifestPath));
    const version = manifest.version.split(".").map(Number);
    version[version.length - 1]++;
    manifest.version = version.join(".");
    fs.writeFileSync(manifestPath, JSON.stringify(manifest));
    expected = metadata(nextExt);
    await cdp("Target.closeTarget", {targetId:popupTarget}).catch(()=>{});
    await cdp("Target.detachFromTarget", {sessionId:worker.sessionId});
    const oldWorker = worker.targetId;
    await cdp("Target.closeTarget", {targetId:oldWorker}).catch(()=>{});
    assert.ok(await waitFor(async()=>!(await cdp("Target.getTargets")).targetInfos.some(t=>t.targetId===oldWorker),15000));
    loaded = await cdp("Extensions.loadUnpacked", {path: nextExt});
    assert.equal(loaded.id, oldId, "same extension ID after update");
    await attach(); await proof("same-ID extension update", 1);
    assert.equal(await sw("chrome.runtime.getManifest().version"), manifest.version);
    assert.equal(await evalPage(`fetch('http://${ADS}/eg-bank-ad/allowed',{cache:'no-store'}).then(r=>r.text()).catch(()=> 'blocked')`), "blocked", "obsolete allow no longer applies");
    pass("generation update removes obsolete allow; previous user rule remains");
  }
  console.log(`Guaranteed rule-bank native: ${checks}/${checks} checks passed`);
} finally {
  if (browser) await browser.close().catch(() => {});
  await new Promise(resolve => server.close(() => resolve())).catch(() => {});
  if (!await removeProfile(work)) console.warn(`Could not remove own disposable fixture directory: ${work}`);
}

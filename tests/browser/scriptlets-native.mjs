// Synthetic Chrome qualification: real MV3 document_start registration, MAIN-world
// receivers, publisher-scoped controls and exact, test-only marked manifest rewrite.
// No public requests, personal profile, production media admission or playback claim.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {createRequire} from "node:module";
import {build, loadLists, FILTER_LISTS} from "../../scripts/build-browser.mjs";
import {startServer} from "../../lab/lib/server.mjs";
import {launch, stockProfile, removeProfile, attachWorker, waitForBackground, waitFor, DEFAULT_CHROME} from "./cdp.mjs";

const require = createRequire(import.meta.url);
const compiler = require("../../scripts/lib/scriptlet-compiler.cjs");
const here = path.dirname(fileURLToPath(import.meta.url)), root = path.resolve(here, "../.."), cache = path.join(root, ".cache");
const chromeOption = process.argv.indexOf("--chrome"), bin = chromeOption < 0 ? DEFAULT_CHROME : process.argv[chromeOption + 1];
const text = [
  "scriptlets.test##+js(set, adConfig.flag, false)",
  "scriptlets.test##+js(aopr, adServer.readTrap)",
  "scriptlets.test##+js(aopw, adServer.writeTrap)",
  "scriptlets.test##+js(acs, document.createElement, admiral)",
  "scriptlets.test##+js(acs, document.getElementsByTagName, .pubads)",
  "scriptlets.test##+js(acs, admiral)",
  "scriptlets.test##+js(json-prune, adPlacements, fixtureMarker)",
  "scriptlets.test##+js(json-prune-fetch-response, adSlots, , propsToMatch, url:/fixture/feed)",
  "scriptlets.test##+js(json-prune-xhr-response, adSlot, , propsToMatch, url:/fixture/config)",
  "scriptlets.test##+js(no-fetch-if, url:/scriptlet-adserver-fixture, emptyObj)",
  "scriptlets.test##+js(remove-attr, data-adserver, .adserver-fixture)",
  "scriptlets.test##+js(remove-class, adblock-wall, .adblock-fixture, stay)",
  "except.scriptlets.test#@#+js(json-prune, adPlacements, fixtureMarker)",
].join("\n") + "\n";
const source = {...FILTER_LISTS.find(s => s.id === "easylist"), name: "Synthetic scriptlet fixture", url: "fixture://scriptlets",
  stale: false, version: "fixture", fetched_at: Date.now() / 1000, sha256: crypto.createHash("sha256").update(text).digest("hex")};
const scriptletURL = "https://scriptlets.test/article", mediaURL = "https://media-fixture.test/watch", hlsURL = "https://media-fixture.test/fixture/main.m3u8";
const hlsPrefix = "#EXTM3U\n#EXT-X-VERSION:6\n#EXT-X-TARGETDURATION:6\n#EXT-X-MEDIA-SEQUENCE:41\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXT-X-INDEPENDENT-SEGMENTS\n#EXTINF:4,\nprogram/first.ts\n";
const hlsSuffix = "#EXT-X-DISCONTINUITY\n#EXTINF:5,\nprogram/next.ts\n#EXT-X-ENDLIST\n";
const hlsMarked = hlsPrefix + "#EXT-X-DISCONTINUITY\n#EXT-X-CUE-OUT:4\n#EXTINF:4,\nad/one.ts\n#EXT-X-CUE-IN\n" + hlsSuffix;
const hlsClean = hlsPrefix + hlsSuffix;

const html = `<!doctype html><title>Scriptlet fixture</title>
<script>
window.fixtureProbe = {stamp: performance.timeOrigin, trapAtStart: typeof Object.getOwnPropertyDescriptor(window, 'adConfig')?.get === 'function', ownDOM: Object.hasOwn(document,'createElement'), leakedEngine: 'EGScriptletRegistrations' in window || 'installScriptlets' in window};
window.adConfig = {flag:true, content:42}; window.adServer={readTrap:1,writeTrap:7};
fixtureProbe.flag = adConfig.flag; fixtureProbe.constantContent = adConfig.content;
try{void adServer.readTrap;fixtureProbe.readAbort=false}catch(e){fixtureProbe.readAbort=e.name==='ReferenceError'}
try{adServer.writeTrap=3;fixtureProbe.writeAbort=false}catch(e){fixtureProbe.writeAbort=e.name==='ReferenceError'}
fixtureProbe.writeValue=adServer.writeTrap;
fixtureProbe.nativeControl=document.createElement('main').tagName==='MAIN'&&document.getElementsByTagName('head').length===1;
fixtureProbe.prune=JSON.parse('{"fixtureMarker":true,"adPlacements":[1],"content":42}');
fixtureProbe.noNeedle=JSON.parse('{"adPlacements":[1],"content":42}');
</script>
<script>try{document.createElement('div');fixtureProbe.admiralAbort=false}catch(e){fixtureProbe.admiralAbort=e.name==='ReferenceError'}</script>
<script>/* marker: .pubads */ try{document.getElementsByTagName('div');fixtureProbe.pubAbort=false}catch(e){fixtureProbe.pubAbort=e.name==='ReferenceError'}</script>
<script>try{void window.admiral;fixtureProbe.globalAbort=false}catch(e){fixtureProbe.globalAbort=e.name==='ReferenceError'}</script>
<h1 id="content">Editorial fixture</h1><div id="attr" class="adserver-fixture" data-adserver="1" data-control="yes">Content</div>
<div id="class" class="adblock-fixture adblock-wall keep">Content</div><form><input id="control" class="adblock-fixture adblock-wall" data-adserver="keep"></form>
<iframe id="frame" src="/fixture/frame"></iframe>
<script>
(async()=>{try {
  const fetchJSON=await fetch('/fixture/feed');fixtureProbe.fetch=await fetchJSON.json();fixtureProbe.fetchURL=fetchJSON.url;
  fixtureProbe.xhr=await new Promise((resolve,reject)=>{const x=new XMLHttpRequest();x.open('GET','/fixture/config');x.onload=()=>resolve(JSON.parse(x.responseText));x.onerror=()=>reject(Error('xhr'));x.send()});
  const prevented=await fetch('/scriptlet-adserver-fixture');fixtureProbe.prevent=await prevented.json();
  const safe=await fetch('/checkout/scriptlet-adserver-fixture');fixtureProbe.protectedFetch=await safe.json();
  const post=await fetch('/scriptlet-adserver-fixture',{method:'POST',body:'fixture'});fixtureProbe.post=await post.json();
  fixtureProbe.done=true;
}catch(e){fixtureProbe.error=String(e);fixtureProbe.done=true}})();
</script>`;
const frame = `<!doctype html><script>window.frameProbe={trapped:Object.hasOwn(window,'adConfig')};window.adConfig={flag:true};frameProbe.flag=adConfig.flag;</script>`;
const mediaHTML = `<!doctype html><script>window.mediaProbe={stamp:performance.timeOrigin};(async()=>{try{
  const r=await fetch('/fixture/main.m3u8');mediaProbe.url=r.url;mediaProbe.clone=await r.clone().text();mediaProbe.fetch=await r.text();
  mediaProbe.variant=await (await fetch('/fixture/main.m3u8?variant=1')).text();
  mediaProbe.mime=await (await fetch('/fixture/main.m3u8',{headers:{'X-Fixture-Mime':'plain'}})).text();
  mediaProbe.xhr=await new Promise((resolve,reject)=>{const x=new XMLHttpRequest();x.open('GET','/fixture/main.m3u8');x.onload=()=>resolve(x.responseText);x.onerror=()=>reject(Error('xhr'));x.send()});
  mediaProbe.done=true;
}catch(e){mediaProbe.error=String(e);mediaProbe.done=true}})();</script>`;

fs.mkdirSync(cache, {recursive: true});
const work = fs.mkdtempSync(path.join(cache, "scriptlets-native-")), profile = path.join(work, "profile"), dist = path.join(work, "dist"), extension = path.join(dist, "chrome");
const receipts = new Map();
let browser, server;
try {
  fs.mkdirSync(profile); stockProfile(profile);
  build({out: dist, lists: loadLists(path.join(here, "fixtures/feeds"), {allowSmall: true, allowMissing: true}), filters: {easylist: {text, source}}, scriptletSites: ["scriptlets.test"]});
  const workerFile = path.join(extension, "background.js"), code = fs.readFileSync(workerFile, "utf8");
  const index = /^globalThis\.EGScriptletRegistrations = Object\.freeze\((\[.*\])\);$/m.exec(code);
  assert(index, "synthetic package has the actual compiler registration index");
  const generated = JSON.parse(index[1]);
  assert.equal(generated.length, 1, "one publisher registration");
  assert.equal(generated[0].site, "scriptlets.test");
  const report = JSON.parse(fs.readFileSync(path.join(extension, "rules/scriptlets-report.json"), "utf8"));
  assert.equal(report.specs, 12, "all reviewed synthetic primitive rows represented");
  // The production compiler never admits speculative media rules. Add a code-owned,
  // exact synthetic endpoint to THIS disposable package's scope index only so the same
  // registration, runtime and media parser can be exercised in actual Chrome.
  const runtime = fs.readFileSync(path.join(root, "browser/page-scriptlets.js"), "utf8").trim(), media = fs.readFileSync(path.join(root, "browser/core/scriptlets-media.js"), "utf8").trim();
  const mediaEntry = compiler.renderSite({site: "media-fixture.test", matches: ["https://media-fixture.test/*"], excludeMatches: [], rows: [{include: "media-fixture.test", exclude: [], deny: [], spec: {name: "rewrite-hls", args: [hlsURL]}}]}, {runtime, media});
  const {source: mediaScript, ...mediaRegistration} = mediaEntry;
  fs.writeFileSync(path.join(extension, mediaRegistration.file), mediaScript);
  fs.writeFileSync(workerFile, code.replace(index[0], `globalThis.EGScriptletRegistrations = Object.freeze(${JSON.stringify([...generated, mediaRegistration])});`));
  server = await startServer({certDir: path.join(work, "cert"), handle(req, res, u) {
    const key = `${u.hostname} ${req.method} ${u.pathname}`; receipts.set(key, (receipts.get(key) || 0) + 1);
    const send = (mime, body) => { res.writeHead(200, {"content-type": mime, "cache-control": "no-store"}); res.end(body); };
    if (u.hostname === "media-fixture.test") {
      if (u.pathname === "/fixture/main.m3u8") return send(req.headers["x-fixture-mime"] === "plain" ? "text/plain" : "application/vnd.apple.mpegurl", hlsMarked);
      return send("text/html; charset=utf-8", mediaHTML);
    }
    if (u.pathname === "/fixture/feed") return send("application/json", '{"adSlots":[1],"content":42}');
    if (u.pathname === "/fixture/config") return send("application/json", '{"adSlot":1,"content":42}');
    if (u.pathname.endsWith("/scriptlet-adserver-fixture")) return send("application/json", '{"received":true}');
    if (u.pathname === "/fixture/frame") return send("text/html; charset=utf-8", frame);
    return send("text/html; charset=utf-8", html);
  }});
  browser = launch({bin, profile, detached: false, timeout: 60000,
    args: [`--host-resolver-rules=MAP * 127.0.0.1:${server.port}`, `--ignore-certificate-errors-spki-list=${server.spki}`, "--no-proxy-server", "--disable-quic"]});
  const loaded = await browser.cdp("Extensions.loadUnpacked", {path: extension});
  let worker = await attachWorker(browser.cdp, loaded.id, {tries: 150});
  assert(worker, "actual MV3 worker started"); await waitForBackground(browser, worker.sessionId, {timeout: 45000});
  const sw = async expression => {
    try { return await browser.evaluate(worker.sessionId, expression); }
    catch (error) { worker = await attachWorker(browser.cdp, loaded.id); if (!worker) throw error; return browser.evaluate(worker.sessionId, expression); }
  };
  const registrations = () => sw("chrome.scripting.getRegisteredContentScripts()");
  const checkRegistration = async (id, on) => {
    const actual = (await registrations()).find(r => r.id === id);
    if (!on) return assert.equal(actual, undefined, "site registration removed before reload");
    assert(actual && actual.world === "MAIN" && actual.runAt === "document_start" && !actual.allFrames && actual.persistAcrossSessions !== false, "native document-start MAIN top-only registration");
  };
  await checkRegistration(generated[0].id, true); await checkRegistration(mediaRegistration.id, true);
  const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank", background: true});
  const {sessionId: page} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true});
  await browser.cdp("Page.enable", {}, page);
  const evaluate = expression => browser.evaluate(page, expression);
  const read = async (url, field, oldStamp = null) => {
    const ready = await waitFor(() => evaluate(`location.href === ${JSON.stringify(url)} && document.readyState==='complete' && window.${field}?.done===true && window.${field}.stamp!==${JSON.stringify(oldStamp)}`), 45000, 200);
    assert(ready, `page ${url} completed`);
    const result = await evaluate(`window.${field}`);
    assert(!result.error, result.error);
    return result;
  };
  const navigate = async (url, field = "fixtureProbe") => {
    const previous = await evaluate(`location.href===${JSON.stringify(url)} ? window.${field}?.stamp??null : null`).catch(() => null);
    await browser.cdp("Page.navigate", {url}, page); return read(url, field, previous);
  };
  const obs = async result => ({...result, dom: await evaluate(`({attr:document.getElementById('attr').hasAttribute('data-adserver'),keep:document.getElementById('attr').getAttribute('data-control'),cls:document.getElementById('class').classList.contains('adblock-wall'),form:document.getElementById('control').classList.contains('adblock-wall'),frame:document.getElementById('frame').contentWindow.frameProbe})`)});
  function check(result, active, exception = false) {
    assert.equal(result.trapAtStart, active); assert.equal(result.ownDOM, active); assert.equal(result.leakedEngine, false);
    assert.equal(result.flag, !active); assert.equal(result.constantContent, 42); assert.equal(result.nativeControl, true);
    for (const k of ["readAbort", "writeAbort", "admiralAbort", "pubAbort", "globalAbort"]) assert.equal(result[k], active, k);
    assert.equal(result.writeValue, active ? 7 : 3);
    assert.equal(Object.hasOwn(result.prune, "adPlacements"), !active || exception);
    assert.deepEqual(result.noNeedle.adPlacements, [1]); assert.equal(result.prune.content, 42);
    assert.equal(Object.hasOwn(result.fetch, "adSlots"), !active); assert.equal(result.fetch.content, 42);
    assert.equal(Object.hasOwn(result.xhr, "adSlot"), !active); assert.equal(result.xhr.content, 42);
    assert.deepEqual(result.prevent, active ? {} : {received: true});
    assert.deepEqual(result.protectedFetch, {received: true}); assert.deepEqual(result.post, {received: true});
    assert.equal(result.dom.attr, !active); assert.equal(result.dom.cls, !active); assert.equal(result.dom.keep, "yes"); assert.equal(result.dom.form, true);
    assert.deepEqual(result.dom.frame, {trapped: false, flag: true});
  }
  const first = await obs(await navigate(scriptletURL)); check(first, true);
  assert.equal(first.fetchURL, "https://scriptlets.test/fixture/feed");
  assert.equal(receipts.get("scriptlets.test GET /scriptlet-adserver-fixture") || 0, 0, "prevented fetch never reaches native receiver");
  assert.equal(receipts.get("scriptlets.test POST /scriptlet-adserver-fixture"), 1, "protected write reaches receiver");
  console.log("PASS actual MAIN document_start property, inline, JSON, fetch, XHR and DOM primitives; native controls retained");
  const spa = await evaluate(`(async()=>{history.pushState({},'', '/checkout');const result={flag:adConfig.flag,placement:'adPlacements' in JSON.parse('{"fixtureMarker":true,"adPlacements":[1]}'),received:(await (await fetch('/scriptlet-adserver-fixture')).json()).received};history.replaceState({},'','/article');return result})()`);
  assert.deepEqual(spa, {flag: true, placement: true, received: true});
  check(await obs(await navigate("https://except.scriptlets.test/article")), true, true);
  for (const url of ["https://ordinary.test/article", "https://scriptlets.test/checkout", "https://accounts.scriptlets.test/article"]) check(await obs(await navigate(url)), false);
  console.log("PASS actual exception, unrelated site, protected host/path, protected SPA and POST controls");
  const current = await obs(await navigate(scriptletURL)); check(current, true);
  const popup = `{id:chrome.runtime.id,url:'chrome-extension://'+chrome.runtime.id+'/popup.html',frameId:0}`;
  const act = message => sw(`__EGBackground.handle(${JSON.stringify(message)}, ${popup})`);
  const tabId = await sw(`chrome.tabs.query({}).then(t=>t.find(x=>x.url===${JSON.stringify(scriptletURL)}).id)`);
  const pause = await act({type: "pause-site", tabUrl: scriptletURL, tabId, reload: true}); assert(pause.ok, pause.error);
  await checkRegistration(generated[0].id, false); await checkRegistration(mediaRegistration.id, true);
  check(await obs(await read(scriptletURL, "fixtureProbe", current.stamp)), false);
  const resume = await act({type: "resume-site", tabUrl: scriptletURL, tabId}); assert(resume.ok, resume.error);
  await checkRegistration(generated[0].id, true); check(await obs(await navigate(scriptletURL)), true);
  const relaxed = await act({type: "set-mode", tabUrl: scriptletURL, tabId, mode: "relaxed"}); assert(relaxed.ok, relaxed.error);
  await checkRegistration(generated[0].id, false); check(await obs(await navigate(scriptletURL)), false);
  const standard = await act({type: "set-mode", tabUrl: scriptletURL, tabId, mode: "standard"}); assert(standard.ok, standard.error);
  await checkRegistration(generated[0].id, true);
  console.log("PASS existing pause-and-reload, Resume and Relaxed toggle scriptlets before navigation");
  const mediaActive = await navigate(mediaURL, "mediaProbe");
  assert.equal(mediaActive.fetch, hlsClean); assert.equal(mediaActive.clone, hlsClean); assert.equal(mediaActive.xhr, hlsClean);
  assert.equal(mediaActive.variant, hlsMarked); assert.equal(mediaActive.mime, hlsMarked); assert.equal(mediaActive.url, hlsURL);
  const mediaRelaxed = await act({type: "set-mode", tabUrl: mediaURL, tabId, mode: "relaxed"}); assert(mediaRelaxed.ok, mediaRelaxed.error);
  await checkRegistration(mediaRegistration.id, false); await checkRegistration(generated[0].id, true);
  const mediaOff = await navigate(mediaURL, "mediaProbe"); assert.equal(mediaOff.fetch, hlsMarked); assert.equal(mediaOff.xhr, hlsMarked);
  console.log("PASS exact test-only HLS MIME/URL transformation for fetch/clone/XHR and site Relaxed restoration (manifest, not playback, proof)");
} finally {
  if (browser) await browser.close().catch(() => {});
  if (server) await server.close().catch(() => {});
  await removeProfile(profile);
  fs.rmSync(work, {recursive: true, force: true});
}

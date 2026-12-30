// Explicit native receiver regressions; no owner profile or external network. Run:
//   node tests/browser/native/chrome-hygiene.mjs [--chrome PATH]
// A plain-Chrome arm must actually leak the synthetic identifiers before protection earns credit.
// The built companion is then loaded in the same disposable browser and cookies are reset between cases.
// Scope: HTTP(S) popup names, nested-frame wire Referer, and HTTP Set-Cookie redirect chains in Chrome.
// These cases do not assert all script-set bounce storage, document.referrer, or fingerprint surfaces are protected.
import assert from "node:assert/strict";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../../scripts/build-browser.mjs";
import {launch, attachWorker, waitFor, waitForBackground, DEFAULT_CHROME, sleep} from "../support/cdp.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const argv = process.argv.slice(2), ci = argv.indexOf("--chrome");
const bin = ci >= 0 ? argv[ci + 1] : DEFAULT_CHROME;
const work = path.join(root, ".cache/currentturn/browser-privacy");
fs.mkdirSync(work, {recursive: true});
const profile = fs.mkdtempSync(path.join(work, "profile-"));
const dist = fs.mkdtempSync(path.join(work, "extension-"));
const built = build({out: dist, lists: loadLists(path.join(root, "tests/browser/fixtures/feeds"), {allowSmall: true, allowMissing: true})});
const tlsKey = path.join(work, "fixture.key"), tlsCert = path.join(work, "fixture.crt");
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tlsKey, "-out", tlsCert,
  "-days", "1", "-subj", "/CN=eg-hygiene.test"], {stdio: "ignore"});
const cert = new crypto.X509Certificate(fs.readFileSync(tlsCert));
const spki = crypto.createHash("sha256").update(cert.publicKey.export({format: "der", type: "spki"})).digest("base64");
const hits = [];
let port = 0, browser, server;
const origin = h => `https://${h}:${port}`;
const dest = () => `${origin("destination.test")}/land`;
const hosts = ["source.test", "other.test", "nested.test", "receiver.test", "go.widgetly.test", "login.widgetly.test", "destination.test", "www.paypal.com"];
const gif = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");
const send = (res, body, extra = {}) => { res.writeHead(200, {"content-type": "text/html", "cache-control": "no-store", ...extra}); res.end(body); };
server = https.createServer({key: fs.readFileSync(tlsKey), cert: fs.readFileSync(tlsCert)}, (req, res) => {
  const u = new URL(req.url, `https://${req.headers.host}`), host = u.hostname;
  hits.push({host, path: u.pathname, query: u.search, referer: req.headers.referer || null, cookie: req.headers.cookie || ""});
  if (u.pathname === "/receive" || u.pathname === "/pixel") { res.writeHead(200, {"content-type": "image/gif", "cache-control": "no-store"}); return res.end(gif); }
  if (u.pathname === "/name-read") return send(res, `<!doctype html><script>new Image().src=${JSON.stringify(origin("receiver.test") + "/receive")}+'?case='+${JSON.stringify(u.searchParams.get("case"))}+'&name='+encodeURIComponent(window.name)+'&history='+history.length;</script>`);
  if (u.pathname === "/outer") return send(res, `<!doctype html><iframe src="${origin("other.test")}/middle?case=${u.searchParams.get("case")}"></iframe>`);
  if (u.pathname === "/middle") return send(res, `<!doctype html><iframe src="${origin("nested.test")}/inner?secret=private-query-42&case=${u.searchParams.get("case")}"></iframe>`);
  if (u.pathname === "/inner") {
    const c = u.searchParams.get("case");
    return send(res, `<!doctype html><head><meta name="referrer" content="unsafe-url"></head>
<img src="${origin("receiver.test")}/pixel?case=${c}&kind=static"><img src="/pixel?case=${c}&kind=same-static">
<img src="${origin("www.paypal.com")}/pixel?case=${c}&kind=functional-static">
<script>addEventListener('load',()=>{const m=document.createElement('meta');m.name='referrer';m.content='unsafe-url';document.head.append(m);
new Image().src='${origin("receiver.test")}/pixel?case=${c}&kind=dynamic';new Image().src='/pixel?case=${c}&kind=same-dynamic';
setTimeout(()=>{m.content='unsafe-url';new Image().src='${origin("receiver.test")}/pixel?case=${c}&kind=late'},30);});</script>`);
  }
  if (u.pathname === "/bounce") { res.writeHead(302, {location: `${origin("login.widgetly.test")}/continue${u.search}`, "set-cookie": "first=first-new; Path=/; Secure; SameSite=Lax"}); return res.end(); }
  if (u.pathname === "/continue") {
    res.writeHead(302, {location: `${dest()}${u.search}`, "set-cookie": ["sid=host-new; Path=/; Secure; SameSite=Lax", "sid=path-new; Path=/track; Secure; SameSite=Lax",
      "part=partition-new; Path=/; Secure; SameSite=None; Partitioned", "session=refreshed; Path=/; Secure; SameSite=Lax"]}); return res.end();
  }
  return send(res, "<!doctype html><title>fixture</title><p>Functional page</p>");
});
await new Promise(r => server.listen(0, "127.0.0.1", r)); port = server.address().port;
const results = [];
const check = (name, value, detail) => { results.push({name, passed: !!value}); console.log(`${value ? "PASS" : "FAIL"} ${name}${!value ? " " + JSON.stringify(detail) : ""}`); };
let sw;
try {
  browser = launch({bin, profile, timeout: 25000, args: ["--no-proxy-server", "--disable-popup-blocking", `--ignore-certificate-errors-spki-list=${spki}`,
    `--host-resolver-rules=${hosts.map(h => `MAP ${h} 127.0.0.1`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`]});
  const {cdp, evaluate} = browser;
  console.log((await cdp("Browser.getVersion")).product);
  const page = async (url) => {
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    await cdp("Page.enable", {}, sessionId);
    await cdp("Page.navigate", {url}, sessionId);
    assert(await waitFor(() => evaluate(sessionId, "document.readyState==='complete'"), 12000), `page ready: ${url}`);
    return {targetId, sessionId};
  };
  const closeAll = async () => { for (const t of (await cdp("Target.getTargets")).targetInfos.filter(t => t.type === "page")) await cdp("Target.closeTarget", {targetId: t.targetId}); };
  const received = (c, kind) => hits.filter(h => new URLSearchParams(h.query).get("case") === c && (!kind || new URLSearchParams(h.query).get("kind") === kind));
  const names = async arm => {
    const c = `${arm}-cross`, same = `${arm}-same`, id = "synthetic-name-42";
    const opener = await page(`${origin("source.test")}/opener`);
    await evaluate(opener.sessionId, `window.open(${JSON.stringify(`${origin("other.test")}/name-read?case=${c}`)},${JSON.stringify(id)})!==null`);
    assert(await waitFor(() => received(c).some(h => h.path === "/receive"), 10000), "cross-site popup receiver");
    const crossHit = received(c).find(h => h.path === "/receive"), params = new URLSearchParams(crossHit.query);
    check(`${arm}: cross-site first-history popup ${arm === "plain" ? "delivers control ID" : "clears name before inline script"}`,
      params.get("name") === (arm === "plain" ? id : "") && params.get("history") === "1", crossHit);
    await evaluate(opener.sessionId, `window.open(${JSON.stringify(`${origin("source.test")}/name-read?case=${same}`)},'same-popup-42')!==null`);
    assert(await waitFor(() => received(same).some(h => h.path === "/receive"), 10000), "same-origin popup receiver");
    check(`${arm}: same-origin first-history popup retains functional name`, new URLSearchParams(received(same).find(h => h.path === "/receive").query).get("name") === "same-popup-42");
    await closeAll();
  };
  let refCase = 0;
  const refs = async (arm, relaxed = false, topHost = "source.test") => {
    const c = `${arm}${relaxed ? "-relaxed" : ""}-${topHost}-${++refCase}-refs`;
    const topUrl = `${origin(topHost)}/outer?case=${c}`;
    const p = await page(topUrl);
    assert(await waitFor(() => received(c, "late").length && received(c, "functional-static").length && received(c, "same-dynamic").length, 12000), "all nested receivers");
    for (const kind of ["static", "dynamic", "late"]) {
      const h = received(c, kind).find(h => h.host === "receiver.test");
      check(`${arm}${relaxed ? " Relaxed" : ""} ${topHost}: nested ${kind} wire referrer`, h && (arm === "plain" ? h.referer?.includes("secret=private-query-42") : relaxed ? !!h.referer : h.referer === null), h);
    }
    for (const kind of ["same-static", "same-dynamic"]) {
      const h = received(c, kind).find(h => h.host === "nested.test");
      check(`${arm}: ${kind} retains same-origin query referrer`, h?.referer?.includes("secret=private-query-42"), h);
    }
    const functional = received(c, "functional-static").find(h => h.host === "www.paypal.com");
    check(`${arm}: functional-host exception retains a referrer`, !!functional?.referer, functional);
    if (arm !== "plain") {
      // Page.getFrameTree omits OOPIF children. webNavigation reports their actual parent IDs across processes.
      const frames = await evaluate(sw.sessionId, `chrome.tabs.query({url:${JSON.stringify(topUrl)}}).then(async tabs=>tabs.length?await chrome.webNavigation.getAllFrames({tabId:tabs[0].id}):[])`);
      const middle = frames.find(f => f.url === `${origin("other.test")}/middle?case=${c}`);
      const inner = frames.find(f => f.url === `${origin("nested.test")}/inner?secret=private-query-42&case=${c}`);
      check("protected: actual nested frame tree exists", middle?.parentFrameId === 0 && inner?.parentFrameId === middle?.frameId, frames);
    }
    await closeAll();
  };
  const jar = async () => (await cdp("Storage.getCookies")).cookies.filter(c => c.domain.includes("widgetly.test"));
  const bounce = async (arm, typed = false) => {
    const p = await page(`${origin("source.test")}/start`), c = `${arm}-${typed ? "typed" : "bounce"}`;
    await cdp("Network.clearBrowserCookies", {}, p.sessionId);
    for (const c of [
      {name: "sid", value: "parent-keep", domain: ".widgetly.test", path: "/", secure: true},
      {name: "sid", value: "path-keep", domain: "login.widgetly.test", path: "/account", secure: true},
      {name: "session", value: "old-session", domain: "login.widgetly.test", path: "/", secure: true},
      {name: "part", value: "foreign-keep", domain: "login.widgetly.test", path: "/", secure: true, sameSite: "None", partitionKey: {topLevelSite: "https://source.test", hasCrossSiteAncestor: true}}]) {
      assert((await cdp("Network.setCookie", {...c, url: `${origin("login.widgetly.test")}${c.path}`}, p.sessionId)).success, "seed cookie");
    }
    const target = `${origin("go.widgetly.test")}/bounce?case=${c}`;
    if (typed) await cdp("Page.navigate", {url: target}, p.sessionId);
    else await evaluate(p.sessionId, `location.href=${JSON.stringify(target)}`).catch(() => {});
    assert(await waitFor(() => evaluate(p.sessionId, "location.pathname==='/land'"), 12000), "bounce destination loads");
    if (arm === "protected" && !typed) await waitFor(async () => !(await jar()).some(c => ["first-new", "host-new", "path-new", "partition-new"].includes(c.value)), 7000);
    else assert(await waitFor(async () => (await jar()).some(c => c.value === "partition-new"), 5000), "partitioned cookie accepted by Chrome control");
    const cookies = await jar(), minted = cookies.filter(c => ["first-new", "host-new", "path-new", "partition-new"].includes(c.value));
    check(`${arm}${typed ? " typed" : ""}: ${arm === "plain" || typed ? "redirect cookies reach the jar" : "all subdomain/path/partition bounce IDs are removed"}`,
      arm === "plain" || typed ? minted.length === 4 : minted.length === 0, cookies);
    for (const v of ["parent-keep", "path-keep", "foreign-keep", "refreshed"]) check(`${arm}${typed ? " typed" : ""}: cookie twin ${v} survives`, cookies.some(c => c.value === v), cookies);
    // Read the actual receiver's Cookie header after cleanup rather than relying on a mocked remove call.
    await cdp("Page.navigate", {url: `${origin("login.widgetly.test")}/read?case=${c}`}, p.sessionId);
    assert(await waitFor(() => received(c).some(h => h.path === "/read"), 5000), "bounce readback receiver");
    const wire = received(c).find(h => h.path === "/read");
    check(`${arm}${typed ? " typed" : ""}: actual cookie receiver matches cleanup`, arm === "plain" || typed ? wire.cookie.includes("sid=host-new") : !wire.cookie.includes("sid=host-new"), wire);
    await closeAll();
  };
  await names("plain"); await refs("plain"); await bounce("plain");
  const loaded = await cdp("Extensions.loadUnpacked", {path: path.join(dist, "chrome")});
  assert.equal(loaded.id, built.extensionId);
  sw = await attachWorker(cdp, loaded.id); assert(sw, "extension service worker");
  await waitForBackground(browser, sw.sessionId);
  await names("protected"); await refs("protected"); await bounce("protected"); await bounce("protected", true);
  // A repair is top-site scoped: it may restore a referrer only for the named source.
  const setSourceMode = mode => browser.evaluate(sw.sessionId, `__EGBackground.handle({type:'set-mode',tabUrl:${JSON.stringify(origin("source.test"))},mode:${JSON.stringify(mode)}},{id:chrome.runtime.id,url:chrome.runtime.getURL('popup.html'),frameId:0})`);
  assert.equal((await setSourceMode("relaxed")).ok, true, "source Relaxed mode applies");
  await refs("protected", true);
  await refs("protected", false, "destination.test");
  assert.equal((await setSourceMode("default")).ok, true, "source default mode restored");
  await refs("protected");
  console.log(`${results.filter(r => r.passed).length}/${results.length} native receiver checks passed`);
  if (results.some(r => !r.passed)) process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  await new Promise(r => server.close(r));
  fs.rmSync(profile, {recursive: true, force: true});
  fs.rmSync(dist, {recursive: true, force: true});
  fs.rmSync(tlsKey, {force: true}); fs.rmSync(tlsCert, {force: true});
}

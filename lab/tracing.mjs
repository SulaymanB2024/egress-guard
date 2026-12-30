#!/usr/bin/env node
// Receiver qualification of the six residual mechanisms using the actual companion's reset action and
// observed, shadowed learning. The original 35-case fresh-profile card stays unchanged.
// node lab/tracing.mjs --before DIR --extension DIR [--shots DIR] [--chrome PATH]
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitForBackground, waitFor, sleep, stockProfile, removeProfile, DEFAULT_CHROME} from "../tests/browser/support/cdp.mjs";
import {startServer, html, gif, send, readBody} from "./lib/server.mjs";
import {createSuite} from "./suite/engine.mjs";
import {TESTS} from "./suite/tests.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const args = process.argv.slice(2), opt = (name, fallback) => args.includes(name) ? args[args.indexOf(name) + 1] : fallback;
const before = opt("--before"), extension = opt("--extension"), shots = opt("--shots"), chrome = opt("--chrome", DEFAULT_CHROME);
assert(before && extension, "supply the two exact unpacked Chrome directories");
const only = opt("--only", "all");
const scratch = path.join(root, ".cache", "tracing");
fs.mkdirSync(scratch, {recursive: true});
if (shots) fs.mkdirSync(shots, {recursive: true});
const suite = createSuite(TESTS.filter((t) => ["etag", "http-cache"].includes(t.id)));
const publishers = ["tracing-a.test", "tracing-b.test", "tracing-c.test"];
const repairSite = "tracing-repair.test";
const collector = "measurement-receiver.test";
const unknown = "tracing-other.test", outside = "unrelated-control.test", cacheControl = "unrelated-cache.test";
const ID_COOKIE = "site_state", ID_STORE = "visitor_marker";
const GA_ID = "1234567890.1700000000";
const endpoints = {image: "/a/pixel", fetch: "/b/collect", beacon: "/k7/e", body: "/q4/b", mixed: "/q4/m", mixedQuery: "/u2/m", envelope: "/id/collect"};
const hits = [];
let cacheCanaryHits = 0;
let phase = "", fixture = null;
const token = () => crypto.randomBytes(48).toString("base64url");
const uid = () => crypto.randomUUID();
const receiverURL = (route, query) => `https://${collector}${route}${query || ""}`;
const esc = (v) => JSON.stringify(v);
const pageScripts = (site, kind) => {
  const id = uid(), asset = receiverURL("/avatar", `?visitor_id=${id}&keep=1`);
  if (kind === "link") {
    const dest = fixture.destination, decoration = fixture.id;
    return `<script>document.cookie='visitor_marker=${decoration}; path=/; Secure'; setTimeout(()=>location.href=${esc(`https://${dest}/landing?ref_uid=${decoration}&${fixture.protected?"state=keep":"keep=1"}`)},200)</script>`;
  }
  if (kind === "identity") {
    const keys = ["advertising_token", "euid", "ats_envelope"], values = keys.map(token);
    return `<script>
const keys=${esc(keys)}, values=${esc(values)};
const store=['uid2','euid','ats'];
for(let i=0;i<keys.length;i++)localStorage.setItem(store[i],JSON.stringify({[keys[i]]:values[i], refresh_token:'keep-session'}));
async function reports(){ for(let i=0;i<keys.length;i++) {await new Promise(resolve=>{const im=new Image();im.onload=im.onerror=resolve;im.src=${esc(receiverURL(endpoints.envelope))}+'?keep=1&'+keys[i]+'='+encodeURIComponent(values[i]);});await new Promise(r=>setTimeout(r,130));} window.done=true; }
reports();</script>`;
  }
  if (kind === "mixed") return `<script>localStorage.setItem('analytics_visitor',${esc(id)});navigator.sendBeacon(${esc(endpoints.mixed)},${esc(fixture.mixed ? JSON.stringify({visitor_id:id,receipt:"functional"}) : JSON.stringify({visitor_id: id}))});setTimeout(()=>window.done=true,150);</script>`;
  if (kind === "mixed-query") return `<script>localStorage.setItem('analytics_visitor',${esc(id)});navigator.sendBeacon(${esc(endpoints.mixedQuery+`?visitor_id=${fixture.mixed?uid():id}`)},"{}");setTimeout(()=>window.done=true,150);</script>`;
  return `<script>
const id=${esc(id)}, wait=ms=>new Promise(r=>setTimeout(r,ms));
const within=(promise,stage)=>Promise.race([promise,wait(5000).then(()=>{throw Error(stage+" timed out");})]);
window.fixtureStage="storage";
localStorage.setItem('analytics_visitor',id);
document.cookie='_ga=GA1.1.${GA_ID};path=/;max-age=63072000;Secure';
async function run(){
 window.fixtureStage="image";
 await within(new Promise(resolve=>{const im=new Image();im.onload=im.onerror=resolve;im.src=${esc(receiverURL(endpoints.image, `?visitor_id=${id}&keep=1`))};}),"image");await wait(200);
 window.fixtureStage="fetch";
 await within(fetch(${esc(receiverURL(endpoints.fetch, `?keep=1&visitor_id=${id}`))},{method:'POST',body:'functional=keep',keepalive:true,mode:'no-cors'}).catch(()=>{}),"keepalive");await wait(200);
 window.fixtureStage="beacons";
 navigator.sendBeacon('${endpoints.beacon}?d=${GA_ID}&keep=1','{}');await wait(200);
 navigator.sendBeacon('${endpoints.body}',JSON.stringify({visitor_id:id}));await wait(200);
 // Functional controls use the same identifier-like value but an ordinary resource, sign-in, checkout or adjacent endpoint.
 window.fixtureStage="controls";
 await within(new Promise(resolve=>{const im=new Image();im.onload=im.onerror=resolve;im.src=${esc(asset)};}),"avatar");
 await within(fetch('/checkout?state='+id,{method:'POST',body:'keep=1'}),"checkout");await within(fetch('/login?state='+id,{method:'POST',body:'keep=1'}),"login");
 await within(fetch('/video?visitor_id='+id),"video");await within(fetch('/comments?visitor_id='+id),"comments");navigator.sendBeacon('/k7/ex?d=0987654321.1700000001','{}');
 window.fixtureStage="complete";window.done=true;
}run().catch(error=>{window.fixtureError=String(error);});</script>`;
};
const server = await startServer({certDir: path.join(scratch, "certs"), handle: async (req, res, url) => {
  if (url.hostname === cacheControl && url.pathname === "/cache-control") return html(res,
    `<script src="/cache-control.js${url.search}"></script><script>window.done=window.cacheCanary===true;</script>`);
  if (url.hostname === cacheControl && url.pathname === "/cache-control.js") {
    cacheCanaryHits++;
    return send(res, 200, "text/javascript", "window.cacheCanary=true;", {"cache-control":"max-age=86400"});
  }
  if (url.pathname === "/seed") return html(res, `<script>document.cookie='${ID_COOKIE}=keep; path=/; Secure';localStorage.setItem('${ID_STORE}','keep');window.done=true;</script>`);
  if (phase === "cache" && suite.handle(req, res, url)) return;
  if (["/learn","/identity","/link","/mixed","/mixed-query"].includes(url.pathname)) return html(res, `<!doctype html><title>Local learner control</title>${pageScripts(url.hostname, url.pathname.slice(1))}`);
  const body = req.method === "POST" ? await readBody(req, 4096) : "";
  if (url.pathname === "/landing") {
    hits.push({host: url.hostname, path: url.pathname, id: url.searchParams.has("ref_uid"), kept: url.searchParams.get("keep") === "1" || url.searchParams.get("state") === "keep"});
    return html(res, "<script>window.done=true</script>");
  }
  const isCollector = url.hostname === collector || [endpoints.beacon, endpoints.body, endpoints.mixed, endpoints.mixedQuery].includes(url.pathname);
  if (isCollector || ["/avatar", "/checkout", "/login", "/video", "/comments", "/k7/ex"].includes(url.pathname)) {
    const fields = ["visitor_id", "d", "advertising_token", "euid", "ats_envelope"].filter(name => url.searchParams.has(name) || body.includes(`"${name}"`));
    hits.push({host: url.hostname, path: url.pathname, method: req.method, fields, kept: url.searchParams.get("keep") === "1", bodyPreserved: body === "functional=keep"});
    if (url.pathname.endsWith("/pixel") || url.pathname === "/avatar" || url.pathname === endpoints.envelope) return gif(res);
    return send(res, 200, "text/plain", "ok", {"access-control-allow-origin": "*"});
  }
  if (url.pathname === "/favicon.ico") return gif(res);
  return html(res, "<script>window.done=true</script>");
}});

async function arm(dir, level, fn, {seed = false} = {}) {
  const profile = fs.mkdtempSync(path.join(scratch, "profile-"));
  stockProfile(profile);
  const browser = launch({bin: chrome, profile, args: ["--no-proxy-server", "--disable-quic", "--disable-renderer-backgrounding",
    "--disable-backgrounding-occluded-windows", "--disable-background-timer-throttling",
    `--host-resolver-rules=MAP * 127.0.0.1:${server.port}`, `--ignore-certificate-errors-spki-list=${server.spki}`], timeout: 30000});
  const {cdp, evaluate} = browser;
  let worker;
  try {
    if (seed) await cdp("Storage.setCookies",{cookies:[
      {name:"_ga",value:`GA1.1.${GA_ID}`,url:`https://${publishers[0]}/`,secure:true},
      {name:"member_session",value:"fixture-session",url:`https://${publishers[0]}/`,secure:true},
      {name:"_ga",value:`GA1.1.${GA_ID}`,url:`https://${repairSite}/`,secure:true},
    ]});
    const {id} = await cdp("Extensions.loadUnpacked", {path: dir});
    async function sw(expression) {
      if (!worker) {
        worker = await attachWorker(cdp, id, {tries: 150});
        assert(worker, "companion worker did not start");
        await waitForBackground(browser, worker.sessionId);
      }
      return evaluate(worker.sessionId, expression);
    }
    const popup = `{id: chrome.runtime.id, url: 'chrome-extension://' + chrome.runtime.id + '/popup.html'}`;
    if (level === "strict") assert((await sw(`__EGBackground.handle({type:'set-default-mode',mode:'strict'},${popup})`)).ok);
    async function newTab(url = "about:blank") {
      const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
      const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
      await cdp("Page.enable", {}, sessionId);
      await cdp("Runtime.enable", {}, sessionId);
      await cdp("Target.activateTarget",{targetId});
      if (url !== "about:blank") await cdp("Page.navigate", {url}, sessionId);
      return {targetId, sessionId};
    }
    async function navigate(tab, url, done = "window.done === true") {
      await cdp("Target.activateTarget",{targetId:tab.targetId});
      await evaluate(tab.sessionId,"window.done=false;window.__labDone=null;window.fixtureError=null;true").catch(()=>{});
      await cdp("Page.navigate", {url}, tab.sessionId);
      const finished=await waitFor(async () => (await evaluate(tab.sessionId, `location.hostname === ${esc(new URL(url).hostname)} && location.pathname===${esc(new URL(url).pathname)} && ((${done})||Boolean(window.fixtureError))`)), 20000);
      if (!finished || await evaluate(tab.sessionId,"Boolean(window.fixtureError)")) {
        const observed=await evaluate(tab.sessionId,"({host:location.hostname,path:location.pathname,ready:document.readyState,visible:document.visibilityState,stage:window.fixtureStage,error:window.fixtureError})").catch(()=>null);
        console.log("Fixture readiness",observed,"receivers",hits.map(h=>[h.host,h.path,h.method,h.fields?.length]));
        assert.fail(`fixture page did not finish: ${new URL(url).pathname}`);
      }
      await sleep(80);
    }
    async function tabId(tab) {
      const url = await evaluate(tab.sessionId, "location.href");
      assert(await waitFor(() => sw(`chrome.tabs.query({}).then(t=>t.some(x=>x.url===${esc(url)}))`), 10000));
      return sw(`chrome.tabs.query({}).then(t=>t.find(x=>x.url===${esc(url)}).id)`);
    }
    async function screenshot(tab, name, width) {
      if (!shots) return;
      await cdp("Emulation.setDeviceMetricsOverride", {width, height: 900, deviceScaleFactor: 1, mobile: false}, tab.sessionId);
      await sleep(150);
      const {data} = await cdp("Page.captureScreenshot", {format: "png", captureBeyondViewport: false}, tab.sessionId);
      fs.writeFileSync(path.join(shots, `${name}-${width}.png`), Buffer.from(data, "base64"));
    }
    async function stopWorker() {
      if (worker) { await cdp("Target.detachFromTarget", {sessionId: worker.sessionId}).catch(()=>{}); worker = null; }
      const target = (await cdp("Target.getTargets")).targetInfos.find(t => t.type === "service_worker" && t.url.includes(id));
      assert(target);
      await cdp("Target.closeTarget", {targetId: target.targetId});
      assert(await waitFor(async () => !(await cdp("Target.getTargets")).targetInfos.some(t => t.type === "service_worker" && t.url.includes(id)), 10000), "worker did not stop");
    }
    return await fn({cdp, evaluate, sw, popup, id, newTab, navigate, tabId, screenshot, stopWorker});
  } finally { await browser.close(); await removeProfile(profile); }
}

async function popupShot(a, target, name) {
  if (!shots) return;
  const id = await a.tabId(target), pop = await a.newTab(`chrome-extension://${a.id}/popup.html?tab=${id}`);
  assert(await waitFor(() => a.evaluate(pop.sessionId, "document.getElementById('advanced-toggle') && document.readyState==='complete'"), 10000));
  await sleep(300);
  await a.evaluate(pop.sessionId, "document.getElementById('advanced-toggle').click();document.getElementById('tab-blocked').click();document.getElementById('tools-group').scrollIntoView({block:'start'})");
  for (const width of [390, 1440]) await a.screenshot(pop, `${name}-tools`, width);
  await a.cdp("Target.closeTarget", {targetId: pop.targetId});
}

async function cacheCases(dir, candidate, level = "standard") {
  return arm(dir, level, async (a) => {
    phase = "cache";
    const other = await a.newTab(), resource = await a.newTab();
    await a.navigate(other, `https://${outside}/seed`);
    await a.navigate(resource, "https://cdn.widgetly.test/seed");
    if (!candidate) {
      // The API tells us the removal cause but cannot say whether a person initiated a whole-site clear.
      // The companion itself removes known advertising cookies on ordinary visits.
      await a.sw(`globalThis.__cookieRemovalCauses=[];chrome.cookies.onChanged.addListener(c=>{if(c.removed&&["_ga","${ID_COOKIE}"].includes(c.cookie.name))__cookieRemovalCauses.push({name:c.cookie.name,cause:c.cause})});true`);
      for(let i=0;i<3;i++){
        await a.evaluate(other.sessionId, `document.cookie='_ga=GA1.1.123456789${i}.1700000000;path=/;max-age=63072000;Secure'`);
        assert(await waitFor(()=>a.sw(`__cookieRemovalCauses.filter(x=>x.name==='_ga').length>=${i+1}`),5000),"known tracking-cookie cleanup not observed");
      }
    }
    const outcomes = [];
    for (const c of suite.cases.filter(x => x.journey === "respawn")) {
      const canaryUrl = `https://${cacheControl}/cache-control?case=${c.test.id}`;
      const canary = async () => {
        const tab = await a.newTab(); await a.navigate(tab, canaryUrl);
        await a.cdp("Target.closeTarget", {targetId: tab.targetId});
      };
      cacheCanaryHits=0;
      if(candidate){await canary();await canary();assert.equal(cacheCanaryHits,1,"unrelated HTTP-cache positive control did not cache");}
      suite.begin(c);
      const first = suite.journey(c)[0];
      const page = await a.newTab(), extra = await a.newTab();
      await a.navigate(extra, "https://site-a.test/seed");
      suite.step(0, first.site);
      await a.navigate(page, first.visit, "Boolean(window.__labDone) && document.readyState==='complete'");
      await a.evaluate(page.sessionId, "window.__labDone"); await sleep(250);
      if (c.test.id === "etag" && level === "standard") await popupShot(a, page, candidate ? "after" : "before");
      let readPage = page;
      if (candidate) {
        const id = await a.tabId(page);
        const confirm = await a.newTab(`chrome-extension://${a.id}/site-reset.html?tab=${id}`);
        assert(await waitFor(() => a.evaluate(confirm.sessionId, "!document.getElementById('scope').hidden || !document.getElementById('error').hidden"), 15000), "reset did not return a plan");
        const error = await a.evaluate(confirm.sessionId, "document.getElementById('error').hidden ? null : document.getElementById('error').textContent");
        assert.equal(error, null, "scope planning failed");
        assert(await a.evaluate(confirm.sessionId, "document.getElementById('close-heading').textContent.includes('2 site tabs') && document.getElementById('cache-origins').textContent.includes('cdn.widgetly.test')"), "plan missed required tabs or resource origin");
        if (c.test.id === "etag" && level === "standard") for (const width of [390,1440]) await a.screenshot(confirm, "reset-confirm", width);
        await a.evaluate(confirm.sessionId, "document.getElementById('confirm').click()");
        assert(await waitFor(() => a.evaluate(confirm.sessionId, "!document.getElementById('finished').hidden"), 20000), "reset did not finish");
        const result = await a.evaluate(confirm.sessionId, "({error:document.getElementById('error').hidden?null:document.getElementById('error').textContent,status:document.getElementById('status').textContent})");
        assert(result.error === null && result.status.includes("was reset"), `reset was incomplete: ${result.error || result.status}`);
        const targets = (await a.cdp("Target.getTargets")).targetInfos;
        assert(!targets.some(x => [page.targetId, extra.targetId].includes(x.targetId)), "reviewed site tabs must be closed");
        for (const control of [other, resource]) assert(await a.evaluate(control.sessionId, `document.cookie.includes('${ID_COOKIE}=keep') && localStorage.getItem('${ID_STORE}')==='keep'`), "unrelated site state must survive");
        await canary();
        assert.equal(cacheCanaryHits,1,"origin-filtered HTTP reset evicted an unrelated cached file");
        if (c.test.id === "etag" && level === "standard") await a.screenshot(confirm, "reset-complete", 390);
        await a.cdp("Target.closeTarget", {targetId: confirm.targetId});
        readPage = await a.newTab();
      } else {
        await a.cdp("Storage.clearDataForOrigin", {origin: "https://site-a.test", storageTypes: "cookies,local_storage,indexeddb,cache_storage,service_workers"}, page.sessionId);
      }
      suite.step(1, first.site);
      await a.navigate(readPage, first.visit, "Boolean(window.__labDone) && document.readyState==='complete'");
      await a.evaluate(readPage.sessionId, "window.__labDone"); await sleep(250);
      const outcome = suite.finish(); outcomes.push(outcome.tracked);
      if (candidate) assert(await a.evaluate(readPage.sessionId, `!document.cookie.includes('${ID_COOKIE}=keep') && localStorage.getItem('${ID_STORE}')===null`), "publisher state survived the confirmed reset");
      await a.cdp("Target.closeTarget", {targetId: readPage.targetId});
      if (!candidate) await a.cdp("Target.closeTarget", {targetId: extra.targetId});
    }
    if (!candidate) {
      const causes=await a.sw("__cookieRemovalCauses");
      console.log("Cookie removal causes (synthetic profile)",JSON.stringify(causes.reduce((counts,row)=>{const key=row.name+":"+row.cause;counts[key]=(counts[key]||0)+1;return counts;},{})));
    }
    return outcomes;
  });
}

async function learnedCases(dir, level) {
  return arm(dir, level, async (a) => {
    phase = "learning";
    await a.sw(`globalThis.__reportRedirectStages=[];chrome.webRequest.onBeforeRedirect.addListener(d=>{
      const path=new URL(d.url).pathname;if(['/a/pixel','/b/collect','/k7/e'].includes(path))__reportRedirectStages.push({path,status:d.statusLine,ip:!!d.ip,fromCache:d.fromCache});
    },{urls:['http://*/*','https://*/*']});true`);
    const page = await a.newTab();
    assert((await a.sw(`__EGBackground.handle({type:"learner-set",on:false},${a.popup})`)).ok);
    await a.navigate(page,`https://${publishers[0]}/seed`);
    assert(await waitFor(()=>a.sw(`chrome.cookies.getAll({domain:${esc(publishers[0])}}).then(jar=>!jar.some(c=>c.name==="_ga")&&jar.some(c=>c.name==="member_session"))`),10000),"pre-existing tracking cookie cleanup or session preservation failed");
    assert((await a.sw(`__EGBackground.handle({type:"learner-set",on:true},${a.popup})`)).ok);
    const preserve=await a.sw(`__EGBackground.handle({type:"set-clean",on:false,tabUrl:${esc(`https://${repairSite}/seed`)}},${a.popup})`);assert(preserve.ok);
    await a.navigate(page,`https://${repairSite}/seed`);
    await sleep(250);
    assert(await a.sw(`chrome.cookies.getAll({domain:${esc(repairSite)}}).then(jar=>jar.some(c=>c.name==="_ga"))`),"cookie cleaning repair must keep seeded tracking state");
    const state = () => a.sw("__EGBackground.learning.state()");
    const tierRows = async kind => Object.values((await state()).tiers.decisions).filter(d => d.kind === kind);
    const waitRows = async (label, predicate) => {
      if (!await waitFor(async () => predicate(await state()), 12000)) {
        const s = await state();
        console.log("Qualification state", Object.values(s.tiers.decisions).map(d=>({kind:d.kind,subject:d.subject,tier:d.tier,hits:d.hits})), Object.keys(s.collectors?.entries || {}));
        assert.fail(label);
      }
    };
    const learnPage = async (site, kind = "learn") => a.navigate(page, `https://${site}/${kind}`);
    const checkReports = (expectQuery, expectBody) => {
      const rows = hits.filter(h => [endpoints.image,endpoints.fetch,endpoints.beacon].includes(h.path));
      assert.equal(rows.length,3, "query stripping must preserve all three requests");
      assert.equal(rows.filter(h => h.fields.length>0).length, expectQuery, `query identity receiver count (${rows.map(h => `${h.path}=${h.fields.length}`).join(", ")})`);
      assert(rows.every(h=>h.kept), "ordinary query values disappeared");
      assert(rows.some(h=>h.path===endpoints.fetch && h.method==="POST" && h.bodyPreserved), "keepalive method or body changed");
      assert.equal(hits.filter(h=>h.path===endpoints.body && h.fields.length).length,expectBody, "body identity receiver count");
      for (const route of ["/avatar","/login","/checkout","/video","/comments","/k7/ex"]) assert(hits.some(h=>h.path===route), `functional control missing: ${route}`);
      assert(hits.some(h=>h.path==="/k7/ex"&&h.fields.includes("d")), "neighboring endpoint query must be preserved");
    };
    // A fresh profile is allowed to see its first observation. No rule is injected by the fixture.
    hits.length=0; await learnPage(publishers[0]); checkReports(3,1);
    for (let i=0;i<3;i++) for (const site of publishers) await learnPage(site);
    await waitRows("query and body observations did not propose publisher-scoped decisions", s=>Object.values(s.tiers.decisions).filter(d=>d.kind==="collector").length>=9 && Object.values(s.tiers.decisions).filter(d=>d.kind==="collector-body").length>=3);
    assert((await tierRows("collector")).every(d=>d.tier==="T0"));
    for(let i=0;i<2;i++) for(const site of publishers) await learnPage(site,"identity");
    await waitRows("advertising envelope evidence did not enter shadow", s=>Object.values(s.tiers.decisions).filter(d=>d.kind==="collector"&&d.subject.includes(endpoints.envelope)).length>=9);
    for(let i=0;i<4;i++){fixture={mixed:false};await learnPage(publishers[0],"mixed");}
    await waitRows("body-only mixed route did not enter shadow", s=>Object.values(s.tiers.decisions).some(d=>d.kind==="collector-body"&&d.subject.includes(endpoints.mixed)));
    fixture={mixed:true};await learnPage(publishers[0],"mixed");
    for(let i=0;i<4;i++){fixture={mixed:false};await learnPage(publishers[0],"mixed-query");}
    await waitRows("query mixed route did not enter shadow", s=>Object.values(s.tiers.decisions).some(d=>d.kind==="collector"&&d.subject.includes(endpoints.mixedQuery)));
    fixture={mixed:true};await learnPage(publishers[0],"mixed-query");
    for(let i=0;i<4;i++){
      const source=publishers[i%3], destination=["landing-one.test","landing-two.test","landing-three.test","landing-four.test"][i];
      fixture={destination,id:uid()};
      await a.cdp("Page.navigate",{url:`https://${source}/link`},page.sessionId);
      assert(await waitFor(()=>a.evaluate(page.sessionId,`location.hostname===${esc(destination)}&&window.done===true`),15000));
      await sleep(300);
    }
    await waitRows("storage-proven link decoration did not enter shadow",s=>Boolean(s.tiers.decisions["param:ref_uid"]));
    assert.equal((await state()).tiers.decisions["param:ref_uid"].tier,"T0");
    // All proposed decisions must fire while in shadow; retry on the original route if browser scheduling dropped an observation.
    for(const site of publishers){await learnPage(site);await learnPage(site,"identity");}
    fixture={destination:"landing-five.test",id:uid()};await a.cdp("Page.navigate",{url:`https://${publishers[0]}/link`},page.sessionId);
    assert(await waitFor(()=>a.evaluate(page.sessionId,"location.hostname==='landing-five.test'&&window.done===true"),15000));await sleep(250);
    await a.sw("__EGBackground.learning.age(8).then(()=>__EGBackground.learning.tick())");
    assert((await tierRows("collector")).filter(d=>!d.subject.includes(endpoints.envelope)&&!d.subject.includes(endpoints.mixedQuery)).every(d=>d.tier==="T1"), "query decisions did not earn T1");
    assert((await tierRows("collector-body")).every(d=>d.tier==="T0"), "body block promoted too early");
    assert.equal((await state()).tiers.decisions["param:ref_uid"].tier,"T1");
    hits.length=0;await learnPage(publishers[0]);checkReports(0,1);
    const queryRows=(await tierRows("collector")).filter(d=>d.subject.endsWith(`@${publishers[0]}`) && [endpoints.image,endpoints.fetch,endpoints.beacon].some(p=>d.subject.includes(p)));
    assert(queryRows.length===3 && queryRows.every(d=>(d.hits.T1||0)>0),`native strip accounting missing: ${JSON.stringify(await a.sw("__reportRedirectStages"))}`);
    hits.length=0;await learnPage(publishers[0],"identity");
    assert.equal(hits.filter(h=>h.path===endpoints.envelope && h.fields.length).length,0,"advertising envelopes escaped T1");
    assert.equal(hits.filter(h=>h.path===endpoints.envelope&&h.kept).length,3,"envelope controls missing");
    console.log(`PASS ${level}: T1 removes 3 report IDs and 3 advertising envelopes; methods, ordinary fields and functional controls reach`);
    // Retain the ordinary request on an unseen publisher and learn it in its own shadow period.
    hits.length=0;await learnPage(unknown);checkReports(3,1);
    for(const site of publishers)await learnPage(site);
    await a.sw("__EGBackground.learning.age(8).then(()=>__EGBackground.learning.tick())");
    hits.length=0;await learnPage(publishers[0]);checkReports(0,0);
    console.log(`PASS ${level}: body-only report blocked after two clean shadow weeks`);
    fixture={mixed:true};hits.length=0;await learnPage(publishers[0],"mixed");assert(hits.some(h=>h.path===endpoints.mixed),"mixed-use beacon must not be blocked");
    fixture={mixed:true};hits.length=0;await learnPage(publishers[0],"mixed-query");assert(hits.some(h=>h.path===endpoints.mixedQuery&&h.fields.includes("visitor_id")),"an uncorroborated query use must veto stripping");
    fixture={destination:"landing-final.test",id:uid()};hits.length=0;await a.cdp("Page.navigate",{url:`https://${publishers[0]}/link`},page.sessionId);
    assert(await waitFor(()=>a.evaluate(page.sessionId,"location.hostname==='landing-final.test'&&window.done===true"),15000));
    assert.deepEqual(hits.filter(h=>h.path==="/landing").map(h=>[h.id,h.kept]),[[false,true]],"native learned link rule must strip before landing");
    for (const [source,destination] of [[unknown,"landing-other.test"],[publishers[0],publishers[0]]]) {
      fixture={destination,id:uid()};hits.length=0;await a.cdp("Page.navigate",{url:`https://${source}/link`},page.sessionId);
      assert(await waitFor(()=>a.evaluate(page.sessionId,`location.hostname===${esc(destination)}&&window.done===true`),15000));
      assert.deepEqual(hits.filter(h=>h.path==="/landing").map(h=>[h.id,h.kept]),[[true,true]],"unobserved sources and same-site links must keep their ordinary fields");
    }
    fixture={destination:"landing-oauth.test",id:uid(),protected:true};hits.length=0;
    await a.cdp("Page.navigate",{url:`https://${publishers[0]}/link`},page.sessionId);
    assert(await waitFor(()=>a.evaluate(page.sessionId,"location.hostname==='landing-oauth.test'&&window.done===true"),15000));
    assert.deepEqual(hits.filter(h=>h.path==="/landing").map(h=>[h.id,h.kept]),[[true,true]],"protected OAuth query must remain intact");
    await learnPage(publishers[0]);
    await a.stopWorker();hits.length=0;
    await a.evaluate(page.sessionId,`new Promise(resolve=>{const im=new Image();im.onload=im.onerror=resolve;im.src=${esc(receiverURL(endpoints.image))}+'?keep=1&visitor_id='+localStorage.getItem('analytics_visitor')})`);
    assert.deepEqual(hits.filter(h=>h.path===endpoints.image).map(h=>[h.fields.length,h.kept]),[[0,true]],"first native matching request after worker stops leaked");
    // Wake and use the existing repair flow. After a recent real block, Pause lifts
    // the implicated decisions on this site even when the user resumes.
    hits.length=0;await learnPage(publishers[0]);checkReports(0,0);
    const bodyDecision=(await tierRows("collector-body")).find(d=>d.subject.includes(`${publishers[0]}${endpoints.body}`));
    assert(bodyDecision && bodyDecision.tier==="T2");
    const tabId=await a.tabId(page),tabUrl=`https://${publishers[0]}/learn`;
    const pause=await a.sw(`__EGBackground.handle(${esc({type:"pause-site",tabId,tabUrl})},${a.popup})`);
    assert(pause.ok);
    await waitRows("recent report block did not enter site-local repair",s=>s.tiers.decisions[`collector-body:${bodyDecision.subject}`]?.off.includes(publishers[0]));
    hits.length=0;await learnPage(publishers[0]);checkReports(3,1);
    const resume=await a.sw(`__EGBackground.handle(${esc({type:"resume-site",tabId,tabUrl})},${a.popup})`);assert(resume.ok);
    hits.length=0;await learnPage(publishers[0]);checkReports(3,1);
    // Allow continues to be an explicit, durable decision on this exact scope.
    const reply=await a.sw(`__EGBackground.handle(${esc({type:"learned-undo",kind:bodyDecision.kind,subject:bodyDecision.subject,tabUrl:`https://${publishers[0]}/learn`})},${a.popup})`);
    assert(reply.ok);hits.length=0;await learnPage(publishers[0]);assert.equal(hits.filter(h=>h.path===endpoints.body&&h.fields.length).length,1,"Allow must restore the report");
    if(shots&&level==="standard"){
      const id=await a.tabId(page), pop=await a.newTab(`chrome-extension://${a.id}/popup.html?tab=${id}`);
      assert(await waitFor(()=>a.evaluate(pop.sessionId,"document.readyState==='complete'"),10000));await sleep(300);
      await a.evaluate(pop.sessionId,"document.getElementById('advanced-toggle').click();document.getElementById('tab-learning').click();document.getElementById('learned').scrollIntoView({block:'start'})");
      for(const width of [390,1440])await a.screenshot(pop,"learned-report",width);
    }
    console.log(`PASS ${level}: 3 query reporting receivers + unknown decoration + body-only report + 3 identity fields, native first match after worker stop, functional controls and Allow`);
  }, {seed:true});
}

try {
  if(only==="all"||only==="cache") {
    const a=await cacheCases(before,false),b=await cacheCases(extension,true);
    assert.deepEqual(a,[true,true],"cookie-only baseline must reproduce both cache respawns");assert.deepEqual(b,[false,false],"confirmed reset must close both respawns");
    console.log("PASS explicit site reset: 2/2 cookie-only respawns → 0/2; both unrelated cookie/storage controls and unrelated HTTP cache retained");
  }
  if(only==="all"||only==="learning") for(const level of opt("--level") ? [opt("--level")] : ["standard","strict"]) await learnedCases(extension,level);
} finally {await server.close();}

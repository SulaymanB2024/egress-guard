// Actual popup and welcome pages, synthetic local state, headless throwaway Chrome.
// node docs/design/review/capture-product.mjs [baseline commit]
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {fileURLToPath, pathToFileURL} from "node:url";
import {launch, sleep, waitFor} from "../../../tests/browser/cdp.mjs";
import {BASE, PAGE, POPUP} from "./ext-fixtures.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../..");
const cache = path.join(repo, ".cache/currentturn/extension-ui");
const out = path.join(here, "current");
const baseline = process.argv.slice(2).find(value => !value.startsWith("--")) || "b5a1f10";
const caseNames = process.argv.find(value => value.startsWith("--case="))?.slice(7).split(",");
const edgeOnly = process.argv.includes("--edge") || Boolean(caseNames);
const showcaseOnly = process.argv.includes("--showcase");
const interactionsOnly = process.argv.includes("--interactions") || edgeOnly || showcaseOnly;
const before = path.join(cache, "baseline");
for (const dir of [out, before, path.join(cache, "profile")]) fs.mkdirSync(dir, {recursive: true});
// Everything the two pages load. A file the baseline commit did not have yet is left out.
for (const file of ["ui.css", "popup.html", "popup.css", "popup.js", "popup-summary.js", "bugs.js", "welcome.html", "welcome.css", "welcome.js",
  "core/marks.js", "core/icons.js", "core/companies.js"]) {
  let source;
  try { source = execFileSync("git", ["show", `${baseline}:browser/${file}`], {cwd: repo, stdio: ["ignore", "pipe", "ignore"]}); } catch { continue; }
  fs.mkdirSync(path.join(before, path.dirname(file)), {recursive: true});
  fs.writeFileSync(path.join(before, file), source);
}

const popupStub = (state = BASE, page = PAGE) => `(() => {
  window.__state = ${JSON.stringify(state)}; window.__page = ${JSON.stringify(page)};
  window.__sent = []; window.__native = 'ok'; window.__permission = true;
  window.chrome = {runtime: {id:'synthetic-capture', getManifest:()=>({manifest_version:3}),
    sendMessage:async(m)=>{ __sent.push(m); if(m.type==='popup-state') return structuredClone(__state);
      if(m.type==='pause-site') { __state.resumeMode=__state.mode; __state.mode='relaxed'; __state.paused=Date.now()+900000; }
      if(m.type==='resume-site') { __state.mode=__state.resumeMode; delete __state.paused; }
      return {ok:true}; },
    sendNativeMessage:async(host,value)=>{ __sent.push({type:'native',host,value});
      if(__native==='missing') throw Error('private path must never appear');
      return {schema:1,ok:true,product:'egress-guard',transport:'native',learning:__native==='ok'}; },
    getURL:(s)=>s},
    permissions:{request:async(value)=>{__sent.push({type:'permission',value});return __permission;}},
    tabs:{query:async()=>[{id:1,url:'https://publisher.example/article'}], get:async()=>({id:1,url:'https://publisher.example/article'}),
      sendMessage:async()=>structuredClone(__page), create:async()=>({})}};
  window.close=()=>{};
})();`;

const welcomeStub = (check = {state: "on", enabled: 17, expected: 17}) => `(() => {
  window.__welcome={check:${JSON.stringify(check)},requestedDefaultMode:'standard',consent:true,learning:true}; window.__sent=[];
  window.chrome={runtime:{sendMessage:async(m)=>{__sent.push(m);
    if(m.type==='set-default-mode') __welcome.requestedDefaultMode=m.mode;
    if(m.type==='consent-set') __welcome.consent=m.on;
    if(m.type==='learner-set') __welcome.learning=m.on;
    return m.type==='welcome-state'?structuredClone(__welcome):{ok:true};}},
    action:{getUserSettings:async()=>({isOnToolbar:false})},tabs:{getCurrent:async()=>null}};
  window.close=()=>{window.__closed=true;};
})();`;

const chrome = launch({profile: path.join(cache, "profile"), args: ["--allow-file-access-from-files", "--hide-scrollbars", "--disable-gpu"]});
let checks = 0;
const verify = (condition, note) => { assert.ok(condition, note); checks++; };
async function open(file, width, init, version = "after", scheme = "light") {
  const {targetId} = await chrome.cdp("Target.createTarget", {url: "about:blank", background: true});
  const {sessionId} = await chrome.cdp("Target.attachToTarget", {targetId, flatten: true});
  await chrome.cdp("Page.enable", {}, sessionId);
  await chrome.cdp("Emulation.setDeviceMetricsOverride", {width, height: 960, deviceScaleFactor: width < 600 ? 2 : 1, mobile: false}, sessionId);
  await chrome.cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]}, sessionId);
  await chrome.cdp("Page.addScriptToEvaluateOnNewDocument", {source: init}, sessionId);
  const dir = version === "before" ? before : path.join(repo, "browser");
  await chrome.cdp("Page.navigate", {url: pathToFileURL(path.join(dir, file)).href}, sessionId);
  const ev = expression => chrome.evaluate(sessionId, expression);
  assert.ok(await waitFor(() => ev(file === "popup.html" ? "Boolean(window.__EGPopup)" : "Boolean(window.__EGWelcome)"), 15000, 80), file + " loaded");
  await ev(file === "popup.html" ? "__EGPopup.ready" : "__EGWelcome.ready");
  await sleep(60);
  const key = async (key, code = key, modifiers = 0) => {
    const keyCode = {Tab:9,Enter:13,Escape:27,ArrowRight:39,ArrowLeft:37,Home:36,End:35,Space:32}[code];
    await chrome.cdp("Input.dispatchKeyEvent", {type: "keyDown", key, code, modifiers, windowsVirtualKeyCode: keyCode,
      ...(key === "Enter" ? {text: "\r", unmodifiedText: "\r"} : {})}, sessionId);
    await chrome.cdp("Input.dispatchKeyEvent", {type: "keyUp", key, code, modifiers, windowsVirtualKeyCode: keyCode}, sessionId);
    await sleep(30);
  };
  const shot = async name => {
    const height = await ev(file === "popup.html" ? "Math.ceil(document.body.getBoundingClientRect().height)" : "Math.max(innerHeight,document.documentElement.scrollHeight)");
    const {data} = await chrome.cdp("Page.captureScreenshot", {format: "png", captureBeyondViewport: true, clip: {x:0,y:0,width,height,scale:1}}, sessionId);
    fs.writeFileSync(path.join(out, name + ".png"), Buffer.from(data, "base64"));
  };
  const audit = async (simple = false) => {
    const measured = await ev(`(() => {
      const visible=e=>e.getClientRects().length && !e.closest('[hidden]');
      const bad=[...document.querySelectorAll('button,input,summary,a[href]')].filter(visible).filter(e=>!(e.getAttribute('aria-label')||e.getAttribute('aria-labelledby')||e.textContent.trim()||e.labels?.length));
      const main=document.querySelector('main');
      return {overflow:document.documentElement.scrollWidth>innerWidth,unnamed:bad.length,innerScroll:main.scrollHeight>main.clientHeight+1,height:document.body.getBoundingClientRect().height};
    })()`);
    verify(!measured.overflow, `${file} ${width}: horizontal overflow`);
    verify(!measured.unnamed, `${file} ${width}: unnamed control`);
    if (simple) { verify(!measured.innerScroll, "simple popup must not scroll"); verify(measured.height <= 582, `simple popup must fit: ${measured.height}`); }
  };
  return {ev, key, shot, audit, close: () => chrome.cdp("Target.closeTarget", {targetId})};
}

try {
  if (!showcaseOnly) {
  if (!interactionsOnly) for (const version of ["before", "after"]) for (const width of [360, 390]) for (const scheme of ["light", "dark"]) {
    const page = await open("popup.html", width, popupStub(), version, scheme);
    if (version === "after") await page.audit(true);
    await page.shot(`popup-${version}-${width}-${scheme}`); await page.close();
  }
  if (!interactionsOnly) for (const version of ["before", "after"]) for (const width of [390, 1440]) {
    const page = await open("welcome.html", width, welcomeStub(), version);
    if (version === "after") await page.audit();
    await page.shot(`welcome-${version}-${width}`); await page.close();
  }
  if (!edgeOnly) {
  const popup = await open("popup.html", 360, popupStub());
  verify(await popup.ev("document.getElementById('tabs').hidden && document.getElementById('page-details').hidden && document.getElementById('mode-options').hidden"), "advanced content starts collapsed");
  verify(await popup.ev("document.getElementById('blocked-count').textContent===String(__state.blocked.reduce((n,b)=>n+b.count,0))"), "page count is the fixture's total");
  await popup.ev("document.getElementById('pause').focus()"); await popup.key("Tab");
  verify(await popup.ev("document.activeElement.id==='row-blocked'"), "simple view keyboard reaches the rows under Pause");
  await popup.key("Tab"); await popup.key("Enter");
  await popup.ev("document.getElementById('row-advanced').focus()");
  await popup.key("Enter");
  verify(await popup.ev("document.activeElement.id==='tab-page' && document.getElementById('advanced-toggle').getAttribute('aria-expanded')==='true'"), "opening details focuses its tabs");
  await popup.shot("popup-details-360"); await popup.key("ArrowRight");
  verify(await popup.ev("document.activeElement.id==='tab-blocked' && !document.getElementById('panel-blocked').hidden"), "arrow selects and focuses blocked tab");
  await popup.key("End");
  verify(await popup.ev("document.activeElement.id==='tab-settings' && !document.getElementById('panel-settings').hidden"), "End selects settings");
  verify(await popup.ev("!__sent.some(x=>x.type==='native'||x.type==='permission')"), "looking at settings makes no native request");
  await popup.shot("popup-settings-360");
  await popup.ev("document.getElementById('learning-native-connect').click()"); await sleep(30);
  verify(await popup.ev("document.getElementById('learning-native-note').textContent==='Connected. Browser learning stays on this Mac.'"), "native learning connects with valid capabilities");
  await popup.ev("__native='missing'; document.getElementById('learning-native-connect').click()"); await sleep(30);
  verify(await popup.ev("document.getElementById('learning-native-note').textContent==='Local learning is not connected. Browser protection continues.'"), "missing host has quiet feedback");
  await popup.key("Home");
  verify(await popup.ev("document.activeElement.id==='tab-page'"), "Home returns to site tab");
  await popup.key("Escape");
  verify(await popup.ev("document.getElementById('tabs').hidden && document.activeElement.id==='row-settings'"), "Escape collapses details and returns focus");
  await popup.ev("document.getElementById('pause').click()"); await sleep(30);
  verify(await popup.ev("document.getElementById('status-word').textContent==='Paused' && !document.getElementById('resume').hidden && document.getElementById('pause').hidden && document.activeElement.id==='resume'"), "pause shows Resume and retains focus");
  await popup.audit(true); await popup.shot("popup-paused-360");
  await popup.ev("document.getElementById('resume').click()"); await sleep(30);
  verify(await popup.ev("document.getElementById('status-word').textContent==='Protected' && document.activeElement.id==='pause'"), "Resume restores state and focus");
  verify(await popup.ev("__sent.some(m=>m.type==='pause-site'&&m.reload===true) && __sent.some(m=>m.type==='resume-site')"), "site actions use the established worker commands");
  await popup.close();
  }

  for (const [name, state, page] of [
    ["unreported", {...BASE, feedback: "badge", blocked: []}, PAGE],
    ["preparing", {...BASE, mode: "strict", defaultMode: "strict", preparation: {state: "held", canPrepare: true, reason: "Site rules are not ready yet."}}, PAGE],
    ["pending", {...BASE, policy: {state: "pending"}}, PAGE],
    ["content-unavailable", BASE, {...PAGE, generic: {available: true, error: true}}],
    ["broke", {...BASE, suspect: {hosts: ["tracker-fixture.test"]}}, PAGE],
    ["longhost", POPUP.find(x => x[0] === "longhost")[1], PAGE],
    ["chrome-page", {site: null, lists: [], defaultMode: "standard"}, null],
  ]) {
    if (caseNames && !caseNames.includes(name)) continue;
    const p = await open("popup.html", 390, popupStub(state, page));
    await p.shot(`popup-${name}-390`); await p.audit(true);
    if (name === "unreported") verify(await p.ev("document.getElementById('blocked-count').textContent==='–' && document.getElementById('blocked-count').hidden && /toolbar button/i.test(document.getElementById('summary').textContent)"), "unreported count is not shown as zero");
    if (["pending", "content-unavailable", "preparing"].includes(name)) verify(await p.ev("document.getElementById('status-word').textContent!=='Protected'"), name + " remains disclosed in simple view");
    if (name === "broke") verify(await p.ev("document.getElementById('broke-pause').hidden && !document.getElementById('pause').hidden"), "repair hint keeps one Pause action");
    await p.close();
  }
  if (!caseNames) for (const width of [390, 1440]) {
    const p = await open("welcome.html", width, welcomeStub());
    verify(await p.ev("!document.getElementById('choices').open && document.getElementById('title').textContent==='Protection is on.'"), "welcome confirms protection with settings collapsed");
    await p.ev("document.querySelector('#choices summary').focus()"); await p.key("Enter");
    verify(await p.ev("document.getElementById('choices').open"), "welcome settings opens by keyboard");
    await p.ev("document.querySelector('[data-mode=strict]').click()"); await sleep(30);
    verify(await p.ev("document.getElementById('choices-summary').textContent==='Strict' && document.querySelector('[data-mode=strict]').getAttribute('aria-pressed')==='true'"), "welcome setting reflects worker readback");
    await p.audit(); await p.shot(`welcome-settings-${width}`); await p.close();
  }
  if (!caseNames) for (const [name, check] of [["unavailable", {state:"unavailable"}], ["partial", {state:"partial", enabled:15, expected:17, missing:["Ads and trackers"]}]]) {
    const p = await open("welcome.html", 390, welcomeStub(check));
    verify(await p.ev("document.getElementById('check-word').textContent!=='Confirmed by Chrome'"), "unconfirmed welcome must not claim protection confirmed");
    await p.audit(); await p.shot(`welcome-${name}-390`); await p.close();
  }
  }
  const {targetId} = await chrome.cdp("Target.createTarget", {url: "about:blank", background: true});
  const {sessionId} = await chrome.cdp("Target.attachToTarget", {targetId, flatten:true});
  await chrome.cdp("Page.enable", {}, sessionId);
  await chrome.cdp("Emulation.setDeviceMetricsOverride", {width:1200,height:880,deviceScaleFactor:1,mobile:false}, sessionId);
  await chrome.cdp("Emulation.setEmulatedMedia", {features:[{name:"prefers-color-scheme",value:"light"}]}, sessionId);
  await chrome.cdp("Page.navigate", {url:pathToFileURL(path.join(out,"product.html")).href}, sessionId);
  assert.ok(await waitFor(()=>chrome.evaluate(sessionId,"document.images.length===2 && [...document.images].every(image=>image.complete&&image.naturalWidth>0)"),15000,80),"product images loaded");
  const {data} = await chrome.cdp("Page.captureScreenshot", {format:"png",clip:{x:0,y:0,width:1200,height:880,scale:1}}, sessionId);
  fs.writeFileSync(path.join(out,"product-overview.png"),Buffer.from(data,"base64"));
  await chrome.cdp("Target.closeTarget", {targetId});
  console.log(showcaseOnly ? "Synthetic current product overview captured." : `Product UI: ${checks} real-browser assertions passed; synthetic captures in docs/design/review/current.`);
} finally {
  await chrome.close();
  fs.rmSync(path.join(cache, "profile"), {recursive:true,force:true});
  fs.rmSync(before, {recursive:true,force:true});
}

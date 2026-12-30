// The full-page-box rule in the built extension, on made-up pages in one throwaway headless Chrome. No outside network. Run:
//   browser-slot node tests/browser/native/chrome-uninvited.mjs [--chrome PATH] [--only TEXT]
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../../scripts/build-browser.mjs";
import {launch, attachWorker, waitFor, waitForBackground, removeProfile, DEFAULT_CHROME, sleep} from "../support/cdp.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const arg = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : null; };
const KEY = "egressGuardUninvited", only = arg("--only");

const story = `<main>${"<p>The council met on Tuesday to discuss the bridge repairs and the winter road plan.</p>".repeat(30)}</main>`;
const box = (inner, id = "m") => `<div id="${id}" class="layer" style="position:fixed;inset:0;background:#0008;z-index:999"><div style="margin:15vh auto;width:420px;background:#fff;padding:30px">${inner}</div></div>`;
const js = (h) => JSON.stringify(h).replace(/</g, "\\u003c");
const later = (h, ms = 700) => `<script>setTimeout(()=>document.body.insertAdjacentHTML("beforeend",${js(h)}),${ms})</script>`;
const X = `<button type="button" aria-label="Close" onclick="window.pressed=1;document.getElementById('m').remove()">×</button>`;
const NEWS = "Get our newsletter in your inbox every week <input placeholder='Your email'>";
const opener = (h, id = "o") => `<button id="${id}" style="position:relative" onclick='document.body.insertAdjacentHTML("beforeend",${js(h).replace(/'/g, "&#39;")})'>Open</button>`;
const LOCK = "<style>body{overflow:hidden}</style>";
const GONE = "!document.getElementById('m')||getComputedStyle(document.getElementById('m')).display==='none'";

// [name, html, closed?, {click, path, how, lang, check, wait}]
const cases = [
  ["newsletter with a close button", story + later(box(X + NEWS)), true, {how: "pressed"}],
  ["sign-up request without a close button, scroll locked", LOCK + story + later(box("Welcome! Log in to see more from the people you follow")), true, {how: "hidden"}],
  ["terms box whose only button is Agree", story + later(box(`Legal Terms. By clicking Agree, you agree to the terms of use <button onclick="window.agreed=1">Agree</button>`)), true, {how: "hidden"}],
  ["close button that would send the form", story + later(box(`<form onsubmit="window.agreed=1;return false">${NEWS}<button aria-label="Close">×</button></form>`)), true, {how: "hidden"}],
  ["bare subscribe and social X buttons", story + later(box(`${NEWS}<button onclick="window.agreed=1">Subscribe</button><div style="margin-top:55vh"><button onclick="window.agreed=1">X</button></div>`)), true, {how: "hidden"}],
  ["modal dialog without a button, page left usable", `${story}<dialog id=m style="width:100vw;height:100vh;max-width:none;max-height:none">Join our mailing list for more from us</dialog><script>setTimeout(()=>m.showModal(),700)</script>`, true, {how: "hidden", check: "!document.querySelector('dialog:modal')"}],
  ["box in a closed shadow root", `${story}<div id=h></div><script>setTimeout(()=>{h.attachShadow({mode:"closed"}).innerHTML=${js(box(NEWS))}},700)</script>`, true, {how: "hidden", gone: "document.elementFromPoint(20,400)!==h"}],
  ["separate backdrop and box, fixed side menu kept", `<nav id=side style="position:fixed;left:0;top:0;bottom:0;width:140px;z-index:200;background:#eee">Menu</nav>${story}` +
    later(`<div style="position:fixed;inset:0;background:#0008;z-index:100"></div><div id=m style="position:fixed;left:15%;right:15%;top:10%;bottom:10%;background:#fff;z-index:101">${NEWS}</div>`), true, {how: "hidden", check: "getComputedStyle(side).display!=='none'"}],
  ["box shown when the scroll ends", `${story}${story}${story}<script>let d;addEventListener("scroll",()=>{if(!d){d=1;setTimeout(()=>document.querySelector("main").insertAdjacentHTML("beforeend",${js(box(X + NEWS))}),50)}})</script>`, true, {how: "pressed", scroll: true}],
  ["second page of a single-page app", `${story}<script>setTimeout(()=>{history.pushState({},"","/two");document.querySelector("main").insertAdjacentHTML("beforeend",${js(box(X + NEWS))})},1200)</script>`, true, {how: "pressed"}],
  ["framework box with nothing to say yet", story + later(box(`<span id=t></span>`)) + `<script>setTimeout(()=>t.textContent="Take 20% off your first order with us",1600)</script>`, true, {how: "hidden", wait: 5000}],

  ["dialog the person opened", `<main>${opener(box(X + "Edit your address"))}</main>${story}`, false, {click: "#o"}],
  ["newsletter the person opened", `<main>${opener(box(X + NEWS))}</main>${story}`, false, {click: "#o", wait: 7000}],
  ["newsletter that opens three seconds after a click", `<button id=o onclick="setTimeout(()=>document.body.insertAdjacentHTML('beforeend',document.getElementById('x').innerHTML),3000)">Open</button><template id=x>${box(X + NEWS)}</template>${story}`, false, {click: "#o", wait: 9500}],
  ["sign-in page", box("Log in to your account <input><input type=password>"), false],
  ["sign-in address over a page", story + later(box("Log in to see more from us <input><input type=password>")), false, {path: "/login"}],
  ["full-screen app", `<div id=m style="position:fixed;inset:0;overflow:auto;background:#fff">${story}Get our newsletter in your inbox</div>`, false],
  ["captcha", story + later(box("Press and hold to confirm you are a human")), false],
  ["paywall", story + later(box("Already a subscriber? Log in. Subscribe to continue reading. Get our newsletter")), false],
  ["age check", story + later(box("You must be 21 or older to enter. Join our mailing list " + X)), false],
  ["session warning", story + later(box("Your session is about to expire. Stay signed in? " + X)), false],
  ["updated terms", story + later(box("We've updated our terms of service. By clicking Agree, you agree to the new terms <button>Agree</button>")), false],
  ["cookie prompt", story + later(box("We value your privacy. By clicking Accept you agree to our use of cookies <button>Accept</button><button>Manage options</button>")), false],
  ["checkout", story + later(box("Your cart. Order summary. Get 10% off your first order <button>Pay now</button>")), false],
  ["payment frame", story + later(box(`Get 10% off your first order with us <iframe title="Secure payment input frame"></iframe>`)), false],
  ["board card opened by its own link", story + later(box("Bridge repair plan. Description: ask the county for the winter dates. Activity: Sam added this card to the list " + X)), false, {path: "/c/42"}],
  ["message being written", story + later(box("New message <input value='Newsletter for our mailing list'><textarea>Get our newsletter</textarea>" + X)), false],
  ["photo viewer", story + later(box(`<img alt="" width=300 height=200><p>Harbour at dawn, the fourth of our winter pictures</p>` + X)), false, {path: "/photo/7"}],
  ["German newsletter", story + later(box("Jetzt unseren Newsletter abonnieren und 10% Rabatt sichern " + X)), false, {lang: "de"}],
  ["small chat bubble", `${story}<div id=m style="position:fixed;right:20px;bottom:20px;width:60px;height:60px;background:red">Chat</div>`, false],
  ["sticky header", `<header id=m style="position:fixed;top:0;left:0;right:0;height:70px;background:#eee">News. Get our newsletter</header>${story}`, false],
];
const extra = {
  "/again": story + `<script>window.shown=0;setInterval(()=>{const m=document.getElementById("m");if(!m||getComputedStyle(m).display==="none"){m?.remove();shown++;document.body.insertAdjacentHTML("beforeend",${js(box(NEWS))})}},900)</script>`,
  "/reuse": `<button id=o style="position:fixed;top:0;left:0;z-index:5" onclick="m.firstChild.textContent='Edit your address';m.className='open'">Open</button>${story}` + later(box(NEWS)),
  "/kept": story + later(box(`<button type=button aria-label="Close" onclick="m.style.display='none'">×</button>` + NEWS)),
  "/cut": story + later(box(X + NEWS)),
  "/plain": story + later(box(NEWS)),
  "/heavy": `<main>${Array.from({length: 4000}, (_, i) => `<div class=c><h3>Item ${i}</h3><p>Words about item ${i} and the plan</p></div>`).join("")}</main><script>setInterval(()=>{const d=document.createElement("div");d.textContent="ad";document.body.append(d);setTimeout(()=>d.remove(),200)},250)</script>`,
};
const pages = new Map();
const server = http.createServer((q, r) => { r.setHeader("content-type", "text/html; charset=utf-8"); r.end(pages.get(q.headers.host.split(":")[0] + q.url.split("?")[0]) || extra[q.url.split("?")[0]] || ""); });
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

const work = fs.mkdtempSync(path.join(os.tmpdir(), "eg-uninvited-")), profile = path.join(work, "profile");
fs.mkdirSync(profile);
const built = build({out: path.join(work, "dist"), lists: loadLists(path.join(root, "tests/browser/fixtures/feeds"), {allowSmall: true, allowMissing: true})});
const browser = await launch({profile, bin: arg("--chrome") || DEFAULT_CHROME, args: ["--no-proxy-server", "--window-size=1280,800", "--host-resolver-rules=MAP *.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]});
const {cdp, evaluate} = browser;
let failed = 0, passed = 0;
const say = (ok, name, detail = "") => { ok ? passed++ : failed++; console.log(ok ? "ok  " : "FAIL", name, detail); };

try {
  const {id} = await cdp("Extensions.loadUnpacked", {path: path.join(work, "dist/chrome")});
  assert.equal(id, built.extensionId);
  const sw = await attachWorker(cdp, id); assert(sw, "extension service worker");
  await waitForBackground(browser, sw.sessionId);
  const worker = (expression) => evaluate(sw.sessionId, expression);
  const set = (value) => worker(`chrome.storage.local.set({${KEY}:${JSON.stringify(value)}})`);
  async function open(url) {
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    await cdp("Emulation.setDeviceMetricsOverride", {width: 1280, height: 800, deviceScaleFactor: 1, mobile: false}, sessionId);
    await cdp("Emulation.setFocusEmulationEnabled", {enabled: true}, sessionId);
    await cdp("Page.navigate", {url}, sessionId);
    await waitFor(() => evaluate(sessionId, "document.readyState==='complete'&&location.href!=='about:blank'"), 10000, 50);
    const ask = (message) => worker(`chrome.tabs.query({}).then(async t=>{const x=t.find(t=>t.url?.startsWith(${JSON.stringify(new URL(url).origin)}));return x?chrome.tabs.sendMessage(x.id,${JSON.stringify(message)}):null})`);
    const click = async (selector) => {
      const [x, y] = await evaluate(sessionId, `(()=>{const r=document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()`);
      for (const type of ["mousePressed", "mouseReleased"]) await cdp("Input.dispatchMouseEvent", {type, x, y, button: "left", clickCount: 1}, sessionId);
    };
    return {run: (e) => evaluate(sessionId, e), ask, click, status: () => ask({type: "uninvited-status"}), close: () => cdp("Target.closeTarget", {targetId}),
      wheel: () => cdp("Input.dispatchMouseEvent", {type: "mouseWheel", x: 600, y: 400, deltaX: 0, deltaY: 600}, sessionId)};
  }
  const closedOne = (p) => waitFor(async () => (await p.status()).closed.length > 0, 12000, 150);

  await set({on: true, sites: []});
  // Right after a first install the worker answers pages only once its lists are compiled. Time that, then test.
  pages.set("ready.test/", "<!doctype html><title>ready</title>"); const t0 = Date.now();
  { const p = await open(`http://ready.test:${port}/`); await waitFor(async () => (await p.status())?.on, 60000);
    console.log("     worker answered pages after", Date.now() - t0, "ms"); await p.close(); }
  // Independent pages share the one browser, five tabs at a time. What changes the setting, and the cost, runs alone after.
  const jobs = [];
  const at = (host, page) => `http://${host}.test:${port}${page}`, visible = `!(${GONE})`;
  for (const [i, [name, html, want, o = {}]] of cases.entries()) if (!only || name.includes(only)) jobs.push(async () => {
    const host = `c${i}.test`, at = o.path || "/";
    pages.set(host + at, `<!doctype html><html lang="${o.lang || "en"}"><body>${html}</body></html>`);
    const p = await open(`http://${host}:${port}${at}`);
    if (o.click) { await sleep(400); await p.click(o.click); }
    if (o.scroll) { await sleep(500); await p.wheel(); }
    if (want) await closedOne(p);
    else { if (o.path !== "/login") await waitFor(async () => (await p.status()).cost.checks > 0, 20000); await sleep(o.wait || 2800); }   // the rule must have looked
    const s = await p.status(), seen = await p.run(`({gone:${o.gone || GONE},agreed:!!window.agreed,scroll:getComputedStyle(document.body).overflowY!=="hidden",extra:${o.check || "true"}})`);
    const ok = want ? s.closed.length === 1 && s.closed[0].how === o.how && seen.gone && !seen.agreed && seen.scroll && seen.extra
      : s.closed.length === 0 && !seen.gone && !seen.agreed && (s.on || o.path === "/login") && (s.cost.checks > 0 || o.path === "/login");
    say(ok, name, ok ? (want ? s.closed[0].how : "left alone") : JSON.stringify({s, seen}));
    await p.close();
  });
  const rest = !only || only === "undo";
  if (rest) jobs.unshift(async () => {
    const p = await open(at("again", "/again")); await waitFor(async () => (await p.status()).stopped, 15000); await sleep(1200);
    const s = await p.status(); say(s.stopped && s.closed.length === 3 && await p.run(visible), "stops after the site puts it back three times", `${s.closed.length} closes`); await p.close();
  }, async () => {
    const p = await open(at("reuse", "/reuse")); await closedOne(p); await p.click("#o"); await sleep(800);
    say(await p.run(visible), "a hidden box reused for something the person opens comes back"); await p.close();
  }, async () => {
    pages.set("quiet.test/", `<!doctype html><html lang=en><body>${story}</body></html>`);
    const p = await open(at("quiet", "/")); await sleep(13500); const a = (await p.status()).cost; await sleep(4500);   // between the looks at 10 and 20 s
    const b = (await p.status()).cost;
    say(a.checks > 0 && b.checks === a.checks, "a quiet page is not checked between its timed looks", `${b.checks} checks, ${b.ms.toFixed(2)} ms in all`); await p.close();
  }, async () => {
    // The popup's own messages, sent from the popup page.
    const popup = await open(`chrome-extension://${id}/popup.html`);
    const send = (m) => popup.run(`chrome.runtime.sendMessage(${JSON.stringify(m)})`);
    let p = await open(at("mode", "/plain")); await closedOne(p);
    const tabUrl = at("mode", "/plain");
    await send({type: "pause-site", tabUrl}); say(await waitFor(() => p.run(visible), 6000), "pausing the site puts its box back");
    await send({type: "resume-site", tabUrl}); say(await waitFor(() => p.run(GONE), 8000), "resuming closes it again");
    await send({type: "set-mode", tabUrl, mode: "relaxed"}); say(await waitFor(() => p.run(visible), 6000), "Relaxed puts its box back");
    await p.close(); p = await open(tabUrl); await sleep(2500);
    say(await p.run(visible) && !(await p.status()).on, "and nothing is closed on a Relaxed site"); await p.close(); await popup.close();
  }, async () => {
    let p;
    for (const [host, page, how] of [["undo1", "/plain", "hidden"], ["undo2", "/kept", "pressed"], ["undo3", "/cut", "pressed"]]) {
      p = await open(at(host, page)); await closedOne(p);
      const before = await p.status(), reply = await p.ask({type: "uninvited-undo"}); await sleep(1500);
      const kept = (await worker(`chrome.storage.local.get("${KEY}")`))[KEY].sites;
      say(before.closed[0]?.how === how && reply.ok && reply.restored && await p.run(visible) && kept.includes(`${host}.test`), `undo brings back a box it ${how === "hidden" ? "hid" : "closed"} (${page})`, JSON.stringify(reply));
      await p.close(); p = await open(at(host, page)); await sleep(2500);
      say(await p.run(visible) && (await p.status()).closed.length === 0, `and the site is left alone on the next visit (${page})`); await p.close();
    }
  });
  await Promise.all(Array.from({length: 5}, async () => { for (let job; (job = jobs.shift());) await job().catch((e) => say(false, "a case broke", e.message)); }));

  if (rest) {
    await set({on: false, sites: []}); let p = await open(at("off", "/plain")); await sleep(2500);
    say(await p.run(visible), "off: nothing is closed");
    await set({on: true, sites: []}); say(await closedOne(p) && await p.run(GONE), "switched on: the open page is cleared without a reload");
    await set({on: false, sites: []}); await sleep(600); say(await p.run(visible), "switched off: what it hid comes back"); await p.close();
    await set({on: true, sites: []});

    p = await open(at("heavy", "/heavy")); await sleep(8000);
    const s = await p.status(), {checks, ms, max, covers} = s.cost;
    say(checks < 32 && ms < 60 && covers === 0, "cost on a 12,000-element page that adds and removes an ad eight times a second for 8 s", `${checks} checks, ${ms.toFixed(1)} ms in all, ${max.toFixed(1)} ms longest`); await p.close();
  }
} finally { await browser.close(); server.close(); await removeProfile(work); }
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

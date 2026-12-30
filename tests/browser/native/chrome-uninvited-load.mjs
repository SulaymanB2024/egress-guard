// The full-page-box rule is on a page only while its setting is on. One throwaway headless Chrome, made-up pages, no
// outside network. What a page loaded is read from Chrome's own list of parsed scripts. Run:
//   browser-slot node tests/browser/native/chrome-uninvited-load.mjs [--chrome PATH]
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../../scripts/build-browser.mjs";
import {launch, attachWorker, waitFor, waitForBackground, removeProfile, DEFAULT_CHROME, sleep} from "../support/cdp.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const i = process.argv.indexOf("--chrome"), bin = i > 0 ? process.argv[i + 1] : DEFAULT_CHROME;
const box = `<div id=m style="position:fixed;inset:0;background:#0008;z-index:999"><div style="margin:15vh auto;width:420px;background:#fff;padding:30px">Get our newsletter in your inbox every week <input placeholder="Your email"></div></div>`;
const story = `<main>${"<p>The council met on Tuesday to discuss the bridge repairs and the winter road plan.</p>".repeat(30)}</main>`;
const PAGE = `<!doctype html><html lang=en><body><button id=o style="position:relative">Read</button>${story}<script>const add=()=>document.body.insertAdjacentHTML("beforeend",${JSON.stringify(box)});if(location.pathname==="/click")document.getElementById("o").onclick=add;else setTimeout(add,500)</script></body></html>`;
const GONE = "getComputedStyle(document.getElementById('m')).display==='none'";
const server = http.createServer((q, r) => { r.setHeader("content-type", "text/html; charset=utf-8"); r.end(PAGE); });
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port, url = (host, page = "/") => `http://${host}.test:${port}${page}`;

const work = fs.mkdtempSync(path.join(os.tmpdir(), "eg-uninvited-load-")), profile = path.join(work, "profile"), dist = path.join(work, "dist/chrome");
fs.mkdirSync(profile);
const built = build({out: path.join(work, "dist"), lists: loadLists(path.join(root, "tests/browser/fixtures/feeds"), {allowSmall: true, allowMissing: true})}), id = built.extensionId;
const SIZE = Object.fromEntries(["core/uninvited.js", "page-uninvited.js"].map((f) => [f, fs.statSync(path.join(dist, f)).size]));
let failed = 0, passed = 0, browser;
const say = (ok, name, detail = "") => { ok ? passed++ : failed++; console.log(ok ? "ok  " : "FAIL", name, detail); };

/** Start Chrome on the same profile. `popup` is an extension page: it writes the setting the way the switch does. */
async function start(load) {
  browser = await launch({profile, bin, args: ["--no-proxy-server", "--window-size=1280,800", "--host-resolver-rules=MAP *.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]});
  const parsed = new Map(); browser.on("Debugger.scriptParsed", (s, session) => { if (parsed.has(session)) parsed.get(session).push(s); });
  const {cdp, evaluate} = browser;
  if (load) assert.equal((await cdp("Extensions.loadUnpacked", {path: dist})).id, id);
  const target = async (address) => {
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"}), {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    parsed.set(sessionId, []); await cdp("Debugger.enable", {}, sessionId); await cdp("Emulation.setFocusEmulationEnabled", {enabled: true}, sessionId);
    await cdp("Page.navigate", {url: address}, sessionId);
    await waitFor(() => evaluate(sessionId, "document.readyState==='complete'&&location.href!=='about:blank'"), 15000, 50);
    const mine = () => parsed.get(sessionId).filter((s) => /\/(?:core|page-)\/?uninvited\.js$/.test(s.url)).map((s) => s.url.replace(/^chrome-extension:\/\/[^/]+\//, ""));
    return {run: (e) => evaluate(sessionId, e), copies: () => mine().sort().join(), bytes: () => mine().reduce((n, f) => n + SIZE[f], 0),
      others: () => parsed.get(sessionId).some((s) => /\/content\.js$/.test(s.url)), close: () => cdp("Target.closeTarget", {targetId}),
      click: async () => { for (const type of ["mousePressed", "mouseReleased"]) await cdp("Input.dispatchMouseEvent", {type, x: 25, y: 20, button: "left", clickCount: 1}, sessionId); }};
  };
  return {cdp, target};
}
const ONCE = "core/uninvited.js,page-uninvited.js";

try {
  let {cdp, target} = await start(true);
  const sw = await attachWorker(cdp, id); assert(sw, "extension service worker"); await waitForBackground(browser, sw.sessionId);
  let popup = await target(`chrome-extension://${id}/popup.html`);
  const set = (value) => popup.run(`chrome.storage.local.set({egressGuardUninvited:${JSON.stringify(value)}})`);
  const registered = () => popup.run("chrome.scripting.getRegisteredContentScripts().then((l) => l.map((s) => s.id).sort().join())");
  const tell = (address, message) => popup.run(`chrome.tabs.query({}).then((l) => chrome.tabs.sendMessage(l.find((t) => t.url?.startsWith(${JSON.stringify(address)})).id, ${JSON.stringify(message)})).catch((e) => ({refused: String(e)}))`);
  const listed = async (want) => waitFor(async () => (await registered()).includes("eg-uninvited") === want, 10000, 100);

  // Off, as shipped: none of it on a page. content.js in the same list shows that the list sees extension scripts.
  const open = await target(url("open")), clicked = await target(url("clicked", "/click")); await sleep(1500);
  say(open.others() && open.bytes() === 0 && clicked.bytes() === 0, "never switched on: 0 bytes of the rule on a page", `${open.bytes()} bytes; content.js seen: ${open.others()}`);
  say(!(await registered()).includes("eg-uninvited"), "and it is not registered", await registered());
  const silent = await tell(url("open"), {type: "uninvited-status"}); say(!silent?.on, "asked for its status, a page without it says nothing or off", JSON.stringify(silent));

  // The person opens a box, then switches the rule on.
  await clicked.click(); await sleep(6000);
  await set({on: true, sites: []});
  say(await waitFor(() => open.run(GONE), 20000), "switched on: the open tab's box is closed without a reload");
  say(open.copies() === ONCE && clicked.copies() === ONCE, "open tabs got each file once", open.copies());
  await sleep(2500); say(!(await clicked.run(GONE)), "a box the person opened before switching on stays");
  const fresh = await target(url("fresh")); say(await waitFor(() => fresh.run(GONE), 20000) && fresh.copies() === ONCE, "a new page loads each file once and its box is closed", `${fresh.bytes()} bytes`);
  const back = await tell(url("fresh"), {type: "uninvited-undo"}); await sleep(1500);
  say(back.ok && back.restored && !(await fresh.run(GONE)) && await listed(true), "undo brings the box back and leaves the rule on for other sites", JSON.stringify(back));

  // Off with the worker asleep: the write itself has to wake it.
  await cdp("Target.detachFromTarget", {sessionId: sw.sessionId}).catch(() => {}); await cdp("Target.closeTarget", {targetId: sw.targetId}).catch(() => {}); await sleep(1500);
  await set({on: false, sites: []});
  say(await listed(false), "switched off with the worker stopped: no longer registered");
  say(await waitFor(() => open.run(`!(${GONE})`), 8000), "and what it hid comes back");
  const later = await target(url("later")); await sleep(1500); say(later.others() && later.bytes() === 0, "a page opened after switching off: 0 bytes", `${later.bytes()} bytes`);
  await set({on: true, sites: []}); await listed(true); await sleep(1500); say(open.copies() === ONCE, "on again: the open tab is not given a second copy", open.copies());

  // Chrome restarts on the same profile with the setting on.
  await browser.close(); ({cdp, target} = await start(false));
  let kept = await attachWorker(cdp, id, {tries: 50});
  if (!kept) { console.log("note: this Chrome dropped the unpacked extension at restart; loading it again, which Chrome treats as an update"); await cdp("Extensions.loadUnpacked", {path: dist}); kept = await attachWorker(cdp, id); }
  popup = await target(`chrome-extension://${id}/popup.html`);
  say(await listed(true), "after a browser restart it is registered again");
  const restarted = await target(url("restarted")); say(await waitFor(() => restarted.run(GONE), 30000) && restarted.copies() === ONCE, "and works on a page, loaded once", restarted.copies());

  // The extension is replaced under an open page: the old copy makes way, the new one takes over.
  await popup.close(); await cdp("Extensions.loadUnpacked", {path: dist}); await sleep(1500); popup = await target(`chrome-extension://${id}/popup.html`);
  say(await listed(true), "after an extension update it is registered again");
  say(await waitFor(async () => (await tell(url("restarted"), {type: "uninvited-status"}))?.closed?.length === 1, 30000), "and the open page answers to the new version, with its box closed and undoable");
  await set({on: false, sites: []}); say(await waitFor(() => restarted.run(`!(${GONE})`), 8000), "and switching off puts that box back");
} catch (error) { say(false, "the run broke", error.stack); } finally { await browser?.close(); server.close(); await removeProfile(work); }
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

// Real-Chrome proof that each optional permission is granted by the click that needs it and that its feature then works.
//   node tests/browser/chrome-permissions.mjs [--chrome PATH]
// Fixture lists, throwaway profiles, local server only. docs/permissions.md is the table this checks.
// Headless Chrome cannot answer a permission prompt, so accepting the "Copy clean link" prompt is not covered: the
// check proves that nothing is copied without it, and that copying works once the permission is held.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../scripts/build-browser.mjs";
import {launch, attachWorker, waitFor, waitForBackground, removeProfile, stockProfile, sleep, DEFAULT_CHROME} from "./cdp.mjs";

const here = path.dirname(fileURLToPath(import.meta.url)), root = path.resolve(here, "../..");
const ci = process.argv.indexOf("--chrome"), bin = ci >= 0 ? process.argv[ci + 1] : DEFAULT_CHROME;
fs.mkdirSync(path.join(root, ".cache"), {recursive: true});
const work = fs.mkdtempSync(path.join(root, ".cache/permissions-"));
const MOVED = ["browsingData", "clipboardWrite", "offscreen"];
let failed = 0;
const check = (name, ok, detail) => { if (!ok) failed++; console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail === undefined ? "" : ` — ${JSON.stringify(detail)}`}`); };

const server = http.createServer((req, res) => {
  if (req.url === "/sw.js") { res.writeHead(200, {"content-type": "text/javascript"}); return res.end("self.addEventListener('install', () => self.skipWaiting());"); }
  res.writeHead(200, {"content-type": "text/html", "set-cookie": "keep=1; Path=/; Max-Age=9999"});
  res.end("<!doctype html><title>fixture</title><p>Local page</p>");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port, SITE = `http://publisher.test:${port}`;
// One copy each, because the update part rewrites its manifest while the other part runs.
const fresh = path.join(work, "fresh/chrome"), updated = path.join(work, "updated/chrome");
build({out: path.dirname(fresh), lists: loadLists(path.join(here, "fixtures/feeds"), {allowSmall: true, allowMissing: true})});
fs.cpSync(fresh, updated, {recursive: true});
const current = JSON.parse(fs.readFileSync(path.join(fresh, "manifest.json"), "utf8"));

async function session(ext, run) {
  const profile = fs.mkdtempSync(path.join(work, "profile-"));
  stockProfile(profile);
  const browser = launch({bin, profile, timeout: 20000, args: ["--no-proxy-server", "--host-resolver-rules=MAP * 127.0.0.1", `--unsafely-treat-insecure-origin-as-secure=${SITE}`]});
  const {cdp, evaluate} = browser;
  let previous = null;
  const load = async () => {
    const {id} = await cdp("Extensions.loadUnpacked", {path: ext});
    // After an update the old version's worker can still be listed for a moment.
    if (previous) await waitFor(async () => !(await cdp("Target.getTargets")).targetInfos.some((t) => t.targetId === previous), 15000);
    const sw = await attachWorker(cdp, id);
    previous = sw.targetId;
    await waitForBackground(browser, sw.sessionId, {timeout: 60000});
    await evaluate(sw.sessionId, "__EGBackground.ready.then(() => true)");
    return {id, worker: (code) => evaluate(sw.sessionId, code)};
  };
  const open = async (url) => {
    const {targetId} = await cdp("Target.createTarget", {url});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    await waitFor(() => evaluate(sessionId, `location.href !== "about:blank" && document.readyState === "complete"`), 15000);
    return {targetId, eval: (code) => evaluate(sessionId, code), async click(selector) {
      const at = await evaluate(sessionId, `(() => { const e = document.querySelector(${JSON.stringify(selector)}); e.scrollIntoView({block: "center"}); const r = e.getBoundingClientRect(); return {x: r.x + r.width / 2, y: r.y + r.height / 2}; })()`);
      for (const type of ["mousePressed", "mouseReleased"]) await cdp("Input.dispatchMouseEvent", {type, ...at, button: "left", clickCount: 1}, sessionId);
    }};
  };
  try { await run({load, open}); } finally { await browser.close(); await removeProfile(profile); }
}
const held = (worker) => worker("chrome.permissions.getAll().then((p) => p.permissions.sort())");
const LINK = "https://shop.example/p?id=9&utm_source=x";
const copy = (worker) => worker(`Promise.race([__EGBackground.copyClean(${JSON.stringify(LINK)}, "https://a.example/"), new Promise((r) => setTimeout(() => r({ok: "no answer"}), 8000))])`);
const STORE = `navigator.serviceWorker.register("/sw.js").then(() => navigator.serviceWorker.ready).then(() => caches.open("c")).then((c) => c.put("/x", new Response("x"))).then(() => { localStorage.setItem("k", "1"); return true; })`;
const LEFT = `Promise.all([navigator.serviceWorker.getRegistrations(), caches.keys()]).then(([r, k]) => ({workers: r.length, caches: k.length, stored: localStorage.getItem("k")}))`;

const parts = [
  // ---- a new install ----
  () => session(fresh, async ({load, open}) => {
    const {id, worker} = await load();
    check("new install: holds the required permissions and no optional one", JSON.stringify(await held(worker)) === JSON.stringify([...current.permissions].sort()), await held(worker));
    const copied = await copy(worker);
    check("new install: Copy clean link copies nothing before its permission is granted", copied.ok === false, copied);

    const site = await open(`${SITE}/`);
    const tab = await worker(`chrome.tabs.query({}).then((t) => t.find((x) => (x.url || "").startsWith(${JSON.stringify(SITE)})).id)`);
    const popup = await open(`chrome-extension://${id}/popup.html?tab=${tab}`);
    await waitFor(() => popup.eval(`Boolean(document.querySelector('[data-mode="strict"]'))`), 15000);
    await popup.click("#row-settings");
    await popup.click("#row-advanced");
    await waitFor(() => popup.eval(`!document.getElementById("mode-options").hidden`), 5000);
    for (const [mode, name] of [["strict", "Strict"], ["noscript", "No scripts"]]) {
      await site.eval(STORE);
      await popup.click(`[data-mode="${mode}"]`);
      const empty = await waitFor(async () => { const l = await site.eval(LEFT); return l.workers === 0 && l.caches === 0; }, 15000);
      const note = await popup.eval(`document.getElementById("worker-note").textContent`);
      check(`${name}: the popup click grants clearing without a prompt, and the site's workers and caches go`, empty && /cleared/.test(note), {note, left: await site.eval(LEFT)});
      await waitFor(() => popup.eval(`document.querySelector('[data-mode="${mode}"]').getAttribute("aria-pressed") === "true"`), 10000);
      if (mode === "strict") await worker(`chrome.permissions.remove({permissions: ["browsingData"]})`);
    }
    check("levels: only that permission was added", (await held(worker)).filter((p) => !current.permissions.includes(p)).join() === "browsingData");

    // Give it back, so the reset has to ask for itself.
    await worker(`chrome.permissions.remove({permissions: ["browsingData"]})`);
    const reset = await open(`chrome-extension://${id}/site-reset.html?tab=${tab}`);
    const planned = await waitFor(() => reset.eval(`!document.getElementById("scope").hidden && !document.getElementById("confirm").disabled`), 15000);
    check("site reset: the review needs no optional permission", planned && !(await held(worker)).includes("browsingData"), await reset.eval(`document.getElementById("error").textContent`));
    await reset.click("#confirm");
    await waitFor(() => reset.eval(`!document.getElementById("finished").hidden`), 20000);
    const status = await reset.eval(`document.getElementById("status").textContent + document.getElementById("error").textContent`);
    const again = await open(`${SITE}/`), left = await again.eval(LEFT);
    check("site reset: the confirming click grants it, and the site's stored data is gone", /saved data and stored files cleared/.test(status) && left.stored === null, {status, left});
  }),

  // ---- an install from before the permissions moved ----
  () => session(updated, async ({load}) => {
    const manifestFile = path.join(updated, "manifest.json");
    const old = {...current, version: "0.0.1", permissions: [...current.permissions, ...MOVED, "declarativeNetRequestFeedback"],
      optional_permissions: current.optional_permissions.filter((p) => !MOVED.includes(p))};
    fs.writeFileSync(manifestFile, JSON.stringify(old));
    const before = await held((await load()).worker);
    fs.writeFileSync(manifestFile, JSON.stringify(current));
    await sleep(500);
    const {worker} = await load(), after = await held(worker);
    check("update: moved permissions stay granted and the removed one goes", MOVED.every((p) => before.includes(p) && after.includes(p)) &&
      before.includes("declarativeNetRequestFeedback") && !after.includes("declarativeNetRequestFeedback"), after);
    const copied = await copy(worker);
    check("update: Copy clean link still copies, with no prompt", copied.ok === true && copied.text === "https://shop.example/p?id=9", copied);
  }),
];
await Promise.all(parts.map((part) => part().catch((error) => { failed++; console.log(`FAIL harness — ${error.stack || error}`); })));
server.close();
fs.rmSync(work, {recursive: true, force: true});
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);

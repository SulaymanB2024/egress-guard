// Paid-placement qualification for synthetic first-party pages. The test
// labels are ground truth for the evaluator, independent of the extension.
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {DEFAULT_CHROME, launch, removeProfile, stockProfile, waitFor} from "../../tests/browser/cdp.mjs";
import {setUpCompanion} from "../lib/browser.mjs";
import {buildCompanion} from "../lib/companion.mjs";
import {startServer, html, send} from "../lib/server.mjs";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const CACHE = path.join(REPO, ".cache", "lab");
const ORIGIN = "https://research-placements.test";
const PAID = `<article class="fixture-card"><small>Sponsored</small><a href="/details"><strong data-fixture-paid>Explore a paid product</strong></a></article>`;
const ORGANIC = `<article class="fixture-card"><small>Recommended</small><a href="/details"><strong data-fixture-control>Explore an ordinary product</strong></a></article>`;

const CASES = [
  {id: "explicit-display", paid: 1, controls: 3, markup: `
    <h2 data-fixture-control>Local news story</h2>
    <aside aria-label="Advertisement" class="fixture-card"><small>Advertisement</small><p data-fixture-paid>Paid message</p></aside>
    <p data-fixture-control>The original article remains readable.</p>`},
  {id: "native-feed", paid: 1, controls: 3, markup: `
    <section class="fixture-feed">${ORGANIC}${PAID}${ORGANIC}</section>`},
  {id: "assistant-sponsored-card", paid: 1, controls: 4, markup: `
    <section class="fixture-answer"><h2 data-fixture-control>Answer and sources</h2><p data-fixture-control>An ordinary useful answer.</p>
    <a data-fixture-control href="/details">Read the source</a></section>
    <section class="fixture-card" aria-label="Sponsored"><small>Sponsored</small><p data-fixture-paid>Paid assistant recommendation</p></section>`},
  {id: "retail-sponsored-card", paid: 1, controls: 3, markup: `
    <section class="fixture-feed">
    <article class="fixture-card"><small>Organic result</small><a href="/details" data-fixture-control>Notebook, $5</a></article>
    <article class="fixture-card"><small>Sponsored</small><a href="/details" data-fixture-paid>Premium notebook, $18</a></article>
    <article class="fixture-card"><small>Organic result</small><a href="/details" data-fixture-control>Pencil case, $8</a></article></section>`},
  {id: "recovery-placement", paid: 1, controls: 3, markup: `
    <h2 data-fixture-control>Publisher's article</h2>
    <section class="fixture-card" aria-label="Advertisement"><small>Advertisement</small><p data-fixture-paid>Paid publisher message</p></section>
    <a data-fixture-control href="/details">Read subscription options</a>`},
  {id: "ordinary-sponsorship-reference", paid: 0, controls: 3, markup: `
    <article class="fixture-card"><h2 data-fixture-control>Scholarship sponsored by the university</h2><p data-fixture-control>Eligibility and application details.</p></article>`}
];

function documentFor(test) {
  return `<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Local placement fixture</title><style>
  body{font:16px system-ui;margin:16px;line-height:1.4;color:#222;background:#fff}
  main{max-width:760px;margin:auto}.fixture-card{border:1px solid #888;padding:10px;margin:8px 0}
  .fixture-card p{margin:5px 0}.fixture-feed{display:grid;gap:3px}button{padding:6px 12px}
</style><main>${test.markup}
<button id="functional-action" data-fixture-control>Continue reading</button><output id="functional-result"></output>
</main><script>document.querySelector("#functional-action").onclick = () => { document.querySelector("#functional-result").textContent = "ok"; };</script>`;
}

function fixture(req, res, url) {
  if (url.origin === ORIGIN && req.method === "GET") {
    const test = CASES.find(test => `/${test.id}` === url.pathname);
    if (test) return html(res, documentFor(test));
  }
  return send(res, 404, "text/plain");
}

function countVisible() {
  // Use actual rendered boxes and computed visibility, including inherited or
  // ancestor hides. The fixtures are small enough to fit in each viewport.
  function visible(element) {
    for (let node = element; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.display === "none" || style.visibility !== "visible" || Number(style.opacity) === 0) return false;
    }
    const box = element.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && box.bottom > 0 && box.right > 0 && box.top < innerHeight && box.left < innerWidth;
  }
  const count = selector => Array.from(document.querySelectorAll(selector)).filter(visible).length;
  const paid = count("[data-fixture-paid]");
  const controls = count("[data-fixture-control]");
  const action = document.querySelector("#functional-action");
  if (visible(action)) action.click();
  return {paid, controls, action: document.querySelector("#functional-result").textContent === "ok"};
}

async function runArm({chrome, name, level, extension, scratch, server}) {
  const profile = fs.mkdtempSync(path.join(scratch, `${name}-`));
  let browser;
  try {
    stockProfile(profile);
    const args = ["--no-proxy-server", `--ignore-certificate-errors-spki-list=${server.spki}`,
      `--host-resolver-rules=MAP research-placements.test 127.0.0.1:${server.port}, MAP * ~NOTFOUND`];
    browser = launch({bin: chrome, profile, args, timeout: 30000});
    const {cdp, evaluate} = browser;
    if (level) await setUpCompanion(browser, extension, level, []);
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    await cdp("Page.enable", {}, sessionId);
    const contexts = new Set();
    browser.on("Runtime.executionContextCreated", (params, session) => {
      if (session === sessionId && params.context.auxData?.isDefault === false) contexts.add(params.context.id);
    });
    browser.on("Runtime.executionContextsCleared", (_params, session) => {
      if (session === sessionId) contexts.clear();
    });
    await cdp("Runtime.enable", {}, sessionId);
    async function cosmeticStatus() {
      for (const contextId of contexts) {
        try {
          const reply = await cdp("Runtime.evaluate", {contextId, expression: "globalThis.__EGCosmetic?.status()?.generic", returnByValue: true}, sessionId);
          if (reply.result?.value) return reply.result.value;
        } catch {}
      }
      return null;
    }
    const rows = [];
    for (const width of [1440, 390]) {
      await cdp("Emulation.setDeviceMetricsOverride", {width, height: width === 390 ? 844 : 900, deviceScaleFactor: 1, mobile: false}, sessionId);
      for (const test of CASES) {
        const pathname = `/${test.id}`;
        await cdp("Page.navigate", {url: `${ORIGIN}${pathname}`}, sessionId);
        const ready = await waitFor(() => evaluate(sessionId, `location.pathname===${JSON.stringify(pathname)} && document.readyState==='complete'`), 15000);
        if (!ready) {
          rows.push({width, case: test.id, ads: null, expectedAds: test.paid, controls: null, expectedControls: test.controls, action: false});
          continue;
        }
        // Wait for the independent built-in cosmetic policy receipt. A page
        // loading successfully is insufficient evidence that its policy ran.
        if (level) {
          const applied = await waitFor(async () => {
            const status = await cosmeticStatus();
            return status?.available && status.on && !status.pending;
          }, 12000);
          if (!applied) {
            const status = await cosmeticStatus();
            console.log(`${name}: cosmetic policy did not qualify`, status ? {wanted: status.wanted, on: status.on, pending: status.pending, error: Boolean(status.error)} : {status: "unavailable"});
            return {version: (await cdp("Browser.getVersion")).product, rows, qualified: false};
          }
        }
        await new Promise(resolve => setTimeout(resolve, 500));
        const result = await evaluate(sessionId, `(${String(countVisible)})()`);
        rows.push({width, case: test.id, ads: result.paid, expectedAds: test.paid,
          controls: result.controls, expectedControls: test.controls, action: result.action});
      }
    }
    return {version: (await cdp("Browser.getVersion")).product, rows, qualified: true};
  } finally {
    try { if (browser) await browser.close(); } finally { await removeProfile(profile); }
  }
}

let chrome = DEFAULT_CHROME, extension, chromeOnly = false;
for (let i = 2; i < process.argv.length; i++) {
  if (process.argv[i] === "--chrome" && process.argv[i + 1]) chrome = process.argv[++i];
  else if (process.argv[i] === "--extension" && process.argv[i + 1]) extension = path.resolve(process.argv[++i]);
  else if (process.argv[i] === "--chrome-only") chromeOnly = true;
  else throw new Error(`unknown or incomplete option: ${process.argv[i]}`);
}
fs.mkdirSync(CACHE, {recursive: true});
if (!chromeOnly && !extension) extension = buildCompanion({repo: REPO, cacheDir: CACHE, log: console.log}).chrome;
const scratch = fs.mkdtempSync(path.join(CACHE, "visible-ads-"));
const server = await startServer({certDir: path.join(scratch, "cert"), handle: fixture});
try {
  const configs = [{name: "chrome"}];
  if (!chromeOnly) configs.push({name: "standard", level: "standard"}, {name: "strict", level: "strict"});
  for (const config of configs) {
    const {version, rows, qualified} = await runArm({chrome, extension, scratch, server, ...config});
    console.log(`${config.name} (${version})`);
    console.table(rows);
    if (!qualified || rows.some(row => row.ads === null || row.controls !== row.expectedControls || !row.action)) process.exitCode = 1;
    if (config.name === "chrome" && rows.some(row => row.ads !== row.expectedAds)) process.exitCode = 1;
  }
} finally {
  await server.close();
  await removeProfile(scratch);
}

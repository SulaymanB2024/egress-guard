// Native Chrome regression for the cosmetic lane. All traffic is a local,
// throwaway fixture; no personal profile or external sites are contacted.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists, FILTER_LISTS} from "../../../scripts/build-browser.mjs";
import {launch, stockProfile, removeProfile, DEFAULT_CHROME, sleep} from "../support/cdp.mjs";
import {setUpCompanion} from "../../../lab/lib/browser.mjs";

const here = path.dirname(fileURLToPath(import.meta.url)), cache = path.join(here, "../../../.cache");
fs.mkdirSync(cache, {recursive: true});
const work = fs.mkdtempSync(path.join(cache, "cosmetic-native-")), profile = path.join(work, "profile");
fs.mkdirSync(profile); stockProfile(profile);
const text = [
  // A synthetic disclosure isolates list execution from the separate native
  // paid-placement classifier, which legitimately hides "Sponsored" on both
  // sites even without a scoped procedural rule.
  "site-a.test#?#.paid-card:has(> .label:has-text(/^Fixture disclosure$/))",
  "site-a.test#?#.badge:has-text(Ad label):upward(.offer):remove()",
  "site-a.test#?#.fixed-card:matches-css(position: fixed):has-text(Advertisement)",
  "site-a.test#?#.slide-ad-wrapper:has-text(/^Advertisement$/)",
  "##.ambiguous",
].join("\n") + "\n";
const source = {...FILTER_LISTS.find(s => s.id === "easylist"), name: "Synthetic cosmetic fixture", url: "fixture://cosmetic-native",
  stale: false, version: "fixture", fetched_at: Date.now() / 1000, sha256: crypto.createHash("sha256").update(text).digest("hex")};
const out = path.join(work, "dist");
build({out, lists: loadLists(path.join(here, "../fixtures/feeds"), {allowSmall: true, allowMissing: true}), filters: {easylist: {text, source}}});
const markup = `<!doctype html><title>Cosmetic native fixture</title>
<header><nav><a id="nav" class="ambiguous" href="/news">News</a></nav></header>
<main id="main"><h1>Article stays</h1>
<div class="paid-card" id="paid"><span class="label" id="label">Fixture disclosure</span><a href="/ad">Offer</a></div>
<div class="paid-card" id="organic"><span class="label">Editorial</span><a href="/story">Story</a></div>
<div class="offer" id="upward"><span class="badge">Ad label</span>Paid placement</div>
<div class="offer" id="checkout"><span class="badge">Ad label</span><form><button>Checkout</button></form></div>
<div id="reserve" style="min-height:240px"><div><iframe src="https://sub.doubleclick.net/ad"></iframe></div><span>Advertisement</span></div>
<div id="login" style="min-height:100px"><iframe src="/frame?ref=doubleclick.net"></iframe></div>
<div class="fixed-card" id="overlay" style="position:fixed;bottom:0">Advertisement</div>
<div class="slide-ad-wrapper" id="repeat-blank" style="height:150px">Advertisement</div>
<div class="slide-ad-wrapper" id="repeat-protected"><form><button>Checkout</button></form></div>
</main>`;
const server = http.createServer((req, res) => {
  res.writeHead(200, {"content-type": "text/html"});
  res.end(req.url.startsWith("/frame") ? "<p>Account frame</p>" : markup);
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const bin = process.argv.includes("--chrome") ? process.argv[process.argv.indexOf("--chrome") + 1] : DEFAULT_CHROME;
const browser = launch({bin, profile, args: ["--host-resolver-rules=MAP site-a.test 127.0.0.1, MAP site-b.test 127.0.0.1, MAP * ~NOTFOUND", "--no-proxy-server"], timeout: 45000});
try {
  await browser.cdp("Browser.getVersion");
  await setUpCompanion(browser, path.join(out, "chrome"), "standard", []);
  const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
  const page = (await browser.cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
  let contentContext = null;
  browser.on("Runtime.executionContextCreated", (p, s) => { if (s === page && p.context.name.includes("Flypaper")) contentContext = p.context.id; });
  browser.on("Runtime.executionContextsCleared", (_, s) => { if (s === page) contentContext = null; });
  await browser.cdp("Runtime.enable", {}, page);
  await browser.cdp("Page.enable", {}, page);
  const state = () => browser.evaluate(page, `Object.fromEntries(["paid","organic","upward","checkout","reserve","login","overlay","nav","main","repeat-blank","repeat-protected"].map(id=>[id,document.getElementById(id)?getComputedStyle(document.getElementById(id)).display!=="none":null]))`);
  const until = async (predicate, label) => {
    const end = Date.now() + 45000;
    let last;
    while (Date.now() < end) {
      last = await state().catch(() => null);
      if (last && predicate(last)) { console.log("PASS", label); return last; }
      await sleep(250);
    }
    const diagnostics = contentContext && await browser.cdp("Runtime.evaluate", {contextId: contentContext, expression: "globalThis.__EGCosmetic?.status()", returnByValue: true}, page).catch(() => null);
    throw new Error(`${label}: ${JSON.stringify(last)}; content status ${JSON.stringify(diagnostics?.result?.value || "unavailable")}`);
  };
  await browser.cdp("Page.navigate", {url: `http://site-a.test:${port}/`}, page);
  const actual = await until(s => ["paid","upward","reserve","overlay","repeat-blank"].every(id=>s[id]===false), "native nested text, upward, style and ad reservation hide");
  for (const id of ["organic","checkout","login","nav","main","repeat-protected"]) assert.equal(actual[id], true, id);
  console.log("PASS organic, navigation, login and checkout remain visible");
  assert.equal(await browser.evaluate(page, "Boolean(document.getElementById('upward'))"), true, "remove stays reversible");
  await browser.evaluate(page, "document.getElementById('label').textContent='Editorial'");
  await until(s => s.paid === true, "text mutation restores the formerly sponsored card");
  await browser.cdp("Page.navigate", {url: `http://site-b.test:${port}/`}, page);
  await until(s => s.paid === true && s.upward === true && s.overlay === true && s.reserve === false && s['repeat-blank'] === true, "procedural rules do not leak to unrelated site");
} finally {
  await browser.close(); await removeProfile(profile);
  await new Promise(resolve => server.close(resolve)); fs.rmSync(work, {recursive: true, force: true});
}

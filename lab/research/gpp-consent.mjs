// Qualify stored consent at a loopback HTTP receiver with two disposable Chrome
// profiles and an ordinary reject button. All cookies are fixed synthetic test
// values. Only comparison results and the worker's consent status are emitted.
// Run: node lab/research/gpp-consent.mjs --before DIR --extension DIR
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {attachWorker, launch, removeProfile, stockProfile, waitFor, waitForBackground} from "../../tests/browser/cdp.mjs";
import {cookie} from "../lib/server.mjs";

const CACHE = fileURLToPath(new URL("../../.cache/lab/", import.meta.url));
const NECESSARY = "groups=C0001%3A1%2CC0002%3A0%2CC0004%3A0";
const ACCEPTED = "groups=C0001%3A1%2CC0002%3A1%2CC0004%3A0";
// Pinned IAB GppModel and UsNat fixtures (see consent-verify.test.cjs).
const NO_OPT_OUT = "DBABLA~BVQqAAAAAgA.QA";
const OPTED_OUT = "DBABLA~CVVVkkkkkpFY.YA";
const FUNCTIONAL = "lab-functional-value";
const CASES = [
  {name: "contradiction", gpp: NO_OPT_OUT, banner: true},
  {name: "compatible", gpp: OPTED_OUT, banner: true},
  {name: "gpp-only", gpp: OPTED_OUT},
  {name: "stored-acceptance", gpp: NO_OPT_OUT, groups: ACCEPTED},
];
const host = ({name}) => `consent-${name}.test`;
const casesByHost = new Map(CASES.map((fixture) => [host(fixture), fixture]));

function banner() {
  return `<div id="cookie-banner" class="cookie-consent-banner" role="dialog" aria-label="Cookie consent"
style="position:fixed;bottom:0;left:0;right:0;padding:16px;background:#fff;border-top:1px solid #000;z-index:9999">
<p>We use cookies to improve your experience and for analytics and advertising. You can accept or reject them.</p>
<button id="accept" onclick="window.__choice='accept';this.parentElement.remove()">Accept all cookies</button>
<button id="reject" onclick="document.cookie='OptanonConsent=${NECESSARY}; Path=/';window.__choice='reject';this.parentElement.remove()">Reject all</button>
</div>`;
}

async function withReceiver(run) {
  const receipts = new Map();
  const server = http.createServer((req, res) => {
    const fixture = casesByHost.get((req.headers.host || "").split(":")[0]);
    const url = new URL(req.url, "http://fixture");
    if (!fixture) { res.writeHead(404).end(); return; }
    if (url.pathname === "/receipt") {
      const expectedGroups = fixture.banner || fixture.groups ? NECESSARY : null;
      receipts.set(fixture.name, {
        gppUnchanged: cookie(req, "OTGPPConsent") === fixture.gpp,
        groupsCorrect: cookie(req, "OptanonConsent") === expectedGroups,
        functionalUnchanged: cookie(req, "eg_gpp_functional") === FUNCTIONAL,
      });
      res.writeHead(200, {"cache-control": "no-store"}).end("OK");
      return;
    }
    if (url.pathname !== "/") { res.writeHead(404).end(); return; }
    const cookies = [
      `OTGPPConsent=${fixture.gpp}; Path=/; HttpOnly; SameSite=Lax`,
      `eg_gpp_functional=${FUNCTIONAL}; Path=/; SameSite=Lax`,
    ];
    if (fixture.groups) cookies.push(`OptanonConsent=${fixture.groups}; Path=/; SameSite=Lax`);
    res.writeHead(200, {"content-type": "text/html; charset=utf-8", "cache-control": "no-store", "set-cookie": cookies});
    res.end(`<!doctype html><title>Consent fixture</title><p>Article text.</p>${fixture.banner ? banner() : ""}`);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    return await run(server.address().port, receipts);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function observe(extension, port, receipts, candidate) {
  fs.mkdirSync(CACHE, {recursive: true});
  const profile = fs.mkdtempSync(path.join(CACHE, "research-gpp-"));
  stockProfile(profile);
  const mapping = [...casesByHost.keys()].map((name) => `MAP ${name} 127.0.0.1`).concat("MAP * ~NOTFOUND").join(", ");
  const browser = launch({profile, timeout: 30000, args: ["--no-proxy-server", "--disable-quic", `--host-resolver-rules=${mapping}`]});
  try {
    await browser.cdp("Browser.getVersion");
    const {id} = await browser.cdp("Extensions.loadUnpacked", {path: extension});
    const worker = await attachWorker(browser.cdp, id, {tries: 150});
    if (!worker) throw new Error("companion background unavailable");
    await waitForBackground(browser, worker.sessionId, {timeout: 30000});
    const read = (sessionId, expression) => browser.evaluate(sessionId, expression);
    const rows = [];
    for (const fixture of CASES) {
      const url = `http://${host(fixture)}:${port}/`;
      const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
      try {
        const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true});
        await browser.cdp("Page.enable", {}, sessionId);
        await browser.cdp("Page.navigate", {url}, sessionId);
        const status = () => read(worker.sessionId, `chrome.storage.session.get(null).then(r => Object.entries(r)
          .filter(([key,value]) => key.startsWith("consent:") && value.url === ${JSON.stringify(url)})
          .map(([,value]) => ({state:value.state, verified:value.verified, confirmed:!!value.confirmed, fixed:value.fixed, tools:value.tools}))[0] || null)`);
        let entry;
        const ready = await waitFor(async () => {
          entry = await status();
          if (!entry?.verified) return false;
          if (!fixture.banner) return true;
          if (entry.state !== "rejected" || !entry.tools?.includes("OneTrust: rejected")) return false;
          // Require a read-back of the groups saved by the real Reject button,
          // and for the positive controls the normal confirmed-prompt path.
          if (fixture.name === "contradiction" && candidate) {
            if (!entry.tools.includes("OneTrust GPP: unknown")) return false;
          } else if (!entry.confirmed) return false;
          return await read(sessionId, "window.__choice") === "reject";
        }, 20000);
        if (!ready) throw new Error(`unqualified ${fixture.name}: ${JSON.stringify(entry)}`);
        // Let an actual page with the returned consent state make a subsequent
        // same-origin request. The server compares the received cookies.
        receipts.delete(fixture.name);
        assert.equal(await read(sessionId, "fetch('/receipt',{cache:'no-store'}).then(r=>r.ok)"), true, fixture.name);
        const receipt = receipts.get(fixture.name);
        assert.ok(receipt && Object.values(receipt).every(Boolean), `receiver control failed for ${fixture.name}`);
        rows.push({name: fixture.name, ...entry, receipt});
      } finally {
        await browser.cdp("Target.closeTarget", {targetId}).catch(() => {});
      }
    }
    return rows;
  } finally {
    await browser.close();
    await removeProfile(profile);
  }
}

function qualify(rows, candidate) {
  const byName = new Map(rows.map((row) => [row.name, row]));
  const contradiction = byName.get("contradiction");
  assert.equal(contradiction.verified, candidate ? "unknown" : "rejected");
  assert.equal(contradiction.confirmed, !candidate);
  const compatible = byName.get("compatible");
  assert.equal(compatible.verified, "rejected");
  assert.equal(compatible.confirmed, true);
  const alone = byName.get("gpp-only");
  assert.equal(alone.verified, "unknown");
  assert.equal(alone.confirmed, false);
  const accepted = byName.get("stored-acceptance");
  assert.equal(accepted.verified, "accepted");
  assert.ok(accepted.fixed >= 1);
}

const args = process.argv.slice(2);
function extensionArgument(name) {
  const index = args.indexOf(name);
  if (index < 0 || !args[index + 1]) throw new Error(`${name} requires a built Chrome extension directory`);
  const dir = path.resolve(args[index + 1]);
  assert.ok(fs.existsSync(path.join(dir, "manifest.json")), `missing manifest: ${dir}`);
  return dir;
}

const before = extensionArgument("--before");
const candidate = extensionArgument("--extension");
try {
  await withReceiver(async (port, receipts) => {
    const first = await observe(before, port, receipts, false);
    console.log(JSON.stringify({arm: "before", cases: first}, null, 2));
    qualify(first, false);
    const second = await observe(candidate, port, receipts, true);
    console.log(JSON.stringify({arm: "candidate", cases: second}, null, 2));
    qualify(second, true);
  });
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}

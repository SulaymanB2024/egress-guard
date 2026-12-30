// A public, read-only fingerprint demo. Compare the visible aggregate
// measurements in honest headless profiles. Off-origin page requests are
// denied; no sign-in interaction, profile data, raw reading or hash is retained.
// This is not a bot/fraud-check test or a browser-wide routing audit.
// node tests/browser/native/fingerprint-demo.mjs --extension /built/chrome [--proxy http://127.0.0.1:17982]
//   [--brave '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser']
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitFor, waitForBackground, stockProfile, removeProfile, DEFAULT_CHROME} from "../support/cdp.mjs";
import {fixtureTargets} from "../fingerprint/targets.mjs";
import {RENDER_FLAGS} from "../fingerprint/render-policy.mjs";

const URL_DEMO = "https://sulayman-bowles.dev/fingerprint";
const OWNER_ORIGIN = new URL(URL_DEMO).origin;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

function options(args) {
  const out = {chrome: DEFAULT_CHROME};
  const seen = new Set();
  for (let i = 0; i < args.length; i++) {
    const key = args[i];
    assert(["--chrome", "--extension", "--proxy", "--brave"].includes(key) && !seen.has(key) && args[i + 1], `Unknown or incomplete option: ${key}`);
    seen.add(key); out[key.slice(2)] = args[++i];
  }
  assert(out.extension && fs.existsSync(path.join(out.extension, "manifest.json")), "Supply the built Standard companion (--extension)");
  if (out.brave) assert(fs.existsSync(out.brave), "Supply an existing Brave binary; do not install or alter it for the demo");
  if (out.proxy) {
    const proxy = new URL(out.proxy);
    assert(proxy.protocol === "http:" && proxy.hostname === "127.0.0.1" && !proxy.username && !proxy.password && proxy.port, "Only a local HTTP proxy is accepted");
  }
  return out;
}

async function run(opt) {
  const cache = path.join(root, ".cache"); fs.mkdirSync(cache, {recursive: true});
  const work = fs.mkdtempSync(path.join(cache, "fingerprint-demo-"));
  const key = crypto.randomBytes(32), privateRows = {}, output = {};
  try {
    for (const arm of ["chrome", "standard", ...(opt.brave ? ["brave"] : [])]) {
      const profile = path.join(work, arm); fs.mkdirSync(profile); stockProfile(profile);
      let browser;
      try {
        browser = launch({bin: arm === "brave" ? opt.brave : opt.chrome, profile, detached: false, timeout: 90000, args: [
          ...RENDER_FLAGS, ...(opt.proxy ? [`--proxy-server=${opt.proxy}`] : []), "--disable-quic", "--window-size=1440,900",
          "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        ]});
        const {cdp, evaluate} = browser;
        let extensionId;
        if (arm === "standard") {
          extensionId = (await cdp("Extensions.loadUnpacked", {path: path.resolve(opt.extension)})).id;
          const worker = await attachWorker(cdp, extensionId); assert(worker, "Companion did not start");
          await waitForBackground(browser, worker.sessionId);
        }
        const targets = await fixtureTargets(browser, extensionId);
        const {targetId} = await cdp("Target.createTarget", {url: "about:blank", background: true});
        const sessionId = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
        let mainStatus = null, offOriginDenied = 0, pageExceptions = 0;
        await cdp("Network.enable", {}, sessionId);
        await cdp("Runtime.enable", {}, sessionId);
        browser.on("Network.responseReceived", (event, source) => {
          if (source === sessionId && event.type === "Document" && event.response.url === URL_DEMO) mainStatus = event.response.status;
        });
        browser.on("Runtime.exceptionThrown", (_event, source) => { if (source === sessionId) pageExceptions++; });
        // Fail closed for off-origin HTTP(S) from the demo's page. In particular,
        // a public sign-in/embedded endpoint is not part of this comparison.
        await cdp("Fetch.enable", {patterns: [{urlPattern: "http*"}]}, sessionId);
        browser.on("Fetch.requestPaused", (event, source) => {
          if (source !== sessionId) return;
          let allowed = false;
          try { allowed = new URL(event.request.url).origin === OWNER_ORIGIN; } catch {}
          if (!allowed) offOriginDenied++;
          void cdp(allowed ? "Fetch.continueRequest" : "Fetch.failRequest", {requestId: event.requestId,
            ...(allowed ? {} : {errorReason: "BlockedByClient"})}, sessionId).catch(() => {});
        });
        const navigation = await cdp("Page.navigate", {url: URL_DEMO}, sessionId);
        await targets.activate(sessionId);
        const completed = !navigation.errorText && await waitFor(() => evaluate(sessionId,
          "location.href.startsWith('https://sulayman-bowles.dev/fingerprint') && ['measured','failed'].includes(document.documentElement.dataset.fp)"), 60000, 500);
        const ready = completed && await evaluate(sessionId, `document.documentElement.dataset.fp === 'measured' && Boolean(document.querySelector('[data-fp="answer"] strong') && document.querySelector('[data-fp="ledger"] tr th[scope=row]'))`);
        if (!ready) {
          // A public challenge or failure is an inconclusive test, not a reason
          // to mask the browser or try to pass the challenge. Print booleans and
          // status only; the page text, network identifiers and values stay local.
          const diagnostics = await evaluate(sessionId, `({atOwner:location.origin===${JSON.stringify(OWNER_ORIGIN)},
            answerPresent:!!document.querySelector('[data-fp="answer"]'), ledgerPresent:!!document.querySelector('[data-fp="ledger"]'),
            tableRows:document.querySelectorAll('[data-fp="ledger"] tr').length, readyState:document.readyState,
            measurementState:['measured','measuring','failed'].includes(document.documentElement.dataset.fp)?document.documentElement.dataset.fp:null,
            challenge:/just a moment|access denied|are you a robot|verify you are human/i.test(document.title)})`).catch(() => ({}));
          throw new Error(`${arm}: demo summary unavailable ${JSON.stringify({mainStatus, navigationFailed: Boolean(navigation.errorText), offOriginDenied, pageExceptions, ...diagnostics})}`);
        }
        const reading = await evaluate(sessionId, `(() => {
          const bits = document.querySelector('[data-fp="answer"] strong')?.textContent?.match(/([0-9.,]+)\\s*bits?\\b/i)?.[1];
          const count = document.querySelector('[data-fp="print-caption"]')?.textContent?.match(/([0-9,]+)\\s*readings?\\b/i)?.[1];
          const rows = [...document.querySelectorAll('[data-fp="ledger"] tr')].filter(r => r.querySelector('th[scope=row]') && r.querySelector('td'))
            .map(r => [r.querySelector('th').textContent.trim(), r.querySelector('td').textContent]);
          return {bits: bits ? Number(bits.replaceAll(',','')) : null, count: count ? Number(count.replaceAll(',','')) : null, rows};
        })()`);
        assert(Number.isFinite(reading?.bits) && Number.isFinite(reading?.count) && Array.isArray(reading?.rows) && reading.rows.length > 0,
          `${arm}: aggregate readings unavailable`);
        privateRows[arm] = new Map(reading.rows.map(([label, value]) => [label, crypto.createHmac("sha256", key).update(String(value)).digest("hex")]));
        assert(privateRows[arm].size === reading.rows.length, `${arm}: duplicate visible reading labels`);
        output[arm] = {qualification: "PASS", estimatedBits: reading.bits, printReadings: reading.count, tableReadings: reading.rows.length};
      } catch (error) {
        privateRows[arm]?.clear(); delete privateRows[arm];
        const message = String(error.message || "");
        output[arm] = {qualification: "INCOMPLETE", detail: message.startsWith(`${arm}:`) ? message : "Browser or navigation unavailable"};
      } finally {
        if (browser) await browser.close();
        await removeProfile(profile);
      }
    }
    function compare(arm) {
      const a = privateRows.chrome, b = privateRows[arm];
      if (!a || !b) return null;
      const common = [...a.keys()].filter(label => b.has(label));
      return {sameVisibleValues: common.filter(label => a.get(label) === b.get(label)).length,
        differentVisibleValues: common.filter(label => a.get(label) !== b.get(label)).length,
        chromeOnly: a.size - common.length, comparedOnly: b.size - common.length};
    }
    const result = {...output, comparison: compare("standard"), ...(opt.brave ? {nativeBraveComparison: compare("brave")} : {}),
      scope: "fresh headless profiles; off-origin page HTTP(S) denied"};
    console.log(JSON.stringify(result));
    return result.comparison ? 0 : 1;
  } finally {
    key.fill(0); for (const rows of Object.values(privateRows)) rows.clear();
    fs.rmSync(work, {recursive: true, force: true});
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = await run(options(process.argv.slice(2))); }
  catch (error) { console.error(String(error.message || error)); process.exitCode = 1; }
}

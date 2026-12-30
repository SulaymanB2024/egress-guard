// Native marketing-fingerprint receiver qualification. Always use disposable
// headless Chrome profiles and local TLS fixtures; never call real collectors.
// node tests/browser/native/fingerprint-network.mjs --extension /built/chrome
//   [--before /built/before/chrome] [--require-covered] [--out /new/report.json]
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitFor, waitForBackground, removeProfile, stockProfile, DEFAULT_CHROME} from "../support/cdp.mjs";
import {startServer} from "../../../lab/lib/server.mjs";
import {fixtureTargets} from "../fingerprint/targets.mjs";
import {CASES, PUBLISHERS, HOSTS, MARKER, classifyObservation, qualifyNetwork, routeCase} from "../fingerprint/network-cases.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

function options(args) {
  const result = {chrome: DEFAULT_CHROME, requireCovered: false};
  const seen = new Set();
  for (let i = 0; i < args.length; ++i) {
    const arg = args[i];
    assert(!seen.has(arg), `Duplicate option: ${arg}`); seen.add(arg);
    if (arg === "--require-covered") result.requireCovered = true;
    else {
      assert(["--extension", "--before", "--out", "--chrome"].includes(arg) && args[i + 1], `Unknown or incomplete option: ${arg}`);
      result[arg.slice(2)] = path.resolve(args[++i]);
    }
  }
  assert(result.extension, "Supply the built Standard companion directory (--extension)");
  for (const directory of [result.extension, result.before].filter(Boolean)) assert(fs.existsSync(path.join(directory, "manifest.json")), "Missing companion manifest");
  if (result.out) assert(!fs.existsSync(result.out), "Refusing to overwrite an existing report");
  return result;
}

// This function executes only against our fixture. Its requests contain the
// fixed synthetic marker, never any measured browser or user attributes.
async function exercise(cases, journey, marker) {
  const results = {};
  const canvas = document.createElement("canvas"); canvas.width = canvas.height = 2;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#336699"; ctx.fillRect(0, 0, 2, 2);
  const pixel = [...ctx.getImageData(0, 0, 1, 1).data];
  const canvasOk = pixel.join(",") === "51,102,153,255";
  window.__fixtureExecutions = [];
  for (const c of cases) {
    const url = `https://${c.host}${c.path}?journey=${encodeURIComponent(journey)}`;
    if (c.kind === "script") {
      results[c.id] = await new Promise(resolve => {
        const node = document.createElement("script");
        const timeout = setTimeout(() => {node.remove(); resolve({finished: false, executed: false});}, 5000);
        const finish = () => {clearTimeout(timeout); node.remove(); resolve({finished: true, executed: window.__fixtureExecutions.includes(c.id)});};
        node.onload = finish; node.onerror = finish; node.src = url; document.head.append(node);
      });
    } else {
      try {
        const response = await fetch(url, {method: "POST", body: marker, cache: "no-store", signal: AbortSignal.timeout(5000)});
        results[c.id] = {finished: true, executed: response.ok && await response.text() === marker};
      } catch (error) {
        results[c.id] = {finished: error.name !== "TimeoutError" && error.name !== "AbortError", executed: false};
      }
    }
  }
  return {canvasOk, results};
}

async function run(opt) {
  const cache = path.join(root, ".cache"); fs.mkdirSync(cache, {recursive: true});
  const work = fs.mkdtempSync(path.join(cache, "fingerprint-network-"));
  const hits = [], armRows = {}, checks = []; let browser, server;
  const cacheHeader = {"cache-control": "no-store", "access-control-allow-origin": "*"};
  try {
    server = await startServer({certDir: path.join(work, "cert"), handle: async (req, res, url) => {
      if (PUBLISHERS.includes(url.hostname) && url.pathname === "/fixture") {
        res.writeHead(200, {...cacheHeader, "content-type": "text/html; charset=utf-8"});
        return res.end("<!doctype html><title>Owned fingerprint receiver fixture</title><p id='fixture-ready'>ready</p>");
      }
      const c = routeCase(url.hostname, url.pathname, req.method);
      const journey = url.searchParams.get("journey");
      if (!c || !/^[a-f0-9-]{36}$/.test(journey || "")) { res.writeHead(404); return res.end(); }
      // Store only test case and random in-run journey name. No request headers,
      // identifier, URL query beyond the fixture token, or actual body is logged.
      if (c.kind === "post") {
        let size = 0, body = "";
        for await (const chunk of req) { size += chunk.length; if (size <= 64) body += chunk.toString(); }
        if (size > 64 || body !== MARKER) { res.writeHead(400); return res.end(); }
      }
      hits.push({id: c.id, journey});
      if (c.kind === "script") {
        res.writeHead(200, {...cacheHeader, "content-type": "application/javascript"});
        return res.end(`window.__fixtureExecutions.push(${JSON.stringify(c.id)});`);
      }
      res.writeHead(200, {...cacheHeader, "content-type": "text/plain"}); res.end(MARKER);
    }});
    for (const [arm, extension] of [["chrome", null], ...(opt.before ? [["standard-before", opt.before]] : []), ["standard", opt.extension]]) {
      armRows[arm] = [];
      for (const fresh of [false, true]) {
        const profile = path.join(work, `${arm}-${fresh ? "fresh" : "initial"}`); fs.mkdirSync(profile); stockProfile(profile);
        try {
          // Exact local hosts only. No automation-masking flags, UA overrides,
          // visitor identity manipulation or connection to the owner's profile.
          browser = launch({bin: opt.chrome, profile, detached: false, timeout: 60000, args: [
            `--host-resolver-rules=${HOSTS.map(h => `MAP ${h} 127.0.0.1:${server.port}`).join(", ")}, MAP * ~NOTFOUND`,
            `--ignore-certificate-errors-spki-list=${server.spki}`, "--no-proxy-server", "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--window-size=1440,900",
          ]});
          const {cdp, evaluate} = browser;
          let extensionId, popup;
          if (extension) {
            extensionId = (await cdp("Extensions.loadUnpacked", {path: extension})).id;
            const worker = await attachWorker(cdp, extensionId); assert(worker, "Companion did not start");
            await waitForBackground(browser, worker.sessionId);
          }
          const targets = await fixtureTargets(browser, extensionId);
          async function newPage(url) {
            const {targetId} = await cdp("Target.createTarget", {url, background: true});
            return (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
          }
          const session = await newPage("about:blank");
          await cdp("Network.enable", {}, session);
          const requests = new Map(), blocked = new Set();
          browser.on("Network.requestWillBeSent", (event, source) => {
            if (source === session) requests.set(event.requestId, event.request.url);
          });
          browser.on("Network.loadingFailed", (event, source) => {
            if (source === session && event.errorText === "net::ERR_BLOCKED_BY_CLIENT") blocked.add(requests.get(event.requestId));
          });
          async function journey(name, index) {
            const token = crypto.randomUUID(), publisher = PUBLISHERS[index];
            blocked.clear(); requests.clear();
            await cdp("Page.navigate", {url: `https://${publisher}/fixture?journey=${token}`}, session);
            await targets.activate(session);
            assert(await waitFor(() => evaluate(session, `location.hostname === ${JSON.stringify(publisher)} && document.getElementById('fixture-ready')?.textContent === 'ready'`), 12000), "Fixture not ready");
            const result = await evaluate(session, `(${exercise.toString()})(${JSON.stringify(CASES)},${JSON.stringify(token)},${JSON.stringify(MARKER)})`);
            checks.push({arm, journey: name, canvas: result?.canvasOk === true});
            for (const c of CASES) {
              const url = `https://${c.host}${c.path}?journey=${token}`;
              const received = hits.some(hit => hit.id === c.id && hit.journey === token);
              const status = classifyObservation({received, executed: result?.results?.[c.id]?.executed, finished: result?.results?.[c.id]?.finished, blocked: blocked.has(url)});
              armRows[arm].push({journey: name, id: c.id, status});
            }
          }
          async function pause(type) {
            // Use the existing popup's trusted message path, not a stand-in
            // setting nor a forged page message. The next navigation re-applies.
            if (!popup) popup = await newPage(`chrome-extension://${extensionId}/popup.html`);
            assert(await waitFor(() => evaluate(popup, "Boolean(chrome?.runtime?.sendMessage)"), 10000), "Popup context not ready");
            const result = await evaluate(popup, `chrome.runtime.sendMessage(${JSON.stringify({type, tabUrl: `https://${PUBLISHERS[0]}/fixture`})})`);
            assert(result?.ok && (type !== "pause-site" || Number.isFinite(result.until)), "Site control not applied");
          }
          if (fresh) await journey("fresh-a", 0);
          else {
            await journey("initial-a", 0); await journey("initial-b", 1);
            if (extension) {
              await pause("pause-site"); await journey("paused-a", 0); await journey("other-site-b", 1);
              await pause("resume-site"); await journey("resumed-a", 0);
            }
          }
        } finally {
          if (browser) { await browser.close(); browser = null; }
          await removeProfile(profile);
        }
      }
      const count = name => armRows[arm].filter(row => row.status === name).length;
      console.log(`${arm}: ${count("DELIVERED")} delivered, ${count("BLOCKED")} blocked, ${count("UNKNOWN")} unknown`);
    }
    const assessment = qualifyNetwork(armRows, {requireCovered: opt.requireCovered});
    for (const c of checks.filter(c => !c.canvas)) assessment.failures.push(`${c.arm}/${c.journey}: canvas functional control failed`);
    assessment.qualified = assessment.failures.length === 0;
    const report = {schema: 1, arms: armRows, canvasControls: checks, ...assessment};
    if (opt.out) fs.writeFileSync(opt.out, JSON.stringify(report, null, 2) + "\n", {flag: "wx", mode: 0o600});
    console.log(JSON.stringify({qualified: assessment.qualified, failures: assessment.failures, marketingGaps: assessment.gaps}));
    return assessment.qualified ? 0 : 1;
  } finally {
    if (browser) await browser.close();
    if (server) await server.close();
    fs.rmSync(work, {recursive: true, force: true});
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = await run(options(process.argv.slice(2))); }
  catch (error) { console.error(String(error.message || error)); process.exitCode = 1; }
}

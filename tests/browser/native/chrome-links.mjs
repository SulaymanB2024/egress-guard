// Run against a built folder, never the live profile. Input.dispatchMouseEvent
// produces real trusted clicks. The driver disables network pings, so measure
// ping *attributes* here, without claiming a wire-level blocking result.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import os from "node:os";
import {launch, attachWorker, waitFor, waitForBackground, removeProfile} from "../support/cdp.mjs";

const option = name => { const i = process.argv.indexOf(name); return i < 0 ? null : process.argv[i + 1]; };
const extension = option("--extension"), bin = option("--chrome");
assert(extension, "node tests/browser/native/chrome-links.mjs --extension /path/to/built/chrome [--chrome PATH]");
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "eg-links-"));
const server = http.createServer((req, res) => {
  res.writeHead(200, {"Content-Type": "text/html", "Cache-Control": "no-store"});
  res.end("<!doctype html><title>Owned link fixture</title><main id='fixture'></main>");
});
const tests = [], token = "4f9a1c7e2b8d";
let browser;
try {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const origin = "http://publisher.example:" + server.address().port;
  browser = launch({profile, ...(bin ? {bin} : {}), detached: false,
    args: ["--no-proxy-server", "--disable-quic", "--host-resolver-rules=MAP publisher.example 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]});
  const {cdp, evaluate} = browser;
  console.log("Browser", (await cdp("Browser.getVersion")).product);
  const {id} = await cdp("Extensions.loadUnpacked", {path: path.resolve(extension)});
  const sw = await attachWorker(cdp, id);
  assert(sw, "No extension background worker");
  await waitForBackground(browser, sw.sessionId);
  const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
  const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
  await cdp("Page.navigate", {url: origin + "/fixture"}, page);
  const onPage = expr => evaluate(page, expr), worker = expr => evaluate(sw.sessionId, expr);
  assert(await waitFor(() => onPage("document.querySelector('#fixture') !== null")), "fixture page missing");
  const tab = await worker("chrome.tabs.query({url:'http://publisher.example/*'}).then(t=>t[0].id)");
  const guard = message => worker(`chrome.tabs.sendMessage(${tab}, ${JSON.stringify(message)})`);
  assert(await waitFor(async () => (await guard({type: "guard-status"})).enabled), "page guard disabled");
  const run = async (name, tree, href, expected, enabled = true) => {
    const point = await onPage(`(() => {
      const stage = document.getElementById("fixture");
      stage.replaceChildren();
      const host = document.createElement("div"); stage.append(host);
      const root = ${JSON.stringify(tree)} === "plain" ? host : host.attachShadow({mode: "open"});
      const anchor = document.createElement("a"); anchor.href = ${JSON.stringify(href)}; anchor.setAttribute("ping", "/audit");
      const label = document.createElement("span"); label.textContent = "Read article";
      if (${JSON.stringify(tree)} === "slotted") { host.append(label); anchor.append(document.createElement("slot")); }
      else anchor.append(label);
      root.append(anchor); window.fixtureClick = null;
      anchor.addEventListener("click", e => {
        e.preventDefault();
        window.fixtureClick = {trusted: e.isTrusted, href: anchor.href, ping: anchor.getAttribute("ping")};
      });
      const rect = label.getBoundingClientRect(); return {x: rect.left + rect.width/2, y: rect.top + rect.height/2};
    })()`);
    for (const type of ["mousePressed", "mouseReleased"]) await cdp("Input.dispatchMouseEvent", {type, ...point, button: "left", clickCount: 1}, page);
    const result = await onPage("window.fixtureClick");
    const ok = result?.trusted && result.href === expected && result.ping === (enabled ? null : "/audit");
    tests.push({name, ok});
    console.log(ok ? "PASS" : "FAIL", name, ok ? "" : JSON.stringify(result));
  };
  const dest = "https://shop.example/read?id=1";
  for (const tree of ["plain", "shadow", "slotted"]) {
    await run(tree + " known tracker", tree, dest + "&fbclid=click", dest);
    await run(tree + " unknown token", tree, dest + "&novel_uid=" + token, dest);
    await run(tree + " functional key", tree, dest + "&product_id=" + token + "&fbclid=click", dest + "&product_id=" + token);
    await run(tree + " signed link", tree, dest + "&signature=x&fbclid=click", dest + "&signature=x&fbclid=click");
    await run(tree + " same site", tree, origin + "/next?novel_uid=" + token, origin + "/next?novel_uid=" + token);
  }
  const managed = await worker("({quarantine: EGParamData.quarantined, exempt: EGParams.GLOBAL.includes('utm_campaign') && !EGParams.namesFor('good.example').has('utm_campaign')})");
  if (managed.quarantine?.includes("analytics_trace_id")) {
    const preserved = dest + "&analytics_trace_id=" + token;
    await run("quarantined field", "plain", preserved + "&fbclid=click", preserved);
  }
  if (managed.exempt) {
    const exempt = "https://good.example/?utm_campaign=" + token;
    await run("entity exception", "plain", exempt + "&fbclid=click", exempt);
  }
  assert.equal((await guard({type: "clean-enabled", on: false})).enabled, false);
  await run("paused", "shadow", dest + "&fbclid=x", dest + "&fbclid=x", false);
  assert.equal((await guard({type: "clean-enabled", on: true})).enabled, true);
  await run("resumed", "shadow", dest + "&fbclid=x", dest);
  const passed = tests.filter(t => t.ok).length;
  console.log(passed + "/" + tests.length + " trusted activation cases");
  if (passed !== tests.length) process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  server.closeAllConnections();
  server.close();
  assert(await removeProfile(profile), "temporary profile cleanup failed");
}

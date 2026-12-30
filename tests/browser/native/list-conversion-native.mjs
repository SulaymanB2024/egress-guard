// Network-only list conversion qualification. Run explicitly with:
//   node tests/browser/native/list-conversion-native.mjs [--chrome PATH]
// These synthetic fixtures contact only a private loopback HTTP server in a throwaway headless profile.
// The expected semantics follow the official filter references:
// https://github.com/gorhill/uBlock/wiki/Static-filter-syntax
// https://adguard.com/kb/general/ad-filtering/create-own-filters/
// https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, FILTER_LISTS} from "../../../scripts/build-browser.mjs";
import {DEFAULT_CHROME, launch, attachWorker, waitForBackground, waitFor, stockProfile, removeProfile} from "../support/cdp.mjs";

const argv = process.argv.slice(2);
const bin = argv.includes("--chrome") ? argv[argv.indexOf("--chrome") + 1] : DEFAULT_CHROME;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const cache = path.join(root, ".cache");
fs.mkdirSync(cache, {recursive: true});
const disk = fs.statfsSync(cache);
if (disk.bavail * disk.bsize < 5 * 1024 ** 3) throw Error("Need 5 GiB of free disk for headless list qualification");
const work = fs.mkdtempSync(path.join(cache, "list-conversion-"));
const profile = path.join(work, "profile");
const pageHost = "list-publisher.test", exemptHost = "list-exempt.test";
const hosts = [pageHost, exemptHost, "list-method.test", "list-denied.test", "list-permitted.test",
  "list-target.test", "allow.list-target.test", "list-header.test", "list-csp.test",
  "allow.list-csp.test", "list-surrogate.test", "list-param.test", "keep.list-param.test"];
const req = (host, endpoint) => `http://${host}/${endpoint}`;
// No port in the URL: the network filter's domain anchor precedes a slash, and a nondefault port
// would introduce a colon outside the intended pattern. Chrome maps these hostnames to our server port.
const network = [
  "||list-method.test/eg-list-method|$xhr,method=post|~get",
  "@@||list-method.test/eg-list-method|$xhr,method=post,domain=list-exempt.test",
  "/eg-list-denyallow|$xhr,third-party,domain=list-publisher.test,denyallow=list-permitted.test",
  "/eg-list-destination|$xhr,domain=list-publisher.test,to=list-target.test|~allow.list-target.test",
  "||list-header.test/eg-list-presence-$script,header=x-eg-fixture",
  "||list-header.test/eg-list-value-$script,header=x-eg-fixture:exact-marker",
  "||list-csp.test/eg-list-covered|$csp=script-src 'none'",
  "@@||allow.list-csp.test^$csp",
  "||list-surrogate.test/eg-list-noop.js|$script,redirect=noopjs",
  "@@||list-surrogate.test/eg-list-noop.js|$script,domain=list-exempt.test",
  "||list-surrogate.test/eg-list-standalone.js|$script,redirect-rule=noopjs",
  "||list-surrogate.test/eg-list-conditional.js|$script",
  "||list-surrogate.test/eg-list-conditional.js|$script,redirect-rule=noopjs",
].join("\n") + "\n";
// These new literal rows come from the supplemental URL-tracking source, not the legacy runtime names.
const parameters = `||list-param.test^$removeparam=vendor_click
@@||keep.list-param.test^$removeparam=vendor_click
`;
const fixtureSource = (id, text) => ({
  ...FILTER_LISTS.find(spec => spec.id === id),
  url: `fixture://${id}`, name: `Synthetic ${id} conversion fixture`,
  stale: false, version: "fixture", fetched_at: Date.now() / 1000,
  sha256: crypto.createHash("sha256").update(text).digest("hex"),
});
const hits = [];
const server = http.createServer((request, response) => {
  const host = (request.headers.host || "").split(":")[0];
  const url = new URL(request.url, `http://${host || "localhost"}`);
  const endpoint = url.pathname;
  hits.push({host, endpoint, method: request.method, query: url.search});
  const headers = {"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Private-Network": "true"};
  if (endpoint === "/eg-list-page" || endpoint === "/eg-list-covered" || endpoint === "/eg-list-uncovered") {
    headers["Content-Type"] = "text/html; charset=utf-8";
    if (host.endsWith("list-csp.test")) headers["Content-Security-Policy"] = "img-src 'none'; object-src 'none'";
    response.writeHead(200, headers);
    response.end(`<!doctype html><title>Conversion fixture</title><p id="eg-list-ready">ready</p>
      ${host.endsWith("list-csp.test") ? `<img src="/eg-list-origin-img.png"><script>window.__egListInline=true</script>` : ""}`);
  } else if (endpoint.endsWith(".js")) {
    headers["Content-Type"] = "application/javascript";
    if (endpoint === "/eg-list-presence-yes.js" || endpoint === "/eg-list-value-yes.js")
      headers["X-EG-Fixture"] = "exact-marker";
    if (endpoint === "/eg-list-value-no.js") headers["X-EG-Fixture"] = "exact-marker-other";
    if (endpoint === "/eg-list-value-case.js") headers["X-EG-Fixture"] = "Exact-Marker";
    const marker = endpoint.replace(/^\//, "");
    response.writeHead(200, headers);
    response.end(`window.__egListScripts ||= []; window.__egListScripts.push(${JSON.stringify(marker)});` +
      (endpoint === "/eg-list-noop.js" ? `fetch('/eg-list-local-marker?fixture=synthetic');` : ""));
  } else {
    headers["Content-Type"] = "text/plain";
    response.writeHead(200, headers);
    response.end("fixture-ok");
  }
});

const results = [];
function check(name, fn) {
  return Promise.resolve().then(fn).then(() => {
    results.push({name, ok: true}); console.log(`PASS ${name}`);
  }, error => {
    results.push({name, ok: false}); console.error(`FAIL ${name}: ${error.message}`);
  });
}
const count = (host, endpoint, method = "GET") =>
  hits.filter(hit => hit.host === host && hit.endpoint === "/" + endpoint && hit.method === method).length;

let browser, page;
try {
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  const port = server.address().port;
  fs.mkdirSync(profile);
  stockProfile(profile);
  const out = path.join(work, "dist");
  const built = build({out, filters: {
    easyprivacy: {text: network, source: fixtureSource("easyprivacy", network)},
    "adguard-url": {text: parameters, source: fixtureSource("adguard-url", parameters)},
  }});
  browser = launch({bin, profile, args: [
    "--no-proxy-server", "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,OptimizationHints,MediaRouter,Translate",
    `--host-resolver-rules=${hosts.map(host => `MAP ${host} 127.0.0.1:${port}`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`,
  ]});
  console.log((await browser.cdp("Browser.getVersion")).product);
  const loaded = await browser.cdp("Extensions.loadUnpacked", {path: path.join(out, "chrome")});
  assert.equal(loaded.id, built.extensionId);
  const worker = await attachWorker(browser.cdp, loaded.id);
  assert.ok(worker, "extension service worker must load");
  await waitForBackground(browser, worker.sessionId);
  const enabled = await browser.evaluate(worker.sessionId, "chrome.declarativeNetRequest.getEnabledRulesets()");
  assert.ok(enabled.includes("easyprivacy") && enabled.includes("filter-allow"), "filter/exception rulesets enabled");
  const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
  page = (await browser.cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
  await browser.cdp("Page.enable", {}, page);
  await browser.cdp("Runtime.enable", {}, page);
  await browser.cdp("Network.enable", {}, page);
  const received = [];
  browser.on("Network.responseReceived", (event, session) => {
    if (session === page && event.type === "Document") received.push(event.response);
  });
  const evalPage = expression => browser.evaluate(page, expression);
  async function arrive(expected) {
    assert.ok(await waitFor(() => evalPage(`location.href === ${JSON.stringify(expected)} && document.readyState === 'complete' &&
      document.getElementById("eg-list-ready")?.textContent === "ready"`), 25000),
      `fixture page didn't load: ${expected}`);
  }
  async function navigate(host, endpoint = "eg-list-page", expected = req(host, endpoint)) {
    await browser.cdp("Page.navigate", {url: req(host, endpoint)}, page);
    await arrive(expected);
  }
  function fetchPage(host, endpoint, method = "GET") {
    return evalPage(`fetch(${JSON.stringify(req(host, endpoint))}, {method:${JSON.stringify(method)}, cache:"no-store"})
      .then(r=>r.text()).catch(()=> "refused")`);
  }
  function scriptPage(host, endpoint) {
    return evalPage(`new Promise(resolve => {
      const script = document.createElement("script");
      script.onload=()=>resolve("loaded"); script.onerror=()=>resolve("refused");
      script.src=${JSON.stringify(req(host, endpoint))}; document.body.append(script);
    })`);
  }
  const hasScript = endpoint => evalPage(`(window.__egListScripts || []).includes(${JSON.stringify(endpoint)})`);
  function cspFor(host, endpoint) {
    const response = received.findLast(item => item.url === req(host, endpoint));
    assert.ok(response, "document response observed by native Chrome");
    return Object.entries(response.headers).filter(([key]) => key.toLowerCase() === "content-security-policy")
      .map(([, value]) => value).join("\n");
  }

  await navigate(pageHost);
  const endpoint = "eg-list-method";
  await check("$method: POST blocked before network; GET unaffected", async () => {
    assert.equal(await fetchPage("list-method.test", endpoint, "POST"), "refused");
    assert.equal(count("list-method.test", endpoint, "POST"), 0);
    assert.equal(await fetchPage("list-method.test", endpoint), "fixture-ok");
    assert.equal(count("list-method.test", endpoint), 1);
  });
  await check("$to: inclusion, excluded subdomain and unrelated destination", async () => {
    const endpoint = "eg-list-destination";
    assert.equal(await fetchPage("list-target.test", endpoint), "refused");
    assert.equal(count("list-target.test", endpoint), 0);
    for (const host of ["allow.list-target.test", "list-permitted.test"]) {
      assert.equal(await fetchPage(host, endpoint), "fixture-ok");
      assert.equal(count(host, endpoint), 1);
    }
  });
  await check("$denyallow: blocks only non-exempt destination", async () => {
    const endpoint = "eg-list-denyallow";
    assert.equal(await fetchPage("list-denied.test", endpoint), "refused");
    assert.equal(count("list-denied.test", endpoint), 0);
    assert.equal(await fetchPage("list-permitted.test", endpoint), "fixture-ok");
    assert.equal(count("list-permitted.test", endpoint), 1);
  });
  await check("$header presence: response reaches Chrome but matching script doesn't execute", async () => {
    assert.equal(await scriptPage("list-header.test", "eg-list-presence-yes.js"), "refused");
    assert.equal(count("list-header.test", "eg-list-presence-yes.js"), 1, "header filtering acts after the request");
    assert.equal(await hasScript("eg-list-presence-yes.js"), false);
    assert.equal(await scriptPage("list-header.test", "eg-list-presence-no.js"), "loaded");
    assert.equal(await hasScript("eg-list-presence-no.js"), true);
  });
  await check("$header literal: exact value blocks; longer value passes", async () => {
    assert.equal(await scriptPage("list-header.test", "eg-list-value-yes.js"), "refused");
    assert.equal(count("list-header.test", "eg-list-value-yes.js"), 1);
    assert.equal(await hasScript("eg-list-value-yes.js"), false);
    assert.equal(await scriptPage("list-header.test", "eg-list-value-no.js"), "loaded");
    assert.equal(await hasScript("eg-list-value-no.js"), true);
    assert.equal(await scriptPage("list-header.test", "eg-list-value-absent.js"), "loaded");
    assert.equal(await hasScript("eg-list-value-absent.js"), true);
  });
  await check("$header literal: Chrome's documented header value comparison is case-insensitive", async () => {
    assert.equal(await scriptPage("list-header.test", "eg-list-value-case.js"), "refused");
    assert.equal(await hasScript("eg-list-value-case.js"), false);
  });
  await check("$redirect: local noopjs loads; no request to original or marker", async () => {
    assert.equal(await scriptPage("list-surrogate.test", "eg-list-noop.js"), "loaded");
    assert.equal(count("list-surrogate.test", "eg-list-noop.js"), 0);
    assert.equal(await hasScript("eg-list-noop.js"), false);
    assert.equal(count(pageHost, "eg-list-local-marker"), 0);
  });

  await check("$redirect-rule: without a matching block the original script still runs", async () => {
    assert.equal(await scriptPage("list-surrogate.test", "eg-list-standalone.js"), "loaded");
    assert.equal(count("list-surrogate.test", "eg-list-standalone.js"), 1);
    assert.equal(await hasScript("eg-list-standalone.js"), true);
  });
  await check("$redirect-rule: a matching block instead returns the local surrogate", async () => {
    assert.equal(await scriptPage("list-surrogate.test", "eg-list-conditional.js"), "loaded");
    assert.equal(count("list-surrogate.test", "eg-list-conditional.js"), 0);
    assert.equal(await hasScript("eg-list-conditional.js"), false);
  });

  await navigate(exemptHost);
  await check("$method exception: allowed POST still gets to the intended server", async () => {
    assert.equal(await fetchPage("list-method.test", endpoint, "POST"), "fixture-ok");
    assert.equal(count("list-method.test", endpoint, "POST"), 1);
  });
  await check("$to / $denyallow: other initiator is not affected", async () => {
    for (const [host, endpoint] of [["list-target.test", "eg-list-destination"], ["list-denied.test", "eg-list-denyallow"]]) {
      assert.equal(await fetchPage(host, endpoint), "fixture-ok");
      assert.equal(count(host, endpoint), 1);
    }
  });
  await check("$redirect exception: original executes only on allowed initiator", async () => {
    assert.equal(await scriptPage("list-surrogate.test", "eg-list-noop.js"), "loaded");
    assert.equal(count("list-surrogate.test", "eg-list-noop.js"), 1);
    assert.equal(await hasScript("eg-list-noop.js"), true);
    assert.ok(await waitFor(() => count(exemptHost, "eg-list-local-marker") === 1));
  });
  await check("$csp: appends stricter document policy, preserving the site's existing policy", async () => {
    await navigate("list-csp.test", "eg-list-covered");
    assert.equal(await evalPage("Boolean(window.__egListInline)"), false);
    assert.equal(count("list-csp.test", "eg-list-origin-img.png"), 0);
    const csp = cspFor("list-csp.test", "eg-list-covered");
    assert.match(csp, /img-src 'none'/);
    assert.match(csp, /script-src 'none'/);
  });
  await check("$csp: adjacent document retains original policy and can run its script", async () => {
    await navigate("list-csp.test", "eg-list-uncovered");
    assert.equal(await evalPage("Boolean(window.__egListInline)"), true);
    assert.equal(count("list-csp.test", "eg-list-origin-img.png"), 0);
    const csp = cspFor("list-csp.test", "eg-list-uncovered");
    assert.match(csp, /img-src 'none'/);
    assert.doesNotMatch(csp, /script-src 'none'/);
  });
  await check("$csp exception: matching subdomain gets the site's policy only", async () => {
    await navigate("allow.list-csp.test", "eg-list-covered");
    assert.equal(await evalPage("Boolean(window.__egListInline)"), true);
    const csp = cspFor("allow.list-csp.test", "eg-list-covered");
    assert.match(csp, /img-src 'none'/);
    assert.doesNotMatch(csp, /script-src 'none'/);
  });
  await check("$removeparam: a supplemental literal query directive removes only its named key before network", async () => {
    const host = "list-param.test", endpoint = "eg-list-page";
    const incoming = "vendor_click=x&keep=y&vendor_click=z";
    await navigate(host, endpoint + "?" + incoming, req(host, endpoint + "?keep=y"));
    const pageHits = hits.filter(hit => hit.host === host && hit.endpoint === "/" + endpoint);
    assert.equal(pageHits.length, 1);
    assert.equal(pageHits[0].query, "?keep=y", "server never sees the removed values");
  });
  await check("$removeparam: uppercase key, nested value and protecting exception do not get stripped", async () => {
    for (const [host, query] of [["list-param.test", "Vendor_click=x&keep=y"], ["list-param.test", "q=%3Fvendor_click%3Dx"], ["keep.list-param.test", "vendor_click=x"]]) {
      await navigate(host, "eg-list-page?" + query);
      assert.equal(hits.findLast(hit => hit.host === host && hit.endpoint === "/eg-list-page").query, "?" + query);
    }
  });
  await check("$removeparam: POST navigation is not replayed or rewritten", async () => {
    const target = req("list-param.test", "eg-list-page?vendor_click=x");
    await navigate(pageHost);
    await evalPage(`(() => {const form=document.createElement("form"); form.method="POST"; form.action=${JSON.stringify(target)}; document.body.append(form); form.submit()})()`).catch(() => {});
    await arrive(target);
    const hit = hits.findLast(hit => hit.host === "list-param.test" && hit.endpoint === "/eg-list-page");
    assert.equal(hit.method, "POST");
    assert.equal(hit.query, "?vendor_click=x");
  });
} finally {
  if (browser) await browser.close().catch(() => {});
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  if (!await removeProfile(work)) console.warn(`Could not remove our throwaway fixture directory: ${work}`);
}
console.log(`${results.filter(result => result.ok).length}/${results.length} list conversion checks passed`);
if (results.some(result => !result.ok)) process.exitCode = 1;

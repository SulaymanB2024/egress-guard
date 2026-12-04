// Local receiver qualification for a documented advertising attribution
// parameter and identity/measurement hosts. Every request resolves to this fixture.
// Source (checked 2026-12-04): https://developers.openai.com/ads/measurement-pixel
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {DEFAULT_CHROME, launch, removeProfile, stockProfile, waitFor} from "../../tests/browser/cdp.mjs";
import {setUpCompanion} from "../lib/browser.mjs";
import {buildCompanion} from "../lib/companion.mjs";
import {startServer, html, gif, js, send} from "../lib/server.mjs";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const CACHE = path.join(REPO, ".cache", "lab");
const LANDING = "https://research-landing.test";
const RECEIVERS = [
  {id: "chatgpt-ads", host: "bzr.openai.com", type: "image"},
  // https://unifiedid.com/docs/guides/integration-javascript-client-side
  {id: "uid2", host: "prod.uidapi.com", type: "fetch"},
  {id: "uid2-sdk", host: "cdn.prod.uidapi.com", type: "script"},
  // https://euid.eu/docs/sdks/sdk-ref-javascript
  {id: "euid", host: "prod.euid.eu", type: "fetch"},
  {id: "euid-sdk", host: "cdn.prod.euid.eu", type: "script"},
  // https://docs.liveramp.com/privacy-manager/en/install-ats-and-test-your-implementation.html
  {id: "rampid-ats", host: "ats-wrapper.privacymanager.io", type: "script"},
  {id: "liveramp-sync", host: "idsync.rlcdn.com", type: "image"},
  // https://github.com/id5io/id5-api.js/
  {id: "id5", host: "id5-sync.com", type: "fetch"},
  {id: "id5-sdk", host: "cdn.id5-sync.com", type: "script"}
];
const OPTIONAL_PATHS = {image: "/egress-research-measurement.gif", script: "/egress-research-measurement.js", fetch: "/egress-research-measurement.json"};
const receiverURL = row => `https://${row.host}${OPTIONAL_PATHS[row.type]}`;
const CASES = [
  {id: "product", path: "/product?product=7&oppref=fixture-click&oppref_extra=keep", functional: "product"},
  {id: "login", path: "/login?state=fixture-state&oppref=fixture-click", functional: "state"},
  {id: "unsubscribe", path: "/unsubscribe?token=fixture-token&oppref=fixture-click", functional: "token"}
];

function fixture(received) {
  return (req, res, url) => {
    if (req.method !== "GET") return send(res, 404, "text/plain");
    const receiver = RECEIVERS.find(row => url.origin === `https://${row.host}`);
    if (receiver && url.pathname === OPTIONAL_PATHS[receiver.type]) {
      received.optional.add(receiver.id);
      if (receiver.type === "image") return gif(res);
      if (receiver.type === "script") return js(res, "/* local fixture response */");
      return send(res, 200, "application/json", "{}");
    }
    if (url.origin !== LANDING) return send(res, 404, "text/plain");
    if (url.pathname === "/egress-research-functional.gif") {
      received.functionalAsset++;
      return gif(res);
    }
    if (url.pathname === "/measurement") {
      const images = RECEIVERS.filter(row => row.type === "image").map(row => `<img src="${receiverURL(row)}" alt="Optional receiver fixture">`);
      const scripts = RECEIVERS.filter(row => row.type === "script").map(row => `<script src="${receiverURL(row)}" defer></script>`);
      const fetches = RECEIVERS.filter(row => row.type === "fetch").map(row => receiverURL(row));
      return html(res, `<!doctype html><title>Local receiver controls</title>
<img src="/egress-research-functional.gif" alt="Functional fixture image">
${images.join("\n")}
${scripts.join("\n")}
<script>Promise.allSettled(${JSON.stringify(fetches)}.map(url => fetch(url, {mode: "no-cors", cache: "no-store"}))).then(() => { window.__receiversDone = true; });</script>`);
    }
    const control = CASES.find(row => `/${row.id}` === url.pathname);
    if (control) {
      // The marker is fixed artificial fixture data. Retain only presence and
      // control-result booleans, never request data or real identifiers.
      const previous = received[control.id] || {requests: 0, attribution: false, functional: true, lookalike: true};
      previous.requests++;
      previous.attribution ||= url.searchParams.has("oppref");
      const expected = new URL(control.path, LANDING).searchParams;
      previous.functional &&= url.searchParams.get(control.functional) === expected.get(control.functional);
      if (expected.has("oppref_extra")) previous.lookalike &&= url.searchParams.get("oppref_extra") === expected.get("oppref_extra");
      received[control.id] = previous;
      return html(res, "<!doctype html><title>Functional fixture</title><main id='ready'>Product or account control</main>");
    }
    return send(res, 404, "text/plain");
  };
}

async function runArm({chrome, name, level, extension, scratch, server, received}) {
  for (const key of Object.keys(received)) delete received[key];
  Object.assign(received, {optional: new Set(), functionalAsset: 0});
  const profile = fs.mkdtempSync(path.join(scratch, `${name}-`));
  let browser;
  try {
    stockProfile(profile);
    const hosts = [new URL(LANDING).hostname, ...RECEIVERS.map(row => row.host)];
    const resolverRules = [...hosts.map(host => `MAP ${host} 127.0.0.1:${server.port}`), "MAP * ~NOTFOUND"];
    const args = ["--no-proxy-server", `--ignore-certificate-errors-spki-list=${server.spki}`,
      `--host-resolver-rules=${resolverRules.join(", ")}`];
    browser = launch({bin: chrome, profile, args, timeout: 30000});
    const {cdp, evaluate} = browser;
    if (level) await setUpCompanion(browser, extension, level, []);
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    await cdp("Page.enable", {}, sessionId);
    const navigate = async (url, pathname) => {
      await cdp("Page.navigate", {url}, sessionId);
      return waitFor(() => evaluate(sessionId, `location.pathname===${JSON.stringify(pathname)} && document.readyState==='complete'`), 15000);
    };
    const rows = [];
    for (const control of CASES) {
      const loaded = await navigate(`${LANDING}${control.path}`, `/${control.id}`);
      const hit = received[control.id];
      rows.push({case: control.id, loaded: Boolean(loaded), reached: Boolean(hit?.requests),
        attributionReceived: hit ? hit.attribution : null, functionalKept: hit ? hit.functional && hit.lookalike : null});
    }
    const loaded = await navigate(`${LANDING}/measurement`, "/measurement") &&
      await waitFor(() => evaluate(sessionId, "window.__receiversDone === true"), 15000);
    for (const receiver of RECEIVERS) {
      rows.push({case: receiver.id, loaded: Boolean(loaded), reached: received.optional.has(receiver.id),
        attributionReceived: null, functionalKept: received.functionalAsset > 0});
    }
    return {version: (await cdp("Browser.getVersion")).product, rows};
  } finally {
    try { if (browser) await browser.close(); } finally { await removeProfile(profile); }
  }
}

let chrome = DEFAULT_CHROME, extension;
for (let i = 2; i < process.argv.length; i++) {
  if (process.argv[i] === "--chrome" && process.argv[i + 1]) chrome = process.argv[++i];
  else if (process.argv[i] === "--extension" && process.argv[i + 1]) extension = path.resolve(process.argv[++i]);
  else throw new Error(`unknown or incomplete option: ${process.argv[i]}`);
}
fs.mkdirSync(CACHE, {recursive: true});
extension ||= buildCompanion({repo: REPO, cacheDir: CACHE, log: console.log}).chrome;
const scratch = fs.mkdtempSync(path.join(CACHE, "attribution-landing-"));
const received = {};
const server = await startServer({certDir: path.join(scratch, "cert"), handle: fixture(received)});
try {
  for (const config of [{name: "chrome"}, {name: "standard", level: "standard"}, {name: "strict", level: "strict"}]) {
    const {version, rows} = await runArm({chrome, extension, scratch, server, received, ...config});
    console.log(`${config.name} (${version})`);
    console.table(rows);
    if (rows.some(row => !row.loaded || !row.functionalKept)) process.exitCode = 1;
    if (config.name === "chrome" && (rows.some(row => !row.reached) || rows[0].attributionReceived !== true)) process.exitCode = 1;
    if (rows.filter(row => row.case === "login" || row.case === "unsubscribe").some(row => row.attributionReceived !== true)) process.exitCode = 1;
  }
} finally {
  await server.close();
  await removeProfile(scratch);
}

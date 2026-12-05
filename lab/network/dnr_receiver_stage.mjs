// Opt-in qualification of the current Chrome companion and lab accounting.
// Every hostname is mapped to the disposable loopback HTTPS fixture.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../scripts/build-browser.mjs";
import {startServer, send} from "../lib/server.mjs";
import {byHost, queryNames} from "../lib/realsites.mjs";
import {launch, stockProfile, removeProfile, waitFor, DEFAULT_CHROME, sleep, attachWorker} from "../../tests/browser/cdp.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const identifier = "a8F3kQ29xZ7mP4wL1vR6";
const publisher = "page.guard-lab.test";
const destinations = {ordinary: "ordinary.receiver-control.test", late: "late.receiver-late.test", pre: "almostunited.com"};
const labels = Object.keys(destinations);
const stageEvents = ["onBeforeRequest", "onSendHeaders", "onHeadersReceived", "onResponseStarted", "onErrorOccurred"];

function fixtureHandler(receivers) {
  return (req, res, url) => {
    const label = url.searchParams.get("type"), arm = url.searchParams.get("arm");
    if (url.hostname === publisher && url.pathname === "/start" && ["chrome", "standard"].includes(arm)) {
      const scripts = Object.entries(destinations).map(([kind, host]) =>
        `<script src="https://${host}/fixture.js?arm=${arm}&type=${kind}&fixture_id=${identifier}"></script>`);
      return send(res, 200, "text/html", `<!doctype html><title>Receiver stage</title><script>window.ran=[];</script>
        ${scripts.join("")}<script>window.done=true;</script>`);
    }
    if (url.pathname === "/fixture.js" && destinations[label] === url.hostname && ["chrome", "standard"].includes(arm)) {
      if (url.searchParams.get("fixture_id") === identifier) {
        const key = `${arm}:${label}`;
        receivers.set(key, (receivers.get(key) || 0) + 1);
      }
      const headers = label === "late" ? {server: "hoothoot/fixture"} : {};
      return send(res, 200, "text/javascript", `window.ran.push(${JSON.stringify(label)});`, headers);
    }
    return send(res, 404, "text/plain", "fixture only");
  };
}

function staticBlockStages(extension) {
  const {declarative_net_request: {rule_resources}} = JSON.parse(fs.readFileSync(path.join(extension, "manifest.json"), "utf8"));
  const stages = new Map();
  for (const resource of rule_resources) {
    const rules = JSON.parse(fs.readFileSync(path.join(extension, resource.path), "utf8"));
    for (const rule of rules) {
      if (rule.action.type !== "block") continue;
      const late = rule.condition.responseHeaders || rule.condition.excludedResponseHeaders;
      stages.set(`${resource.id}:${rule.id}`, late ? "response" : "request");
    }
  }
  return stages;
}

function stageEvidence(label, native, stages) {
  const matches = native.matches.filter((match) => match.label === label).map((match) => ({
    ...match, stage: stages.get(`${match.rule.rulesetId}:${match.rule.ruleId}`),
  })).filter((match) => match.stage);
  if (matches.length !== 1) return "unknown";
  const match = matches[0];
  const observed = new Set(native.requests.filter((event) => event.requestId === match.requestId).map((event) => event.event));
  if (match.stage === "response" && observed.has("onSendHeaders") && observed.has("onHeadersReceived")) return "late";
  if (match.stage === "request" && observed.has("onBeforeRequest") && !observed.has("onSendHeaders") && !observed.has("onHeadersReceived")) return "pre";
  return "unknown";
}

async function qualifyArm({arm, extension, profile, chrome, server, receivers, stages}) {
  stockProfile(profile);
  const browser = launch({bin: chrome, profile, args: [
    `--host-resolver-rules=MAP * 127.0.0.1:${server.port}`,
    `--ignore-certificate-errors-spki-list=${server.spki}`, "--no-proxy-server", "--disable-quic",
  ], timeout: 30000});
  try {
    const {cdp, on, evaluate} = browser;
    const version = (await cdp("Browser.getVersion")).product;
    let worker;
    if (arm === "standard") {
      const loaded = await cdp("Extensions.loadUnpacked", {path: extension});
      worker = await attachWorker(cdp, loaded.id, {tries: 150});
      assert.ok(worker, "companion worker did not start");
      assert.ok(await waitFor(async () => evaluate(worker.sessionId, 'typeof __EGBackground === "object"'), 30000));
      await evaluate(worker.sessionId, "__EGBackground.ready.then(() => true)");
      // A disposable worker observer. Keep only fixture labels and native request identifiers, no header values.
      await evaluate(worker.sessionId, `(() => {
        const events = globalThis.__fixtureStages = {matches: [], requests: []};
        function label(url) {
          const u = new URL(url);
          return u.pathname === '/fixture.js' ? u.searchParams.get('type') : null;
        }
        chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((detail) => {
          const kind = label(detail.request.url);
          if (kind) events.matches.push({label: kind, rule: detail.rule, requestId: detail.request.requestId});
        });
        for (const event of ${JSON.stringify(stageEvents)}) {
          chrome.webRequest[event].addListener((detail) => {
            const kind = label(detail.url);
            if (kind) events.requests.push({label: kind, event, requestId: detail.requestId});
          }, {urls: ${JSON.stringify(Object.values(destinations).map((host) => `https://${host}/*`))}});
        }
        return true;
      })()`);
    }
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
    const requests = new Map(), requestExtra = new Set(), responseExtra = new Map(), cached = new Set();
    on("Network.requestWillBeSent", (detail, session) => {
      if (session !== page) return;
      const url = new URL(detail.request.url), label = url.searchParams.get("type");
      if (url.pathname === "/fixture.js" && destinations[label] === url.hostname) {
        requests.set(detail.requestId, {label, url: detail.request.url, type: detail.type, responded: false, error: null, status: null});
      }
    });
    on("Network.responseReceived", (detail, session) => {
      const record = session === page && requests.get(detail.requestId);
      if (!record) return;
      record.responded = true;
      record.status = detail.response.status;
      if (detail.response.fromDiskCache || detail.response.fromServiceWorker || detail.response.fromPrefetchCache) cached.add(detail.requestId);
    });
    on("Network.requestWillBeSentExtraInfo", (detail, session) => { if (session === page) requestExtra.add(detail.requestId); });
    on("Network.responseReceivedExtraInfo", (detail, session) => { if (session === page) responseExtra.set(detail.requestId, detail.statusCode); });
    on("Network.requestServedFromCache", (detail, session) => { if (session === page) cached.add(detail.requestId); });
    on("Network.loadingFailed", (detail, session) => {
      const record = session === page && requests.get(detail.requestId);
      if (record && !record.responded) record.error = detail.errorText || "failed";
    });
    await cdp("Network.enable", {}, page);
    await cdp("Page.enable", {}, page);
    await cdp("Page.navigate", {url: `https://${publisher}/start?arm=${arm}`}, page);
    assert.ok(await waitFor(async () => evaluate(page, "window.done === true"), 20000), "fixture page stalled");
    await sleep(300);
    const ran = await evaluate(page, "window.ran");
    const native = worker ? await evaluate(worker.sessionId, "__fixtureStages") : null;
    for (const [requestId, record] of requests) record.sent = requestExtra.has(requestId);
    const baselineAccounting = byHost([...requests.values()], "guard-lab.test");
    const rows = {};
    for (const [label, host] of Object.entries(destinations)) {
      const entry = [...requests].find(([, record]) => record.label === label);
      assert.ok(entry, `missing CDP request ${label}`);
      const [requestId, record] = entry;
      assert.deepEqual(queryNames(record.url), ["fixture_id"], "fixture identifier must qualify with the lab classifier");
      assert.ok(!cached.has(requestId), "receiver oracle requires an uncached fixture");
      const stage = record.responded ? "responded" : native ? stageEvidence(label, native, stages) : "unknown";
      rows[label] = {
        groundTruth: receivers.get(`${arm}:${label}`) || 0,
        scriptRan: ran.includes(label),
        cdpResponse: record.status,
        cdpRequestExtra: requestExtra.has(requestId),
        cdpResponseExtra: responseExtra.get(requestId) ?? null,
        cdpError: record.error,
        currentIdReached: baselineAccounting[host].idReached,
        nativeStage: stage,
        qualifiedByStage: stage === "responded" || stage === "late" ? 1 : stage === "pre" ? 0 : null,
      };
    }
    console.log(version, arm);
    console.table(rows);
    return rows;
  } finally {
    await browser.close();
    await removeProfile(profile);
  }
}

async function main() {
  if (process.argv.length !== 3 || process.argv[2] !== "--qualify-receiver-stage") {
    console.error("Usage: node lab/network/dnr_receiver_stage.mjs --qualify-receiver-stage");
    process.exitCode = 2;
    return;
  }
  const scratch = path.join(root, ".cache", "network-lab");
  fs.mkdirSync(scratch, {recursive: true});
  const disk = fs.statfsSync(scratch);
  if (disk.bavail * disk.bsize < 5e9) throw new Error("need at least 5 GB free for disposable Chrome profiles");
  const dir = fs.mkdtempSync(path.join(scratch, "stage-"));
  let server;
  try {
    const dist = path.join(dir, "dist");
    build({out: dist, lists: loadLists(path.join(root, "tests/browser/fixtures/feeds"), {allowSmall: true, allowMissing: true})});
    const extension = path.join(dist, "chrome");
    const stages = staticBlockStages(extension);
    const receivers = new Map();
    server = await startServer({certDir: path.join(dir, "cert"), handle: fixtureHandler(receivers)});
    const outcomes = {};
    for (const arm of ["chrome", "standard"]) {
      const profile = path.join(dir, `profile-${arm}`);
      outcomes[arm] = await qualifyArm({arm, extension, profile, chrome: DEFAULT_CHROME, server, receivers, stages});
    }
    for (const [arm, expected] of [["chrome", [1, 1, 1]], ["standard", [1, 1, 0]]]) {
      const actual = labels.map((label) => outcomes[arm][label]);
      assert.deepEqual(actual.map((row) => row.groundTruth), expected, `${arm} receiver control`);
      assert.deepEqual(actual.map((row) => row.qualifiedByStage), expected, `${arm} native stage qualification`);
      assert.deepEqual(actual.map((row) => row.currentIdReached), expected, `${arm} study scorer counts what the receiver got`);
    }
    assert.deepEqual(labels.map((label) => outcomes.standard[label].scriptRan), [true, false, false]);
    console.log("Receiver ground truth 3/3 to 2/3; native stage-aware count agrees. Executed scripts 3/3 to 1/3.");
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, {recursive: true, force: true});
  }
}

await main();

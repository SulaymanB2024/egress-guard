import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {performance} from "node:perf_hooks";
import {launch, attachWorker, waitFor, waitForBackground} from "../support/cdp.mjs";
import {REGISTRY, CONTEXTS, catalog} from "./registry.mjs";
import {collectContexts} from "./contexts.mjs";
import {HOSTS, startHost, restrictRequests} from "./host.mjs";
import {redact} from "./redaction.mjs";
import {assessRegistry} from "./assessment.mjs";
import {sourcePin, runCreep, compareCreep} from "./creepjs.mjs";
import {artifactIdentity} from "./artifact.mjs";
import {fixtureTargets} from "./targets.mjs";
import {RENDER_FLAGS, RENDER_POLICY} from "./render-policy.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
export function parseOptions(args) {
  const out = {rounds: 2, profiles: 2}, seen = new Set();
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    assert(["--chrome", "--extension", "--out", "--creepjs", "--rounds", "--profiles"].includes(arg) && !seen.has(arg), "Unknown or duplicate option");
    seen.add(arg); const value = args[++index]; assert(value && !value.startsWith("--"), "Missing option value");
    out[arg.slice(2)] = ["--rounds", "--profiles"].includes(arg) ? Number(value) : path.resolve(value);
  }
  for (const key of ["chrome", "extension", "out"]) assert(out[key], `Missing --${key}`);
  assert(Number.isInteger(out.rounds) && out.rounds >= 2 && out.rounds <= 4, "Use 2–4 rounds");
  assert(Number.isInteger(out.profiles) && out.profiles >= 1 && out.profiles <= 3, "Use 1–3 fresh profiles per arm");
  assert(fs.existsSync(out.chrome) && fs.existsSync(path.join(out.extension, "manifest.json")), "Existing Chrome and built extension required");
  if (out.creepjs) assert(fs.statSync(out.creepjs).isDirectory() && fs.existsSync(path.join(out.creepjs, "index.html")), "Use a local built CreepJS directory with index.html");
  return out;
}

const NETWORK_PROBE = Object.freeze({id: "http-request-hints", version: 1, family: "network", scope: "transport", contexts: ["network"], timeout_ms: 0,
  permission: "none", source: "https://wicg.github.io/ua-client-hints/"});

export async function run(options) {
  const started = performance.now(), key = crypto.randomBytes(32);
  const report = {schema: 1, engine: "egress-fingerprint-lab/2", generated_at: new Date().toISOString(), nativeExecuted: false, qualification: "FAIL",
    scope: "One-machine permissionless headless Chrome repeatability, fresh-profile linkability and explicit API invariants; no population entropy or anonymity estimate.",
    configuration: {profiles_per_arm: options.profiles, sites: 2, rounds: options.rounds, contexts: CONTEXTS, viewport: [1440, 900],
      fixture_secure_context_override: true, nonproxied_webrtc_udp: false, public_uploads: false, render_scheduler: RENDER_POLICY},
    catalog: [...catalog(), NETWORK_PROBE], observations: [], contextRuns: [], arms: {}, checks: [], exposures: [],
    coverage_gaps: ["Population distributions and entropy", "IP/DNS/TLS routing and WebRTC egress", "Permission-prompted device access", "The owner's normal browser profile", "Cross-run linkage (the HMAC key is discarded)"]};
  const fd = fs.openSync(options.out, "wx", 0o600);
  const cache = path.join(ROOT, ".cache"); fs.mkdirSync(cache, {recursive: true});
  const work = fs.mkdtempSync(path.join(cache, "fingerprint-eval-"));
  let browser, host;
  try {
    report.artifact = artifactIdentity(options.extension);
    host = await startHost({creepjs: options.creepjs});
    if (options.creepjs) report.creepjsSource = sourcePin(options.creepjs);
    const creep = {};
    for (const arm of ["baseline", "protected"]) {
      report.arms[arm] = {profiles: []};
      for (let profile = 0; profile < options.profiles; profile++) {
        const directory = path.join(work, `${arm}-${profile}`); fs.mkdirSync(directory);
        browser = launch({bin: options.chrome, profile: directory, timeout: 90000, detached: false,
          args: [...RENDER_FLAGS, "--proxy-server=http=127.0.0.1:1;https=127.0.0.1:1", `--proxy-bypass-list=${HOSTS.join(";")};<-loopback>`,
            "--disable-quic", "--window-size=1440,900", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            `--unsafely-treat-insecure-origin-as-secure=${HOSTS.map(name => `http://${name}:${host.port}`).join(",")}`,
            `--host-resolver-rules=${HOSTS.map(name => `MAP ${name} 127.0.0.1`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`]});
        const {cdp, evaluate} = browser;
        const version = await cdp("Browser.getVersion"); report.nativeExecuted = true;
        let extensionId;
        if (arm === "protected") {
          const loaded = await cdp("Extensions.loadUnpacked", {path: options.extension});
          extensionId = loaded.id;
          const worker = await attachWorker(cdp, loaded.id, {tries: 50}); assert(worker, "Companion service worker did not start");
          await waitForBackground(browser, worker.sessionId);
        }
        report.arms[arm].profiles.push({profile, browser: version.product});
        const targets = await fixtureTargets(browser, extensionId);
        const {targetId} = await cdp("Target.createTarget", {url: "about:blank", background: true});
        const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
        await cdp("Emulation.setDeviceMetricsOverride", {width: 1440, height: 900, deviceScaleFactor: 1, mobile: false}, sessionId);
        // Headless activation renders out-of-process frames. There is no window
        // or connection to the owner's Chrome, and launch is always headless.
        await targets.activate(sessionId);
        await restrictRequests(browser, sessionId, host.port);
        for (let round = 0; round < options.rounds; round++) for (let siteIndex = 0; siteIndex < HOSTS.length; siteIndex++) {
          const identity = {arm, profile, site: siteIndex === 0 ? "a" : "b", round};
          const hitStart = host.hits.length;
          await cdp("Page.navigate", {url: host.origin(siteIndex) + `/page?round=${round}`}, sessionId);
          await targets.activate(sessionId);
          assert(await waitFor(() => evaluate(sessionId, "typeof __egFingerprintRun==='function' && document.getElementById('control')?.textContent==='owned fixture ready'"), 10000), "Controlled document did not load");
          const rawContexts = await evaluate(sessionId, `(${collectContexts.toString()})(${JSON.stringify(host.origin(1 - siteIndex))},${JSON.stringify(crypto.randomUUID())})`);
          const hit = host.hits.slice(hitStart).findLast(row => row.host === HOSTS[siteIndex] && row.route === "/page");
          assert(hit, "Local receiver did not observe document control");
          for (const context of CONTEXTS) {
            const attempt = rawContexts?.[context], rows = Array.isArray(attempt?.rows) ? attempt.rows : [];
            report.contextRuns.push({...identity, context, status: ["COMPLETE", "UNSUPPORTED", "ERROR"].includes(attempt?.status) ? attempt.status : "ERROR"});
            for (const probe of REGISTRY) {
              const candidates = rows.filter(row => row?.probe_id === probe.id && row.probe_version === probe.version && row.context === context);
              const raw = candidates.length === 1 ? candidates[0] : {status: !probe.contexts.includes(context) ? "NOT_APPLICABLE" : attempt?.status === "UNSUPPORTED" ? "UNSUPPORTED" : "NOT_TESTED", control: "NOT_RUN", timing_ms: 0, budget_ms: probe.timeout_ms, reason: "realm-or-observation-unavailable"};
              report.observations.push(redact(raw, key, {...identity, probe_id: probe.id, probe_version: probe.version, context}));
            }
          }
          // Observe hints after the same Accept-CH negotiation in every cell.
          // Otherwise the first cold navigation is a different experiment from
          // later reloads, producing artificial variation from missing headers.
          const hintsStart = host.hits.length;
          assert(await evaluate(sessionId, "fetch('/http-hints',{cache:'no-store'}).then(response=>response.ok)"), "HTTP hints positive delivery failed");
          const hints = host.hits.slice(hintsStart).findLast(row => row.host === HOSTS[siteIndex] && row.route === "/http-hints");
          assert(hints, "HTTP hints did not reach the owned receiver");
          report.observations.push(redact({status: "MEASURED", control: "PASS", timing_ms: 0, budget_ms: 0, value: hints.headers}, key,
            {...identity, probe_id: NETWORK_PROBE.id, probe_version: 1, context: "network"}));
          // Only opt-out state is retained directly; HTTP identity/hint strings
          // and every rendering/platform value are discarded after HMAC.
          report.contextRuns.at(-1).request_gpc = hit.headers["sec-gpc"] === "1";
        }
        if (options.creepjs && profile === 0) {
          creep[arm] = await runCreep(browser, sessionId, host.origin(0), key);
          report.arms[arm].creepjs = creep[arm];
        }
        report.arms[arm].profiles.at(-1).fixture_lifecycle = targets.state;
        await browser.close(); browser = null;
      }
    }
    Object.assign(report, assessRegistry(report.observations, report.catalog,
      {profiles: options.profiles, rounds: options.rounds, total_ms: Math.round(performance.now() - started), contextRuns: report.contextRuns}));
    const requestOptouts = report.contextRuns.filter(row => row.arm === "protected" && Object.hasOwn(row, "request_gpc"));
    report.checks.push({name: "GPC request header delivery", status: requestOptouts.length === options.profiles * options.rounds * 2 ? requestOptouts.every(row => row.request_gpc) ? "PASS" : "LEAK" : "NOT_TESTED", detail: "Sec-GPC was observed by the owned local HTTP receiver; legal/site compliance is outside this check."});
    report.checks.push(...(options.creepjs ? compareCreep(creep) : [{name: "Pinned local CreepJS execution", status: "NOT_TESTED", detail: "Supply --creepjs /path/to/pinned/local/build to execute the separate upstream suite."}]));
    report.qualification = report.checks.some(row => ["ERROR", "FAIL"].includes(row.status)) ? "FAIL" : "PASS";
  } catch (error) {
    report.checks.push({name: "Native fingerprint evaluation completion", status: "ERROR", detail: String(error.message).slice(0, 350)});
  } finally {
    if (browser) await browser.close().catch(() => {});
    if (host) await host.close();
    fs.rmSync(work, {recursive: true, force: true});
    key.fill(0);
    let payload = JSON.stringify(report) + "\n";
    if (Buffer.byteLength(payload) > 4 * 1024 * 1024) {
      report.qualification = "FAIL"; report.observations = [];
      report.checks.push({name: "Private report size budget", status: "ERROR", detail: "Observation output exceeded 4 MiB; no complete observation lattice was persisted."});
      payload = JSON.stringify(report) + "\n";
    }
    fs.writeFileSync(fd, payload); fs.closeSync(fd);
  }
  return report;
}

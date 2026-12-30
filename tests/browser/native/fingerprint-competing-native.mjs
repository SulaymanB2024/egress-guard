// Two independent disposable Chrome processes contend for headless activation.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, waitFor, DEFAULT_CHROME} from "../support/cdp.mjs";
import {HOSTS, startHost, restrictRequests} from "../fingerprint/host.mjs";
import {RENDER_FLAGS} from "../fingerprint/render-policy.mjs";
import {run} from "../fingerprint/runner.mjs";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const option = name => { const index = process.argv.indexOf(name); return index < 0 ? null : process.argv[index + 1]; };
const output = option("--out"); assert(output, "Use --out /new/private/result.json");
const fd = fs.openSync(output, "wx", 0o600), work = fs.mkdtempSync(path.join(ROOT, ".cache/competing-native-"));
const report = {schema: 1, nativeExecuted: false, qualification: "FAIL", checks: [], cases: []};
let subject, competitor, host, interval;
try {
  host = await startHost();
  async function start(name, flags) {
    const profile = path.join(work, name); fs.mkdirSync(profile);
    const browser = launch({bin: option("--chrome") || DEFAULT_CHROME, profile, detached: false, timeout: 8000,
      args: ["--no-proxy-server", `--host-resolver-rules=${HOSTS.map(host => `MAP ${host} 127.0.0.1`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`, ...flags]});
    await browser.cdp("Browser.getVersion"); report.nativeExecuted = true;
    const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank", background: true});
    const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true});
    await restrictRequests(browser, sessionId, host.port);
    await browser.cdp("Page.bringToFront", {}, sessionId);
    await browser.cdp("Page.navigate", {url: host.origin(0) + "/page"}, sessionId);
    assert(await waitFor(() => browser.evaluate(sessionId, "typeof __egRenderControl==='function'"), 5000));
    return {browser, sessionId};
  }
  competitor = await start("competitor", RENDER_FLAGS);
  await competitor.browser.evaluate(competitor.sessionId, "(()=>{const c=document.createElement('canvas');document.body.append(c);c.width=100;c.height=100;const x=c.getContext('2d');let n=0;function tick(){x.fillStyle=n++%2?'#111':'#eee';x.fillRect(0,0,100,100);requestAnimationFrame(tick)}requestAnimationFrame(tick);return true})()");
  interval = setInterval(() => { competitor.browser.cdp("Page.bringToFront", {}, competitor.sessionId).catch(() => {}); }, 40);
  for (const treatment of [{id: "ordinary", flags: []}, {id: "unthrottled", flags: RENDER_FLAGS}]) {
    subject = await start(treatment.id, treatment.flags);
    for (let round = 0; round < 3; round++) {
      await subject.browser.cdp("Page.bringToFront", {}, subject.sessionId);
      await competitor.browser.cdp("Page.bringToFront", {}, competitor.sessionId);
      const control = await subject.browser.evaluate(subject.sessionId, "__egRenderControl(500)");
      report.cases.push({treatment: treatment.id, round, control});
    }
    await subject.browser.close(); subject = null;
  }
  const ordinary = report.cases.filter(row => row.treatment === "ordinary");
  const fixed = report.cases.filter(row => row.treatment === "unthrottled");
  report.checks.push({name: "Competing-process negative control", status: ordinary.some(row => row.control.status === "CONTROL_FAILED") ? "PASS" : "NOT_TESTED", detail: `${ordinary.filter(row => row.control.status === "CONTROL_FAILED").length}/3 ordinary trials failed their explicit render precondition.`});
  report.checks.push({name: "Controlled renderer survives competing process", status: fixed.length === 3 && fixed.every(row => row.control.status === "PASS") ? "PASS" : "FAIL", detail: `${fixed.filter(row => row.control.status === "PASS").length}/3 fixed trials calibrated while the second process repeatedly activated its own target.`});
  if (option("--extension")) {
    const full = await run({chrome: option("--chrome") || DEFAULT_CHROME, extension: path.resolve(option("--extension")), out: output + ".fingerprint.json", profiles: 2, rounds: 2,
      ...(option("--creepjs") ? {creepjs: path.resolve(option("--creepjs"))} : {})});
    report.fingerprint = {qualification: full.qualification, artifact: full.artifact, summary: full.lab?.summary, statuses: full.lab?.status_counts, timing: full.lab?.timing,
      failures: full.observations.filter(row => ["CONTROL_FAILED", "TIMEOUT", "ERROR"].includes(row.status)).map(({arm, profile, site, round, context, probe_id, status, precondition, reason}) => ({arm, profile, site, round, context, probe_id, status, precondition, reason}))};
    report.checks.push({name: "Full fingerprint lattice survives competing process", status: full.qualification === "PASS" ? "PASS" : "FAIL", detail: "The second independent Chrome continued activating/rendering throughout both arms, fresh profiles, sites, rounds and upstream adapter."});
  }
  report.qualification = report.checks.every(row => row.status === "PASS") ? "PASS" : "FAIL";
} catch (error) { report.checks.push({name: "Competing-process native completion", status: "FAIL", detail: String(error.message).slice(0, 300)}); }
finally {
  clearInterval(interval);
  if (subject) await subject.browser.close().catch(() => {});
  if (competitor) await competitor.browser.close().catch(() => {});
  if (host) await host.close();
  fs.rmSync(work, {recursive: true, force: true});
  fs.writeFileSync(fd, JSON.stringify(report, null, 2) + "\n"); fs.closeSync(fd);
}
console.log(JSON.stringify(report)); process.exitCode = report.qualification === "PASS" ? 0 : 1;

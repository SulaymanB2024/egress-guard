// Native lifecycle calibration only; no fingerprint panel is rerun for a pass.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, waitFor, DEFAULT_CHROME} from "../support/cdp.mjs";
import {HOSTS, startHost, restrictRequests} from "../fingerprint/host.mjs";
import {RENDER_FLAGS} from "../fingerprint/render-policy.mjs";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const option = name => { const index = process.argv.indexOf(name); return index < 0 ? null : process.argv[index + 1]; };
const output = option("--out"); assert(output, "Use --out /new/private/result.json");
const fd = fs.openSync(output, "wx", 0o600), work = fs.mkdtempSync(path.join(ROOT, ".cache/render-native-"));
const report = {schema: 1, nativeExecuted: false, qualification: "FAIL", checks: []};
let browser, host;
try {
  host = await startHost();
  browser = launch({bin: option("--chrome") || DEFAULT_CHROME, profile: work, detached: false, timeout: 10000,
    args: [...RENDER_FLAGS, "--proxy-server=http=127.0.0.1:1;https=127.0.0.1:1", `--proxy-bypass-list=${HOSTS.join(";")};<-loopback>`,
      `--host-resolver-rules=${HOSTS.map(name => `MAP ${name} 127.0.0.1`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`]});
  const version = await browser.cdp("Browser.getVersion"); report.nativeExecuted = true; report.browser = version.product;
  const main = await browser.cdp("Target.createTarget", {url: "about:blank", background: true});
  const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId: main.targetId, flatten: true});
  await restrictRequests(browser, sessionId, host.port);
  await browser.cdp("Page.bringToFront", {}, sessionId);
  await browser.cdp("Page.navigate", {url: host.origin(0) + "/page"}, sessionId);
  assert(await waitFor(() => browser.evaluate(sessionId, "typeof __egRenderControl==='function'"), 5000));
  const other = await browser.cdp("Target.createTarget", {url: "about:blank", background: false});
  const sessionOther = (await browser.cdp("Target.attachToTarget", {targetId: other.targetId, flatten: true})).sessionId;
  await browser.cdp("Page.bringToFront", {}, sessionOther);
  report.hidden = await browser.evaluate(sessionId, "__egRenderControl(80)");
  assert(report.hidden.status === "CONTROL_FAILED" && report.hidden.reason === "fixture-render-timeout" && report.hidden.facts.document_visible === false,
    "The native hidden-document negative control did not emit the required failure");
  report.checks.push({name: "Hidden document cannot qualify rendering", status: "PASS", detail: "The native inactive document timed out before its sentinel or fingerprint measurements."});
  await browser.cdp("Target.closeTarget", {targetId: other.targetId});
  await browser.cdp("Page.bringToFront", {}, sessionId);
  report.visible = await browser.evaluate(sessionId, "__egRenderControl(1500)");
  assert(report.visible.status === "PASS" && report.visible.facts.calibration_box_correct === true, "Reactivated fixture did not calibrate");
  report.checks.push({name: "Activated document qualifies fixture before measurement", status: "PASS", detail: "Two render opportunities preceded one exact-size sentinel read; no fingerprint probe was retried."});
  report.qualification = "PASS";
} catch (error) { report.checks.push({name: "Native lifecycle calibration", status: "FAIL", detail: String(error.message).slice(0, 300)}); }
finally {
  if (browser) await browser.close().catch(() => {});
  if (host) await host.close();
  fs.rmSync(work, {recursive: true, force: true});
  fs.writeFileSync(fd, JSON.stringify(report, null, 2) + "\n"); fs.closeSync(fd);
}
console.log(JSON.stringify(report)); process.exitCode = report.qualification === "PASS" ? 0 : 1;

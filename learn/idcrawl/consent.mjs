// The crawl uses only the existing reject-only consent controller and its
// acceptance veto, not the companion's blocker, telemetry or learner. This
// unpacked extension exists only inside the disposable crawl directory.
import fs from "node:fs";
import path from "node:path";
import {attachWorker, waitFor} from "../../tests/browser/support/cdp.mjs";

export function makeConsentExtension(repo, dir) {
  const src = path.join(repo, "browser");
  for (const file of ["core/hosts.js", "core/psl-data.js", "core/consent-verify.js", "worker/consent.js", "consent-guard.js",
    "vendor/autoconsent/content.bundle.js", "vendor/autoconsent/compact-rules.json", "vendor/autoconsent/NOTICE.md", "vendor/autoconsent/LICENSE"]) {
    const dest = path.join(dir, file);
    fs.mkdirSync(path.dirname(dest), {recursive: true, mode: 0o700});
    fs.copyFileSync(path.join(src, file), dest);
  }
  const ac = fs.readFileSync(path.join(src, "vendor/autoconsent/autoconsent.cjs.js"), "utf8");
  fs.writeFileSync(path.join(dir, "autoconsent-worker.js"), `globalThis.EGAutoconsent = (function () { const module = {exports: {}}; const exports = module.exports;\n${ac}\nreturn module.exports; })();\n`, {mode: 0o600});
  fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify({manifest_version: 3, name: "Egress crawl: reject consent only", version: "1.0.0",
    permissions: ["storage", "scripting", "tabs", "webNavigation", "webRequest", "cookies"], host_permissions: ["http://*/*", "https://*/*"],
    background: {service_worker: "background.js"}, content_scripts: [{matches: ["http://*/*", "https://*/*"], js: ["consent-guard.js"],
      run_at: "document_start", all_frames: true, match_origin_as_fallback: true}]}), {mode: 0o600});
  fs.writeFileSync(path.join(dir, "background.js"), `
importScripts("core/psl-data.js", "core/hosts.js", "core/consent-verify.js", "autoconsent-worker.js", "worker/consent.js");
const W = globalThis.EGWorkerConsent;
if (W.CONFIG.autoAction !== "optOut" || W.CONFIG.heuristicMode !== "reject") throw new Error("reject-only config required");
const ctl = W.create({chrome, hosts:globalThis.EGHosts, whenReady:()=>Promise.resolve(), ownUrl:chrome.runtime.getURL(""),
  autoconsent:globalThis.EGAutoconsent, verify:globalThis.EGConsentVerify, isPaused:()=>false, onOutcome:()=>{}});
chrome.runtime.onMessage.addListener((message,sender,reply)=>{
  if (!W.TYPES.has(message?.type)) return false;
  ctl.handle(message,sender).then(reply,()=>reply({})); return true;
});
globalThis.__EGIdCrawlConsentReady = true;
`, {mode: 0o600});
  return dir;
}

export async function enableRejectOnly(browser, extension) {
  if (!extension) throw new Error("reject-only extension required");
  const loaded = await browser.cdp("Extensions.loadUnpacked", {path: extension});
  const worker = await attachWorker(browser.cdp, loaded.id, {tries: 40});
  if (!worker || !await waitFor(() => browser.evaluate(worker.sessionId, "globalThis.__EGIdCrawlConsentReady === true"), 8000)) {
    throw new Error("reject-only consent unavailable");
  }
}

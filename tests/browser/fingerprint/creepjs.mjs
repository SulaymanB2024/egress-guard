import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {waitFor} from "../support/cdp.mjs";
import {sanitizeCreep, assessCreep, CREEP_COMPONENTS} from "../support/fingerprint-assessment.mjs";

export function sourcePin(directory) {
  let source = {};
  try { source = JSON.parse(fs.readFileSync(path.join(directory, "SOURCE.json"), "utf8")); } catch {}
  return {repository: source.repository === "https://github.com/abrahamjuliot/creepjs" ? source.repository : null,
    revision: /^[a-f0-9]{40}$/.test(source.revision || "") ? source.revision : null,
    scriptSha256: crypto.createHash("sha256").update(fs.readFileSync(path.join(directory, "creep.js"))).digest("hex")};
}

export async function runCreep(browser, sessionId, origin, key) {
  await browser.cdp("Page.navigate", {url: origin + "/creepjs/index.html"}, sessionId);
  const ready = await waitFor(() => browser.evaluate(sessionId, "Boolean(window.Fingerprint&&window.Creep)"), 25000);
  if (!ready) return {completed: false};
  const raw = await browser.evaluate(sessionId, `({components:Object.fromEntries(${JSON.stringify(CREEP_COMPONENTS)}.map(key=>[key,window.Fingerprint[key]?.$hash??null])),lieCount:window.Fingerprint.lies?.totalLies??window.Fingerprint.lies?.lieCount??null,lieProperties:Object.keys(window.Fingerprint.lies?.data??{})})`);
  return sanitizeCreep(raw, key);
}

export function compareCreep(results) { return assessCreep(results.baseline, results.protected); }

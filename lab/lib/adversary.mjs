// Outside adversaries: public fingerprinting test pages, loaded in fresh honest-headless profiles. Each page names the
// browser with an ID; if two fresh profiles get the same ID, clearing everything did not make the visitor new. The
// pages also report what they caught: patched APIs ("lies") and how much the browser looks headless or tampered.
import fs from "node:fs";
import path from "node:path";
import {launch, sleep} from "../../tests/browser/cdp.mjs";
import {setUpCompanion, shieldSession} from "./browser.mjs";

const grab = (text, re) => (text.match(re) || [])[1] ?? null;

// CreepJS prints each section of its fingerprint as the section's name and an 8-hex hash of what it read there.
export const CREEP_SECTIONS = ["WebRTC", "Timezone", "Intl", "Headless", "Resistance", "Worker", "WebGL", "Screen", "Canvas 2d",
  "Fonts", "DOMRect", "SVGRect", "Audio", "Speech", "Media", "CSS Media Queries", "Computed Style", "Math", "Error", "Window",
  "HTMLElement", "Navigator", "Status"];

/** The section hashes on a CreepJS page: {Navigator: "9bef11d8", ...}, the first line for each known section. */
export function creepSections(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    const m = line.trim().match(/^(.+?)\s?([0-9a-f]{8})$/);
    if (m && CREEP_SECTIONS.includes(m[1]) && !(m[1] in out)) out[m[1]] = m[2];
  }
  return out;
}

export const ADVERSARIES = {
  creepjs: {
    url: "https://abrahamjuliot.github.io/creepjs/",
    waitMs: 25000,
    read: (text) => ({
      id: grab(text, /FP ID:\s*([0-9a-f]{16,})/),
      fuzzy: grab(text, /Fuzzy:\s*([0-9a-f]{16,})/),
      lies: Number(grab(text, /(\d+)\s+lies?\b/i) ?? 0),
      headless: grab(text, /(\d+%)\s*headless/i),
      likeHeadless: grab(text, /(\d+%)\s*like headless/i),
      stealth: grab(text, /(\d+%)\s*stealth/i),
      sections: creepSections(text),
    }),
  },
};

/** One fresh profile, one load of the adversary's page; the profile is deleted afterwards. */
export async function meetAdversary({chrome, cacheDir, name, extension = null, level = null, shield = false, blend = false}) {
  const adversary = ADVERSARIES[name];
  const profile = fs.mkdtempSync(path.join(cacheDir, "adv-"));
  const browser = launch({bin: chrome, profile, args: ["--window-size=1440,900", "--lang=en-US"], timeout: 60000});
  try {
    if (extension) await setUpCompanion(browser, extension, level, [], {blend});
    const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
    const page = (await browser.cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
    await browser.cdp("Page.enable", {}, page);
    const shielding = shield ? await shieldSession(browser, page) : null;
    if (shielding) await shielding.beforeNavigate(adversary.url);
    await browser.cdp("Page.navigate", {url: adversary.url}, page);
    await sleep(adversary.waitMs);
    const text = await browser.evaluate(page, "document.body ? document.body.innerText : ''");
    return adversary.read(text);
  } catch (error) {
    return {error: String(error && error.message || error)};
  } finally {
    await browser.close().catch(() => {});
    fs.rmSync(profile, {recursive: true, force: true});
  }
}

/**
 * Per configuration, what each section did across its fresh profiles. `varies`: a different hash in each profile, so it
 * cannot link two visits. `changed`: one hash in every profile, not stock Chrome's. `same`: stock Chrome's hash in every
 * profile. With one person behind the browser there is no crowd to hide in, so `changed` links visits as well as
 * `same` does: only `varies` stops a section from being a handle. Sections missing from a load are left out.
 */
export function sectionShifts(byConfig, base = "chrome") {
  const out = {};
  for (const [config, loads] of Object.entries(byConfig)) {
    const row = {varies: [], changed: [], same: []};
    for (const name of CREEP_SECTIONS) {
      const mine = loads.map((l) => l.sections?.[name]);
      if (!mine.length || mine.some((h) => !h)) continue;
      const stock = new Set((byConfig[base] || []).map((l) => l.sections?.[name]).filter(Boolean));
      if (new Set(mine).size > 1) row.varies.push(name);
      else if (config !== base && stock.size && !stock.has(mine[0])) row.changed.push(name);
      else row.same.push(name);
    }
    out[config] = row;
  }
  return out;
}

/** Whether the adversary re-identified the browser: every fresh profile of a configuration got the same ID. */
export function reidentified(results) {
  const ids = results.map((r) => r.id).filter(Boolean);
  return {loads: results.length, ids: new Set(ids).size, same: ids.length > 1 && new Set(ids).size === 1};
}

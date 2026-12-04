// Outside adversaries: public fingerprinting test pages, loaded in fresh honest-headless profiles. Each page names the
// browser with an ID; if two fresh profiles get the same ID, clearing everything did not make the visitor new. The
// pages also report what they caught: patched APIs ("lies") and how much the browser looks headless or tampered.
import fs from "node:fs";
import path from "node:path";
import {launch, sleep} from "../../tests/browser/cdp.mjs";
import {setUpCompanion, shieldSession} from "./browser.mjs";

const grab = (text, re) => (text.match(re) || [])[1] ?? null;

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
    }),
  },
};

/** One fresh profile, one load of the adversary's page; the profile is deleted afterwards. */
export async function meetAdversary({chrome, cacheDir, name, extension = null, level = null, shield = false}) {
  const adversary = ADVERSARIES[name];
  const profile = fs.mkdtempSync(path.join(cacheDir, "adv-"));
  const browser = launch({bin: chrome, profile, args: ["--window-size=1440,900", "--lang=en-US"], timeout: 60000});
  try {
    if (extension) await setUpCompanion(browser, extension, level, []);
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

/** Whether the adversary re-identified the browser: every fresh profile of a configuration got the same ID. */
export function reidentified(results) {
  const ids = results.map((r) => r.id).filter(Boolean);
  return {loads: results.length, ids: new Set(ids).size, same: ids.length > 1 && new Set(ids).size === 1};
}

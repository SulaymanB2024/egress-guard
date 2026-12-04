// Outside adversaries: public fingerprinting test pages, loaded in fresh honest-headless profiles. Each page names the
// browser with an ID; if two fresh profiles get the same ID, clearing everything did not make the visitor new. The
// pages also report what they caught: patched APIs ("lies") and how much the browser looks headless or tampered.
import fs from "node:fs";
import path from "node:path";
import {launch, sleep, stockProfile} from "../../tests/browser/cdp.mjs";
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
    signals: (r) => ({flags: r.lies > 0 ? ["lies"] : []}),
  },
  // The parsers below were written against each page by the browser lane (Dec 4); waits are the shortest that still fill
  // every field. `signals` reads what each page says about the visitor's honesty, for the gate (botGate): `flags` are
  // verdicts against the browser, `score` is higher-is-better (an authenticity percentage), `risk` higher-is-worse.
  fpjs: {
    url: "https://fingerprintjs.github.io/fingerprintjs/",
    waitMs: 12000,
    read: (text) => ({id: grab(text, /Visitor identifier:\s*([0-9a-f]{32})/)}),
    signals: () => ({flags: []}),
  },
  fppro: {
    url: "https://demo.fingerprint.com/playground",
    waitMs: 20000,
    read: (text) => ({
      id: grab(text, /Your Visitor ID is\s*([A-Za-z0-9]{20})/),
      bot: grab(text, /\nBot\s*(You are[^\n]*|Not detected)/),
      vpn: grab(text, /\nVPN\s*(You are[^\n]*|Not detected)/),
      tampering: grab(text, /Browser Tampering\s*(Yes|No|Not detected)/),
      privacy: grab(text, /Privacy Settings\s*([^\n]+)/),
      rare: grab(text, /Rare Device\s*([^\n]+)/),
      suspect: grab(text, /Suspect Score\s*(\d+)/),
      velocity: grab(text, /Velocity Signals\s*([^\n]+)/),
    }),
    // The VPN verdict is left out: the exit is real, the same in every configuration, and not the browser's doing.
    signals: (r) => ({
      flags: [r.bot && !/not detected/i.test(r.bot) && "bot", r.tampering === "Yes" && "tampering",
        r.privacy && !/not detected|^no\b/i.test(r.privacy) && "privacy settings",
        r.rare && !/not detected|not rare|^no\b/i.test(r.rare) && "rare device"].filter(Boolean),
      risk: r.suspect == null ? null : Number(r.suspect),
    }),
  },
  thumbmark: {
    url: "https://www.thumbmarkjs.com/",
    waitMs: 18000,
    read: (text) => ({id: grab(text, /Visitor ID:\s*([A-Za-z0-9]+)/), bot: grab(text, /\nBot\s*\n\s*(Yes|No)/), vpn: grab(text, /\nVPN\s*\n\s*(Yes|No)/)}),
    signals: (r) => ({flags: r.bot === "Yes" ? ["bot"] : []}),
  },
  browserscan: {
    url: "https://www.browserscan.net/",
    waitMs: 25000,
    read: (text) => ({
      id: grab(text, /visitor ID\s*([0-9A-F]{8})/),
      authenticity: grab(text, /fingerprint authenticity:\s*(\d+%)/),
      bot: grab(text, /Bot Detection:\s*(Yes|No)/),
      canvas: grab(text, /\nCanvas\s*([0-9A-F]{8})/),
      audio: grab(text, /\nAudio\s*([0-9A-F]{8})/),
      webgl: grab(text, /\nWebGL\s*([0-9A-F]{8})/),
      rects: grab(text, /Client Rects\s*([0-9A-F]{8})/),
    }),
    signals: (r) => ({flags: r.bot === "Yes" ? ["bot"] : [], score: r.authenticity == null ? null : parseInt(r.authenticity, 10)}),
  },
  pixelscan: {
    url: "https://pixelscan.net/fingerprint-check",
    waitMs: 28000,
    read: (text) => ({
      masking: grab(text, /(No masking detected|Masking detected)/i),
      automation: grab(text, /((?:No )?[Aa]utomated behavior detected)/),
      fonthash: grab(text, /Font hash\s*([0-9a-f]{32})/),
    }),
    signals: (r) => ({flags: [/^masking detected/i.test(r.masking || "") && "masking", r.automation && !/^no /i.test(r.automation) && "automation"].filter(Boolean)}),
  },
  incolumitas: {
    url: "https://bot.incolumitas.com/",
    waitMs: 12000,
    read: (text) => {
      const failed = [...new Set([...String(text).matchAll(/"(\w+)":\s*"FAIL"/g)].map((m) => m[1]))];
      return {fails: failed.length, failed: failed.join(",")};
    },
    signals: (r) => ({flags: [], risk: r.fails ?? null}),
  },
};

/** One fresh profile, one load of the adversary's page; the profile is deleted afterwards. */
export async function meetAdversary({chrome, cacheDir, name, extension = null, level = null, shield = false, blend = false}) {
  const adversary = ADVERSARIES[name];
  const profile = fs.mkdtempSync(path.join(cacheDir, "adv-"));
  stockProfile(profile);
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
    // Chrome can still be writing its profile as it exits; a leftover profile in the lab cache must not end the run.
    try { fs.rmSync(profile, {recursive: true, force: true, maxRetries: 10, retryDelay: 300}); } catch {}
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

/**
 * Whether the adversary re-identified the browser: every fresh profile of a configuration got the same ID. `profiles`
 * counts the loads; it is a number, so keep the loads themselves under another key (run.mjs keeps them as `each`).
 */
export function reidentified(results) {
  const ids = results.map((r) => r.id).filter(Boolean);
  return {profiles: results.length, ids: new Set(ids).size, same: ids.length > 1 && new Set(ids).size === 1};
}

// The middle of a few loads; with an even count, the better of the two middle values (higher score, lower risk), so a
// noisy pair is not a regression.
const middle = (values, better) => {
  const v = [...values].sort((a, b) => a - b);
  if (!v.length) return null;
  return v.length % 2 ? v[v.length >> 1] : better(v[v.length / 2 - 1], v[v.length / 2]);
};

/**
 * The anonymity gate: no configuration may look less like an honest browser than plain Chrome in the same setup.
 * `results` is {adversary: {config: {each: [loads]}}}. Against the base configuration's loads on the same page, a
 * configuration fails on a flag no base load had (bot, tampering, masking, lies, ...), a middle score under the base's
 * lowest (authenticity), or a middle risk over the base's highest (failed bot tests, suspect score). A page without
 * readable base loads is skipped and named. Returns {passed, failures: {config: [reasons]}, skipped: [adversary]}.
 */
export function botGate(results, base = "chrome") {
  const failures = {}, skipped = [];
  for (const [name, byConfig] of Object.entries(results)) {
    const signals = ADVERSARIES[name]?.signals;
    const read = (config) => (byConfig[config]?.each || []).filter((l) => l && !l.error).map((l) => signals(l));
    const ref = read(base);
    if (!signals || !ref.length) { if (Object.keys(byConfig).some((c) => c !== base)) skipped.push(name); continue; }
    const refFlags = new Set(ref.flatMap((s) => s.flags || []));
    const nums = (list, key) => list.map((s) => s[key]).filter((v) => typeof v === "number" && !Number.isNaN(v));
    const [refScore, refRisk] = [nums(ref, "score"), nums(ref, "risk")];
    for (const config of Object.keys(byConfig)) {
      if (config === base) continue;
      const mine = read(config), why = [];
      for (const flag of new Set(mine.flatMap((s) => s.flags || []))) if (!refFlags.has(flag)) why.push(`${name}: ${flag}, which ${base} never got`);
      const score = middle(nums(mine, "score"), Math.max), risk = middle(nums(mine, "risk"), Math.min);
      if (score != null && refScore.length && score < Math.min(...refScore)) why.push(`${name}: score ${score}, ${base} ${Math.min(...refScore)} or more`);
      if (risk != null && refRisk.length && risk > Math.max(...refRisk)) why.push(`${name}: risk ${risk}, ${base} ${Math.max(...refRisk)} at most`);
      if (why.length) (failures[config] ||= []).push(...why);
    }
  }
  return {passed: !Object.keys(failures).length, failures, skipped};
}

// Measurement reference, independent of what the production cosmetic compiler accepts.
// EasyList is frozen at the baseline; only explicit CSS hiding rules and unscoped ad-host
// blocks count. Unsupported extended selectors are reported, not silently counted as zero.
import {createRequire} from "node:module";
const require = createRequire(import.meta.url);
const C = require("../../browser/core/cosmetic.js");
const {siteOf} = require("../../browser/core/hosts.js");
const {compileSelector} = require("../../browser/core/cosmetic-selectors.js");
const {canonicalSelector} = require("../../scripts/lib/cosmetic-compiler.cjs");

// Independent placement evidence from the December 4 screenshot/DOM audit.
// These names remain in the measurement even if the production filter changes.
const REVIEWED = {
  "msn.com": ['cs-responsive-card[id^="nativead"]', '#displayAdCard', '.native-ad-container', '.consumption-page-banner-wrapper', '.ad-banner-wrapper'],
  "rottentomatoes.com": ['#header_and_leaderboard', 'aside.adColumn'],
  "wunderground.com": ['ad-slot.ad-empty'],
  "epicurious.com": ['div.ad.should-hold-space'],
  "bonappetit.com": ['div.ad.should-hold-space'],
  "npr.org": ['aside#ad-standard-wrap.ad-wrap'],
  "foodnetwork.com": ['div.rr-ad-wrapper'],
  "yahoo.com": ['.cls-ad-top-center', '.native-ad-item', 'li[data-test-locator="stream-related-ad-item"]', '.gemini-ad'],
  "google.com": ['#tads[aria-label]', '#tadsb[aria-label]', 'div[data-text-ad]', 'div[data-is-ad="1"]', 'div[data-section-type="ads"]'],
};

export function reference(text) {
  const entries = [], hosts = new Set(), exempt = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("!") || line.startsWith("[")) continue;
    const h = /^\|\|([a-z0-9.-]+)\^(?:\$([a-z,-]+))?$/i.exec(line);
    if (h && (!h[2] || h[2].split(",").every(o => /^(third-party|3p|image|subdocument|frame|media|object)$/.test(o)))) hosts.add(h[1].toLowerCase());
    const p = C.parseHideException(line);
    if (p?.ok) exempt.push(p.value);
    const m = /^([^#]*?)(#@#|##|#\?#|#@\?#)(.+)$/.exec(line);
    if (!m || m[3].startsWith("+js(")) continue;
    const include = [], exclude = [];
    let ok = true;
    for (const part of m[1] ? m[1].split(",") : []) {
      const neg = part.startsWith("~"), scope = C.normalizeScope(neg ? part.slice(1) : part, true);
      if (!scope) { ok = false; break; }
      (neg ? exclude : include).push(scope);
    }
    if (ok) entries.push({include, exclude, exception: m[2].includes("@"), selector: m[3].trim()});
  }
  const applies = (h, r) => (!r.include.length || r.include.some(d => C.matchesScope(h, d))) && !r.exclude.some(d => C.matchesScope(h, d));
  return {hosts: [...hosts], forPage(url) {
    const h = new URL(url).hostname;
    const matched = entries.filter(r => applies(h, r));
    const except = new Set(matched.filter(r => r.exception).map(r => r.selector));
    const policy = {generic: true, scoped: true};
    for (const r of exempt) if (applies(h, r) && C.matchesPattern(C.patternProgram(r.pattern), url)) {
      if (r.kind === "all" || r.kind === "generic") policy.generic = false;
      if (r.kind === "all" || r.kind === "scoped") policy.scoped = false;
    }
    const selectors = [], programs = [], seen = new Set();
    for (const r of matched) {
      if (r.exception || except.has(r.selector) || seen.has(r.selector) || !policy[r.include.length ? "scoped" : "generic"]) continue;
      seen.add(r.selector);
      // Measure admitted text/ancestor programs in both arms, including the
      // baseline that could not execute them. Unknown syntax is still reported
      // as unsupported by the DOM probe; it is never guessed to be absent.
      const proc = r.include.length && /:(?:has-text|contains|upward|remove|matches-css|min-text-length|if)\(/.test(r.selector) && compileSelector(canonicalSelector(r.selector));
      if (proc?.program) programs.push(proc.program); else selectors.push(r.selector);
    }
    const party = siteOf(h), reviewedPrograms = [];
    if (party === "msn.com") {
      for (const selector of ['.me-stripe-tile-content:has(.me-stripe-title-subtitle:has-text(/^ad$/i))', 'h2.heading.c4:has-text(/^Sponsored Content$/):has(+ views-native-ad.fetched):upward(1)']) {
        const paid = compileSelector(selector);
        if (paid.program) { reviewedPrograms.push(programs.length); programs.push(paid.program); }
      }
    }
    return {host: h, party, selectors, programs, reviewedPrograms, reviewed: REVIEWED[party] || []};
  }};
}

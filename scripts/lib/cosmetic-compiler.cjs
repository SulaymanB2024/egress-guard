"use strict";
/* Constrained build-time cosmetics: indexed tokens, scoped native CSS and bounded
 * site-only procedural programs. No scriptlets or executable payloads.
 * Input licenses and provenance are carried by the build NOTICE/manifest. */
const cosmetic = require("../../browser/core/cosmetic.js");
const selectors = require("../../browser/core/cosmetic-selectors.js");
const {records} = require("./filter-list-policy.cjs");
const MAX_RULES = cosmetic.MAX_IMPORTED_RULES;
const MAX_DOMAINS = 128;
function canonicalSelector(raw) {
  // Brackets inside a text/regex predicate are data, not CSS attributes. The
  // imported extended grammar requires quoted CSS values; today's extended
  // feed rows already use them. Refuse ambiguous rows instead of changing the
  // predicate (or making a selector exception refer to a different program).
  if (/:(?:has-text|contains|matches-css)\(/.test(raw)) return raw.trim();
  return raw.trim().replace(/\[([a-z][a-z0-9_:-]*)([~^$*|]?=)([-a-zA-Z0-9_]+)\]/g,
    (_, name, op, value) => "[" + name + op + '"' + value + '"]');
}
function scopes(raw, exception = false) {
  const include = [], exclude = [];
  if (!raw) return {include, exclude};
  const values = raw.split(",");
  if (values.length > MAX_DOMAINS) return null;
  for (let value of values) {
    const negative = value.startsWith("~");
    if (negative) value = value.slice(1);
    // An exception written for one path is honoured for the whole host: it can only hide less.
    const host = cosmetic.normalizeScope(exception && !negative ? value.split("/")[0] : value, exception);
    // Dropping one bad exclusion could widen a rule; reject the line.
    if (!host) return null;
    (negative ? exclude : include).push(host);
  }
  return {include: [...new Set(include)].sort(), exclude: [...new Set(exclude)].sort()};
}
function compileCosmetics(inputs, {maxRules = MAX_RULES} = {}) {
  const rules = [], genericRules = [], exceptions = [], hideExceptions = [], seen = new Set();
  const fallback = {generic: false, scoped: false, selectors: []};
  const stats = {lines: 0, accepted: 0, generic: 0, relational: 0, procedural: 0, entityScoped: 0, exceptions: 0, hideExceptions: 0, duplicate: 0, dropped: {}, fallbacks: {}};
  const drop = reason => { stats.dropped[reason] = (stats.dropped[reason] || 0) + 1; };
  const fallbackFor = (kind, reason) => {
    if (kind === "generic" || kind === "all") fallback.generic = true;
    if (kind === "scoped" || kind === "all") fallback.scoped = true;
    stats.fallbacks[reason] = (stats.fallbacks[reason] || 0) + 1;
  };
  const reserve = () => { if (rules.length + genericRules.length + exceptions.length + hideExceptions.length + fallback.selectors.length >= maxRules) throw new Error("Cosmetic rule budget exceeded; review the source list."); };
  // Per-source counts for named inputs ({id, text}); "added" is what that source contributed after de-duplication.
  const sources = {};
  const total = () => rules.length + genericRules.length + exceptions.length + hideExceptions.length;
  for (const input of inputs || []) {
    const text = typeof input === "string" ? input : input && input.text;
    if (typeof text !== "string") throw new TypeError("Cosmetic list must be text.");
    const before = {added: total(), dropped: {...stats.dropped}};
    // records() resolves the publisher's !#if platform branches for desktop Chromium MV3.
    for (const {line, active} of records(text)) {
      if (!active) continue;
      // $badfilter cancels another network filter; it is neither an exception nor a hiding rule.
      if (line.startsWith("@@") && /[$,]badfilter(?:,|$)/.test(line) && cosmetic.parseHideException(line)) { stats.lines++; drop("badfilter"); continue; }
      const pageException = cosmetic.parseHideException(line);
      if (pageException) {
        stats.lines++;
        if (!pageException.ok) { drop(pageException.error); fallbackFor(pageException.kind, "disable-imported-family"); continue; }
        const key = JSON.stringify(["page-exception", pageException.value]);
        if (seen.has(key)) { stats.duplicate++; continue; }
        if (hideExceptions.length >= 2000) throw new Error("Cosmetic page-exception budget exceeded; review the source list.");
        reserve(); seen.add(key); hideExceptions.push(pageException.value); stats.hideExceptions++; continue;
      }
      if (!/#[@?$%]{0,2}#|#\+js|\$\$|\$@\$/u.test(line)) continue;
      stats.lines++;
      const match = /^([^#]*?)(#@\?#|#\?#|#@#|##)(.+)$/.exec(line);
      if (!match) { drop("procedural-or-scriptlet"); continue; }
      const exception = match[2].includes("@");
      const selector = canonicalSelector(match[3]);
      if (/^\+js\(/.test(selector)) { drop("procedural-or-scriptlet"); continue; }
      const validation = selectors.compileSelector(selector);
      if (!validation.ok) { drop("unsupported-selector"); continue; }
      // A long exception (every country domain of one site) is split into bounded entries rather than refused.
      const names = exception && match[1] && !match[1].includes("~") ? match[1].split(",") : null;
      if (names && names.length > MAX_DOMAINS) {
        const parts = [];
        for (let i = 0; i < names.length; i += MAX_DOMAINS) parts.push(scopes(names.slice(i, i + MAX_DOMAINS).join(","), true));
        if (parts.every(Boolean)) {
          for (const part of parts) { reserve(); exceptions.push({...part, selector}); stats.exceptions++; }
          continue;
        }
      }
      const scope = scopes(match[1], exception);
      if (!scope) {
        drop("unsupported-domain-scope");
        // An unusable exception scope must not activate an otherwise accepted
        // selector. Quarantine that exact selector across imported rules only.
        if (exception && !fallback.selectors.includes(selector)) {
          reserve();
          fallback.selectors.push(selector);
          stats.fallbacks["suppress-excepted-selector"] = (stats.fallbacks["suppress-excepted-selector"] || 0) + 1;
        }
        continue;
      }
      const generic = !exception && !scope.include.length;
      if (generic && validation.program) { drop("unscoped-procedural"); continue; }
      if (generic && !selectors.simpleToken(selector)) { drop("unsupported-generic-selector"); continue; }
      const entry = {...scope, selector, ...(!exception && validation.program ? {program: validation.program} : {})};
      const key = JSON.stringify([exception, entry]);
      if (seen.has(key)) { stats.duplicate++; continue; }
      reserve();
      seen.add(key);
      (exception ? exceptions : generic ? genericRules : rules).push(entry);
      if (exception) stats.exceptions++;
      else if (generic) stats.generic++;
      else { stats.accepted++; if (validation.relational) stats.relational++; if (validation.program) stats.procedural++; }
      if ([...scope.include, ...scope.exclude].some((s) => s.endsWith(".*"))) stats.entityScoped++;
    }
    if (typeof input !== "string" && input.id) {
      const dropped = {};
      for (const [reason, count] of Object.entries(stats.dropped)) if (count > (before.dropped[reason] || 0)) dropped[reason] = count - (before.dropped[reason] || 0);
      sources[input.id] = {added: total() - before.added, dropped};
    }
  }
  stats.sources = sources;
  // Plain generic rules first, so the page's text copy numbers them as the whole data does.
  const scopedGeneric = r => r.include.length || r.exclude.length || r.selector.includes("\n");
  genericRules.sort((a, b) => Boolean(scopedGeneric(a)) - Boolean(scopedGeneric(b)));
  return {schema: 1, rules, genericRules, exceptions, hideExceptions, fallback, stats};
}
/**
 * Split compiled data between the page and the worker. Pages get the generic rules and the exceptions, which apply
 * everywhere; site-scoped rules stay with the worker, which sends a page only its site's (worker/imported-cosmetic.js).
 * Unscoped generic rules travel as one selector per line, which a page loads without building an object per rule.
 */
function splitForPage(data) {
  const {rules, genericRules, ...shared} = data;
  const plain = r => !r.include.length && !r.exclude.length && !r.selector.includes("\n");
  return {
    // Only the few generic rules with exclusions keep the object form.
    page: {...shared, rules: [], genericText: genericRules.filter(plain).map(r => r.selector).join("\n"), genericRules: genericRules.filter(r => !plain(r))},
    worker: {...shared, rules, genericRules: []},
  };
}
module.exports = {compileCosmetics, splitForPage, canonicalSelector, MAX_RULES, reviewedSiteRules: cosmetic.reviewedSiteRules};

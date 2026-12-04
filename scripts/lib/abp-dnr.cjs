"use strict";
/* Build-time compiler: Adblock Plus network filters (EasyPrivacy, EasyList) -> Chrome declarativeNetRequest rules.
 * Pure: no I/O. Never shipped in the extension; the build writes its output as static rulesets.
 *
 * What converts: URL patterns (`||`, `|`, `^`, `*`), bounded regular-expression filters, `$third-party`
 * and first-party, resource types (positive and negated), `domain=`/`from=` (initiator), `to=`/`denyallow=`
 * (request domain), `method=`, `match-case`, `important`, exceptions (`@@`) and `badfilter`. Everything else is
 * dropped and counted by reason. Cosmetic filters are not network filters and are not counted. Pure `||host^` filters
 * with the same options are folded into one rule with `requestDomains`, which costs one rule however many hosts it
 * holds.
 *
 * Exceptions and `$important` filters are trusted only when anchored to a concrete host: a `||host…` pattern whose
 * host is a real registrable name (not a public suffix, no wildcard), a `to=` host, or a `domain=` restriction.
 * Anything else (`@@||*^$document`, `@@^$document`, `@@|http$document`, `@@/./$document`, `@@|https://$all`, …)
 * would let one hostile or broken upstream line allow, or block, everything: it is dropped and counted in
 * `stats.suspicious`, which the build caps. `$document` exceptions never become `allowAllRequests`: they compile to
 * a plain `allow` for requests made by that host's pages, at the list's own exception priority, so they lift only that
 * list's filters. `$all` exceptions allow requests to the host, nothing more. */
const hosts = require("../../browser/core/hosts.js");
const {lowerToUrlFilters} = require("./regex-language.cjs");
const policy = require("./filter-list-policy.cjs");

const TYPES = Object.freeze({
  script: ["script"], image: ["image"], stylesheet: ["stylesheet"], css: ["stylesheet"], object: ["object"],
  "object-subrequest": ["object"], xmlhttprequest: ["xmlhttprequest"], xhr: ["xmlhttprequest"], subdocument: ["sub_frame"],
  frame: ["sub_frame"], ping: ["ping"], beacon: ["ping"], media: ["media"], font: ["font"], websocket: ["websocket"],
  other: ["other"], webtransport: ["webtransport"], webbundle: ["webbundle"],
});
const ALL_SUB = Object.freeze(["sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest", "ping",
  "csp_report", "media", "websocket", "webtransport", "webbundle", "other"]);
const METHODS = new Set(["connect", "delete", "get", "head", "options", "patch", "post", "put"]);
// Modifiers that only concern cosmetic filtering. An exception carrying only these blocks nothing and allows nothing.
const COSMETIC_EXCEPTIONS = new Set(["elemhide", "ehide", "generichide", "ghide", "specifichide", "shide", "genericblock", "content"]);
// Modifiers DNR cannot express. The filter is dropped (and counted) rather than converted into something broader.
const UNSUPPORTED = new Set(["removeparam", "queryprune", "permissions", "replace", "urltransform", "rewrite",
  "sitekey", "cname", "strict1p", "strict3p", "strict-first-party", "strict-third-party", "empty", "mp4", "inline-script",
  "inline-font", "popunder", "app", "network", "ipaddress", "webrtc", "jsonprune", "uritransform", "urlskip",
  "reason", "requestheader", "responseheader"]);

const ASCII = /^[\x20-\x7e]*$/;
const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// Counted repetitions can exceed Chrome's 2 KiB RE2 budget in a 30-character
// source. This conservative supported-subset bound counts expanded byte-range
// atoms, not source bytes. It is not a substitute for the artifact's real RE2
// audit: other constructs and the actual engine version still affect memory.
const MAX_COUNTED_REPEAT_COST = 64;
const MAX_ALTERNATIVE_BRANCHES = 32;
// Small exact groups retain space for additional protocol and maintained-list
// rules. Every final artifact still requires the real RE2 memory-budget audit.
const ALTERNATIVES_PER_RULE = 4;

/** Is `line` a cosmetic, scriptlet or HTML filter (not a network filter)? */
function isCosmetic(line) {
  return /#[@?$%]{0,2}#|#\+js|\$\$|\$@\$/.test(line) && !/^\/.*\/(\$|$)/.test(line);
}

/** Split "pattern$opt,opt" at the options separator (the last "$" that starts a plausible option list). */
function splitOptions(body) {
  // A dollar inside a regex pattern or modifier value is not a separator.
  let start = 0;
  if (body.startsWith("/")) {
    for (let i = 1; i < body.length; i++) {
      if (body[i] === "\\") { i++; continue; }
      if (body[i] === "/" && (i === body.length - 1 || body[i + 1] === "$")) { start = i + 1; break; }
    }
  }
  for (let at = body.indexOf("$", start); at >= 0; at = body.indexOf("$", at + 1)) {
    if (at && body[at - 1] === "\\") continue;
    const opts = body.slice(at + 1);
    if (/^~?[a-z0-9_-]+(?:=|,|$)/i.test(opts)) return [body.slice(0, at), opts];
  }
  return [body, null];
}

/** Split an option list on commas that are not inside a `/regex/` value. */
function splitList(opts) {
  const out = [];
  let cur = "", inRe = false;
  for (let i = 0; i < opts.length; i++) {
    const c = opts[i];
    if (c === "\\" && i + 1 < opts.length) { cur += c + opts[++i]; continue; }
    if (c === "/" && (cur.endsWith("=") || cur.endsWith("=~") || /^header=[^:]+:~?$/.test(cur) || inRe)) inRe = !inRe;
    if (c === "," && !inRe) { out.push(cur); cur = ""; } else cur += c;
  }
  out.push(cur);
  return out;
}

/** "a.com|~b.com" -> {include, exclude, dropped}; entity (`site.*`), wildcard and regex entries cannot be expressed. */
function domainList(value) {
  const include = [], exclude = [];
  let dropped = 0, droppedInclude = 0, droppedExclude = 0;
  for (let entry of value.split("|")) {
    entry = entry.trim().toLowerCase();
    if (!entry) continue;
    const neg = entry.startsWith("~");
    if (neg) entry = entry.slice(1);
    if (!DOMAIN.test(entry)) { dropped++; if (neg) droppedExclude++; else droppedInclude++; continue; }
    (neg ? exclude : include).push(entry);
  }
  return {include, exclude, dropped, droppedInclude, droppedExclude};
}

/** RE2 (Chrome's regex engine) refuses look-around and back-references. */
function re2Compatible(source) {
  if (/\(\?[=!<]|\\[1-9]|\(\?[a-z]*[:)]?/i.test(source.replace(/\(\?:/g, ""))) return false;
  try { new RegExp(source); } catch { return false; }
  return source.length <= 300;
}

/** Conservative expansion cost of counted atoms/groups; no regex is rewritten here. */
function countedRepeatCost(source, caseSensitive = false) {
  let offset = 0;
  const capped = (n) => Math.min(n, 1000000);
  function byteRanges(atom) {
    const re = new RegExp("^(?:" + atom + ")$", caseSensitive ? "" : "i");
    const present = Array.from({length: 256}, (_, n) => re.test(String.fromCharCode(n)));
    // RE2 can encode the matching ASCII case pair in one folded range.
    if (!caseSensitive) for (let n = 65; n <= 90; n++) if (present[n] && present[n + 32]) present[n] = false;
    let ranges = 0;
    for (let n = 0; n < present.length; n++) if (present[n] && !present[n - 1]) ranges++;
    return Math.max(1, ranges);
  }
  function sequence() {
    let weight = 0, counted = 0;
    while (offset < source.length && source[offset] !== ")") {
      let atom = 0, childCounted = 0;
      const ch = source[offset++];
      if (ch === "(") {
        if (source.slice(offset, offset + 2) === "?:") offset += 2;
        const child = sequence(); atom = child.weight; childCounted = child.counted;
        if (source[offset] === ")") offset++;
      } else if (ch === "[") {
        const start = offset - 1;
        while (offset < source.length) {
          const next = source[offset++];
          if (next === "\\") offset++;
          else if (next === "]") break;
        }
        atom = byteRanges(source.slice(start, offset));
      } else if (ch === "\\") {
        const next = source[offset++];
        if (/[dDsSwW]/.test(next || "")) atom = byteRanges("\\" + next);
        else if (next === "b" || next === "B") atom = 0;
        else {
          atom = 1;
          if (next === "x" && /^[0-9a-f]{2}/i.test(source.slice(offset))) offset += 2;
          else if (next === "u" && /^[0-9a-f]{4}/i.test(source.slice(offset))) offset += 4;
        }
      } else atom = ch === "^" || ch === "$" ? 0 : ch === "." ? 2 : 1;
      counted = capped(counted + childCounted);
      const repeat = /^\{(\d+)(?:,(\d*))?\}/.exec(source.slice(offset));
      if (repeat) {
        const copies = repeat[2] === undefined ? Number(repeat[1]) : repeat[2] === "" ? Number(repeat[1]) + 1 : Number(repeat[2]);
        atom = capped(atom * copies); counted = capped(counted + atom); offset += repeat[0].length;
        if (source[offset] === "?") offset++;
      } else if (/[?*+]/.test(source[offset] || "")) {
        atom++; offset++;
        if (source[offset] === "?") offset++;
      }
      weight = capped(weight + atom);
    }
    return {weight, counted};
  }
  return sequence().counted;
}

/** Exact disjunction of small groups from a flat, top-level literal alternative.
 * A quantified group is never split: (a|b)+ includes mixed strings that a+|b+
 * would lose. The bodies have no backreferences and carry no substitution.
 */
function splitRegexAlternatives(source) {
  const stack = [];
  let best = null;
  for (let i = 0; i < source.length; i++) {
    if (source[i] === "\\") { i++; continue; }
    if (source[i] === "[") {
      while (++i < source.length) { if (source[i] === "\\") i++; else if (source[i] === "]") break; }
      continue;
    }
    if (source[i] === "(") {
      if (stack.length) stack[stack.length - 1].nested = true;
      stack.push({start: i, nested: false});
    } else if (source[i] === ")") {
      const group = stack.pop();
      if (!group || stack.length || group.nested || /[?*+{]/.test(source[i + 1] || "")) continue;
      const body = source.slice(group.start + 1, i).replace(/^\?:/, "");
      const branches = [...new Set(body.split("|"))];
      if (branches.length < 8 || branches.length > MAX_ALTERNATIVE_BRANCHES || !branches.every((b) => /^[A-Za-z0-9_-]+\$?$/.test(b))) continue;
      if (!best || branches.length > best.branches.length) best = {start: group.start, end: i + 1, branches};
    }
  }
  if (!best) return [source];
  const out = [];
  for (let i = 0; i < best.branches.length; i += ALTERNATIVES_PER_RULE) {
    out.push(source.slice(0, best.start) + "(?:" + best.branches.slice(i, i + ALTERNATIVES_PER_RULE).join("|") + ")" + source.slice(best.end));
  }
  return out;
}

/** Normalise an ABP URL pattern for DNR urlFilter. Returns {urlFilter} | {domain} | {error}. */
function convertPattern(pattern) {
  if (!ASCII.test(pattern)) return {error: "non-ASCII pattern"};
  let p = pattern;
  // A leading or trailing "*" is implied by substring matching.
  while (p.startsWith("*")) p = p.slice(1);
  if (!p.endsWith("|")) while (p.endsWith("*")) p = p.slice(0, -1);
  if (p === "" || p === "|" || p === "||") return {urlFilter: null};
  if (p.startsWith("||*")) p = p.slice(2);
  const host = /^\|\|([a-z0-9.-]+)\^?\|?$/i.exec(p);
  // The trailing | is an end-of-URL constraint, not part of a whole-host rule.
  // Folding ||host^| into requestDomains would broaden both blocks and allows.
  if (host && DOMAIN.test(host[1].toLowerCase()) && host[1].includes(".") && p.endsWith("^")) return {domain: host[1].toLowerCase()};
  return {urlFilter: p};
}

/**
 * Parse one filter line. Returns null (not a network filter), {drop: reason}, or
 * {exception, important, badfilter, key, condition, document, domain?}.
 */
function parseLine(raw, {narrowMailHosts = false} = {}) {
  const line = raw.trim();
  if (!line || line.startsWith("!") || line.startsWith("[")) return null;
  if (isCosmetic(line)) return null;
  const exception = line.startsWith("@@");
  const body = exception ? line.slice(2) : line;
  const [pattern, opts] = splitOptions(body);
  const condition = {};
  let important = false, badfilter = false, document = false, cosmeticOnly = false, all = false, partial = false;
  let modifier = null, modifierValue = null, redirectRule = false, resource = null, action = null;
  const include = new Set(), exclude = new Set();
  let explicitTypes = false, popupOnly = false;
  if (opts !== null) {
    let cosmeticFlags = 0, total = 0;
    for (const item of splitList(opts)) {
      total++;
      const eq = item.indexOf("=");
      let name = (eq < 0 ? item : item.slice(0, eq)).trim().toLowerCase();
      const value = eq < 0 ? null : item.slice(eq + 1);
      const neg = name.startsWith("~");
      if (neg) name = name.slice(1);
      if (name === "_" || name === "") continue;
      if (neg && !TYPES[name] && !["third-party", "3p", "first-party", "1p", "match-case", "document", "doc", "popup"].includes(name))
        return {drop: "unsupported negated $" + name};
      if (COSMETIC_EXCEPTIONS.has(name)) { cosmeticFlags++; continue; }
      if (TYPES[name]) { explicitTypes = true; for (const t of TYPES[name]) (neg ? exclude : include).add(t); continue; }
      switch (name) {
        case "third-party": case "3p": case "first-party": case "1p": {
          const third = name === "third-party" || name === "3p";
          const party = third !== neg ? "thirdParty" : "firstParty";
          if (condition.domainType && condition.domainType !== party) return {drop: "contradictory party modifiers"};
          condition.domainType = party; continue;
        }
        case "match-case": condition.isUrlFilterCaseSensitive = !neg; continue;
        case "important": important = true; continue;
        case "badfilter": badfilter = true; continue;
        case "doc": case "document": if (neg) return {drop: "negated $document"}; document = true; explicitTypes = true; continue;
        case "popup": explicitTypes = true; if (!neg) popupOnly = true; continue;
        case "all": explicitTypes = true; for (const t of ALL_SUB) include.add(t); document = true; all = true; continue;
        case "domain": case "from": {
          if (!value || condition.initiatorDomains || condition.excludedInitiatorDomains) return {drop: "domain= empty or repeated"};
          const d = domainList(value);
          // Dropping an excluded entry, or every included one, would widen the filter: drop the filter instead.
          // Dropping some included entries only narrows it.
          if (d.droppedExclude || (d.droppedInclude && !d.include.length)) return {drop: "domain= entries DNR cannot express (entity or regex)"};
          if (d.droppedInclude) partial = true;
          if (d.include.length) condition.initiatorDomains = d.include;
          if (d.exclude.length) condition.excludedInitiatorDomains = d.exclude;
          continue;
        }
        case "to": case "denyallow": {
          if (!value || name === "to" && condition.requestDomains) return {drop: `${name}= empty or repeated`};
          const d = domainList(value);
          if (d.dropped) return {drop: `${name}= entries DNR cannot express`};
          if (name === "denyallow") { if (d.exclude.length || !d.include.length) return {drop: "negated or empty denyallow entry"}; condition.excludedRequestDomains = [...new Set([...(condition.excludedRequestDomains || []), ...d.include])]; continue; }
          if (d.include.length) condition.requestDomains = d.include;
          if (d.exclude.length) condition.excludedRequestDomains = [...new Set([...(condition.excludedRequestDomains || []), ...d.exclude])];
          continue;
        }
        case "method": {
          if (value === null) return {drop: "method= without a value"};
          const yes = [], no = [];
          for (let m of value.toLowerCase().split("|")) {
            const n = m.startsWith("~"); if (n) m = m.slice(1);
            if (!METHODS.has(m)) return {drop: "unsupported request method"};
            (n ? no : yes).push(m);
          }
          // Chrome permits only one method field. A positive set intersected
          // with the negated methods is precisely the surviving positive set.
          if (yes.length) {
            condition.requestMethods = [...new Set(yes.filter(m => !no.includes(m)))].sort();
            if (!condition.requestMethods.length) return {drop: "empty $method intersection"};
          } else if (no.length) condition.excludedRequestMethods = [...new Set(no)].sort();
          continue;
        }
        case "redirect": case "redirect-rule": case "header": case "csp": {
          if (modifier || neg) return {drop: "unsupported combined/negated $" + name};
          modifier = name === "redirect-rule" ? "redirect" : name;
          modifierValue = value; redirectRule = name === "redirect-rule";
          if (exception) continue; // modifier-only exception, never a network allow
          if (modifier === "redirect") {
            resource = policy.surrogate(value);
            if (!resource) return {drop: "$" + name + " unknown local resource"};
            action = {type: "redirect", redirect: {extensionPath: "/surrogates/" + resource.file}};
          } else if (modifier === "header") {
            const header = policy.responseHeader(value);
            if (!header) return {drop: "$header value DNR cannot express"};
            Object.assign(condition, header);
            if (value.includes(":")) partial = true; // Chrome's value matching is always case-insensitive
          } else {
            action = policy.cspAction(value);
            if (!action) return {drop: "$csp unsafe or unsupported policy"};
          }
          continue;
        }
      }
      if (UNSUPPORTED.has(name)) return {drop: `$${name}`};
      return {drop: `unknown option $${name}`};
    }
    if (cosmeticFlags && cosmeticFlags === total) cosmeticOnly = true;
  }
  if (cosmeticOnly) return {drop: exception ? "cosmetic-only exception ($elemhide, $generichide…)" : "cosmetic-only modifier"};
  if (popupOnly && !include.size && !document) return {drop: "$popup only"};
  if (popupOnly) partial = true;
  // Resource types.
  if (modifier === "csp") {
    if (include.size && [...include].some(t => t !== "sub_frame")) return {drop: "$csp non-document resource type"};
    const types = document || !include.size ? ["main_frame", "sub_frame"] : ["sub_frame"];
    condition.resourceTypes = types.filter(t => !exclude.has(t));
    // For a root navigation, Chrome's initiator can be the previous site,
    // whereas document-context filters refer to the document itself. Avoid
    // applying a site-scoped CSP to an unrelated navigation.
    if (condition.initiatorDomains || condition.excludedInitiatorDomains || condition.domainType) {
      condition.resourceTypes = condition.resourceTypes.filter(t => t !== "main_frame");
      partial = true;
    }
    if (!condition.resourceTypes.length) return {drop: "$csp empty document scope"};
    document = false;
  } else if (document && !exception) {
    if (!include.size) return {drop: "$document block (top-level navigations are never blocked)"};
    document = false; partial = true;
  }
  if (modifier !== "csp") {
    if (include.size) condition.resourceTypes = [...include].filter((t) => !exclude.has(t)).sort();
    if (exclude.size && !include.size) condition.excludedResourceTypes = [...exclude, "main_frame"].sort();
  }
  if (explicitTypes && !document && condition.resourceTypes && !condition.resourceTypes.length) return {drop: "no resource type DNR can match"};
  if (document) condition.resourceTypes = ["main_frame", "sub_frame"];
  if (resource) {
    const original = condition.resourceTypes || ALL_SUB.filter(t => !exclude.has(t));
    condition.resourceTypes = original.filter(t => resource.types.includes(t) && t !== "main_frame");
    delete condition.excludedResourceTypes;
    if (!condition.resourceTypes.length) return {drop: "$redirect incompatible resource type"};
    if (original.length !== condition.resourceTypes.length) partial = true;
    // Imported redirects respect the existing higher-priority threat,
    // curated, and DNS blocks. These can block instead of returning a stub.
    partial = true;
  }
  // Pattern.
  let domain = null;
  if (!ASCII.test(pattern)) return {drop: "non-ASCII pattern"};
  if (pattern.length > 2 && pattern.startsWith("/") && pattern.endsWith("/")) {
    const source = pattern.slice(1, -1);
    if (!re2Compatible(source)) return {drop: "regular expression RE2 cannot run (or longer than 300 characters)"};
    condition.regexFilter = source;
  } else {
    const p = convertPattern(pattern);
    if (p.error) return {drop: p.error};
    if (p.domain) domain = p.domain;
    else if (p.urlFilter) condition.urlFilter = p.urlFilter;
    // AdGuard's bulk mail-pixel section consists of bare literal hostnames
    // (email.*, click.*, view.*, mail.*, and others) with $image.
    // Matching their destination domains is a strict
    // subset of the substring filter, and avoids hundreds of thousands of
    // one-rule URL patterns for incidental matches in paths/queries.
    if (narrowMailHosts && !exception && !important && !modifier && pattern.includes(".") &&
        DOMAIN.test(pattern.toLowerCase()) && condition.resourceTypes?.join() === "image" && !condition.requestDomains &&
        !condition.isUrlFilterCaseSensitive) {
      domain = pattern.toLowerCase(); delete condition.urlFilter; partial = true;
    }
  }
  if (!domain && !condition.urlFilter && !condition.regexFilter && !condition.initiatorDomains && !condition.requestDomains &&
      !(exception && modifier) && !(modifier === "header" && condition.resourceTypes?.length)) {
    return {drop: "matches every request (no pattern and no domain)", suspicious: exception || important};
  }
  if (condition.isUrlFilterCaseSensitive === undefined && (condition.urlFilter || condition.regexFilter)) condition.isUrlFilterCaseSensitive = false;
  if ((exception && !modifier) || important) {
    // Only real registrable names count as anchors; a public suffix in domain= (or to=) is dropped from the list.
    for (const key of ["initiatorDomains", "requestDomains"]) {
      if (!condition[key]) continue;
      condition[key] = condition[key].filter((d) => hosts.siteOf(d));
      if (!condition[key].length) return {drop: `${exception ? "exception" : "$important filter"} scoped only to public suffixes`, suspicious: true};
    }
    const anchor = domain || anchoredHost(condition.urlFilter);
    const anchored = (anchor && hosts.siteOf(anchor)) || condition.initiatorDomains || condition.requestDomains;
    if (!anchored) return {drop: `${exception ? "exception" : "$important filter"} not anchored to a host`, suspicious: true};
  }
  if (exception && document && !modifier) {
    // Never allowAllRequests. "Allow on pages of this host" becomes a plain allow for the host's own requests;
    // $all becomes a plain allow for requests to the host.
    const host = domain || anchoredHost(condition.urlFilter);
    if (!host || !hosts.siteOf(host) || condition.regexFilter || (condition.urlFilter &&
      (condition.urlFilter.endsWith("|") || condition.urlFilter.replace(/\^$/, "") !== `||${host}`))) {
      return {drop: "$document exception that is not a whole host", suspicious: true};
    }
    delete condition.resourceTypes;
    delete condition.urlFilter;
    delete condition.isUrlFilterCaseSensitive;
    if (all) return {exception, important, badfilter, document: false, domain: host, condition, regex: false};
    const scope = condition.initiatorDomains;
    if (scope?.length) {
      condition.initiatorDomains = [...new Set(scope.flatMap(d => policy.covers(host, d) ? [d] : policy.covers(d, host) ? [host] : []))];
      if (!condition.initiatorDomains.length) return {drop: "$document exception empty initiator intersection"};
    } else condition.initiatorDomains = [host];
    return {exception, important, badfilter, document: false, domain: null, condition, regex: false};
  }
  return {exception, important, badfilter, document, domain, condition, regex: Boolean(condition.regexFilter),
    ...(modifier ? {modifier, modifierValue, redirectRule, action, preference: resource?.preference || 0} : {}),
    ...(partial ? {partial, ...(resource ? {partialReason: "local surrogate subject to ordinary allows and higher-priority safety/host blocks"}
      : modifier === "header" ? {partialReason: "Chrome case-insensitive response-header value matching"}
      : modifier === "csp" ? {partialReason: "CSP initiator/party scope limited to subframes"} : {})} : {})};
}

/** The host a `||host…` urlFilter is anchored to, when it is a plain host name followed by a separator. */
function anchoredHost(urlFilter) {
  if (typeof urlFilter !== "string") return null;
  const m = /^(?:\|\||\|https?:\/\/)([a-z0-9.-]+)(?:[\^/:|?]|$)/i.exec(urlFilter);
  if (!m) return null;
  const host = m[1].toLowerCase().replace(/\.$/, "");
  return DOMAIN.test(host) && host.includes(".") ? host : null;
}

/** Text identity used by $badfilter: the line without its badfilter option. */
function badKey(line) {
  line = line.trim();
  const prefix = line.startsWith("@@") ? "@@" : "";
  const [pattern, opts] = splitOptions(line.slice(prefix.length));
  if (opts === null) return line.trim();
  const kept = splitList(opts).filter((o) => o.trim().toLowerCase() !== "badfilter").sort();
  return prefix + (kept.length ? `${pattern}$${kept.join(",")}` : pattern);
}

const isScriptlet = line => /#@?#\+js\(|#@?%#|#@?\$#(?:\/\/)?scriptlet\(/.test(line);
function lineOptions(line) {
  const [pattern, opts] = splitOptions(line.startsWith("@@") ? line.slice(2) : line);
  return {pattern, items: opts === null ? [] : splitList(opts)};
}
const hasParameter = line => /(?:\$|,)removeparam(?:=|,|$)/.test(line) &&
  lineOptions(line).items.some(o => /^removeparam(?:=|$)/.test(o));
const canonical = value => JSON.stringify(value, (_, v) => v && typeof v === "object" && !Array.isArray(v)
  ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v);
function canonicalCondition(condition) {
  return canonical(Object.fromEntries(Object.entries(condition).map(([k, v]) => [k,
    k === "urlFilter" && !condition.isUrlFilterCaseSensitive ? v.toLowerCase() :
      Array.isArray(v) && v.every(x => typeof x === "string") ? [...new Set(v)].sort() : v])));
}
function singleCondition(parsed, condition = parsed.condition) {
  if (!parsed.domain) return condition;
  return condition.requestDomains ? {...condition, urlFilter: "||" + parsed.domain + "^"} : {...condition, requestDomains: [parsed.domain]};
}
function newContext() {
  return {badKeys: new Set(), modifierExceptions: [], seen: new Map(), domainSeen: new Map(), unconditionalHosts: new Map(),
    blockConditions: new Map(), redirectConditions: new Map()};
}
/** First pass over all selected inputs. Badfilter and modifier exceptions are
 * cross-list directives; their effect must not depend on download order. */
function collectPolicy(text, context = newContext(), {parameters = false} = {}) {
  const parameterRows = [];
  for (const {line, active} of policy.records(text)) {
    if (!active || isCosmetic(line)) continue;
    if (!line.includes("$")) continue;
    const {pattern, items} = lineOptions(line);
    if (parameters && items.some(o => /^removeparam(?:=|$)/.test(o))) parameterRows.push(line);
    if (items.some(o => o.trim().toLowerCase() === "badfilter")) { context.badKeys.add(badKey(line)); continue; }
    if (!line.startsWith("@@")) continue;
    const item = items.find(o => /^(?:redirect(?:-rule)?|header|csp)(?:=|$)/.test(o));
    if (!item) continue;
    const eq = item.indexOf("=");
    const modifier = (eq < 0 ? item : item.slice(0, eq)).replace("redirect-rule", "redirect");
    const modifierValue = eq < 0 ? null : item.slice(eq + 1);
    const parsed = parseLine(line);
    // An unsupported exception may still protect a finite host. If not,
    // protectModifier conservatively drops possible matching modifiers.
    const scoped = parsed && !parsed.drop ? parsed : {condition: {}, domain: anchoredHost(pattern)};
    context.modifierExceptions.push({...scoped, modifier, modifierValue, key: badKey(line)});
  }
  return {context, parameterRows};
}

/**
 * Compile a filter list. Returns {block, important, allow, stats} where each array holds DNR rule bodies without id
 * or priority (the build assigns them). stats: {lines, network, converted, rules, regex, dropped: {reason: n}}.
 */
function compileFilters(text, {maxRegex = Infinity, maxRules = Infinity, context = null, priorityFor = (bucket, p) => bucket === "important" ? 5 : bucket === "allow" || p.action?.type === "redirect" ? 2 : 1,
    narrowMailHosts = false, coveredHosts = null, chunk = 25000, deferParams = false, skipRegexExceptions = false,
    legacyRedirectFallback = false, phase = "all", onStaticBudget = null} = {}) {
  if (!context) context = collectPolicy(text).context;
  const stats = {lines: String(text).split(/\r?\n/).length, network: 0, converted: 0, rules: 0, regex: 0, regexSplitFilters: 0, regexSplitRules: 0,
    regexLoweredFilters: 0, regexLoweredRules: 0, regexLoweredSlots: 0,
    countedRepeatBudget: MAX_COUNTED_REPEAT_COST, folded: 0, dropped: {}, suspicious: 0, suspiciousLines: [], exceptions: 0};
  const coverage = {sourceRows: 0, enforcedRows: 0, duplicateRows: 0, controlRows: 0, partialRows: 0, nativeRules: 0, dropped: {}, partialReasons: {}, actions: {}};
  const count = (obj, key, n = 1) => { obj[key] = (obj[key] || 0) + n; };
  const drop = (reason, network = true) => { if (network) count(stats.dropped, reason); count(coverage.dropped, reason); };
  const accepted = p => {
    stats.converted++; coverage.enforcedRows++;
    count(coverage.actions, p.action?.type || (p.exception ? "allow" : "block"));
    if (p.partial) { coverage.partialRows++; count(coverage.partialReasons, p.partialReason ||
      (narrowMailHosts && p.domain && !p.line.startsWith("||") ? "bare mail-pixel substring narrowed to destination hostname" : "narrowed option or resource scope")); }
    if (p.exception) stats.exceptions++;
  };
  const duplicate = p => {
    coverage.duplicateRows++;
    if (p.partial) { coverage.partialRows++; count(coverage.partialReasons, p.partialReason || "already-covered narrowed option or resource scope"); }
  };
  const out = {block: [], important: [], allow: []};
  const groups = new Map();
  const countRules = () => out.block.length + out.important.length + out.allow.length;
  const modifierExceptions = context.modifierExceptions.filter(e => !context.badKeys.has(e.key));
  const coveredBy = (set, name) => {
    if (!set) return false;
    for (let h = name;;) { if (set.has(h)) return true; const dot = h.indexOf("."); if (dot < 0) return false; h = h.slice(dot + 1); }
  };
  const coverPriority = (map, name) => {
    let highest = 0;
    for (let h = name;;) {
      highest = Math.max(highest, map.get(h) || 0);
      const dot = h.indexOf("."); if (dot < 0) return highest; h = h.slice(dot + 1);
    }
  };
  const coveredAt = (map, name, priority) => coverPriority(map, name) >= priority;
  // For subsumption, require a domain separator, not merely a prefix such as
  // ||example.com (which can match a longer, different host).
  const destinationAnchor = filter => {
    const m = /^(?:\|\||\|https?:\/\/)([a-z0-9.-]+)[\^/:?]/i.exec(filter || "");
    return m && DOMAIN.test(m[1].toLowerCase()) ? m[1].toLowerCase() : null;
  };
  const standalones = [];
  let regexUsed = 0;
  function emit(p) {
    if (p.modifier) {
      const before = canonicalCondition(p.condition);
      const condition = policy.protectModifier(p, modifierExceptions);
      if (!condition) { drop("$" + p.modifier + " protected by modifier exception"); return; }
      p.condition = condition;
      if (before !== canonicalCondition(condition)) { p.partial = true; p.partialReason = "conservative modifier exception scope"; }
    }
    const bucket = p.exception ? "allow" : p.important ? "important" : "block";
    const action = p.action || {type: p.exception ? "allow" : "block"};
    const priority = priorityFor(bucket, p);
    const exact = canonicalCondition(singleCondition(p));
    if (p.redirectRule && !(context.blockConditions.get(exact) < priority)) {
      drop("$redirect-rule without an admitted lower-priority matching block"); return;
    }
    if (action.type === "redirect") {
      const existing = context.redirectConditions.get(exact);
      if (existing && existing.priority === priority && existing.path !== action.redirect.extensionPath) {
        drop("$redirect conflicting local resources at the same DNR priority"); return;
      }
    }
    if (action.type === "block" && !p.exception && !p.condition.resourceTypes?.includes("main_frame")) {
      // A preexisting unconditional destination block of equal or higher
      // priority wins for every request this more specific block could match.
      // Any allow that lifts it also lifts the lower block. Skip redundant
      // paths as well as duplicate hosts; do not infer substring subsumption.
      // DNS-derived blocks outrank every imported redirect. A proven
      // imported covering block can witness an exact standalone directive.
      const covering = h => coveredBy(coveredHosts, h) ? Infinity : coverPriority(context.unconditionalHosts, h);
      const target = p.domain || destinationAnchor(p.condition.urlFilter);
      const targetPriority = target ? covering(target) : 0;
      const scopedPriority = p.condition.requestDomains?.length ? p.condition.requestDomains.reduce((low, h) => Math.min(low, covering(h)), Infinity) : 0;
      const witness = Math.max(targetPriority, scopedPriority);
      if (witness >= priority) {
        if (!p.domain || p.condition.resourceTypes && !narrowMailHosts)
          context.blockConditions.set(exact, Math.max(witness, context.blockConditions.get(exact) || 0));
        duplicate(p); return;
      }
    }
    let conditions = [p.condition];
    if (p.regex) {
      const cost = countedRepeatCost(p.condition.regexFilter, p.condition.isUrlFilterCaseSensitive);
      if (cost > MAX_COUNTED_REPEAT_COST) {
        const reason = "regular expression exceeds supported counted-repetition expansion budget";
        if (p.exception && !skipRegexExceptions) throw new Error("Cannot omit a protecting regex exception: " + reason + ": " + p.line);
        drop(reason); return;
      }
      const patterns = splitRegexAlternatives(p.condition.regexFilter);
      // Source authorization, $badfilter, and unsupported-repeat checks above
      // run unchanged. Only a bounded exact URL-filter language is lowered;
      // every other regex keeps the established split/budget behavior.
      const lowered = lowerToUrlFilters(p.condition.regexFilter);
      if (lowered) {
        const {regexFilter, ...other} = p.condition;
        conditions = lowered.map((urlFilter) => ({...other, urlFilter}));
        stats.regexLoweredFilters++; stats.regexLoweredRules += lowered.length; stats.regexLoweredSlots += patterns.length;
      } else {
        if (patterns.length > 1) { stats.regexSplitFilters++; stats.regexSplitRules += patterns.length - 1; }
        conditions = patterns.map((regexFilter) => ({...p.condition, regexFilter}));
      }
    }
    if (p.domain && !p.condition.requestDomains) {
      const signature = `${canonical(action)}|${canonicalCondition(p.condition)}`;
      const key = `${priority}|${signature}`;
      if (!context.domainSeen.has(signature)) context.domainSeen.set(signature, new Map());
      const seen = context.domainSeen.get(signature);
      // Parent-domain coverage is exact for requestDomains with identical
      // remaining predicates, including ordinary allow groups.
      if (coveredAt(seen, p.domain, priority)) {
        if (action.type === "block" && p.condition.resourceTypes && !narrowMailHosts)
          context.blockConditions.set(exact, Math.max(coverPriority(seen, p.domain), context.blockConditions.get(exact) || 0));
        duplicate(p); return;
      }
      let group = groups.get(key);
      if (!group || group.condition.requestDomains.length >= chunk) {
        if (countRules() >= maxRules && bucket !== "allow") { drop("over the static rule budget"); if (onStaticBudget) onStaticBudget(p.line); return; }
        group = {action, condition: {...p.condition, requestDomains: []}}; groups.set(key, group); out[bucket].push(group);
      }
      group.condition.requestDomains.push(p.domain);
      seen.set(p.domain, Math.max(priority, seen.get(p.domain) || 0));
      if (action.type === "block" && !Object.keys(p.condition).length)
        context.unconditionalHosts.set(p.domain, Math.max(priority, context.unconditionalHosts.get(p.domain) || 0));
      stats.folded++;
      // Only exact typed hosts can witness a standalone redirect; the bulk
      // domain lists do not need an additional per-host serialized key.
      if (action.type === "block" && p.condition.resourceTypes && !narrowMailHosts) context.blockConditions.set(exact, Math.max(priority, context.blockConditions.get(exact) || 0));
      if (action.type === "redirect") context.redirectConditions.set(exact, {priority, path: action.redirect.extensionPath});
      accepted(p); return;
    }
    const pending = [];
    for (const original of conditions) {
      const condition = {...original};
      if (p.domain) condition.urlFilter = `||${p.domain}^`;
      const key = `${canonical(action)}|${canonicalCondition(condition)}`;
      if ((context.seen.get(key) || 0) < priority && !pending.some(r => r.key === key)) pending.push({key, action, condition});
    }
    if (!pending.length) { duplicate(p); return; }
    const regex = pending.filter(r => r.condition.regexFilter).length;
    if (regexUsed + regex > maxRegex) {
      if (p.exception && !skipRegexExceptions) throw new Error("Cannot omit a protecting regex exception: over the regular-expression rule budget: " + p.line);
      drop("over the regular-expression rule budget"); return;
    }
    if (countRules() + pending.length > maxRules && bucket !== "allow") { drop("over the static rule budget"); if (onStaticBudget) onStaticBudget(p.line); return; }
    for (const {key, ...rule} of pending) { context.seen.set(key, Math.max(priority, context.seen.get(key) || 0)); out[bucket].push(rule); }
    regexUsed += regex;
    if (action.type === "block") context.blockConditions.set(exact, Math.max(priority, context.blockConditions.get(exact) || 0));
    if (action.type === "redirect") context.redirectConditions.set(exact, {priority, path: action.redirect.extensionPath});
    accepted(p);
  }
  for (const {line, active} of policy.records(text)) {
    // The two-phase build reserves all finite ordinary exceptions first.
    const exception = line.startsWith("@@") && !isCosmetic(line);
    if (phase === "allow" && !exception || phase !== "all" && phase !== "allow" && exception) continue;
    // Host-only predicates amortize many source rows per native rule. Reserve
    // them across *all* feeds before spending slots on individual paths.
    const compact = /^\|\|[a-z0-9.-]+\^(?:\$~?[a-z0-9_-]+(?:,~?[a-z0-9_-]+)*)?$/i.test(line) ||
      narrowMailHosts && /^[a-z0-9.-]+\$image$/i.test(line);
    const modifier = /(?:\$|,)(?:redirect|header|csp)(?:=|,|$)/.test(line);
    if (phase === "domains" && !compact || phase === "modifiers" && (compact || !modifier) ||
        phase === "patterns" && (compact || modifier)) continue;
    if (active && deferParams && !isCosmetic(line) && hasParameter(line)) continue;
    coverage.sourceRows++;
    if (!active) { drop("inactive platform branch", false); continue; }
    if (isScriptlet(line)) { drop("scriptlet injection", false); continue; }
    if (isCosmetic(line)) { drop("cosmetic / HTML filter (not DNR)", false); continue; }
    stats.network++;
    let p = parseLine(line, {narrowMailHosts});
    // Legacy lists previously kept the implicit block of an unknown
    // redirect token. Retain that protection, honestly labelled partial.
    if (legacyRedirectFallback && p?.drop === "$redirect unknown local resource" && !exception) {
      const {pattern, items} = lineOptions(line);
      const rest = items.filter(o => !o.startsWith("redirect="));
      p = parseLine(pattern + (rest.length ? "$" + rest.join(",") : ""), {narrowMailHosts});
      if (p && !p.drop) { p.partial = true; p.partialReason = "$redirect implicit block only"; }
    }
    const options = line.includes("$") ? lineOptions(line).items : [];
    if (p?.badfilter || options.some(o => o.trim().toLowerCase() === "badfilter")) { coverage.controlRows++; stats.converted++; continue; }
    if (context.badKeys.size && context.badKeys.has(badKey(line))) { drop("disabled by $badfilter"); continue; }
    if (exception && options.some(o => /^(?:redirect(?:-rule)?|csp|header)(?:=|$)/.test(o))) {
      coverage.controlRows++; continue; // already used as a conservative exemption
    }
    if (!p) { drop("not a supported network filter"); continue; }
    if (p.drop) { drop(p.drop); if (p.suspicious) { stats.suspicious++; stats.suspiciousLines.push(line.slice(0, 200)); } continue; }
    p.line = line;
    if (p.action?.type === "redirect") standalones.push(p); else emit(p);
  }
  // Standalone redirect directives can only be admitted after a proven block
  // has actually survived the budget/deduplication pass.
  standalones.sort((a, b) => b.preference - a.preference || Number(a.redirectRule) - Number(b.redirectRule)).forEach(emit);
  for (const rule of [...out.block, ...out.important, ...out.allow]) if (rule.condition.requestDomains) rule.condition.requestDomains = [...new Set(rule.condition.requestDomains)].sort();
  stats.regex = regexUsed;
  stats.rules = countRules();
  coverage.nativeRules = stats.rules;
  stats.coverage = coverage;
  return {...out, stats};
}

/** Read the `! Version:`, `! Last modified:`, `! Title:` and `! Licence:` header lines. */
function header(text) {
  const out = {};
  for (const line of String(text).split(/\r?\n/, 40)) {
    const m = /^!\s*(Version|Last modified|Title|Licence|License|Expires):\s*(.+)$/i.exec(line);
    if (m) out[m[1].toLowerCase().replace(" ", "_").replace("license", "licence")] = m[2].trim();
  }
  return out;
}

module.exports = Object.freeze({TYPES, ALL_SUB, parseLine, compileFilters, convertPattern, splitOptions, re2Compatible,
  countedRepeatCost, splitRegexAlternatives, MAX_COUNTED_REPEAT_COST, header, badKey, isCosmetic,
  newContext, collectPolicy, hasParameter, isScriptlet, surrogateFiles: policy.surrogateFiles});

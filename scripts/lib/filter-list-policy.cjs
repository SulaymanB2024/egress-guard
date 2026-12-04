"use strict";
// Build-time only. Process platform branches as on desktop Chromium MV3;
// never evaluate upstream JavaScript or fetch an !#include directive.
const ENV = Object.freeze({env_chromium: true, env_mv3: true, ext_ubol: true,
  env_firefox: false, env_safari: false, env_mobile: false, ext_devbuild: false,
  cap_html_filtering: false, cap_ipaddress: false});

function evaluate(source) {
  if (source.length > 256) throw Error("filter conditional too long");
  const tokens = source.match(/&&|\|\||[!()]|[a-zA-Z_][a-zA-Z_0-9]*/g) || [];
  if (tokens.join("") !== source.replace(/\s/g, "")) throw Error("invalid filter conditional");
  let i = 0;
  function atom() {
    const token = tokens[i++];
    if (token === "!") return !atom();
    if (token === "(") { const value = or(); if (tokens[i++] !== ")") throw Error("invalid filter conditional"); return value; }
    if (!Object.hasOwn(ENV, token)) throw Error("unknown filter conditional: " + token);
    return ENV[token];
  }
  function and() { let value = atom(); while (tokens[i] === "&&") { i++; const rhs = atom(); value = value && rhs; } return value; }
  function or() { let value = and(); while (tokens[i] === "||") { i++; const rhs = and(); value = value || rhs; } return value; }
  const value = or();
  if (i !== tokens.length) throw Error("invalid filter conditional");
  return value;
}

function* records(text) {
  let active = true;
  const stack = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("[")) continue;
    if (line.startsWith("!")) {
      if (line.startsWith("!#if ")) {
        if (stack.length >= 16) throw Error("filter conditional nesting exceeds bound");
        const condition = evaluate(line.slice(5));
        stack.push({parent: active, condition, elseSeen: false}); active = active && condition;
      } else if (line === "!#else") {
        const top = stack.at(-1); if (!top || top.elseSeen) throw Error("invalid filter else");
        top.elseSeen = true; active = top.parent && !top.condition;
      } else if (line === "!#endif") {
        const top = stack.pop(); if (!top) throw Error("invalid filter endif");
        active = top.parent;
      } else if (/^!#include\b/.test(line)) throw Error("unexpanded filter include");
      // AdGuard Safari affinity comments and ordinary headings are inert.
      continue;
    }
    yield {line, active};
  }
  if (stack.length) throw Error("unclosed filter conditional");
}

// No publisher-supplied executable code. Only checked-in, code-owned local
// inert payloads and the existing companion stubs may be selected by token.
const TOKENS = new Map();
const add = (file, types, ...aliases) => { for (const token of aliases) TOKENS.set(token, {file, types}); };
add("noop.js", ["script"], "noopjs", "noop.js");
add("noop.txt", ["xmlhttprequest", "other"], "nooptext", "noop.txt", "empty");
add("noop.json", ["xmlhttprequest"], "noopjson", "noop.json");
add("noop.css", ["stylesheet"], "noopcss", "noop.css");
add("noop.html", ["sub_frame"], "noopframe", "noop.html");
add("pixel.gif", ["image"], "1x1.gif", "1x1-transparent.gif");
add("pixel2.png", ["image"], "2x2.png", "2x2-transparent.png");
add("pixel32.png", ["image"], "32x32.png", "32x32-transparent.png");
add("google-analytics.js", ["script"], "google-analytics", "google-analytics-ga", "google-analytics.com/analytics.js",
  "google-analytics.com/ga.js", "google-analytics_analytics.js", "google-analytics_ga.js");
add("google-tag-manager.js", ["script"], "googletagmanager.com/gtm.js", "googletagmanager_gtm.js");
add("google-publisher-tag.js", ["script"], "googletagservices-gpt", "googletagservices.com/gpt.js", "googletagservices_gpt.js",
  "googlesyndication-adsbygoogle", "googlesyndication_adsbygoogle.js");
add("meta-pixel.js", ["script"], "facebook.com/fbevents.js", "facebook-fbevents", "facebook_fbevents.js");
function surrogate(value) {
  if (typeof value !== "string") return null;
  const token = value.replace(/:-?\d+$/, "");
  const resource = TOKENS.get(token);
  return resource && {...resource, token, preference: Number(/:(-?\d+)$/.exec(value)?.[1] || 0)};
}
const surrogateFiles = [...new Set([...TOKENS.values()].map(r => r.file))];

function responseHeader(value) {
  if (typeof value !== "string") return null;
  const colon = value.indexOf(":");
  const header = (colon < 0 ? value : value.slice(0, colon)).toLowerCase();
  if (!/^[a-z0-9!#$%&'*+.^_`|~-]{1,80}$/.test(header)) return null;
  if (colon < 0) return {responseHeaders: [{header}]};
  let literal = value.slice(colon + 1);
  const neg = literal.startsWith("~");
  if (neg) literal = literal.slice(1);
  // RE2 applies to URLs, not header values. DNR's header patterns are
  // case-insensitive globs: escape metacharacters for an exact literal.
  if (!literal || literal.startsWith("/") || !/^[\x20-\x7e]{1,256}$/.test(literal)) return null;
  literal = literal.replace(/\\,/g, ",").replace(/[\\*?]/g, "\\$&");
  return neg ? {responseHeaders: [{header}], excludedResponseHeaders: [{header, values: [literal]}]}
    : {responseHeaders: [{header, values: [literal]}]};
}

function cspAction(value) {
  // Append a restrictive policy, never replace the origin's policy or add a
  // reporting endpoint (which would create new third-party requests).
  if (typeof value !== "string" || !/^[\x20-\x7e]{1,2048}$/.test(value) ||
      /(?:^|[;,])\s*report-(?:uri|to)\b/i.test(value) || /[,]/.test(value)) return null;
  return {type: "modifyHeaders", responseHeaders: [{header: "content-security-policy", operation: "append", value}]};
}

const covers = (parent, child) => parent === child || child.endsWith("." + parent);
const disjoint = (a, b) => a.length && b.length && !a.some(x => b.some(y => covers(x, y) || covers(y, x)));
function domains(parsed, key) {
  const c = parsed.condition || {};
  if (key === "requestDomains" && parsed.domain) return [parsed.domain];
  if (key === "requestDomains" && c.urlFilter) {
    const m = /^\|\|([a-z0-9.-]+)(?:[\^/:|?]|$)/i.exec(c.urlFilter);
    if (m && m[1].includes(".")) return [m[1].toLowerCase()];
  }
  return c[key] || [];
}
function sameModifier(block, exception) {
  if (block.modifier !== exception.modifier) return false;
  if (!exception.modifierValue) return true;
  if (block.modifier === "redirect") return surrogate(block.modifierValue)?.file === surrogate(exception.modifierValue)?.file ||
    block.modifierValue === exception.modifierValue;
  if (block.modifier === "header") return block.modifierValue?.split(":")[0].toLowerCase() === exception.modifierValue.split(":")[0].toLowerCase();
  return block.modifierValue === exception.modifierValue;
}
/** Conservatively project a modifier exception to domain exclusions. Never
 * create a network allow from a modifier-specific exception. When even a
 * finite scope is unrepresentable, omit the affected modifier row instead. */
function protectModifier(parsed, exceptions) {
  const condition = {...parsed.condition};
  const req = domains(parsed, "requestDomains"), ini = domains(parsed, "initiatorDomains");
  for (const exception of exceptions) {
    if (!sameModifier(parsed, exception)) continue;
    const exReq = domains(exception, "requestDomains"), exIni = domains(exception, "initiatorDomains");
    if (disjoint(req, exReq) || disjoint(ini, exIni)) continue;
    // A header- or token-specific exception only narrows the paired modifier.
    // Dropping a path/type from its scope widens the exemption, not the action.
    if (exReq.length) condition.excludedRequestDomains = [...new Set([...(condition.excludedRequestDomains || []), ...exReq])].sort();
    else if (exIni.length) {
      condition.excludedInitiatorDomains = [...new Set([...(condition.excludedInitiatorDomains || []), ...exIni])].sort();
      if (parsed.modifier === "csp") condition.excludedRequestDomains = [...new Set([...(condition.excludedRequestDomains || []), ...exIni])].sort();
    } else return null;
  }
  if (req.length && req.every(r => (condition.excludedRequestDomains || []).some(e => covers(e, r)))) return null;
  if (ini.length && ini.every(r => (condition.excludedInitiatorDomains || []).some(e => covers(e, r)))) return null;
  return condition;
}
module.exports = {records, surrogate, surrogateFiles, responseHeader, cspAction, protectModifier, covers};

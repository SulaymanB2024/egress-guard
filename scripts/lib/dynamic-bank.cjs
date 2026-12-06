"use strict";
/* Static/dynamic placement only. It never changes a condition, action or
 * priority. The reserved contiguous IDs belong to the immutable list bank,
 * not the service worker's separately reconciled site/user policy. */
const crypto = require("node:crypto");
const BASE = 100000000;
const MAX_RULES = 20000;
const MAX_REGEX = 500;
const SAFE = new Set(["block", "allow", "allowAllRequests", "upgradeScheme"]);
const IMP = ["filter-allow", "easylist", "easyprivacy"];
const compact = rule => SAFE.has(rule.action.type) &&
  !rule.condition.responseHeaders && !rule.condition.excludedResponseHeaders &&
  Buffer.byteLength(JSON.stringify(rule)) <= 8192;

function partition(staticSets, deferredSets, {maxRules = MAX_RULES, maxRegex = MAX_REGEX, protectedPrefixes = {}} = {}) {
  if (!Number.isInteger(maxRules) || maxRules < 0 || maxRules > MAX_RULES ||
      !Number.isInteger(maxRegex) || maxRegex < 0 || maxRegex > MAX_REGEX) throw Error("Invalid guaranteed list-bank budget");
  const statics = Object.fromEntries(Object.entries(staticSets).map(([id, rules]) => [id, [...rules]]));
  const selected = [], counts = {};
  let regexRules = 0;
  function place(rule, category) {
    if (!compact(rule) || selected.length >= maxRules || (rule.condition.regexFilter && regexRules >= maxRegex)) return false;
    const id = BASE + selected.length;
    const native = {...rule, id};
    selected.push({native, list: rule.action.type === "block" ? category : null});
    counts[category] = (counts[category] || 0) + 1;
    if (rule.condition.regexFilter) regexRules++;
    return true;
  }
  // Formerly revocable sets get first claim. A safe/compact rule that
  // cannot fit is retained in the guaranteed static bank or the build
  // fails its global limit; it is never silently dropped or shared-pool.
  for (const [rid, rules] of Object.entries(deferredSets)) {
    const category = rid.replace(/-[0-9]+$/, "");
    const target = statics[category] ||= [];
    let nextId = target.reduce((n, r) => Math.max(n, r.id), 0) + 1;
    for (const rule of rules) if (!place(rule, category)) target.push({...rule, id: nextId++});
  }
  // Keep large packed host-domain groups, threat pairs, curated hand
  // signatures, parameter exceptions and individually toggled learned
  // rules static. Only compact independent network-list rules move.
  // Move imported exceptions before additional imported blocks.
  for (const category of IMP) {
    const rules = statics[category] || [];
    statics[category] = rules.filter((rule, index) => index < (protectedPrefixes[category] || 0) || !place(rule, category));
  }
  // Ranges avoid a per-rule name map in the cold service worker.
  const ranges = [];
  for (const {native, list} of selected) {
    const last = ranges.at(-1);
    if (last?.list === list && last.last + 1 === native.id) last.last = native.id;
    else ranges.push({first: native.id, last: native.id, list});
  }
  const bank = selected.map(x => x.native);
  const body = JSON.stringify(bank);
  const meta = {schema: 1, version: crypto.createHash("sha256").update(body).digest("hex"),
    rules: bank.length, regexRules, ranges};
  return {statics, bank, body, meta, counts};
}
module.exports = {BASE, MAX_RULES, MAX_REGEX, partition};

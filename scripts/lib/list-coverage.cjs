"use strict";
/* Build-time coverage accounting. A source row and a DNR slot are different
 * units: thousands of hosts can occupy one slot; a source regex may occupy
 * several. A duplicate row is already represented, not an unblocked request.
 * Never put upstream rule text in the report. */
const dnr = require("../../browser/core/dnr.js");
const hosts = require("../../browser/core/hosts.js");

function createRow(id, name = id) {
  return {id, name, sourceRows: 0, enforcedRows: 0, duplicateRows: 0, controlRows: 0,
    partialRows: 0, nativeRules: 0, dropped: {}};
}

function drop(row, reason, n = 1) {
  if (!n) return;
  if (typeof reason !== "string" || !reason || !Number.isSafeInteger(n) || n < 0) throw Error("Invalid coverage loss");
  const previous = Object.hasOwn(row.dropped, reason) ? row.dropped[reason] : 0;
  Object.defineProperty(row.dropped, reason, {value: previous + n, enumerable: true, writable: true, configurable: true});
}

function droppedCount(row) { return Object.values(row.dropped || {}).reduce((n, count) => n + count, 0); }

function validateRow(row) {
  if (!row || typeof row.id !== "string" || !row.dropped || Array.isArray(row.dropped)) throw Error("Invalid coverage row");
  for (const [key, value] of Object.entries({...Object.fromEntries(["sourceRows", "enforcedRows", "duplicateRows", "controlRows", "nativeRules"].map(k => [k, row[k]])), partialRows: row.partialRows ?? 0,
    optionalRows: row.optionalRows ?? 0, optionalNativeRules: row.optionalNativeRules ?? 0, optionalPartialRows: row.optionalPartialRows ?? 0,
    ...Object.fromEntries(Object.entries(row.dropped).map(([k,v]) => ["drop: " + k, v]))})) {
    if (!Number.isSafeInteger(value) || value < 0) throw Error(`Invalid coverage count for ${row.id}: ${key}`);
  }
  if (row.enforcedRows + row.duplicateRows + row.controlRows + (row.optionalRows || 0) + droppedCount(row) !== row.sourceRows)
    throw Error(`Coverage row does not reconcile: ${row.id}`);
  if ((row.partialRows ?? 0) > row.enforcedRows + row.duplicateRows) throw Error(`Partial rows exceed represented rows: ${row.id}`);
  if ((row.optionalPartialRows || 0) > (row.optionalRows || 0)) throw Error(`Optional partial rows exceed optional rows: ${row.id}`);
  if (row.partialReasons) {
    if (!Object.values(row.partialReasons).every(count => Number.isSafeInteger(count) && count >= 0 && count <= (row.partialRows ?? 0)))
      throw Error(`Invalid partial-reason count: ${row.id}`);
  }
  return row;
}

/* Map each actual host bucket to its rule indices. The threat list emits a
 * paired block and redirect for each bucket; reuse a group for both instead
 * of allocating a per-host array for a million repeated domains. */
function hostIndex(rules) {
  const byHost = new Map(), byArray = new WeakMap();
  for (const [slot, rule] of rules.entries()) {
    const names = rule.condition && rule.condition.requestDomains;
    if (!Array.isArray(names) || !names.length) continue;
    let group = byArray.get(names);
    if (!group) {
      // Also accept read-back JSON: the paired rule arrays no longer share
      // object identity, but their sequences of domains are identical.
      const old = byHost.get(names[0]);
      if (old && old.names.length === names.length && old.names.every((n, i) => n === names[i])) group = old;
    }
    if (!group) {
      group = {names, slots: []};
      for (const name of names) {
        if (byHost.has(name)) throw Error("Ambiguous overlapping native host buckets");
        byHost.set(name, group);
      }
    }
    byArray.set(names, group);
    group.slots.push(slot);
  }
  return name => {
    let parent = name;
    while (parent.includes(".")) {
      const group = byHost.get(parent);
      if (group) return {name: parent, group};
      parent = parent.slice(parent.indexOf(".") + 1);
    }
    return null;
  };
}
function touch(slots, hit) { for (const slot of hit.group.slots) slots.add(slot); }

/** `data.names` is the ordered concatenation of all verified source snapshots.
 * Production loadLists records their lengths; unit fixtures with synthetic
 * sources but no lengths cannot be honestly allocated, so keep one unnamed
 * aggregate row instead of guessing a split. */
function hostCoverage(kind, data, rules) {
  const {names = [], sources = []} = data || {};
  if (!names.length && !sources.length) return [];
  let specs = sources;
  const known = specs.length && specs.every(s => Number.isSafeInteger(s.entries) && s.entries >= 0);
  if (known && specs.reduce((n, s) => n + s.entries, 0) !== names.length) throw Error(`Host source row counts do not reconcile: ${kind}`);
  if (!known) specs = [{id: `unattributed-${kind}`, name: `Unattributed ${kind} (no source row counts)`, entries: names.length,
    excludedAddresses: sources.reduce((n, s) => n + (s.excludedAddresses || 0), 0)}];
  const find = hostIndex(rules), seen = new Set();
  const rows = [];
  let offset = 0;
  for (const source of specs) {
    const row = createRow(source.id, source.name || source.id), slots = new Set();
    const ips = source.excludedAddresses || 0;
    if (!Number.isSafeInteger(ips) || ips < 0) throw Error("Invalid excluded IP count");
    row.sourceRows = source.entries + ips;
    drop(row, "IP literal omitted (host-only source layer)", ips);
    const end = offset + source.entries;
    for (; offset < end; offset++) {
      const name = names[offset], hit = find(name);
      if (!hit) { drop(row, "no matching native host rule"); continue; }
      touch(slots, hit);
      if (hit.name !== name || seen.has(name)) row.duplicateRows++;
      else { seen.add(name); row.enforcedRows++; }
    }
    // Host filters have a deliberate navigation policy. Threats redirect
    // top-level requests to a local warning. Tracker/CNAME feeds block only
    // subresources; the DNS source would have blocked top-level too.
    if (kind !== "threats") {
      row.partialRows = row.enforcedRows + row.duplicateRows;
      if (row.partialRows) row.partialReasons = {"host feed subresources only (navigation policy)": row.partialRows};
    }
    row.nativeRules = slots.size;
    rows.push(validateRow(row));
  }
  return rows;
}

const DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const DNS_NAME = new RegExp(`^(?:${DNS_LABEL}\\.)+${DNS_LABEL}$`);
const dnsName = name => name.length <= 253 && DNS_NAME.test(name) && /[a-z]/.test(name.slice(name.lastIndexOf(".") + 1));
const coveredBy = (name, domains) => domains.some(d => name === d || name.endsWith("." + d));

/** Click-throughs are explicitly not a navigation block list. They represent
 * cookie-stripping on hops. Count the source names actually reached by the
 * packaged rules, including parents/built-ins, after the compiled exceptions. */
function clickthroughCoverage(text, rules, id = "adguard-clickthroughs") {
  const row = createRow(id), slots = new Set(), find = hostIndex(rules), seen = new Set();
  for (const raw of String(text || "").split(/\r?\n/)) {
    const name = raw.trim();
    if (!name || name.startsWith("#") || name.startsWith("!")) continue;
    row.sourceRows++;
    if (!dnsName(name)) { drop(row, "invalid hostname"); continue; }
    if (dnr.bounceExempt(name)) { drop(row, "protected payment/sign-in/console/candidate host"); continue; }
    const hit = find(name);
    if (!hit) {
      const site = hosts.siteOf(name);
      drop(row, !site || site === name ? "click-through source is not a registrable subdomain" : "no matching native bounce rule"); continue;
    }
    touch(slots, hit);
    if (hit.name !== name || seen.has(name) || coveredBy(name, dnr.BOUNCE_HOSTS)) row.duplicateRows++;
    else { seen.add(name); row.enforcedRows++; }
  }
  row.nativeRules = slots.size;
  return validateRow(row);
}

// Mutually exclusive categories keep the full per-list denominator intact.
// Keep an exact-reason table underneath: bins must not hide unrecognized loss.
const OPTION_BINS = [
  ["removeparam", /\$?\b(?:removeparam|queryprune)\b|parameter[- ]|\b(?:nonliteral-name|remove-all-unsupported|remover-outside-main-frame|exception-outside-main-frame|url-pattern-unsupported|initiator-scope-unsupported|destination-scope-unsupported|unrepresented-named-exception|unrepresented-badfilter-scope)\b/i],
  ["redirect", /\$?\bredirect\b|\bsurrogate\b/i],
  ["redirect-rule", /\$?\bredirect-rule\b/i],
  ["csp", /\$?\bcsp\b/i],
  ["header", /\$?\bheader\b/i],
  ["permissions", /\$?\bpermissions\b/i],
  ["replace", /\$?\breplace\b/i],
  ["denyallow", /\$?\bdenyallow\b/i],
  ["to", /\$to\b|\bto=|\b(?:unknown|unsupported) option to\b/i],
  ["method", /\$?\bmethod\b/i],
  ["strict1p / $strict3p", /\$?\b(?:strict1p|strict3p|strict-first-party|strict-third-party)\b/i],
  ["popup", /\$?\b(?:popup|popunder)\b/i],
];
const NON_OPTION_BINS = ["scriptlets", "cosmetics", "regex too complex", "budget", "other"];
function reasonBin(reason) {
  if (/scriptlet|##\+js|#@#\+js/i.test(reason)) return "scriptlets";
  if (/\b(?:cosmetic|procedural|HTML filter)/i.test(reason)) return "cosmetics";
  if (/budget|static (?:rule )?limit|slot limit|over (?:the )?limit/i.test(reason)) {
    // The old regex compiler rejects too-large repetitions independent of
    // available slots. That is a complexity loss, not a capacity cut.
    if (/counted[- ]repetition|expansion budget|regex-source-budget|RE2/i.test(reason)) return "regex too complex";
    return "budget";
  }
  if (/regex|regular expression|RE2/i.test(reason) &&
      /complex|too |unsupported|cannot|invalid|length|incompatible|longer/i.test(reason) &&
      !/\b(?:domain|to|denyallow|header|removeparam)=|\$(?:header|removeparam|to|denyallow)\b/i.test(reason)) return "regex too complex";
  if (/\$?\bredirect-rule\b/i.test(reason)) return "redirect-rule";
  for (const [key, re] of OPTION_BINS) if (re.test(reason)) return key;
  return "other";
}

const md = value => String(value).replace(/[\r\n]+/g, " ").replaceAll("|", "\\|").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
function formatCoverage(rows) {
  const data = Array.isArray(rows) ? rows : Object.values(rows || {});
  for (const row of data) validateRow(row);
  const parts = [
    "# Filter-list conversion coverage", "",
    "Source rows exclude comments, headers and blank lines. Each is counted once: represented in the guaranteed bank, duplicate/already covered, control/exception, optional shared-pool row, or dropped. Partial rows are a subset of represented/duplicate rows, not additional rows.",
    "Native slots are DNR rules touched or attributed to a source. A folded host group can represent thousands of rows; one source regex can use several slots. Shared slots may be counted for more than one source. The manifest's enabled static-rule count is authoritative, not the sum of this column.",
    "Tracker and CNAME domain feeds are partial relative to DNS: Chrome blocks subresources only, not whole-site navigations. Threats block subresources and redirect dangerous navigations. Click-through rows represent cookie stripping on the hop rather than blocking it.",
    "Duplicates are covered, not losses. Cosmetic rows are not DNR network rules; their separate compiler determines cosmetic coverage. Unsupported and budget-dropped rows are not represented in DNR. Response-header blocks occur after the request has left.",
    "Optional shared-pool rows require their later manifest ruleset to be enabled by Chrome; they are not part of the guaranteed bank.",
    "", "| Source | Source rows | Represented | Duplicate / covered | Controls | Partial | Dropped | DNR slots | Optional rows | Optional DNR slots |",
    "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ...data.map(r => `| ${md(r.id)} | ${r.sourceRows} | ${r.enforcedRows} | ${r.duplicateRows} | ${r.controlRows} | ${r.partialRows || 0} | ${droppedCount(r)} | ${r.nativeRules} | ${r.optionalRows || 0} | ${r.optionalNativeRules || 0} |`),
    "", "## Unsupported options (source rows)", "",
    "Each dropped row goes in one bin; exact compiler reasons follow. A zero means no row was counted in that bin, not that the syntax is universally supported.",
    "", "| Source | " + OPTION_BINS.map(([key]) => "$" + key).join(" | ") + " |",
    "|---|" + OPTION_BINS.map(() => "---:|").join(""),
    ...data.map(row => {
      const bins = Object.fromEntries(OPTION_BINS.map(([key]) => [key, 0]));
      for (const [reason, count] of Object.entries(row.dropped)) { const bin = reasonBin(reason); if (Object.hasOwn(bins, bin)) bins[bin] += count; }
      return `| ${md(row.id)} | ${Object.values(bins).join(" | ")} |`;
    }),
    "", "## Other losses (source rows)", "",
    "| Source | " + NON_OPTION_BINS.join(" | ") + " |",
    "|---|" + NON_OPTION_BINS.map(() => "---:|").join(""),
    ...data.map(row => {
      const bins = Object.fromEntries(NON_OPTION_BINS.map(key => [key, 0]));
      for (const [reason, count] of Object.entries(row.dropped)) { const bin = reasonBin(reason); if (Object.hasOwn(bins, bin)) bins[bin] += count; }
      return `| ${md(row.id)} | ${Object.values(bins).join(" | ")} |`;
    }),
    "", "## Exact dropped reasons", "",
    "| Source | Compiler reason | Rows |", "|---|---|---:|",
    ...data.flatMap(row => Object.entries(row.dropped).filter(([, n]) => n).sort(([a], [b]) => a.localeCompare(b)).map(([reason, count]) => `| ${md(row.id)} | ${md(reason)} | ${count} |`)),
    "",
  ];
  const partialDetails = data.flatMap(row => Object.entries(row.partialReasons || {}).filter(([, n]) => n).sort(([a], [b]) => a.localeCompare(b)).map(([reason, count]) => `| ${md(row.id)} | ${md(reason)} | ${count} |`));
  if (partialDetails.length) parts.push("## Partial representation details", "", "One row may have more than one partial reason; these counts are not additional drops.", "", "| Source | Limitation | Rows |", "|---|---|---:|", ...partialDetails, "");
  return parts.join("\n");
}

module.exports = {createRow, drop, droppedCount, validateRow, hostCoverage, clickthroughCoverage, formatCoverage, reasonBin};

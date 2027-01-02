#!/usr/bin/env node
// Build the browser companion for Chrome and Firefox from the shared sources in browser/.
//
//   node scripts/build-browser.mjs [--feeds DIR] [--tier pro.plus] [--out dist-browser] [--no-lists]
//
// Lists come from the proxy's verified feed cache (DIR/blocklists/*.txt|*.exact, the files
// `egress-guard` writes after downloading and validating each feed). Each snapshot is checked again
// here: SHA-256 of the body against its header, entry count, hostname syntax and the proxy's minimum
// size. URL-filter downloads happen only at build time; --offline uses verified caches.
// The extension itself never downloads filters or executable code.
// Ordinary builds need only Node. --optimize-regex explicitly requires the pinned
// optional Python RE2 verifier; it never installs one. Output is gitignored.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";
import {spawnSync} from "node:child_process";
import {clockStatus, FILTER_MAX_AGE, freshnessReport, requireFreshSources} from "./lib/source-freshness.mjs";
export {freshnessReport};

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SRC = path.join(ROOT, "browser");
const dnr = require(path.join(SRC, "core/dnr.js"));
const trackingProtocols = require(path.join(SRC, "core/tracking-protocols.js"));
const abp = require(path.join(ROOT, "scripts/lib/abp-dnr.cjs"));
const cosmetics = require(path.join(ROOT, "scripts/lib/cosmetic-compiler.cjs"));
const parameters = require(path.join(ROOT, "scripts/lib/removeparam-compiler.cjs"));
const listCoverage = require(path.join(ROOT, "scripts/lib/list-coverage.cjs"));
const regexProof = require(path.join(ROOT, "scripts/lib/regex-optimization-plan.cjs"));
const REGEX_ENGINE = Object.freeze({name: "google-re2", packageVersion: "1.1.20251105", maxMem: 2048, encoding: "Latin1"});
const MAX_OPTIMIZER_BYTES = 64 * 1024 * 1024;
const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");

function optimizeRulesets(rulesets, python) {
  const input = JSON.stringify({schema: 1, python, rulesets});
  if (Buffer.byteLength(input) > MAX_OPTIMIZER_BYTES) throw new Error("Regex optimization input exceeds its bounded protocol size");
  const run = spawnSync(process.execPath, [path.join(ROOT, "scripts/optimize-browser-regex.cjs")],
    {input, encoding: "utf8", maxBuffer: MAX_OPTIMIZER_BYTES, timeout: 60000, windowsHide: true});
  if (run.error || run.status !== 0) throw new Error("Requested regex optimization could not complete. It requires google-re2==1.1.20251105 in the selected Python interpreter; no optimized build was published.");
  let result;
  try { result = JSON.parse(run.stdout); } catch { throw new Error("Regex optimizer returned an incomplete result"); }
  regexProof.validatePlan(rulesets, result.rulesets, result.plan);
  const certificate = result.certificate;
  if (!certificate || certificate.schema !== 1 || certificate.complete !== true || certificate.nativeChrome !== false ||
      regexProof.canonicalJSON(certificate.engine) !== regexProof.canonicalJSON(REGEX_ENGINE) ||
      certificate.beforeSha256 !== regexProof.digest(rulesets) || certificate.afterSha256 !== regexProof.digest(result.rulesets) ||
      certificate.planSha256 !== regexProof.digest(result.plan) || regexProof.digest(certificate.sources) !== regexProof.digest(result.plan.sources) ||
      certificate.checkedOutputRegexRules !== Object.values(result.rulesets).flat().filter(rule => typeof rule.condition?.regexFilter === "string").length) {
    throw new Error("Regex optimization certificate does not cover its complete output");
  }
  const expectedSources = ["optimize-browser-regex.cjs", "lib/regex-language.cjs", "lib/regex-optimizer.cjs", "lib/regex-optimization-plan.cjs"];
  if (JSON.stringify(Object.keys(certificate.sources || {}).sort()) !== JSON.stringify([...expectedSources].sort()) ||
      expectedSources.some(name => certificate.sources[name] !== sha256(fs.readFileSync(path.join(ROOT, "scripts", name))))) {
    throw new Error("Regex optimization sources changed during the build");
  }
  return result;
}

function auditOptimizedArtifact(chrome, resources, {python, staticRules, regexRules}) {
  const fileHashes = () => resources.map(resource => ({id: resource.id, sha256: sha256(fs.readFileSync(path.join(chrome, resource.path)))}));
  const before = fileHashes();
  const script = path.join(ROOT, "scripts/audit-browser-regex.py");
  const run = spawnSync(python, [script, chrome], {encoding: "utf8", maxBuffer: 1024 * 1024, timeout: 60000, windowsHide: true});
  let audit;
  try { audit = JSON.parse(run.stdout); } catch { throw new Error("Optimized artifact RE2 verification did not complete; no build was published"); }
  if (run.error || run.status !== 0 || audit.status !== "passed" || audit.complete !== true || audit.native_chrome !== false ||
      audit.engine !== REGEX_ENGINE.name || audit.package_version !== REGEX_ENGINE.packageVersion || audit.max_mem !== REGEX_ENGINE.maxMem ||
      audit.encoding !== REGEX_ENGINE.encoding || audit.rulesets_read !== resources.length || audit.rules !== staticRules ||
      audit.regexes !== regexRules || audit.passed !== regexRules || audit.failed !== 0 || audit.error_count !== 0 ||
      regexProof.digest(before) !== regexProof.digest(fileHashes())) {
    throw new Error("Optimized artifact did not pass the complete pinned RE2 audit; no build was published");
  }
  return {rulesets: before, manifestSha256: sha256(fs.readFileSync(path.join(chrome, "manifest.json"))),
    auditorSourceSha256: sha256(fs.readFileSync(script)), audit};
}

// Mirrors src/egress_guard/feeds.py (tests/browser/build.test.cjs checks they stay in sync).
const HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/";
const ADGUARD = "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/";
const HAGEZI_LICENSE = {name: "GPL-3.0", url: "https://github.com/hagezi/dns-blocklists/blob/main/LICENSE"};
const ADGUARD_LICENSE = {name: "MIT", url: "https://github.com/AdguardTeam/cname-trackers/blob/master/LICENSE"};
export const TIERS = {
  "pro": {name: "HaGeZi Multi PRO", minimum: 20000},
  "pro.plus": {name: "HaGeZi Multi PRO++", minimum: 50000},
  "ultimate": {name: "HaGeZi Multi Ultimate", minimum: 50000},
};
export const THREAT_TIERS = {
  full: {id: "hagezi-threat-intel-full", name: "HaGeZi Threat Intelligence (Full)", url: HAGEZI + "tif-onlydomains.txt", minimum: 500000},
  medium: {id: "hagezi-threat-intel", name: "HaGeZi Threat Intelligence (Medium)", url: HAGEZI + "tif.medium-onlydomains.txt", minimum: 100000},
};
// localOnly: Phishing Army states that it cannot grant rights over the providers it aggregates, so a build that is
// passed on (--redistributable) leaves it out, as it leaves out Peter Lowe's list.
const PHISHING_ARMY = {id: "phishing-army", name: "Phishing Army", localOnly: true, url: "https://phishing.army/download/phishing-army-domains.txt",
  minimum: 20000, license: {name: "Phishing Army terms (upstream sources' terms apply)", url: "https://phishing.army/license/"}};
const URLHAUS = {id: "urlhaus-filter", name: "URLhaus malware hosts (malware-filter)",
  url: "https://malware-filter.gitlab.io/urlhaus-filter/urlhaus-filter-domains.txt", minimum: 1000, ips: true,
  license: {name: "CC0-1.0 and MIT", url: "https://gitlab.com/malware-filter/urlhaus-filter#license"}};

/**
 * Feeds per list kind. Threats mirror the proxy's threat group (feeds.selected_feeds): URLhaus, Phishing Army and a
 * HaGeZi Threat Intelligence tier. `threatTier` "full" (the proxy's default) falls back to "medium" when only the
 * medium snapshot is cached. The DoH list is not used: DNR cannot see Chrome's own secure-DNS lookups, and blocking
 * page requests to resolver hosts protects nothing.
 */
export function feedSpecs(tier, threatTier = "full", {redistributable = false} = {}) {
  const t = TIERS[tier];
  if (!t) throw new Error(`unknown tier ${tier}; use ${Object.keys(TIERS).join(", ")}`);
  if (!THREAT_TIERS[threatTier]) throw new Error(`unknown threat tier ${threatTier}; use full or medium`);
  const hagezi = (key, extra = {}) => ({...THREAT_TIERS[key], file: `${THREAT_TIERS[key].id}.txt`, license: HAGEZI_LICENSE, hagezi: true, ...extra});
  return {
    threats: [
      {...URLHAUS, file: `${URLHAUS.id}.txt`},
      ...(redistributable ? [] : [{...PHISHING_ARMY, file: `${PHISHING_ARMY.id}.txt`}]),
      threatTier === "full" ? hagezi("full", {fallback: hagezi("medium")}) : hagezi("medium"),
    ],
    trackers: [{id: `hagezi-${tier}`, file: `hagezi-${tier}.txt`, name: t.name, url: HAGEZI + `${tier}-onlydomains.txt`,
      minimum: t.minimum, license: HAGEZI_LICENSE}],
    cname: ["ads", "trackers"].map((category) => ({id: `adguard-cname-${category}`, file: `adguard-cname-${category}.exact`,
      name: `AdGuard CNAME-cloaked ${category}`, url: ADGUARD + `combined_disguised_${category}_justdomains.txt`,
      minimum: category === "ads" ? 1000 : 20000, license: ADGUARD_LICENSE})),
  };
}

// ---- URL filter lists (EasyPrivacy, EasyList) ------------------------------------------------------------------
// Not proxy feeds (the proxy matches host names only), so the build keeps its own cache: <data>/browser-filters/
// <id>.snapshot atomically contains a bounded metadata line plus the exact downloaded body. Legacy .txt/.json
// pairs are read only when no snapshot exists. The build downloads a list only when its cached copy is missing
// or older than FILTER_MAX_AGE; --offline never does.
// The extension itself never fetches anything.
const EASYLIST_LICENSE = {name: "GPL-3.0 or CC BY-SA 3.0 (dual licensed)", url: "https://easylist.to/pages/licence.html"};
const UASSETS_LICENSE = {name: "GPL-3.0", url: "https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE"};
const AG_FILTER_LICENSE = {name: "GPL-3.0", url: "https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE"};
const AG_FILTER_HOME = "https://github.com/AdguardTeam/AdGuardFilters";
const UASSETS_CDN = "https://ublockorigin.github.io/uAssetsCDN/filters/";
// The CDN's min.txt versions resolve the yearly !#include files, but retain
// platform conditionals and the publisher's title/license. All new sources
// are network filters; those marked `cosmetics` also supply page-hiding rules (never scriptlets).
const ag = (id, name, number, minimum, family, extra = {}) => ({id, name, kind: "network", family,
  url: `https://filters.adtidy.org/extension/chromium/filters/${number}.txt`, minimum,
  license: AG_FILTER_LICENSE, header: "publisher", homepage: AG_FILTER_HOME, checksum: true, ...extra});
const ub = (id, name, file, minimum, family) => ({id, name, kind: "network", family,
  url: UASSETS_CDN + file + ".min.txt", minimum, license: UASSETS_LICENSE, header: "publisher", conditional: true});
export const FILTER_LISTS = Object.freeze([
  {id: "easyprivacy", name: "EasyPrivacy", url: "https://easylist.to/easylist/easyprivacy.txt", minimum: 20000, license: EASYLIST_LICENSE},
  {id: "easylist", name: "EasyList", url: "https://easylist.to/easylist/easylist.txt", minimum: 20000, license: EASYLIST_LICENSE},
  // Not a filter list: first-party click-through subdomains that CNAME to affiliate and email click trackers. Used
  // for the "bounce" ruleset (their cookies are stripped on the hop), never to block a navigation.
  {id: "adguard-clickthroughs", kind: "domains", name: "AdGuard disguised click-throughs", minimum: 5000,
    url: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_clickthroughs_justdomains.txt",
    license: {name: "MIT", url: "https://github.com/AdguardTeam/cname-trackers/blob/master/LICENSE"}},
  {id: "url-tracking", kind: "parameters", name: "AdGuard/uBO – URL Tracking Protection", minimum: 1000,
    url: "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy-removeparam.txt",
    license: UASSETS_LICENSE},
  {...ub("ublock-unbreak", "uBlock filters – Unbreak", "unbreak", 500, "unbreak"), suspiciousLimit: 48},
  ub("ublock-privacy", "uBlock filters – Privacy", "privacy", 300, "privacy"),
  {...ub("ublock-filters", "uBlock filters", "filters", 2000, "ads"), suspiciousLimit: 64},
  ag("adguard-tracking", "AdGuard Tracking Protection filter", 3, 100000, "privacy", {maxBytes: 32 * 1024 * 1024}),
  ag("adguard-base", "AdGuard Base filter", 2, 20000, "ads", {suspiciousLimit: 200, cosmetics: true}),
  ag("adguard-url", "AdGuard URL Tracking filter", 17, 1000, "parameters"),
  {id: "peter-lowe", name: "Peter Lowe's ad and tracking server list", kind: "network", family: "ads",
    url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext",
    minimum: 1000, header: "peter-lowe", localOnly: true,
    license: {name: "McRae General Public License (noncommercial; local use only here)", url: "https://pgl.yoyo.org/license/"}},
  {id: "hagezi-pro", name: "HaGeZi's Multi PRO - extended protection (recommended)", kind: "network", family: "privacy",
    url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", minimum: 50000,
    header: "publisher", homepage: "https://github.com/hagezi/dns-blocklists", license: HAGEZI_LICENSE},
]);
/** The lists whose page-hiding rules are compiled: EasyList/EasyPrivacy, plus any list marked `cosmetics`. */
export function cosmeticSources(filters) {
  return FILTER_LISTS.filter(f => (!f.kind || f.cosmetics) && filters?.[f.id]).map(f => ({id: f.id, text: filters[f.id].text}));
}
const MAX_FILTER_BYTES = 16 * 1024 * 1024;
const filterByteLimit = spec => spec.maxBytes || MAX_FILTER_BYTES;
// An upstream list is unpinned: a fresh copy whose size, entry count or exception count moved by more than this factor
// since the last accepted copy (recorded beside its hash in snapshot metadata) fails the build until someone has looked at it
// (`--accept-list-change ID`).
export const LIST_CHANGE_FACTOR = 2;
// Exceptions and $important filters not anchored to a host are dropped and counted (scripts/lib/abp-dnr.cjs). A few are
// ordinary list noise; more than this many in one list means the list is not what it should be, and the build stops.
export const MAX_SUSPICIOUS = 25;

/** Counts recorded beside a list's hash: size, entries, and (filter lists) exception lines. */
export function listCounts(spec, body) {
  const text = body.toString("utf8");
  const lines = text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("!") && !l.startsWith("[") && !l.startsWith("#"));
  return {bytes: body.length, entries: lines.length, exceptions: spec.kind === "domains" ? 0 : lines.filter((l) => l.startsWith("@@")).length};
}

/** Throws when `next` moved by more than LIST_CHANGE_FACTOR from `prior` on any recorded count. */
export function checkListChange(spec, prior, next, factor = LIST_CHANGE_FACTOR) {
  if (!prior) return;
  for (const key of ["bytes", "entries", "exceptions"]) {
    const a = Number(prior[key]), b = Number(next[key]);
    if (!Number.isFinite(a) || !Number.isFinite(b)) continue;
    // Small counts (a handful of exceptions) may double without meaning anything; compare above a floor.
    const lo = Math.max(Math.min(a, b), 50), hi = Math.max(a, b);
    if (hi > lo * factor) {
      const error = new Error(`${spec.name}: ${key} changed from ${a} to ${b} since the last accepted copy (more than ${factor}×). Review the new list, then rebuild with --accept-list-change ${spec.id}`);
      error.listChange = true;
      throw error;
    }
  }
}

export function defaultFiltersDir() { return path.join(defaultFeedsDir(), "browser-filters"); }

/** Check one downloaded or cached list body. Returns its header; throws with a reason. */
export function checkFilterBody(spec, body) {
  if (body.length > filterByteLimit(spec)) throw new Error(`${spec.name} exceeds ${filterByteLimit(spec)} bytes`);
  const text = body.toString("utf8");
  if (spec.kind === "domains") {
    const names = text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && !l.startsWith("!"));
    // A few entries (underscored labels such as "mkt_vis.example") are not host names Chrome rules accept; they are
    // left out when the list is used. More than 1% of them means the file is not what it should be.
    const bad = names.filter((n) => !dnsName(n));
    if (bad.length > names.length / 100) throw new Error(`${spec.name} has ${bad.length} invalid hostnames, e.g. ${JSON.stringify(bad[0].slice(0, 80))}`);
    if (names.length < spec.minimum) throw new Error(`${spec.name} has ${names.length} names, fewer than the minimum of ${spec.minimum}`);
    return {filters: names.length, names};
  }
  if (spec.kind === "parameters") {
    if (!text.endsWith("\n")) throw new Error(`${spec.name}: source ends partway through a record`);
    // The canonical uAssets source has no ABP header and its unbuilt timestamp
    // is a template, not a publication date. Check its own exact identity.
    const header = (key) => {
      const matches = [...text.matchAll(new RegExp("^! " + key + ": (.+)$", "gm"))];
      if (matches.length !== 1) throw new Error(`${spec.name}: missing or duplicate ${key} header`);
      return matches[0][1].trim();
    };
    if (header("Title") !== spec.name || header("License") !== spec.license.url ||
        header("Homepage") !== "https://github.com/uBlockOrigin/uAssets") {
      throw new Error(`${spec.name}: source identity or license changed; review it before building`);
    }
    const counts = listCounts(spec, body);
    if (counts.entries < spec.minimum) throw new Error(`${spec.name} has ${counts.entries} filters, fewer than the minimum of ${spec.minimum}`);
    const lines = text.split("\n").map(line => line.trim()).filter(line => line && !line.startsWith("!"));
    const parameterLines = lines.filter(line => /\$(?:[^\n]*,)?removeparam(?:=|,|$)/.test(line)).length;
    // Upstream includes a few unrelated cosmetic/header rules. They are never
    // repurposed as removers; the dedicated compiler reports unsupported rows.
    if (parameterLines < spec.minimum || parameterLines < lines.length * 0.95) {
      throw new Error(`${spec.name}: unexpected parameter-rule coverage`);
    }
    const modified = /^! Last modified: (.+)$/m.exec(text);
    const lastModified = modified && modified[1].trim();
    return {title: spec.name, licence: spec.license.url, filters: counts.entries, version: null,
      last_modified: lastModified && lastModified !== "%timestamp%" && Number.isFinite(Date.parse(lastModified)) ? lastModified : null};
  }
  if (spec.header === "peter-lowe") {
    const head = abp.header(text);
    const entries = /^!\s*Entries:\s*(\d+)\s*$/m.exec(text);
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith("!") && !l.startsWith("["));
    if (!/^\[Adblock Plus[^\]]*\]\r?\n/.test(text) ||
        !/^!\s*Homepage:\s*https:\/\/pgl\.yoyo\.org\/adservers\/\s*$/m.test(text) ||
        !/^!\s*Credits:\s*Peter Lowe\b/m.test(text) || !entries || Number(entries[1]) !== lines.length ||
        lines.length < spec.minimum || !lines.every(l => /^\|\|[^|]+\^$/.test(l) && dnsName(l.slice(2, -1)))) {
      throw new Error(`${spec.name}: source identity or domain-only content changed`);
    }
    return {...head, filters: lines.length, licence: spec.license.url};
  }
  if (spec.header === "publisher") {
    const head = abp.header(text);
    const lines = text.split(/\r?\n/);
    const exactlyOne = (key, value) => lines.slice(0, 40).filter(l => l.startsWith("! " + key + ":")).length === 1 &&
      lines.slice(0, 40).some(l => l.trim() === "! " + key + ": " + value);
    if ((!spec.checksum && !text.endsWith("\n")) || !exactlyOne("Title", spec.name) || !exactlyOne("License", spec.license.url) ||
        spec.homepage && !exactlyOne("Homepage", spec.homepage)) {
      throw new Error(`${spec.name}: source identity or license changed; review it before building`);
    }
    if (spec.checksum) {
      // AdGuard's published ABP checksum is over LF-normalized text with
      // the checksum line omitted. Its bundles intentionally end without LF.
      // This is a completeness check, not an authentication primitive: HTTPS
      // origin checks and the local SHA-256 snapshot remain mandatory.
      const match = /^! Checksum: ([A-Za-z0-9+/]{22})\r?\n/.exec(text);
      const digest = match && crypto.createHash("md5").update(text.slice(match[0].length).replace(/\r\n/g, "\n")).digest("base64").replace(/=+$/, "");
      if (!match || digest !== match[1]) throw Error(`${spec.name}: publisher checksum mismatch`);
    }
    const filters = lines.filter(l => l.trim() && !l.startsWith("!") && !l.startsWith("[")).length;
    if (filters < spec.minimum) throw new Error(`${spec.name} has ${filters} filters, fewer than the minimum of ${spec.minimum}`);
    if (spec.conditional && lines.some(l => /^!#include\b/.test(l))) throw new Error(`${spec.name}: unexpanded include in publisher bundle`);
    const updated = /^! TimeUpdated: (.+)$/m.exec(text)?.[1]?.trim();
    return {...head, filters, last_modified: head.last_modified || (updated && Number.isFinite(Date.parse(updated)) ? updated : null)};
  }
  if (!/^\[Adblock Plus[^\]]*\]\r?\n/.test(text)) throw new Error(`${spec.name} has no "[Adblock Plus …]" header`);
  const head = abp.header(text);
  if (head.title !== spec.name) throw new Error(`${spec.name}: unexpected title ${JSON.stringify(head.title || null)}`);
  if (!head.licence || !head.licence.includes("easylist.to/pages/licence")) throw new Error(`${spec.name}: licence line missing or changed; review it before building`);
  const filters = text.split("\n").filter((l) => l && !l.startsWith("!") && !l.startsWith("[")).length;
  if (filters < spec.minimum) throw new Error(`${spec.name} has ${filters} filters, fewer than the minimum of ${spec.minimum}`);
  return {...head, filters};
}

function readBoundedFile(file, limit) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) throw new Error(`${path.basename(file)} is not a bounded regular file`);
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(65536, limit + 1 - total));
      const count = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (!count) return Buffer.concat(chunks, total);
      total += count;
      if (total > limit) throw new Error("Cached file exceeded its size limit while reading.");
      chunks.push(buffer.subarray(0, count));
    }
  } finally { fs.closeSync(fd); }
}

export const FILTER_CACHE_MAGIC = "# egress-guard-browser-filter-v1 ";
export const MAX_FILTER_META_BYTES = 65536;

function verifyCachedFilter(spec, body, meta) {
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) throw new Error(`${spec.id} cache metadata is invalid`);
  const digest = crypto.createHash("sha256").update(body).digest("hex");
  if (digest !== meta.sha256) throw new Error(`${spec.id} cache body SHA-256 does not match its metadata`);
  if (meta.url !== spec.url || meta.id !== undefined && meta.id !== spec.id) throw new Error(`${spec.id} cache names a different source`);
  checkFilterBody(spec, body);
  const counts = listCounts(spec, body);
  for (const key of ["bytes", "entries", "exceptions"]) {
    if (meta[key] !== undefined && meta[key] !== counts[key]) throw new Error(`${spec.id} cached ${key} does not match its body`);
  }
  // Legacy caches may predate recorded counts; always derive the comparison
  // baseline from the same verified body instead of trusting absent metadata.
  return {body, meta: {...meta, ...counts}};
}

export function readCachedFilter(dir, spec) {
  const snapshot = path.join(dir, `${spec.id}.snapshot`);
  let exists = true;
  try { fs.lstatSync(snapshot); } catch (error) { if (error.code === "ENOENT") exists = false; else throw error; }
  if (exists) {
    const raw = readBoundedFile(snapshot, Buffer.byteLength(FILTER_CACHE_MAGIC) + MAX_FILTER_META_BYTES + 1 + filterByteLimit(spec));
    const newline = raw.indexOf(0x0a), start = Buffer.byteLength(FILTER_CACHE_MAGIC);
    if (newline < start || newline - start > MAX_FILTER_META_BYTES || !raw.subarray(0, start).equals(Buffer.from(FILTER_CACHE_MAGIC))) {
      throw new Error(`${spec.id} snapshot has an invalid or oversized metadata header`);
    }
    const meta = JSON.parse(raw.subarray(start, newline).toString("utf8"));
    return verifyCachedFilter(spec, raw.subarray(newline + 1), meta);
  }
  // Read-only migration: the old pair is never overwritten or removed. The next
  // successful download publishes a single snapshot that takes precedence.
  const body = readBoundedFile(path.join(dir, `${spec.id}.txt`), filterByteLimit(spec));
  const meta = JSON.parse(readBoundedFile(path.join(dir, `${spec.id}.json`), MAX_FILTER_META_BYTES).toString("utf8"));
  return verifyCachedFilter(spec, body, meta);
}

async function downloadFilter(spec, fetchImpl) {
  const response = await fetchImpl(spec.url, {redirect: "error", signal: AbortSignal.timeout(60000), headers: {"accept": "text/plain"}});
  if (!response.ok) throw new Error(`${spec.url}: HTTP ${response.status}`);
  if (response.url && (new URL(response.url).origin !== new URL(spec.url).origin || !response.url.startsWith("https://"))) throw new Error(`${spec.url} changed its trusted source origin`);
  const declared = Number(response.headers.get("content-length"));
  if (declared > filterByteLimit(spec)) throw new Error(`${spec.url} is larger than ${filterByteLimit(spec)} bytes`);
  if (!response.body || typeof response.body.getReader !== "function") throw new Error("Filter response has no bounded readable body.");
  const reader = response.body.getReader(), chunks = [];
  let received = 0;
  try {
    for (;;) {
      const {value, done} = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > filterByteLimit(spec)) throw new Error("Filter download exceeded its size limit.");
      chunks.push(Buffer.from(value));
    }
  } catch (error) { await reader.cancel().catch(() => {}); throw error; }
  finally { reader.releaseLock(); }
  const body = Buffer.concat(chunks, received);
  const head = checkFilterBody(spec, body);
  return {body, meta: {id: spec.id, url: spec.url, sha256: crypto.createHash("sha256").update(body).digest("hex"), bytes: body.length,
    fetched_at: Math.floor(Date.now() / 1000), version: head.version || null, last_modified: head.last_modified || null, licence: head.licence,
    ...listCounts(spec, body)}};
}

function writeAtomic(file, data) {
  // A private, unique staging directory prevents predictable temporary-file
  // collisions. Until the one rename succeeds, the prior cache is untouched.
  const stage = fs.mkdtempSync(path.join(path.dirname(file), ".filter-write-"));
  const temporary = path.join(stage, "snapshot");
  try {
    const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      fs.writeFileSync(fd, data);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    fs.renameSync(temporary, file);
    // Persist the destination directory entry where directory fsync is supported.
    if (process.platform !== "win32") {
      const directory = fs.openSync(path.dirname(file), fs.constants.O_RDONLY);
      try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
    }
  } finally { fs.rmSync(stage, {recursive: true, force: true}); }
}

function writeCachedFilter(dir, spec, value) {
  const {body, meta} = verifyCachedFilter(spec, value.body, value.meta);
  const header = Buffer.from(JSON.stringify(meta));
  if (header.length > MAX_FILTER_META_BYTES) throw new Error(`${spec.id} cache metadata exceeds its size limit`);
  const snapshot = Buffer.concat([Buffer.from(FILTER_CACHE_MAGIC), header, Buffer.from("\n"), body]);
  writeAtomic(path.join(dir, `${spec.id}.snapshot`), snapshot);
}

/**
 * The URL filter lists for a build: cached copies younger than a day, otherwise a fresh download (verified, then
 * cached). A failed download falls back to the cache with a warning; with neither, that list is left out.
 */
export async function loadFilters(dir, {offline = false, allowMissing = false, log = () => {}, fetchImpl = globalThis.fetch, now, acceptChange = [], redistributable = false} = {}) {
  fs.mkdirSync(dir, {recursive: true, mode: 0o700});
  const out = {};
  for (const spec of FILTER_LISTS) {
    if (redistributable && spec.localOnly) continue;
    let cached = null;
    try { cached = readCachedFilter(dir, spec); } catch (error) { if (error.code !== "ENOENT") log(`${spec.id} cache unusable: ${error.message}`); }
    let use = cached;
    if (!offline && (!cached || clockStatus(cached.meta.fetched_at, FILTER_MAX_AGE, now ?? Date.now() / 1000) !== "fresh")) {
      let fresh = null;
      try {
        fresh = await downloadFilter(spec, fetchImpl);
      } catch (error) {
        log(`could not download ${spec.name}: ${error.message}${cached ? "; using the cached copy" : ""}`);
      }
      if (fresh) {
        // Compare with the last accepted copy (its counts were recorded beside its hash). A big move fails the build.
        if (cached && !acceptChange.includes(spec.id)) checkListChange(spec, {...listCounts(spec, cached.body), ...cached.meta}, fresh.meta);
        writeCachedFilter(dir, spec, fresh);
        use = fresh;
      }
    }
    if (!use) {
      if (!allowMissing) throw new Error(`Required filter ${spec.name} is unavailable; refresh it or explicitly use --allow-missing for a reduced build.`);
      log(`${spec.name} is not available: the build has no ${spec.name} rules`); continue;
    }
    out[spec.id] = {text: use.body.toString("utf8"), source: {id: spec.id, name: spec.name, url: spec.url, license: spec.license,
      sha256: use.meta.sha256, bytes: use.meta.bytes, fetched_at: use.meta.fetched_at, version: use.meta.version, last_modified: use.meta.last_modified,
      stale: clockStatus(use.meta.fetched_at, FILTER_MAX_AGE, now ?? Date.now() / 1000) !== "fresh"}};
  }
  return out;
}

/**
 * Compile EasyPrivacy and EasyList into rulesets: "fp-trackers" (EasyPrivacy path filters that match on any host,
 * which is what catches first-party and proxied trackers, plus the hand-written ones), "easyprivacy" (the rest),
 * "easylist", and "filter-allow" (both lists' exceptions). Each list's blocks and exceptions sit at that list's own
 * pair of priorities (dnr.FILTER_PRIORITY), so EasyList's exceptions cannot lift EasyPrivacy's blocks, and no list
 * exception reaches the hand-written filters or any cleaning rule. Returns {rulesets: {id: rules}, stats}.
 */
function prepareFilterPolicy(filters) {
  const context = abp.newContext(), supplementalSources = [];
  for (const spec of FILTER_LISTS) {
    const data = filters?.[spec.id];
    if (!data || spec.kind && spec.kind !== "network") continue;
    const {parameterRows} = abp.collectPolicy(data.text, context, {parameters: true});
    if (parameterRows.length) supplementalSources.push({id: spec.id, text: parameterRows.join("\n") + "\n"});
  }
  return {context, supplementalSources};
}
function addCounts(a = {}, b = {}) {
  const result = {...a};
  for (const [key, n] of Object.entries(b)) result[key] = (result[key] || 0) + n;
  return result;
}
function mergeCoverageRow(a, b) {
  if (!a) return b;
  if (!b) return a;
  const result = {...a};
  for (const key of ["sourceRows", "enforcedRows", "duplicateRows", "controlRows", "partialRows", "nativeRules"]) result[key] += b[key] || 0;
  for (const key of ["dropped", "partialReasons", "actions"]) result[key] = addCounts(a[key], b[key]);
  return result;
}
function mergeStats(a, b) {
  if (!a) return b;
  const result = {...a};
  for (const key of ["network", "converted", "rules", "regex", "regexSplitFilters", "regexSplitRules", "regexLoweredFilters", "regexLoweredRules",
    "regexLoweredSlots", "folded", "suspicious", "exceptions", "blockingRules"]) result[key] += b[key];
  result.dropped = addCounts(a.dropped, b.dropped);
  result.suspiciousLines = [...a.suspiciousLines, ...b.suspiciousLines];
  result.coverage = mergeCoverageRow(a.coverage, b.coverage);
  return result;
}
export function compileFilterRulesets(filters, {maxSuspicious = MAX_SUSPICIOUS, maxRegex = Infinity, maxRules = Infinity,
    coveredHosts = null, prepared = null, deferParams = false, compilePrivacy = null, globalPoolRules = 0} = {}) {
  const P = dnr.PRIORITY;
  // The hand-written "measurement" filters ride in the EasyPrivacy ruleset, under its popup label and switch.
  const sets = {"fp-trackers": dnr.compileHand("fp-trackers"), easyprivacy: dnr.compileHand("measurement"), easylist: [], "filter-allow": [], replay: dnr.compileHand("replay"),
    "ad-recovery": dnr.compileHand("ad-recovery")};
  // Recognize source-backed wire formats even on a first-party, renamed route.
  // These remain ordinary hand-filter blocks: no new permission, allow tier or
  // runtime request inspection. The existing category toggle controls them.
  const protocols = trackingProtocols.compile({firstId: sets["fp-trackers"].length + 1, priority: P.hand});
  sets["fp-trackers"].push(...protocols.rules);
  const stats = {};
  const budgetRows = new Map(), overflowSets = {};
  const {context} = prepared || prepareFilterPolicy(filters);
  const initial = Object.values(sets).flat();
  let used = initial.length, regex = initial.filter(r => r.condition.regexFilter).length;
  const generic = (r) => r.condition.urlFilter && !r.condition.urlFilter.startsWith("||") && !r.condition.urlFilter.startsWith("|") && !r.condition.requestDomains;
  function placement(spec) {
    const family = spec.family === "privacy" || spec.id === "easyprivacy" ? "easyprivacy" : "easylist";
    const pri = dnr.FILTER_PRIORITY[family];
    // Keep the existing distinct EasyList / EasyPrivacy tiers. Unbreak may
    // lift either imported family, but no upstream exception may outrank
    // hand signatures, cookie hygiene, DNS-derived blocks or malware.
    const allowPriority = spec.family === "unbreak" ? P.easyprivacyAllow : pri.allow;
    const priorityFor = (bucket, p) => bucket === "important" ? P.filterImportant : bucket === "allow" ? allowPriority
      : p.action?.type === "redirect" ? pri.allow : pri.block;
    return {family, pri, allowPriority, priorityFor};
  }
  function compile(spec, phase = "all") {
    const data = filters && filters[spec.id];
    if (!data) return;
    const {family, pri, allowPriority, priorityFor} = placement(spec);
    const compiled = abp.compileFilters(data.text, {context, priorityFor, phase,
      maxRegex: Math.max(0, maxRegex - regex), maxRules: Math.max(0, maxRules - used),
      narrowMailHosts: spec.id === "adguard-tracking", coveredHosts: spec.kind === "network" ? coveredHosts : null,
      deferParams, skipRegexExceptions: spec.kind === "network", legacyRedirectFallback: !spec.kind,
      onStaticBudget: globalPoolRules > 0 ? line => {
        if (!budgetRows.has(spec.id)) budgetRows.set(spec.id, []);
        budgetRows.get(spec.id).push(line);
      } : null});
    const st = {...compiled.stats, blockingRules: compiled.block.length + compiled.important.length};
    stats[spec.id] = mergeStats(stats[spec.id], st);
    used += st.rules; regex += st.regex;
    // Reviewed publisher-specific anomaly ceilings. Every such rule still
    // fails closed; larger lists have more valid-but-unrepresentable entity
    // and document exceptions. A caller's explicit cap remains authoritative.
    const cap = maxSuspicious === MAX_SUSPICIOUS ? spec.suspiciousLimit || maxSuspicious : maxSuspicious;
    if (stats[spec.id].suspicious > cap) {
      throw new Error(`${spec.name} has ${stats[spec.id].suspicious} exceptions or $important filters not anchored to a host (at most ${cap} allowed), e.g. ${JSON.stringify(stats[spec.id].suspiciousLines[0])}. Review the list before building.`);
    }
    const place = (set, rule, priority) => sets[set].push({id: sets[set].length + 1, priority, ...rule});
    for (const rule of compiled.block) place(family === "easyprivacy" && generic(rule) ? "fp-trackers" : family, rule,
      rule.action.type === "redirect" ? pri.allow : pri.block);
    for (const rule of compiled.important) place(family, rule, P.filterImportant);
    for (const rule of compiled.allow) place("filter-allow", rule, allowPriority);
  }
  for (const spec of FILTER_LISTS.filter(f => !f.kind)) compile(spec);
  // Hosts the lists block wholesale (folded `||host^` filters): their third-party cookies are stripped whenever a
  // request to them still goes out. Don't silently expand that separate
  // cookie policy to the new lists' typed mail pixels or unbreak destinations.
  const trackerDomains = [];
  for (const id of ["fp-trackers", "easyprivacy", "easylist"]) {
    for (const r of sets[id]) if (r.action.type === "block" && r.condition.requestDomains && !r.condition.initiatorDomains && !r.condition.topDomains && !r.condition.urlFilter && !r.condition.regexFilter) trackerDomains.push(...r.condition.requestDomains);
  }
  const privacy = compilePrivacy ? compilePrivacy(trackerDomains) : null;
  if (privacy) maxRules -= Object.values(privacy).flat().length;
  // Reserve all representable unbreak/allow rules before spending remaining
  // static slots on new blocks. No opportunistic reliance on Chrome's shared
  // pool: it can disappear when another extension is installed/enabled.
  const additions = FILTER_LISTS.filter(f => f.kind === "network");
  for (const spec of additions) compile(spec, "allow");
  if (used > maxRules) throw Error("Protecting filter exceptions exceed reserved static rule capacity");
  for (const spec of additions) compile(spec, "domains");
  for (const spec of additions) compile(spec, "modifiers");
  for (const spec of additions) compile(spec, "patterns");
  // Only positive rules that missed the guaranteed budget are retried.
  // Every exception, compatibility directive, legacy regex and compact host
  // group has already been processed in the guaranteed bank. Chromium
  // loads static sets in manifest order and skips excess later sets if its
  // shared pool is full; these sets are appended AFTER the guaranteed bank.
  let overflowUsed = 0;
  for (const spec of FILTER_LISTS) {
    const rows = budgetRows.get(spec.id);
    if (!rows?.length) continue;
    const {family, pri, priorityFor} = placement(spec);
    const extension = abp.compileFilters(rows.join("\n"), {context, priorityFor,
      maxRegex: 0, maxRules: Math.max(0, globalPoolRules - overflowUsed),
      narrowMailHosts: spec.id === "adguard-tracking", coveredHosts: spec.kind === "network" ? coveredHosts : null,
      deferParams, skipRegexExceptions: true, legacyRedirectFallback: !spec.kind});
    if (extension.allow.length || extension.stats.regex) throw Error("Optional global-pool bank may only contain positive non-regex rules");
    const stated = stats[spec.id].coverage, projected = extension.stats.coverage;
    if (projected.sourceRows !== rows.length || projected.controlRows) throw Error("Global-pool row accounting does not reconcile");
    stated.dropped["over the static rule budget"] -= rows.length;
    stated.dropped = addCounts(stated.dropped, projected.dropped);
    if (!stated.dropped["over the static rule budget"]) delete stated.dropped["over the static rule budget"];
    stated.optionalRows = projected.enforcedRows + projected.duplicateRows;
    stated.optionalPartialRows = projected.partialRows;
    stated.optionalNativeRules = projected.nativeRules;
    stats[spec.id].dropped["over the static rule budget"] -= rows.length;
    stats[spec.id].dropped = addCounts(stats[spec.id].dropped, extension.stats.dropped);
    if (!stats[spec.id].dropped["over the static rule budget"]) delete stats[spec.id].dropped["over the static rule budget"];
    stats[spec.id].overflow = {rows: stated.optionalRows, nativeRules: stated.optionalNativeRules, dropped: projected.dropped};
    const place = (rule, priority) => {
      const rid = family + "-2";
      const target = overflowSets[rid] ||= [];
      target.push({id: target.length + 1, priority, ...rule});
    };
    for (const rule of extension.block) place(rule, rule.action.type === "redirect" ? pri.allow : pri.block);
    for (const rule of extension.important) place(rule, P.filterImportant);
    overflowUsed += extension.stats.rules;
  }
  return {rulesets: sets, overflowSets, stats, trackerDomains, privacy, protocols: {stats: protocols.stats, catalog: protocols.catalog}};
}

/** Host names from a "domains" list in the filter cache (already checked when cached). */
export function filterDomains(filters, id) {
  const data = filters && filters[id];
  if (!data) return [];
  // core/dnr.js compilePrivacy() takes only subdomains, and never payment, sign-in or console hosts, from this list.
  return data.text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && !l.startsWith("!") && dnsName(l));
}

const MAX_FEED_BYTES = 64 * 1024 * 1024;   // feeds.MAX_FEED_BYTES
const DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const DNS_NAME = new RegExp(`^(?:${DNS_LABEL}\\.)+${DNS_LABEL}$`);

/** Same rule as feeds.dns_name(dotted=True): lowercase ASCII, at least two labels, a letter in the last one. */
export function dnsName(value) {
  if (typeof value !== "string" || value.length > 253 || !DNS_NAME.test(value)) return null;
  return /[a-z]/.test(value.slice(value.lastIndexOf(".") + 1)) ? value : null;
}

/** Read and re-verify one proxy snapshot ("# {json}\n" + sorted names). Throws with a reason. */
/** IPv4 dotted quad or a bracket-free IPv6 literal, as feeds.ip_literal() stores them. */
export function ipLiteral(value) {
  if (/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(value)) return value;
  return /^[0-9a-f:]+$/.test(value) && value.includes(":") && value.length <= 39 ? value : null;
}

/**
 * Read and re-verify one proxy snapshot. With `ips`, IP literals are accepted and returned separately: Chrome's
 * requestDomains takes host names, so the extension uses only the names.
 */
export function readSnapshot(file, {minimum = 0, ips = false} = {}) {
  // Check what the path is before reading it: no symlinks, devices or directories, nothing oversized.
  const info = fs.lstatSync(file);
  if (!info.isFile()) throw new Error(`${path.basename(file)} is not a regular file`);
  if (info.size > MAX_FEED_BYTES) throw new Error("snapshot exceeds the size limit");
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  let data;
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.ino !== info.ino) throw new Error(`${path.basename(file)} is not a regular file`);
    data = fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
  if (data.length > MAX_FEED_BYTES) throw new Error("snapshot exceeds the size limit");
  const newline = data.indexOf(0x0a);
  if (newline < 0 || data[0] !== 0x23 || data[1] !== 0x20) throw new Error("snapshot has no metadata header");
  const meta = JSON.parse(data.subarray(2, newline).toString("utf8"));
  const body = data.subarray(newline + 1);
  const digest = crypto.createHash("sha256").update(body).digest("hex");
  if (!meta || digest !== meta.sha256) throw new Error("snapshot SHA-256 does not match its header");
  const entries = body.toString("ascii").split("\n").filter(Boolean);
  if (entries.length !== meta.entries) throw new Error("snapshot entry count does not match its header");
  const names = [], addresses = [];
  for (const entry of entries) {
    if (dnsName(entry)) names.push(entry);
    else if (ips && ipLiteral(entry)) addresses.push(entry);
    else throw new Error(`snapshot contains an invalid hostname: ${JSON.stringify(entry.slice(0, 80))}`);
  }
  if (entries.length < minimum) throw new Error(`snapshot has ${entries.length} entries, fewer than the proxy's minimum of ${minimum}`);
  const stamp = (v) => (typeof v === "number" && v > 0 ? v : null);
  return {names, addresses, sha256: digest, published_at: stamp(meta.published_at), updated_at: stamp(meta.updated_at)};
}

export function defaultFeedsDir() {
  if (process.env.EGRESS_GUARD_DATA) return path.resolve(process.env.EGRESS_GUARD_DATA);
  if (process.platform === "darwin") return path.join(os.homedir(), "Library/Application Support/Egress Guard/data");
  if (process.platform === "win32") return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData/Local"), "Egress Guard/data");
  return path.join(process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local/state"), "egress-guard");
}

/**
 * Load every list for `tier` from `feedsDir/blocklists`. Missing files are reported, never guessed. A missing
 * malware and phishing feed is fatal unless `allowMissing`: a build without it would silently protect nothing.
 */
export function loadLists(feedsDir, {tier = "pro.plus", threatTier = "full", allowSmall = false, allowMissing = false, redistributable = false, log = () => {}} = {}) {
  const dir = path.join(feedsDir, "blocklists");
  const exists = (file) => { try { fs.lstatSync(file); return true; } catch { return false; } };
  const out = {};
  for (const [kind, specs] of Object.entries(feedSpecs(tier, threatTier, {redistributable}))) {
    const names = [];
    const sources = [];
    const emergencyNames = [];
    for (let spec of specs) {
      if (!exists(path.join(dir, spec.file)) && spec.fallback && exists(path.join(dir, spec.fallback.file))) {
        log(`${spec.file} not cached; using ${spec.fallback.name}`);
        spec = spec.fallback;
      }
      const file = path.join(dir, spec.file);
      if (!exists(file)) {
        // Every selected source is required. Reduced development builds must opt in and carry a coverage receipt.
        if (!allowMissing) throw new Error(`Required ${kind} feed ${spec.file} is missing from ${dir}; refresh the proxy's feeds, or pass --allow-missing for a reduced build`);
        log(`missing ${spec.file}: ${kind} list will not include ${spec.name}`);
        continue;
      }
      const snap = readSnapshot(file, {minimum: allowSmall ? 0 : spec.minimum, ips: Boolean(spec.ips)});
      for (const name of snap.names) names.push(name);
      if (kind === "threats" && ["urlhaus-filter", "phishing-army"].includes(spec.id)) {
        // Prioritize the existing malware and phishing sources, with one small DNR chunk.
        emergencyNames.push(...snap.names.slice(0, 10000 - emergencyNames.length));
      }
      if (snap.addresses.length) log(`${spec.file}: ${snap.addresses.length} IP addresses not used (Chrome rules match host names)`);
      sources.push({id: spec.id, name: spec.name, url: spec.url, license: spec.license, entries: snap.names.length, excludedAddresses: snap.addresses.length,
        sha256: snap.sha256, published_at: snap.published_at, updated_at: snap.updated_at});
    }
    out[kind] = {names, sources, required: specs.map(spec => spec.id), development: allowSmall, ...(kind === "threats" ? {emergencyNames} : {})};
  }
  return out;
}

/** A manifest `key`: the base64 of an RSA public key in DER form, with or without the PEM lines around it. */
export function checkedExtensionKey(text) {
  const body = String(text).replace(/-----(BEGIN|END) PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  let key;
  try { key = crypto.createPublicKey({key: Buffer.from(body, "base64"), format: "der", type: "spki"}); } catch { throw new Error("The extension key must be the public key from the Chrome Web Store dashboard"); }
  if (key.asymmetricKeyType !== "rsa") throw new Error("The extension key must be an RSA public key");
  return key.export({format: "der", type: "spki"}).toString("base64");
}

function chromeExtensionId(manifest) {
  return dnr.extensionIdFromHex(crypto.createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex"));
}

const SHARED = ["core/psl-data.js", "core/hosts.js", "core/selectors.js", "core/rules.js", "core/decide.js", "core/store.js", "core/picker.js", "core/links.js", "core/param-data.js", "core/param-policy.js", "core/params.js", "core/dnr.js", "core/cosmetic-data.js", "core/cosmetic-selectors.js", "core/cosmetic.js", "core/semantic.js", "core/promoted.js",
  "vendor/PSL-NOTICE.md", "vendor/public_suffix_list.dat", "content.js", "popup.html", "popup.css", "popup.js", "popup-summary.js", "bugs.js", "core/companies.js", "core/marks.js", "core/icons.js", "ui.css"];
const SURROGATE_FILES = [...new Set([...dnr.SURROGATES.map(s => s.file), ...abp.surrogateFiles].map(file => `surrogates/${file}`))];
// DuckDuckGo autoconsent (MPL-2.0), vendored unmodified: see vendor/autoconsent/NOTICE.md.
const AUTOCONSENT_FILES = ["vendor/autoconsent/content.bundle.js", "vendor/autoconsent/compact-rules.json", "vendor/autoconsent/autoconsent.cjs.js",
  "vendor/autoconsent/LICENSE", "vendor/autoconsent/NOTICE.md"];
// The worker uses the library's evalSnippets and filterCompactRules. The CommonJS file is wrapped, not edited.
const autoconsentWorker = () => "globalThis.EGAutoconsent = (function () { const module = {exports: {}}; const exports = module.exports;\n" +
  fs.readFileSync(path.join(SRC, "vendor/autoconsent/autoconsent.cjs.js"), "utf8") + "\nreturn module.exports; })();\n";
const CHROME_ONLY = ["welcome.html", "welcome.css", "welcome.js", "warning.html", "warning.css", "warning.js", "refused.html", "refused.js", "unwrap.html", "unwrap.css", "unwrap.js", "page-gpc.js", "page-guard.js", "page-hygiene.js", "core/uninvited.js", "page-uninvited.js", "page-youtube.js", "offscreen.html", "offscreen.js", "core/cookies.js", "core/tracking-protocols.js", "semantic.html", "semantic.css", "semantic.js", "core/local-model.js", "privacy.html", "privacy.css", "privacy.js", "site-reset.html", "site-reset.css", "site-reset.js", "core/browser-privacy.js", "core/privacy-hardening.js", "core/id-model.js", "core/learner.js", "core/tiers.js", "core/telemetry.js", "core/decorations.js", "core/fp-cookies.js", "core/consent-verify.js", "core/weekly.js", "consent-guard.js", ...AUTOCONSENT_FILES, ...SURROGATE_FILES];
const CHROME_WORKER = ["core/psl-data.js", "core/hosts.js", "core/selectors.js", "core/rules.js", "core/store.js", "core/links.js", "core/param-data.js", "core/param-policy.js", "core/params.js", "core/cookies.js", "core/privacy-hardening.js", "core/id-model.js", "core/learner.js", "core/tiers.js", "core/telemetry.js", "core/decorations.js", "core/fp-cookies.js", "core/collector-learning.js", "core/learned-urls.js", "core/consent-verify.js", "core/weekly.js", "core/dnr.js", "core/protection-state.js", "core/cosmetic-selectors.js", "core/cosmetic.js", "core/browser-privacy.js", "worker/imported-cosmetic.js", "worker/consent.js", "worker/optional.js", "worker/match-log.js", "worker/blocked-log.js", "worker/copy-link.js", "worker/bounce.js", "worker/collector-learning.js", "worker/site-reset.js", "worker/learning.js", "worker/policy.js", "worker/messages.js", "worker/scriptlets.js", "worker/uninvited.js", "worker/easing.js"];
/** Everything that learns from browsing. The worker treats each as optional, so a build can leave them all out. */
export const LEARNING_FILES = Object.freeze(["core/id-model.js", "core/learner.js", "core/tiers.js", "core/telemetry.js", "core/decorations.js", "core/fp-cookies.js",
  "core/collector-learning.js", "core/learned-urls.js", "worker/collector-learning.js"]);
export const GUARANTEED_STATIC_RULES = 30000;   // Chrome's GUARANTEED_MINIMUM_STATIC_RULES
export const MAX_STATIC_REGEX_RULES = 1000;     // Chrome's MAX_NUMBER_OF_REGEX_RULES
export const FILTER_REGEX_CEILING = 938;       // measured pre-expansion total; don't consume the remaining headroom
export const OPTIONAL_STATIC_RULES = 30000;    // bounded extra bank from Chrome's shared pool; never required for the base

function copy(files, dest) {
  for (const file of files) {
    fs.mkdirSync(path.dirname(path.join(dest, file)), {recursive: true});
    fs.copyFileSync(path.join(SRC, file), path.join(dest, file));
  }
}

/** "AdGuard CNAME-cloaked ads" + "AdGuard CNAME-cloaked trackers" -> "AdGuard CNAME-cloaked ads and trackers". */
export function joinNames(names) {
  if (!names.length) return "none";
  if (names.length === 1) return names[0];
  const words = names.map((n) => n.split(" "));
  let common = 0;
  while (words.every((w) => w.length > common + 1 && w[common] === words[0][common])) common++;
  if (!common) return names.join(" + ");
  return `${words[0].slice(0, common).join(" ")} ${words.map((w) => w.slice(common).join(" ")).join(" and ")}`;
}

function notice(lists, filters = {}, protocols = false) {
  const lines = ["Flypaper: bundled list data", "",
    "The extension code is MIT licensed. The rulesets in rules/ are generated from the lists below and keep",
    "their upstream licenses. HaGeZi lists are GPL-3.0: if you pass this build to anyone else, include this",
    "notice, the GPL-3.0 text (https://www.gnu.org/licenses/gpl-3.0.txt) and the list sources linked here.",
    "EasyPrivacy and EasyList are dual licensed GPL-3.0 or CC BY-SA 3.0 (https://easylist.to/pages/licence.html);",
    "this build uses them under GPL-3.0, like the HaGeZi data. The rules in rules/fp-trackers.json, easyprivacy.json,",
    "easylist.json, filter-allow.json, core/cosmetic-data.js and core/cosmetic-scoped.json are converted from them (see each source below).", "",
    "Public Suffix List data is packaged in vendor/public_suffix_list.dat and compiled into core/psl-data.js.",
    "Its source notice, version and license (MPL-2.0) are preserved in vendor/PSL-NOTICE.md and the data header.",
    "Cookie-consent rejection uses DuckDuckGo autoconsent 18.6.0 (MPL-2.0), vendored unmodified in vendor/autoconsent/ with its LICENSE and NOTICE.md.",
    "Source: https://publicsuffix.org/list/public_suffix_list.dat", ""];
  if (protocols) lines.push("The original protocol signatures in fp-trackers are MIT-licensed project code. Their source references",
    "and documented limits are recorded in tracking-protocols.json; upstream SDK code is not bundled.", "");
  for (const data of Object.values(filters || {})) {
    const s = data.source;
    lines.push(`filters: ${s.name}`, `  source:  ${s.url}`, `  license: ${s.license.name} ${s.license.url}`,
      `  version: ${s.version || "unknown"}  last modified: ${s.last_modified || "unknown"}  fetched: ${new Date(s.fetched_at * 1000).toISOString()}  sha256: ${s.sha256}`, "");
  }
  for (const [kind, meta] of Object.entries(lists)) {
    for (const s of meta.sources) {
      const when = s.published_at ? new Date(s.published_at * 1000).toISOString() : "unknown";
      lines.push(`${kind}: ${s.name}`, `  source:  ${s.url}`, `  license: ${s.license.name} ${s.license.url}`,
        `  entries: ${s.entries}  published: ${when}  sha256: ${s.sha256}`, "");
    }
  }
  return lines.join("\n");
}

export const MAX_RULESET_BYTES = 32 * 1024 * 1024;  // per ruleset file; see build()
const MAX_ENABLED_RULESETS = 50;                       // Chrome's MAX_NUMBER_OF_ENABLED_STATIC_RULESETS

/** Split rules into consecutive groups whose JSON stays under `limit` bytes (always at least one group). */
export function splitRules(rules, limit = MAX_RULESET_BYTES) {
  const parts = [[]];
  let size = 2;
  for (const rule of rules) {
    const n = JSON.stringify(rule).length + 1;
    if (parts[parts.length - 1].length && size + n > limit) { parts.push([]); size = 2; }
    parts[parts.length - 1].push(rule);
    size += n;
  }
  return parts;
}

/** Replace both output folders with rollback on any ordinary rename failure. A killed process can leave the
 * staging folder containing its last-good backups; retain that folder if rollback itself fails. */
export function publishBuild(stage, out, rename = fs.renameSync) {
  const changed = [];
  try {
    for (const name of ["chrome", "firefox"]) {
      const destination = path.join(out, name), backup = path.join(stage, ".previous-" + name);
      const entry = {destination, backup, saved: false, installed: false};
      changed.push(entry);
      if (fs.existsSync(destination)) { rename(destination, backup); entry.saved = true; }
      rename(path.join(stage, name), destination); entry.installed = true;
    }
  } catch (error) {
    const failures = [];
    for (const entry of changed.reverse()) {
      try {
        if (entry.installed) fs.rmSync(entry.destination, {recursive: true, force: true});
        if (entry.saved) rename(entry.backup, entry.destination);
      } catch (restoreError) { failures.push(String(restoreError.message || restoreError)); }
    }
    if (failures.length) {
      error.preserveStage = true;
      error.message += "; last-good output could not be fully restored; keep " + stage + ": " + failures.join("; ");
    }
    throw error;
  }
}

/** Build both browsers. Returns a summary. `lists` null means "no built-in lists". */
/** Host feeds in `lists` that may not be passed on to other people. */
const localOnlyFeeds = (lists) => (lists?.threats?.sources || []).filter(s => s.id === PHISHING_ARMY.id).map(s => s.id);

export function buildCoverage(lists, filters, compilation = null, cosmeticData = null, parameterData = null, {redistributable = false, now = Date.now() / 1000} = {}) {
  const sourceDates = [];
  const stamp = value => Number.isFinite(value) ? value : null;
  for (const [kind, specs] of Object.entries(feedSpecs("pro.plus", "full", {redistributable}))) {
    const sources = lists && lists[kind] && lists[kind].sources || [];
    const required = lists && lists[kind] && lists[kind].required || specs.map(spec => spec.id);
    for (const id of required) {
      const found = sources.find(source => source.id === id);
      sourceDates.push({id, kind: "feed", present: Boolean(found), retrievedAt: stamp(found?.updated_at),
        publishedAt: stamp(found?.published_at)});
    }
  }
  for (const spec of FILTER_LISTS) {
    if (redistributable && spec.localOnly) continue;
    const found = filters?.[spec.id];
    sourceDates.push({id: spec.id, kind: "filter", present: Boolean(found), retrievedAt: stamp(found?.source?.fetched_at)});
  }
  const sourceCount = Object.values(feedSpecs("pro.plus", "full", {redistributable})).flat().length +
    FILTER_LISTS.filter(spec => !redistributable || !spec.localOnly).length;
  const {missing, stale} = freshnessReport({sourceDates, sourceCount}, now);
  const ineffective = compilation ? FILTER_LISTS.filter(spec => (!spec.kind || spec.kind === "network") && filters && filters[spec.id] &&
    (!compilation[spec.id] || !(compilation[spec.id].coverage?.enforcedRows + compilation[spec.id].coverage?.duplicateRows > 0 ||
      compilation[spec.id].blockingRules > 0))).map(spec => spec.id) : [];
  if (parameterData && filters && filters["url-tracking"] && !parameterData.stats.importedRules) ineffective.push("url-tracking");
  const development = Object.values(lists || {}).some(data => data.development === true);
  const cosmeticCoverage = cosmeticData ? {
    scopedRules: cosmeticData.rules.length, genericRules: cosmeticData.genericRules.length,
    selectorExceptions: cosmeticData.exceptions.length, pageExceptions: cosmeticData.hideExceptions.length,
    relationalRules: cosmeticData.stats.relational, proceduralRules: cosmeticData.stats.procedural, entityScoped: cosmeticData.stats.entityScoped,
    disabledFamilies: ["generic", "scoped"].filter(kind => cosmeticData.fallback[kind] === true),
    quarantinedSelectors: cosmeticData.fallback.selectors.length,
    fallbackCounts: {...cosmeticData.stats.fallbacks},
  } : null;
  if (cosmeticCoverage) cosmeticCoverage.reduced = cosmeticCoverage.disabledFamilies.length > 0 || cosmeticCoverage.quarantinedSelectors > 0;
  const parameterCoverage = parameterData ? {...parameterData.coverage, compilation: parameterData.stats} : null;
  return {schema: 1, complete: !missing.length && !ineffective.length && !development && !(cosmeticCoverage && cosmeticCoverage.reduced) && !(parameterCoverage && parameterCoverage.reduced), missing, stale: [...new Set(stale)], sourceDates, sourceCount,
    localOnlySources: [...localOnlyFeeds(lists), ...FILTER_LISTS.filter(f => f.localOnly && filters?.[f.id]).map(f => f.id)],
    omittedLocalOnly: redistributable ? [PHISHING_ARMY.id, ...FILTER_LISTS.filter(f => f.localOnly).map(f => f.id)] : [],
    ineffective, development, filterSyntax: "supported-subset", compilation: compilation || {},
    cosmetics: cosmeticCoverage,
    parameters: parameterCoverage,
    capabilities: ["domain-blocking", "url-filtering", "tracking-protocol-signatures", "maintained-parameter-cleaning", "named-site-isolation", "site-cosmetics", "indexed-generic-cosmetics", "bounded-relational-cosmetics", "bounded-procedural-cosmetics", "local-ad-review", "optional-browser-privacy"],
    compiler: "egress-guard-0.10"};
}

// ---- learned addresses (docs/learning-system.md) -------------------------------------------------------------------
// The learning store publishes learned-browser-T1 (strip) and learned-browser-T2 (block) feeds: one entry per line, a host
// or host/path, after "#" header lines (learn/store.py write_feed). The offline URL classifier
// (learn/browser_classifier.py) writes them. Every learned feed is ignored while feeds/OFF exists.
export const MAX_LEARNED_URLS = 1000;
export function defaultLearnedFeedsDir() {
  const db = process.env.EGRESS_LEARN_DB;
  return db ? path.join(path.dirname(db), "feeds") : path.join(os.homedir(), "Library", "Application Support", "egress-guard", "learn", "feeds");
}
/** Read the learned-browser feeds: {entries: [{id, host, path, max}], sources: [{file, entries}], off}. */
export function loadLearnedFeeds(dir, {log = () => {}} = {}) {
  const out = {entries: [], sources: [], off: false};
  if (!dir || !fs.existsSync(dir)) return out;
  if (fs.existsSync(path.join(dir, "OFF"))) { out.off = true; log(`learned feeds are switched off (${path.join(dir, "OFF")})`); return out; }
  const byKey = new Map();
  for (const tier of ["T1", "T2"]) {
    const file = path.join(dir, `learned-browser-${tier}.txt`);
    if (!fs.existsSync(file)) continue;
    let n = 0;
    for (const raw of fs.readFileSync(file, "utf8").split("\n")) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const slash = line.indexOf("/");
      const host = (slash < 0 ? line : line.slice(0, slash)).toLowerCase(), urlPath = slash < 0 ? "" : line.slice(slash);
      try { dnr.compileLearnedUrl({host, path: urlPath}, tier, {id: 1}); } catch { log(`learned ${tier}: skipped ${line.slice(0, 80)}`); continue; }
      const key = host + urlPath, known = byKey.get(key);
      byKey.set(key, {host, path: urlPath, max: known && known.max === "T2" ? "T2" : tier});
      n++;
    }
    out.sources.push({file: path.basename(file), entries: n});
  }
  const entries = [...byKey.values()].sort((a, b) => (a.host + a.path).localeCompare(b.host + b.path));
  if (entries.length > MAX_LEARNED_URLS) log(`learned feeds hold ${entries.length} addresses; the first ${MAX_LEARNED_URLS} are used`);
  out.entries = entries.slice(0, MAX_LEARNED_URLS).map((e, i) => ({id: i + 1, ...e}));
  return out;
}
/** The off-by-default rulesets for the learned addresses and the worker's index of them (core/learned-urls.js). */
/**
 * A generated data file: `globalThis.<name> = Object.freeze(<data>)`, with each list of names that the data repeats
 * written once and shared. The parameter policy carries one exclusion list on hundreds of groups: 1.5 MB that every
 * page's content scripts and the worker parse on load, about 60 KB once shared. Same values, read only, either way.
 */
export function dataModule(name, data, header) {
  const repeats = new Map();
  (function walk(v) {
    if (Array.isArray(v)) {
      if (v.length >= 8 && v.every((x) => typeof x === "string")) { const k = JSON.stringify(v); repeats.set(k, (repeats.get(k) || 0) + 1); }
      else v.forEach(walk);
    } else if (v && typeof v === "object") Object.values(v).forEach(walk);
  })(data);
  const shared = [...repeats].filter(([, n]) => n > 1).map(([k]) => k);
  if (!shared.length) return `${header}\nglobalThis.${name} = Object.freeze(${JSON.stringify(data)});\n`;
  const index = new Map(shared.map((k, i) => [k, i]));
  const body = JSON.stringify(data, (_, v) => Array.isArray(v) && index.has(JSON.stringify(v)) ? `\u0000${index.get(JSON.stringify(v))}\u0000` : v)
    .replace(/"\\u0000(\d+)\\u0000"/g, "S[$1]");
  return `${header}\n(function () {\n  const S = [${shared.join(",")}];\n  globalThis.${name} = Object.freeze(${body});\n})();\n`;
}

export function compileLearnedUrls(learned) {
  const entries = learned && Array.isArray(learned.entries) ? learned.entries : [];
  const rulesets = {};
  if (entries.length) {
    rulesets["learned-browser-T1"] = entries.map((e) => dnr.compileLearnedUrl(e, "T1", {id: e.id}));
    const blocks = entries.filter((e) => e.max === "T2").map((e) => dnr.compileLearnedUrl(e, "T2", {id: e.id}));
    if (blocks.length) rulesets["learned-browser-T2"] = blocks;
  }
  const body = "/* Generated from the learned-browser feeds (learn/browser_classifier.py); see core/tiers.js for when each acts. */\n" +
    "globalThis.EGLearnedUrls = Object.freeze(" + JSON.stringify({schema: 1, rulesets: {T1: "learned-browser-T1", T2: "learned-browser-T2"},
      entries: entries.map(({id, host, path: p, max}) => ({id, host, path: p, max}))}) + ");\n";
  return {rulesets, body};
}

export function build({out = path.join(ROOT, "dist-browser"), lists = null, filters = null, requireComplete = false, requireFresh = false, learned = null,
  allowParameterQuarantine = [], chunk = dnr.DEFAULT_CHUNK, maxRulesetBytes = MAX_RULESET_BYTES,
  optimizeRegex = false, re2Python = "python3", redistributable = false, extensionKey = null, learning = true} = {}) {
  if (!learning && learned) throw new Error("A build without learning cannot carry learned addresses");
  const ships = file => learning || !LEARNING_FILES.includes(file);
  if (redistributable && (localOnlyFeeds(lists).length || FILTER_LISTS.some(f => f.localOnly && filters?.[f.id]))) throw Error("Redistributable builds must omit local-only filter sources");
  if (typeof optimizeRegex !== "boolean" || typeof re2Python !== "string" || !re2Python || re2Python.length > 4096 || re2Python.includes("\0")) {
    throw new Error("Regex optimization requires an explicit Boolean option and a bounded Python executable name");
  }
  if (!Array.isArray(allowParameterQuarantine) || allowParameterQuarantine.length > 128 ||
      allowParameterQuarantine.some(name => typeof name !== "string" || !/^[A-Za-z0-9_.~!$'()*+\[\]:@-]{1,128}$/.test(name))) {
    throw new Error("Parameter-quarantine acknowledgments must be bounded literal parameter names");
  }
  if (requireFresh) requireFreshSources(buildCoverage(lists, filters, null, null, null, {redistributable}));
  const prepared = prepareFilterPolicy(filters);
  const cosmeticData = cosmetics.compileCosmetics([cosmetics.reviewedSiteRules(), ...cosmeticSources(filters)]);
  let compiledParams;
  try {
    compiledParams = parameters.compileRemoveParams(filters && filters["url-tracking"] ? filters["url-tracking"].text : "",
      {priority: dnr.PRIORITY.params, allowReduced: !requireComplete || allowParameterQuarantine.length > 0,
        supplementalSources: prepared.supplementalSources, maxRegex: 801});
  } catch (error) {
    if (error.coverage && error.coverage.quarantined.length && !error.coverage.disabled && !error.coverage.unsafe.length) {
      error.message += ". Review each preserved name, then use --allow-parameter-quarantine NAME to acknowledge only that fallback; required source checks remain enforced.";
    }
    throw error;
  }
  const chromeManifest = JSON.parse(fs.readFileSync(path.join(SRC, "manifest.chrome.json"), "utf8"));
  const firefoxManifest = JSON.parse(fs.readFileSync(path.join(SRC, "manifest.json"), "utf8"));
  // Threat and link rules redirect to pages named by the extension's own id, so an installation with another id (the
  // Chrome Web Store assigns one) needs its public key here, at build time.
  if (extensionKey !== null) chromeManifest.key = checkedExtensionKey(extensionKey);
  const id = chromeExtensionId(chromeManifest);
  const warningUrl = `chrome-extension://${id}/warning.html`;
  const unwrapUrl = `chrome-extension://${id}/unwrap.html`;
  const compiledHosts = Object.fromEntries(["threats", "trackers", "cname"].map(kind => [kind,
    dnr.compileList(kind, lists?.[kind]?.names || [], {chunk, warningUrl})]));
  // The emergency set reuses already-admitted block semantics. It is independent of
  // the ordinary enabled sets, and it never blocks a telemetry navigation.
  const suppliedThreats = lists?.threats?.names || [];
  const preferredThreats = new Set(lists?.threats?.emergencyNames || []);
  const emergencyThreats = preferredThreats.size ? suppliedThreats.filter(name => preferredThreats.has(name)).slice(0, 10000)
    : suppliedThreats.slice(0, 10000);
  // A lower-priority, domain-only threat rule preserves the ordinary warning
  // page when its ruleset is on and needs no additional regex slot.
  const emergencyRules = dnr.compileList("trackers", emergencyThreats).rules
    .map(rule => ({...rule, priority: dnr.PRIORITY.threat - 1,
      condition: {...rule.condition, resourceTypes: ["main_frame", ...dnr.SUBRESOURCE_TYPES]}}));
  const telemetryDomains = ["google-analytics.com", "analytics.google.com", "stats.g.doubleclick.net", "clarity.ms",
    "api.segment.io", "api.amplitude.com", "api2.amplitude.com", "api.mixpanel.com", "api-eu.mixpanel.com",
    "analytics.tiktok.com", "bat.bing.com", "doubleclick.net", "amazon-adsystem.com", "adnxs.com", "criteo.com"];
  const coveredHosts = new Set([...compiledHosts.trackers.rules, ...compiledHosts.cname.rules].flatMap(r => r.condition.requestDomains));
  const alreadyBlocked = host => {
    for (let suffix = host; suffix.includes("."); suffix = suffix.slice(suffix.indexOf(".") + 1)) {
      if (coveredHosts.has(suffix)) return true;
    }
    return false;
  };
  emergencyRules.push(...dnr.compileList("trackers", telemetryDomains.filter(alreadyBlocked)).rules.map(rule => ({...rule, id: 1000 + rule.id - 1})));
  const learnedUrls = compileLearnedUrls(learned);
  const fixed = [...compiledParams.rules, ...dnr.compileEmbedParams(), ...dnr.compileLinks(unwrapUrl), ...dnr.compileSurrogates(),
    ...Object.values(compiledHosts).flatMap(c => c.rules), ...Object.values(learnedUrls.rulesets).flat(), ...emergencyRules];
  const fixedRegex = fixed.filter(r => r.condition.regexFilter).length;
  const compiledFilters = compileFilterRulesets(filters, {prepared, deferParams: true, coveredHosts,
    maxRegex: FILTER_REGEX_CEILING - fixedRegex, maxRules: GUARANTEED_STATIC_RULES - fixed.length,
    globalPoolRules: OPTIONAL_STATIC_RULES,
    compilePrivacy: trackerDomains => dnr.compilePrivacy({trackerDomains, bounceDomains: filterDomains(filters, "adguard-clickthroughs")})});
  for (const [sourceId, row] of Object.entries(compiledParams.supplemental || {})) {
    const st = compiledFilters.stats[sourceId];
    if (!st) continue;
    const normalized = row.enforcedRows === undefined ? {sourceRows: row.sourceRows, enforcedRows: row.converted, duplicateRows: row.duplicate,
      controlRows: row.controls, nativeRules: row.nativeRules, partialRows: row.converted, dropped: row.reasons} : row;
    st.coverage = mergeCoverageRow(st.coverage, normalized);
  }
  const coverage = buildCoverage(lists, filters, compiledFilters.stats, cosmeticData, compiledParams, {redistributable});
  const approvedNames = new Set(allowParameterQuarantine);
  coverage.parameters.reviewedQuarantined = coverage.parameters.quarantined.filter(name => approvedNames.has(name));
  // A reviewed one-name compatibility loss is not permission to omit a threat
  // source, disable the query policy, or accept another unknown source exception.
  const reviewedParameterReduction = coverage.parameters.reduced && !coverage.parameters.disabled &&
    !(coverage.parameters.unsafe || []).length && coverage.parameters.quarantined.length > 0 &&
    coverage.parameters.quarantined.every(name => approvedNames.has(name));
  const acceptedReduced = reviewedParameterReduction && !coverage.missing.length && !coverage.ineffective.length &&
    !coverage.development && !coverage.cosmetics.reduced;
  if (requireComplete && !coverage.complete && !acceptedReduced) throw new Error("Incomplete browser coverage: " +
    [...coverage.missing, ...coverage.ineffective.map(id => id + " produced no effective rules"), ...(coverage.development ? ["development feed-size override"] : []),
      ...(coverage.cosmetics.reduced ? ["imported cosmetic coverage was reduced by an unsupported source exemption"] : []),
      ...(coverage.parameters.reduced ? ["parameter policy was reduced to preserve source exceptions"] : [])].join(", "));
  const localResources = chromeManifest.web_accessible_resources.find(item => item.resources.includes("surrogates/*.js"));
  if (localResources) localResources.resources.push(...SURROGATE_FILES.filter(f => !f.endsWith(".js")));
  fs.mkdirSync(out, {recursive: true});
  const stage = fs.mkdtempSync(path.join(out, ".build-"));
  const summary = {extensionId: id, out, lists: {}, coverage};
  const sourceCoverage = [];
  let preserveStage = false;
  try {
    // ---- Chrome ----
    const chrome = path.join(stage, "chrome");
    copy([...SHARED, ...CHROME_ONLY].filter(ships), chrome);
    const cosmeticSplit = cosmetics.splitForPage(cosmeticData);
    const cosmeticBody = "/* Generated from verified filter data; see NOTICE.txt. */\nglobalThis.EGCosmeticData = Object.freeze(" + JSON.stringify(cosmeticSplit.page) + ");\n";
    fs.writeFileSync(path.join(chrome, "core/cosmetic-data.js"), cosmeticBody);
    fs.writeFileSync(path.join(chrome, "core/cosmetic-scoped.json"), JSON.stringify(cosmeticSplit.worker));
    const parameterBody = dataModule("EGParamData", compiledParams.data, "/* Generated from verified filter data; see NOTICE.txt. */");
    fs.writeFileSync(path.join(chrome, "core/param-data.js"), parameterBody);
    if (learning) fs.writeFileSync(path.join(chrome, "core/learned-urls.js"), learnedUrls.body);
    summary.cosmetics = cosmeticData.stats;
    summary.parameters = compiledParams.stats;
    const protocolBody = JSON.stringify({schema: 1, ...compiledFilters.protocols,
      compiler_sha256: crypto.createHash("sha256").update(fs.readFileSync(path.join(SRC, "core/tracking-protocols.js"))).digest("hex")}) + "\n";
    fs.writeFileSync(path.join(chrome, "tracking-protocols.json"), protocolBody);
    summary.protocols = compiledFilters.protocols.stats;
    fs.mkdirSync(path.join(chrome, "rules"));
    for (const file of Object.values(chromeManifest.icons)) {
      fs.mkdirSync(path.dirname(path.join(chrome, file)), {recursive: true});
      fs.copyFileSync(path.join(ROOT, "docs/store", file), path.join(chrome, file));
    }
    const meta = {};
    const resources = [];
    for (const kind of ["threats", "trackers", "cname"]) {
      const data = lists && lists[kind] ? lists[kind] : {names: [], sources: []};
      const compiled = compiledHosts[kind];
      sourceCoverage.push(...listCoverage.hostCoverage(kind, data, compiled.rules));
      // Chrome documents no per-file size limit, and Chrome 157 indexed a 68 MB, 1.5 million-name threat file in our
      // headless test. Files are still capped at MAX_RULESET_BYTES so a growing list becomes more files (each tested
      // to load) rather than one ever larger file.
      const parts = splitRules(compiled.rules, maxRulesetBytes);
      let bytes = 0;
      parts.forEach((part, i) => {
        const rid = i === 0 ? kind : `${kind}-${i + 1}`;
        const body = JSON.stringify(part);
        bytes += body.length;
        fs.writeFileSync(path.join(chrome, "rules", `${rid}.json`), body);
        resources.push({id: rid, enabled: true, path: `rules/${rid}.json`});
      });
      const src = data.sources;
      const stamps = (key) => src.map((s) => s[key]).filter((t) => typeof t === "number");
      meta[kind] = {label: dnr.LIST_KINDS[kind].label, name: joinNames(src.map((s) => s.name)),
        files: parts.map((_, i) => `rules/${i === 0 ? kind : `${kind}-${i + 1}`}.json`),
        domains: compiled.domains, rules: compiled.rules.length,
        sources: src.map((s) => ({name: s.name, url: s.url, license: s.license.name, sha256: s.sha256 || null, last_modified: s.published_at ? new Date(s.published_at * 1000).toISOString() : null})),
        published_at: stamps("published_at").length ? Math.min(...stamps("published_at")) : null,
        updated_at: stamps("updated_at").length ? Math.min(...stamps("updated_at")) : null};
      summary.lists[kind] = {domains: compiled.domains, rules: compiled.rules.length, bytes, files: parts.length};
    }
    // Everything that is not a host list: small rulesets, one per popup category, each one file.
    const privacy = compiledFilters.privacy;
    if (filters?.["adguard-clickthroughs"]) sourceCoverage.push(listCoverage.clickthroughCoverage(filters["adguard-clickthroughs"].text, privacy.bounce));
    for (const spec of FILTER_LISTS) {
      if (!filters?.[spec.id]) continue;
      const row = spec.id === "url-tracking" ? compiledParams.primaryCoverage : compiledFilters.stats[spec.id]?.coverage;
      if (row) sourceCoverage.push(listCoverage.validateRow({...row, id: spec.id, name: spec.name}));
    }
    let extra = {params: compiledParams.rules, "embed-params": dnr.compileEmbedParams(), links: dnr.compileLinks(unwrapUrl), gpc: privacy.gpc, referrer: privacy.referrer,
      beacons: privacy.beacons, cookies: privacy.cookies, bounce: privacy.bounce, surrogates: dnr.compileSurrogates(), dashboards: dnr.compileDashboards(), ...compiledFilters.rulesets};
    const optimization = optimizeRegex ? optimizeRulesets(extra, re2Python) : null;
    if (optimization) extra = optimization.rulesets;
    summary.filters = compiledFilters.stats;
    summary.rulesets = {};
    for (const [rid, rules] of Object.entries(extra)) {
      fs.writeFileSync(path.join(chrome, "rules", `${rid}.json`), JSON.stringify(rules));
      resources.push({id: rid, enabled: true, path: `rules/${rid}.json`});
      summary.rulesets[rid] = rules.length;
    }
    if (emergencyRules.length) {
      fs.writeFileSync(path.join(chrome, "rules/emergency.json"), JSON.stringify(emergencyRules));
      resources.push({id: "emergency", enabled: false, path: "rules/emergency.json"});
      summary.rulesets.emergency = emergencyRules.length;
    }
    // Learned addresses: off until the worker switches single entries on as core/tiers.js promotes them.
    for (const [rid, rules] of Object.entries(learnedUrls.rulesets)) {
      fs.writeFileSync(path.join(chrome, "rules", `${rid}.json`), JSON.stringify(rules));
      resources.push({id: rid, enabled: false, path: `rules/${rid}.json`});
      summary.rulesets[rid] = rules.length;
    }
    // Manifest order matters: the guaranteed bank is always ahead of
    // opportunistic shared-pool sets. No safety or allow rule depends on them.
    const optionalIds = Object.keys(compiledFilters.overflowSets);
    for (const [rid, rules] of Object.entries(compiledFilters.overflowSets)) {
      fs.writeFileSync(path.join(chrome, "rules", `${rid}.json`), JSON.stringify(rules));
      resources.push({id: rid, enabled: true, path: `rules/${rid}.json`});
      summary.rulesets[rid] = rules.length;
    }
    summary.learned = {entries: (learned && learned.entries || []).length, sources: learned && learned.sources || [], off: Boolean(learned && learned.off)};
    if (resources.length > MAX_ENABLED_RULESETS) throw new Error(`${resources.length} rulesets exceed Chrome's limit of ${MAX_ENABLED_RULESETS} enabled rulesets`);
    chromeManifest.declarative_net_request.rule_resources = resources;
    fs.writeFileSync(path.join(chrome, "manifest.json"), JSON.stringify(chromeManifest, null, 2) + "\n");
    // Every static rule counts against the guaranteed minimum; a host list is a handful of rules however long it is.
    let staticRules = 0, regexRules = 0, optionalStaticRules = 0;
    for (const r of resources) {
      const rules = JSON.parse(fs.readFileSync(path.join(chrome, r.path), "utf8"));
      staticRules += rules.length;
      if (optionalIds.includes(r.id)) optionalStaticRules += rules.length;
      regexRules += rules.filter((x) => x.condition.regexFilter).length;
    }
    const guaranteedStaticRules = staticRules - optionalStaticRules;
    if (guaranteedStaticRules > GUARANTEED_STATIC_RULES || optionalStaticRules > OPTIONAL_STATIC_RULES) throw new Error("Static rules exceed guaranteed or bounded optional capacity");
    if (regexRules > MAX_STATIC_REGEX_RULES) throw new Error(`${regexRules} regular-expression rules exceed Chrome's limit of ${MAX_STATIC_REGEX_RULES}`);
    if (regexRules > FILTER_REGEX_CEILING) throw new Error(`${regexRules} regular-expression rules exceed the reviewed ${FILTER_REGEX_CEILING}-slot ceiling`);
    summary.staticRules = staticRules;
    summary.guaranteedStaticRules = guaranteedStaticRules;
    summary.optionalStaticRules = optionalStaticRules;
    coverage.globalPool = {guaranteedStaticRules, optionalStaticRules, rulesets: optionalIds};
    summary.regexRules = regexRules;
    summary.listCoverage = sourceCoverage;
    const table = listCoverage.formatCoverage(sourceCoverage);
    fs.writeFileSync(path.join(chrome, "rules", "list-coverage.md"), table + `\nBuild total: ${staticRules} static slots = ${guaranteedStaticRules} / ${GUARANTEED_STATIC_RULES} guaranteed + ${optionalStaticRules} conditional on the shared pool; ${regexRules} regex slots / ${MAX_STATIC_REGEX_RULES} (reviewed ceiling ${FILTER_REGEX_CEILING}).${optimizeRegex ? " Source-touched native slot counts are before optional regex packing." : ""}\n`);
    fs.writeFileSync(path.join(chrome, "rules", "list-coverage.json"), JSON.stringify({schema: 1, sources: sourceCoverage, staticRules, guaranteedStaticRules, optionalStaticRules, optionalIds, regexRules}, null, 2) + "\n");
    let optimizationPlanBody = "", optimizationCertificateBody = "";
    summary.regexOptimization = {enabled: false, nativeChrome: false};
    if (optimization) {
      optimization.certificate.artifact = auditOptimizedArtifact(chrome, resources, {python: re2Python, staticRules, regexRules});
      optimizationPlanBody = regexProof.canonicalJSON(optimization.plan);
      optimizationCertificateBody = regexProof.canonicalJSON(optimization.certificate);
      fs.writeFileSync(path.join(chrome, "rules/regex-optimization-plan.json"), optimizationPlanBody);
      fs.writeFileSync(path.join(chrome, "rules/regex-optimization-certificate.json"), optimizationCertificateBody);
      const saved = Object.values(optimization.plan.rulesets).reduce((sum, entry) => sum + entry.stats.saved, 0);
      summary.regexOptimization = {enabled: true, nativeChrome: false, complete: true, engine: REGEX_ENGINE,
        algorithm: optimization.plan.algorithm, saved, beforeRegexRules: regexRules + saved, afterRegexRules: regexRules,
        planSha256: sha256(optimizationPlanBody), certificateSha256: sha256(optimizationCertificateBody)};
    }
    const sourceOf = (fid) => filters && filters[fid] ? filters[fid].source : null;
    meta.filters = {label: "URL filters", name: joinNames(FILTER_LISTS.filter((f) => sourceOf(f.id) && f.kind !== "domains").map((f) => f.name)),
      rules: Object.keys(compiledFilters.rulesets).reduce((n, rid) => n + extra[rid].length, extra.params.length), optionalRules: optionalStaticRules, domains: 0,
      sources: FILTER_LISTS.filter((f) => sourceOf(f.id)).map((f) => ({name: f.name, url: f.url, license: f.license.name, version: sourceOf(f.id).version,
        sha256: sourceOf(f.id).sha256 || null, last_modified: sourceOf(f.id).last_modified || null})),
      published_at: null, updated_at: Math.min(...FILTER_LISTS.map((f) => (sourceOf(f.id) || {}).fetched_at || Infinity)) || null};
    if (!Number.isFinite(meta.filters.updated_at)) meta.filters.updated_at = null;
    // Detailed diagnostics belong in the on-disk report, not the service
    // worker's cold-start bundle or every popup state response. Preserve
    // source counters and all readiness flags, but omit raw rejected filter
    // examples and nested loss reasons from hot runtime metadata.
    const {sourceDates, ...runtimeFlags} = coverage;
    const runtimeCoverage = {...runtimeFlags, compilation: Object.fromEntries(Object.entries(coverage.compilation).map(([sourceId, stats]) => {
      const {sourceRows, enforcedRows, duplicateRows, controlRows, partialRows, nativeRules, optionalRows, optionalNativeRules} = stats.coverage || {};
      return [sourceId, {network: stats.network, converted: stats.converted, rules: stats.rules, regex: stats.regex, blockingRules: stats.blockingRules,
        coverage: {sourceRows, enforcedRows, duplicateRows, controlRows, partialRows, nativeRules, optionalRows, optionalNativeRules}}];
    }))};
    if (runtimeCoverage.parameters?.compilation) {
      const {compilation, ...parameterStatus} = runtimeCoverage.parameters;
      const {importedRules, effectiveNames, nativeEffectiveNames, rules, supplementalPolicy} = compilation;
      runtimeCoverage.parameters = {...parameterStatus, compilation: {importedRules, effectiveNames, nativeEffectiveNames, rules, supplementalPolicy}};
    }
    // Build identity: a hash of every ruleset and of the list metadata. An unpacked extension reads its own folder
    // live, so the running worker compares this with rules/build.json on disk and reloads itself after a rebuild.
    const hash = crypto.createHash("sha256");
    for (const r of resources) hash.update(fs.readFileSync(path.join(chrome, r.path)));
    hash.update(JSON.stringify(meta));
    hash.update(JSON.stringify(coverage));
    hash.update(JSON.stringify(runtimeCoverage));
    hash.update(table);
    hash.update(cosmeticBody);
    hash.update(parameterBody);
    hash.update(protocolBody);
    hash.update(optimizationPlanBody);
    hash.update(optimizationCertificateBody);
    for (const f of new Set([...SHARED, ...CHROME_ONLY, ...CHROME_WORKER, "background-chrome.js", "manifest.chrome.json"])) hash.update(fs.readFileSync(path.join(SRC, f)));
    const buildId = hash.digest("hex").slice(0, 32);
    fs.writeFileSync(path.join(chrome, "rules", "build.json"), JSON.stringify({build: buildId, built_at: Math.floor(Date.now() / 1000), coverage,
      cosmetics: cosmeticData.stats, parameters: compiledParams.stats,
      tracking_protocols: compiledFilters.protocols.stats,
      regex_optimization: summary.regexOptimization,
      tracking_protocols_sha256: crypto.createHash("sha256").update(protocolBody).digest("hex"),
      parameter_policy_sha256: crypto.createHash("sha256").update(parameterBody).digest("hex"),
      psl_sha256: crypto.createHash("sha256").update(fs.readFileSync(path.join(SRC, "core/psl-data.js"))).digest("hex")}));
    summary.build = buildId;
    const worker = [...CHROME_WORKER.filter(ships).map((f) => `// ---- ${f}\n${f === "core/param-data.js" ? parameterBody : f === "core/learned-urls.js" ? learnedUrls.body : fs.readFileSync(path.join(SRC, f), "utf8")}`),
      `// ---- vendor/autoconsent/autoconsent.cjs.js (MPL-2.0, unmodified, wrapped)\n${autoconsentWorker()}`,
      `// ---- lists (generated)\nglobalThis.EGLists = Object.freeze(${JSON.stringify({extensionId: id, build: buildId, lists: meta, coverage: runtimeCoverage})});\n`,
      `// ---- background-chrome.js\n${fs.readFileSync(path.join(SRC, "background-chrome.js"), "utf8")}`].join("\n");
    fs.writeFileSync(path.join(chrome, "background.js"), worker);
    fs.writeFileSync(path.join(chrome, "manifest.json"), JSON.stringify(chromeManifest, null, 2) + "\n");
    fs.writeFileSync(path.join(chrome, "NOTICE.txt"), notice(lists || {}, filters || {}, true));

    // ---- Firefox (user rules through blocking webRequest; built-in lists are Chrome-only for now) ----
    const firefox = path.join(stage, "firefox");
    copy([...SHARED, "background.js"], firefox);
    fs.writeFileSync(path.join(firefox, "manifest.json"), JSON.stringify(firefoxManifest, null, 2) + "\n");
    fs.writeFileSync(path.join(firefox, "NOTICE.txt"), notice({}, {}));
    if (requireFresh) requireFreshSources(coverage);
    publishBuild(stage, out);
  } catch (error) {
    preserveStage = error.preserveStage === true;
    throw error;
  } finally {
    if (!preserveStage) fs.rmSync(stage, {recursive: true, force: true});
  }
  return summary;
}

function parseArgs(argv) {
  const args = {feeds: null, tier: "pro.plus", out: path.join(ROOT, "dist-browser"), lists: true, allowSmall: false, chunk: dnr.DEFAULT_CHUNK};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === "--feeds") args.feeds = path.resolve(next());
    else if (a === "--tier") args.tier = next();
    else if (a === "--threat-tier") args.threatTier = next();
    else if (a === "--out") args.out = path.resolve(next());
    else if (a === "--chunk") args.chunk = Number(next());
    else if (a === "--no-lists") args.lists = false;
    else if (a === "--allow-small") args.allowSmall = true;
    else if (a === "--allow-missing") args.allowMissing = true;
    else if (a === "--allow-parameter-quarantine") (args.allowParameterQuarantine ||= []).push(next());
    else if (a === "--optimize-regex") args.optimizeRegex = true;
    else if (a === "--re2-python") args.re2Python = next();
    else if (a === "--filters") args.filtersDir = path.resolve(next());
    else if (a === "--offline") args.offline = true;
    else if (a === "--require-fresh") args.requireFresh = true;
    else if (a === "--check-freshness") {
      if (argv.length !== 2) throw new Error("--check-freshness takes only a built Chrome directory");
      args.checkFreshness = path.resolve(next());
    }
    else if (a === "--no-filters") args.noFilters = true;
    else if (a === "--redistributable") args.redistributable = true;
    else if (a === "--extension-key") args.extensionKey = fs.readFileSync(path.resolve(next()), "utf8");
    else if (a === "--learned-feeds") args.learnedFeeds = path.resolve(next());
    else if (a === "--no-learned") args.noLearned = true;
    else if (a === "--accept-list-change") (args.acceptChange = args.acceptChange || []).push(next());
    else if (a === "-h" || a === "--help") { console.log("usage: node scripts/build-browser.mjs [--feeds DIR] [--tier pro|pro.plus|ultimate] [--threat-tier full|medium] [--out DIR] [--no-lists] [--allow-missing] [--allow-parameter-quarantine NAME] [--filters DIR] [--offline] [--require-fresh] [--no-filters] [--redistributable] [--extension-key FILE] [--learned-feeds DIR | --no-learned] [--accept-list-change ID] [--optimize-regex [--re2-python PATH]]\n       node scripts/build-browser.mjs --check-freshness CHROME_DIR"); process.exit(0); }
    else throw new Error(`unknown argument ${a}`);
  }
  if (args.re2Python && !args.optimizeRegex) throw new Error("--re2-python requires --optimize-regex");
  return args;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.checkFreshness) {
      const receipt = JSON.parse(readBoundedFile(path.join(args.checkFreshness, "rules", "build.json"), 4 * 1024 * 1024));
      const report = freshnessReport(receipt.coverage);
      console.log(JSON.stringify({build: receipt.build, ...report}, null, 2));
      if (!report.fresh) process.exitCode = 1;
    } else await runBuild(args);
  } catch (error) {
    console.error(`build-browser: ${error.message}`);
    process.exit(1);
  }
}

async function runBuild(args) {
  let lists = null;
  if (args.lists) {
    const feeds = args.feeds || defaultFeedsDir();
    if (!fs.existsSync(path.join(feeds, "blocklists"))) {
      throw new Error(`no feed cache at ${path.join(feeds, "blocklists")}. Run \`egress-guard refresh\` (or pass --feeds DIR), or build with --no-lists.`);
    }
    lists = loadLists(feeds, {tier: args.tier, threatTier: args.threatTier || "full", allowSmall: args.allowSmall, allowMissing: args.allowMissing, redistributable: Boolean(args.redistributable), log: (m) => console.warn(`warning: ${m}`)});
  }
  let filters = null;
  if (!args.noFilters) {
    filters = await loadFilters(args.filtersDir || (args.feeds ? path.join(args.feeds, "browser-filters") : defaultFiltersDir()),
      {offline: Boolean(args.offline), allowMissing: Boolean(args.allowMissing), redistributable: Boolean(args.redistributable), acceptChange: args.acceptChange || [], log: (m) => console.warn(`warning: ${m}`)});
  }
  const learned = args.noLearned ? null : loadLearnedFeeds(args.learnedFeeds || defaultLearnedFeedsDir(), {log: (m) => console.warn(`warning: ${m}`)});
  const summary = build({out: args.out, lists, filters, learned, chunk: args.chunk, allowParameterQuarantine: args.allowParameterQuarantine || [],
    requireComplete: args.lists && !args.noFilters && !args.allowMissing, requireFresh: Boolean(args.requireFresh),
    optimizeRegex: Boolean(args.optimizeRegex), re2Python: args.re2Python || "python3",
    redistributable: Boolean(args.redistributable), extensionKey: args.extensionKey ?? null});
  const report = freshnessReport(summary.coverage);
  if (report.stale.length) console.warn("warning: stale or invalid local source dates: " + report.stale.join(", "));
  if (report.olderPublications.length) console.warn("warning: publisher dates older than 48 hours: " + report.olderPublications.join(", "));
  const reductions = [...summary.coverage.missing.map(id => "missing " + id), ...summary.coverage.ineffective.map(id => "ineffective " + id),
    ...(summary.coverage.development ? ["development feed-size override"] : []),
    ...(summary.coverage.cosmetics.reduced ? ["cosmetic exception fallback"] : []),
    ...(summary.coverage.parameters.disabled ? ["parameter policy disabled"] : []),
    ...summary.coverage.parameters.quarantined.map(name => "preserved parameter " + name)];
  console.log(`Coverage: ${summary.coverage.complete ? "complete" : "reduced: " + (reductions.join(", ") || "inspect rules/build.json")}`);
  console.log(`Parameters: ${summary.parameters.importedRules} effective imported rows; ${summary.parameters.effectiveNames} names in the shared policy`);
  console.log(`Cosmetics: ${summary.cosmetics.accepted} scoped rules, ${summary.cosmetics.exceptions} exceptions`);
  console.log(`Chrome:  ${path.join(summary.out, "chrome")}  (extension id ${summary.extensionId})`);
  for (const [kind, s] of Object.entries(summary.lists)) console.log(`  ${kind.padEnd(8)} ${String(s.domains).padStart(7)} domains in ${s.rules} rules, ${(s.bytes / 1048576).toFixed(1)} MB`);
  for (const [fid, st] of Object.entries(summary.filters || {})) {
    const dropped = Object.values(st.dropped).reduce((a, b) => a + b, 0);
    console.log(`  ${fid.padEnd(12)} ${st.network} network filters: ${st.converted} converted into ${st.rules} rules, ${dropped} dropped (${st.suspicious} unanchored exceptions or $important)`);
  }
  console.log(`  rulesets: ${Object.entries(summary.rulesets).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  console.log(`  learned addresses: ${summary.learned.entries}${summary.learned.off ? " (learned feeds switched off)" : ""}, off until promoted`);
  console.log(`  ${summary.guaranteedStaticRules} guaranteed-bank static rules of ${GUARANTEED_STATIC_RULES}, ${summary.optionalStaticRules} optional shared-pool rules, ${summary.regexRules} regex rules of ${MAX_STATIC_REGEX_RULES}`);
  if (summary.regexOptimization.enabled) console.log(`  regex optimization: ${summary.regexOptimization.saved} slots saved; complete pinned RE2 audit; native Chrome NOT COVERED`);
  console.log(`Firefox: ${path.join(summary.out, "firefox")}`);
}

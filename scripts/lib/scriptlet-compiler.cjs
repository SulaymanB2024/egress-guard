"use strict";
/* First-party, build-only parser/admission for the documented +js resource syntax.
 * Publisher data is declarative arguments. Never install source code, eval filter
 * text, infer entity scopes, or relax an exception that cannot be represented. */
const crypto = require("node:crypto");
const hosts = require("../../browser/core/hosts.js");
const platform = require("./filter-list-policy.cjs");
const ALIASES = Object.freeze({
  set: "set-constant", "set-constant": "set-constant",
  aopr: "abort-on-property-read", "abort-on-property-read": "abort-on-property-read",
  aopw: "abort-on-property-write", "abort-on-property-write": "abort-on-property-write",
  acs: "abort-current-inline-script", acis: "abort-current-inline-script",
  "abort-current-script": "abort-current-inline-script", "abort-current-inline-script": "abort-current-inline-script",
  "json-prune": "json-prune", "json-prune-fetch-response": "json-prune-fetch-response",
  "json-prune-xhr-response": "json-prune-xhr-response",
  "no-fetch-if": "prevent-fetch", "prevent-fetch": "prevent-fetch",
  ra: "remove-attr", "remove-attr": "remove-attr", rc: "remove-class", "remove-class": "remove-class",
});
// Initial admission cohort: public content on the 60-site audit and related
// heavily advertised news/search surfaces. No shopping, account, or financial
// transactions; adding another site is a reviewed, measured change.
const PRIORITY_SITES = Object.freeze([
  "msn.com", "yahoo.com", "google.com", "forbes.com", "aol.com", "usatoday.com",
  "foxnews.com", "cnn.com", "nbcnews.com", "reuters.com", "nytimes.com",
  "washingtonpost.com", "theguardian.com", "bbc.com", "apnews.com", "npr.org",
  "latimes.com", "dailymail.co.uk", "buzzfeed.com", "cnet.com", "ign.com",
  "fandom.com", "merriam-webster.com", "espn.com", "reddit.com", "tumblr.com",
  "quora.com", "pinterest.com", "x.com", "facebook.com", "linkedin.com",
  "allrecipes.com", "foodnetwork.com", "simplyrecipes.com", "seriouseats.com",
  "delish.com", "tasteofhome.com", "bonappetit.com", "epicurious.com",
  "weather.com", "accuweather.com", "wunderground.com", "weatherbug.com",
  "twitch.tv", "vimeo.com", "dailymotion.com", "imdb.com", "rottentomatoes.com",
  "cbssports.com", "cbsnews.com", "pcworld.com", "techcrunch.com", "arstechnica.com",
  "nypost.com", "pagesix.com", "9to5google.com", "9to5mac.com", "electrek.co",
]);
// Only endpoint-specific review may populate this code-owned table. A list
// cannot introduce a media rewrite. No public presentation has been qualified
// yet; synthetic native tests pass their own local exact endpoint.
const REVIEWED_MEDIA_TARGETS = Object.freeze([]);
const LIMITS = Object.freeze({sites: 64, perSite: 12, total: 384, regex: 96, perSiteRegex: 4,
  line: 32768, args: 24, argBytes: 1024, scopes: 1024});
const YOUTUBE = new Set(["youtube.com", "youtube-nocookie.com", "youtubekids.com"]);
const SENSITIVE_NAME = /(?:^|[.\/_-])(?:account|accounts|auth|authenticate|authentication|login|log-in|signin|sign-in|signon|sso|oauth|oauth2|passport|identity|secure|payment|payments|pay|checkout|cart|basket|billing|bank|banking|mail|webmail|captcha|recaptcha|challenge|challenges|consent|privacy|paywall|subscription|subscribe|subscriber)(?:$|[.\/_-])/i;
const SENSITIVE_TOKEN = /(?:password|passkey|recaptcha|captcha|turnstile|payment|checkout|oauth|signin|signIn|authToken|accessToken|sessionToken|paywall|subscription|consent|userIdentity|fingerprint)/i;

function hash(s) { return crypto.createHash("sha256").update(s).digest("hex"); }
const sortedUnique = a => [...new Set(a)].sort();
const signature = spec => JSON.stringify([spec.name, ...spec.args]);
const matchScope = (host, scope) => host === scope || host.endsWith("." + scope);
const overlaps = (a, b) => matchScope(a, b) || matchScope(b, a);

/** +js arguments: delimiters may be escaped; a whole argument may be quoted.
 * Preserve regex/backslash syntax. Reject malformed quoting rather than guess. */
function splitArgs(text) {
  if (text.length > LIMITS.line) return null;
  if (!text.trim()) return [];
  const out = [];
  let i = 0;
  while (i <= text.length) {
    while (/\s/.test(text[i] || "") && i < text.length) i++;
    let value = "", quote = "", closed = false;
    if (["'", '"', "`"].includes(text[i])) quote = text[i++];
    for (; i < text.length; i++) {
      const ch = text[i];
      if (ch === "\\") {
        const next = text[i + 1];
        if (next === undefined) return null;
        if (next === "," || (quote && next === quote)) { value += next; i++; }
        else { value += ch + next; i++; }
      } else if (quote && ch === quote) {
        i++;
        while (i < text.length && /\s/.test(text[i])) i++;
        if (i < text.length && text[i] !== ",") return null;
        closed = true; break;
      } else if (!quote && ch === ",") break;
      else value += ch;
      if (value.length > LIMITS.argBytes) return null;
    }
    if (quote && !closed) return null;
    out.push(quote ? value : value.trim());
    if (out.length > LIMITS.args) return null;
    if (i === text.length) break;
    if (text[i++] !== ",") return null;
  }
  return out;
}

function parseScopes(raw, {exception = false, sites = PRIORITY_SITES} = {}) {
  if (!raw) return exception ? {include: [], exclude: [], partial: false} : null;
  const include = [], exclude = [];
  let unknown = false;
  const domains = raw.split(",");
  if (domains.length > LIMITS.scopes) return exception ? {include: [], exclude: [], partial: true} : null;
  for (let scope of domains) {
    const negative = scope.startsWith("~");
    if (negative) scope = scope.slice(1);
    const normal = hosts.normalizeHost(scope);
    if (!normal || normal !== scope.toLowerCase() || !hosts.siteOf(normal) || hosts.isSuffixLike(normal)) {
      // Entity exceptions with a literal label and a wildcard public
      // suffix can be represented over the finite admission cohort.
      const entity = /^(?:[a-z0-9-]+\.)+[a-z0-9-]+\.\*$|^[a-z0-9-]+\.\*$/.test(scope);
      if (entity) {
        const labels = scope.slice(0, -2).split(".");
        const tail = labels.pop();
        const candidates = sites.filter(site => site.split(".")[0] === tail)
          .map(site => [...labels, site].join("."));
        (negative ? exclude : include).push(...candidates);
        if (!exception && !negative) unknown = true;
        continue;
      }
      if (!exception && negative) return null; // the exclusion cannot safely be weakened
      if (!negative) unknown = true;
      continue;
    }
    (negative ? exclude : include).push(normal);
  }
  // An unrepresentable positive *exception* is broader than we can prove.
  // Suppress the named primitive/spec wherever the exception might have applied.
  if (exception && unknown) return {include: [], exclude: [], partial: true};
  if (!exception && !include.length) return null;
  return {include: sortedUnique(include), exclude: sortedUnique(exclude), partial: unknown, none: exception && !include.length && domains.some(d => !d.startsWith("~"))};
}

const adSignal = value => {
  const words = String(value).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase();
  // No generic "ad" substring (adapter, address, admin) or a bare "ads".
  return /(?:^|[^a-z0-9])(?:admiral|admrl(?:wp)?|adshield|adblock(?:er)?|adblock(?:recovery|detection|detector)|adsbygoogle|googlesyndication|doubleclick|googleadservices|googletag|adservice|adserver|adslot|adtag|adunit|adpod|adbreak|adconfig|adplacement|adplacements|adclient|adrequest|adloader|adbanner|adnetwork|adrecovery|adver(?:tising|tisement|tisements|tiser|tiserid|tisementid)|native[ _.-]*ads|sponsored[ _.-]*(?:ad|slot|card|item)|funding[ _.-]*choices|ad[ _.-]+(?:block(?:er)?|shield|slot|placement[s]?|break|banner|server|tag|pod|client|unit|request|config|recovery|service|loader|network|detection|detector|publisher|response|data|manager)|ad[ _.-]*slots|vast[ _.-]*(?:ad|url|tag)|vmap)(?:$|[^a-z0-9])/i.test(words);
};
function safePrune(value) {
  const paths = value.split(/\s+/).filter(Boolean);
  return paths.length > 0 && paths.every(path => {
    const leaf = path.split(".").at(-1);
    // Existence of isAd alone is not a guarantee: it may be false on real content.
    return leaf && !["*", "[]", "[-]", "{-}"].includes(leaf) && !/^is.?ad$/i.test(leaf) &&
      adSignal(path) && !SENSITIVE_TOKEN.test(path);
  });
}
function reviewedArguments(spec) {
  const [first = "", second = ""] = spec.args;
  if (spec.args.some(a => SENSITIVE_TOKEN.test(a))) return false;
  switch (spec.name) {
    case "set-constant":
    case "abort-on-property-read":
    case "abort-on-property-write": return adSignal(first);
    case "abort-current-inline-script":
      // The only native property accesses reviewed for targeted inline
      // aborts; the runtime still requires matching currentScript text.
      return (first === "document.createElement" && second === "admiral") ||
        (first === "document.getElementsByTagName" && second === ".pubads") ||
        (first === "admiral" && spec.args.length === 1) ||
        (adSignal(first) && adSignal(second));
    case "json-prune":
    case "json-prune-fetch-response":
    case "json-prune-xhr-response": return safePrune(first) || (
        spec.name !== "json-prune" &&
        first.split(/\s+/).every(path => /(?:^|\.)entries\.\[-\]\..*\.(?:promotedMetadata|promotion)$/.test(path)) &&
        /(?:^|\s)(?:url:)?\/(?:Home(?:Timeline)?|Search(?:Timeline)?|TweetDetail|UserTweets|ImmersiveMedia)$/.test(spec.args[3] || ""));
    case "prevent-fetch": return adSignal(first) && !SENSITIVE_NAME.test(first);
    case "remove-attr":
    case "remove-class": return adSignal(first) && adSignal(second);
    default: return false;
  }
}

function normalizedSpec(name, args) {
  if (name === "set-constant" && args[1] === "") args = [args[0], "''", ...args.slice(2)];
  return {name, args};
}
function parse(line, sites = PRIORITY_SITES) {
  // A trailing path modifier on an exception is conservatively widened to
  // its site only. It must not become a global, all-resource exception.
  const pathModifier = line.includes("#@#+js(") ? line.indexOf("):matches-path(") : -1;
  if (pathModifier !== -1) line = line.slice(0, pathModifier + 1);
  const m = /^(.*?)#(@?)#\+js\((.*)\)$/.exec(line);
  if (!m) return null;
  const exception = m[2] === "@";
  const tokens = splitArgs(m[3]);
  const nameHint = tokens?.[0] || /^\s*([a-z0-9-]+)\b/.exec(m[3])?.[1];
  const canonical = nameHint && Object.hasOwn(ALIASES, nameHint) ? ALIASES[nameHint] : null;
  const scopes = parseScopes(m[1], {exception, sites});
  if (exception) {
    // No admitted primitive can be reached by an exception naming a
    // different, unsupported resource. Empty name suppresses all.
    if (nameHint && !canonical) return {exception, ignored: true};
    if (scopes?.none) return {exception, ignored: true};
    return {exception, scopes, name: canonical,
      spec: canonical && tokens?.length > 1 ? normalizedSpec(canonical, tokens.slice(1)) : null,
      uncertain: !tokens};
  }
  if (!tokens || !scopes) return {reason: !tokens ? "malformed or overlong arguments" : "unsupported, unsafe or unscoped domain"};
  if (!canonical) return {reason: "unsupported primitive"};
  return {spec: normalizedSpec(canonical, tokens.slice(1)), scopes};
}

function covered(scope, exc) {
  return (!exc.include.length || exc.include.some(x => matchScope(scope, x))) &&
    !exc.exclude.some(x => overlaps(x, scope));
}
function relevant(scope, exc) {
  return !exc.include.length || exc.include.some(x => overlaps(scope, x));
}
function siteExcluded(host, site) {
  return !hosts.inSiteScope(host, site) || SENSITIVE_NAME.test(host);
}
function statsRow() {
  return {rows: 0, enabledRows: 0, duplicateRows: 0, controlRows: 0, droppedRows: 0, partialRows: 0,
    dropped: {}, partial: {}};
}
const bump = (dict, key, by = 1) => { dict[key] = (dict[key] || 0) + by; };
function drop(stats, reason) { stats.droppedRows++; bump(stats.dropped, reason); }
const regexCount = spec => spec.args.filter(a => /(?:^|[ :])\/(?:\\.|[^/])+\/[a-z]*(?:$|\s)/.test(a)).length;

/** Site registrations and row-grain coverage. The validator is the exact
 * first-party runtime grammar in validate-only mode, not publisher code. */
function compileScriptlets(sources, {validate, sites = PRIORITY_SITES, limits = LIMITS} = {}) {
  if (typeof validate !== "function") throw Error("Scriptlet compilation requires the owned runtime validator");
  const scopeRank = new Map(sites.map((site, i) => [site, i]));
  const bySource = {}, positives = [], exceptions = [];
  for (const {id, text} of sources) {
    const stats = bySource[id] = statsRow();
    for (const {line, active} of platform.records(text)) {
      if (!/#@?#\+js\(/.test(line)) continue;
      stats.rows++;
      if (!active) { drop(stats, "inactive platform branch"); continue; }
      const row = parse(line, sites);
      if (!row) {
        // Malformed active exception must not silently widen protection.
        if (line.includes("#@#+js(")) exceptions.push({name: null, spec: null,
          scopes: {include: [], exclude: []}, uncertain: true});
        drop(stats, "malformed scriptlet syntax"); continue;
      }
      if (row.exception) { stats.controlRows++; if (!row.ignored) exceptions.push(row); continue; }
      if (row.reason) { drop(stats, row.reason); continue; }
      const checked = validate(row.spec);
      if (!checked?.ok) { drop(stats, checked?.reason || "unsupported argument syntax"); continue; }
      if (!reviewedArguments(row.spec)) { drop(stats, "not safely advertising-specific"); continue; }
      positives.push({id, stats, ...row});
    }
  }
  // Priority order is deterministic, independent of upstream file ordering
  // across publishers. Only exact literal scopes in the audience are admitted.
  positives.sort((a, b) => Math.min(...a.scopes.include.map(h => scopeRank.get(hosts.siteOf(h)) ?? Infinity)) -
    Math.min(...b.scopes.include.map(h => scopeRank.get(hosts.siteOf(h)) ?? Infinity)));
  const sitesOut = new Map();
  let total = 0, regex = 0;
  for (const row of positives) {
    const {stats, spec, scopes} = row;
    const specKey = signature(spec), rcount = regexCount(spec);
    let added = 0, represented = 0, refused = 0, reason = "";
    const rejectScope = why => { refused++; reason ||= why; bump(stats.partial, why); };
    if (scopes.partial) rejectScope("unsupported additional scope");
    for (const include of scopes.include) {
      const site = hosts.siteOf(include);
      if (YOUTUBE.has(site)) { rejectScope("existing page-youtube engine"); continue; }
      if (!scopeRank.has(site)) { rejectScope("outside initial public-site cohort"); continue; }
      if (siteExcluded(include, site)) { rejectScope("protected or independent host scope"); continue; }
      const exclusions = sortedUnique([...scopes.exclude.filter(x => overlaps(x, include)), ...hosts.scopeExclusions(site)]);
      if (exclusions.some(x => matchScope(include, x))) { rejectScope("excluded domain"); continue; }
      const denies = exceptions.filter(exc => {
        if (exc.name && exc.name !== spec.name) return false;
        if (exc.spec && signature(exc.spec) !== specKey) return false;
        return relevant(include, exc.scopes);
      }).map(exc => exc.scopes);
      if (denies.some(exc => covered(include, exc))) { rejectScope("scriptlet exception"); continue; }
      let entry = sitesOut.get(site);
      if (!entry) entry = {site, rows: [], keys: new Set(), matches: new Set(), regex: 0};
      const rule = {include, exclude: exclusions, deny: denies.map(e => ({include: e.include, exclude: e.exclude})), spec};
      const key = JSON.stringify(rule);
      if (entry.keys.has(key)) { represented++; continue; }
      if ((!sitesOut.has(site) && sitesOut.size >= limits.sites) || entry.rows.length >= limits.perSite ||
        total >= limits.total || regex + rcount > limits.regex || entry.regex + rcount > limits.perSiteRegex) {
        rejectScope("scriptlet site/spec/regex budget"); continue;
      }
      entry.keys.add(key); entry.rows.push(rule); entry.matches.add(include); entry.regex += rcount;
      sitesOut.set(site, entry); total++; regex += rcount; represented++; added++;
    }
    if (represented) {
      stats[added ? "enabledRows" : "duplicateRows"]++;
      if (refused) stats.partialRows++;
    } else drop(stats, reason || "no admitted scope");
  }
  const entries = [...sitesOut.values()].map(({site, rows, matches, regex}) => ({
    site, rows, regex, matches: [...matches].sort().map(host => "*://*." + host + "/*"),
    excludeMatches: sortedUnique(hosts.scopeExclusions(site).map(host => "*://*." + host + "/*")),
  })).sort((a,b) => a.site.localeCompare(b.site));
  const totals = statsRow();
  for (const row of Object.values(bySource)) {
    for (const key of ["rows", "enabledRows", "duplicateRows", "controlRows", "droppedRows", "partialRows"]) totals[key] += row[key];
    for (const [reason,n] of Object.entries(row.dropped)) bump(totals.dropped, reason, n);
    for (const [reason,n] of Object.entries(row.partial)) bump(totals.partial, reason, n);
    if (row.rows !== row.enabledRows + row.duplicateRows + row.controlRows + row.droppedRows) throw Error("Scriptlet row coverage does not reconcile");
  }
  return {entries, stats: {...totals, sites: entries.length, specs: total, regex, sources: bySource}};
}

/** Admit an explicitly qualified manifest presentation, not a guessed
 * CDN/path pattern. Keep it separate from the +js source-row denominator. */
function addMediaTargets(compilation, targets, {sites = PRIORITY_SITES, validate, limits = LIMITS} = {}) {
  if (!Array.isArray(targets) || targets.length > limits.total) throw Error("Invalid reviewed media target list");
  let added = 0;
  for (const target of targets) {
    if (!target || !["hls", "dash"].includes(target.kind) || typeof target.host !== "string" ||
        typeof target.url !== "string" || typeof target.evidence !== "string" || !target.evidence.trim() || target.evidence.length > 240) {
      throw Error("Media target must name an exact qualified host, URL and evidence");
    }
    const host = hosts.normalizeHost(target.host), site = host && hosts.siteOf(host);
    let url;
    try { url = new URL(target.url); } catch { throw Error("Invalid media endpoint"); }
    if (!host || host !== target.host || !sites.includes(site) || siteExcluded(host, site) ||
        !["https:", "http:"].includes(url.protocol) || url.username || url.password || url.hash || url.search ||
        url.href !== target.url || SENSITIVE_NAME.test(url.hostname) || SENSITIVE_NAME.test(url.pathname) ||
        !url.pathname.endsWith(target.kind === "hls" ? ".m3u8" : ".mpd")) throw Error("Unqualified or protected media target");
    const spec = {name: "rewrite-" + target.kind, args: [url.href]};
    if (!validate(spec)?.ok) throw Error("Unsupported reviewed media endpoint");
    let entry = compilation.entries.find(row => row.site === site);
    if (!entry) {
      if (compilation.entries.length >= limits.sites) throw Error("Media scriptlet site budget exceeded");
      entry = {site, rows: [], regex: 0, matches: [], excludeMatches: hosts.scopeExclusions(site).map(h => "*://*." + h + "/*")};
      compilation.entries.push(entry);
    }
    if (entry.rows.some(r => r.include === host && r.exactHost && signature(r.spec) === signature(spec))) continue;
    if (entry.rows.length >= limits.perSite || compilation.stats.specs >= limits.total) throw Error("Media scriptlet spec budget exceeded");
    entry.rows.push({include: host, exactHost: true, exclude: hosts.scopeExclusions(site), deny: [], spec});
    entry.matches = sortedUnique([...entry.matches, "*://" + host + "/*"]);
    compilation.stats.specs++; added++;
  }
  compilation.entries.sort((a,b) => a.site.localeCompare(b.site));
  compilation.stats.sites = compilation.entries.length;
  compilation.stats.mediaSpecs = added;
  return compilation;
}

/** Generate one closed asset shared by the independently managed site
 * registrations. It contains declarative scoped arguments, not third-party
 * code. No permanent page-global binding; an exempt document installs no hook. */
function renderSites(entries, {runtime, media}) {
  const payload = entries.map(entry => ({site: entry.site, rows: entry.rows})).sort((a,b) => b.site.length - a.site.length || a.site.localeCompare(b.site));
  if (!payload.some(entry => entry.rows.some(row => ["rewrite-hls", "rewrite-dash"].includes(row.spec.name)))) media = null;
  const source = `/* Generated declarative filter data; see NOTICE.txt. No upstream executable code. */
(function () {
  "use strict";
  const host = location.hostname.toLowerCase().replace(/\\.$/, "");
  if (${SENSITIVE_NAME}.test(host) || ${SENSITIVE_NAME}.test(location.pathname)) return;
  const within = (scope) => host === scope || host.endsWith("." + scope);
  const entry = ${JSON.stringify(payload)}.find(e => within(e.site));
  if (!entry) return;
  const specs = [], seen = new Set();
  for (const row of entry.rows) {
    if (!(row.exactHost ? host === row.include : within(row.include)) || row.exclude.some(within)) continue;
    if (row.deny.some(e => (!e.include.length || e.include.some(within)) && !e.exclude.some(within))) continue;
    const key = JSON.stringify(row.spec);
    if (!seen.has(key)) { seen.add(key); specs.push(row.spec); }
  }
  if (specs.length) (${runtime})(specs, globalThis, ${media ? "(" + media + ")" : "null"});
})();
`;
  const file = "scriptlets/page-scriptlets-" + hash(source).slice(0, 16) + ".js";
  const registrations = entries.map(entry => ({id:"eg-sl-" + hash(entry.site).slice(0,20), file,
    site:entry.site, matches:entry.matches, excludeMatches:entry.excludeMatches, allFrames:false}));
  return {file, source, registrations};
}
// The one-site fixture API has its own unique path, not another production runtime.
function renderSite(entry, options) {
  const asset = renderSites([entry], options);
  const registration = asset.registrations[0];
  return {...registration, file: "scriptlets/" + registration.id + "-" + hash(asset.source).slice(0,16) + ".js", source: asset.source};
}
module.exports = {compileScriptlets, addMediaTargets, renderSite, renderSites, splitArgs, parse, PRIORITY_SITES, REVIEWED_MEDIA_TARGETS, LIMITS, reviewedArguments};

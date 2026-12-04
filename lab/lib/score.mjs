// Turns observations into a score card. Pure functions, no I/O.
import fs from "node:fs";

const ENTROPY = JSON.parse(fs.readFileSync(new URL("../data/entropy.json", import.meta.url), "utf8"));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** Published entropy for an attribute, or null when no population study measured it. */
export const entropyOf = (key) => ENTROPY.attributes[key] || null;
export const entropySources = () => ENTROPY.sources;

/**
 * Bits from a set of attribute keys: within each correlation group only the largest published value counts.
 * Returns {bits, unknown: [keys], groups: {group: bits}, top: {group: the key that carries them}}.
 */
export function bitsFor(keys) {
  const groups = {}, top = {}, unknown = [];
  for (const key of keys) {
    const e = entropyOf(key);
    if (!e) { unknown.push(key); continue; }
    if (!(e.group in groups) || e.bits > groups[e.group]) { groups[e.group] = e.bits; top[e.group] = key; }
  }
  const bits = Object.values(groups).reduce((sum, b) => sum + b, 0);
  return {bits: Math.round(bits * 10) / 10, unknown, groups, top};
}

/**
 * Per-attribute stability. `obs` holds attribute maps for: first (site A), reload (site A again), otherSite
 * (site B), restart (site A after a browser restart), freshProfile (site A in a new profile). Missing
 * observations give null.
 */
export function stability(obs) {
  const base = obs.first || {};
  const out = {};
  for (const key of Object.keys(base)) {
    const versus = (other) => other ? same(base[key], other[key]) : null;
    out[key] = {reload: versus(obs.reload), sites: versus(obs.otherSite), restart: versus(obs.restart), profiles: versus(obs.freshProfile)};
  }
  return out;
}

// log2 of the largest published fingerprint population (A21: 4,145,408): attributes carrying this many bits
// single out one browser among them.
export const UNIQUE_BITS = 21.98;

/**
 * Can a fingerprinter link two observations? It keeps only attributes that are repeatable on reload (noise is
 * easy to spot by reading twice) and compares the rest. Like FP-Stalker, it tolerates a few volatile values: the
 * two observations link when the attributes that match carry at least UNIQUE_BITS of published entropy.
 */
function link(stable, base, other) {
  if (!base || !other) return null;
  const keys = stable.filter((k) => k in other);
  const matching = keys.filter((k) => same(base[k], other[k]));
  const bits = bitsFor(matching);
  return {links: bits.bits >= UNIQUE_BITS, identical: matching.length === keys.length, matching: matching.length, of: keys.length, ...bits,
    differing: keys.filter((k) => !same(base[k], other[k]))};
}

/**
 * Linkability over a grid of observations [{profile, site, attributes}]: every pair is put to the same linker as
 * above and counted by what separates it. `sites`: one profile on two sites (what per-site noise must break).
 * `profiles`: two fresh profiles on the same machine, any site (what per-profile noise must break). For each, the
 * share of pairs that link and the median and smallest matching bits, so a defense shows progress before it crosses
 * the line. A fingerprinter that links nothing scores 0; one that links every pair scores 1.
 */
/**
 * What a set of linked pairs rests on: per correlation group, its median bits across the pairs (0 where it did not
 * match) and the attribute carrying them, largest first, with its share and the bits left once it and every group
 * above it stop matching (per-site or per-profile noise, or one common value). `cover` counts the groups that must
 * stop matching, from the top, before what is left falls under the threshold; null if even all of them are not enough.
 */
export function surfaces(list) {
  if (!list.length) return null;
  const median = (values) => values.sort((a, b) => a - b)[values.length >> 1];
  const rows = [...new Set(list.flatMap((l) => Object.keys(l.groups)))]
    .map((group) => ({group, bits: median(list.map((l) => l.groups[group] ?? 0)), attribute: list.find((l) => l.top?.[group])?.top[group] ?? null}))
    .filter((r) => r.bits > 0).sort((a, b) => b.bits - a.bits || a.group.localeCompare(b.group));
  const total = rows.reduce((sum, r) => sum + r.bits, 0);
  let left = total, cover = total < UNIQUE_BITS ? 0 : null;
  rows.forEach((r, i) => {
    left -= r.bits;
    Object.assign(r, {share: Math.round(r.bits / total * 1000) / 1000, left: Math.round(Math.max(0, left) * 10) / 10});
    if (cover === null && left < UNIQUE_BITS) cover = i + 1;
  });
  return {total: Math.round(total * 10) / 10, cover, rows};
}

export function linkability(grid, stable) {
  // Visits whose collector did not finish are left out, unless none finished (a configuration that blocks scripts).
  const all = grid;
  grid = grid.some((g) => g.ran !== false) ? grid.filter((g) => g.ran !== false) : grid;
  const pairs = {sites: [], profiles: []};
  for (let i = 0; i < grid.length; i++) for (let j = i + 1; j < grid.length; j++) {
    const a = grid[i], b = grid[j];
    if (a.profile === b.profile && a.site === b.site) continue;
    const result = link(stable, a.attributes, b.attributes);
    if (result) pairs[a.profile === b.profile ? "sites" : "profiles"].push(result);
  }
  const summary = (list) => {
    if (!list.length) return null;
    const bits = list.map((l) => l.bits).sort((x, y) => x - y);
    return {pairs: list.length, linked: list.filter((l) => l.links).length, rate: Math.round(list.filter((l) => l.links).length / list.length * 1000) / 1000,
      medianBits: bits[bits.length >> 1], minBits: bits[0], surfaces: surfaces(list)};
  };
  return {threshold: UNIQUE_BITS, sites: summary(pairs.sites), profiles: summary(pairs.profiles), failedVisits: all.length - grid.length};
}

export function fingerprintScore(obs) {
  const rows = stability(obs);
  const keys = Object.keys(rows);
  const repeatable = keys.filter((k) => rows[k].reload !== false);
  // Exposed: what survives a change of site and a fresh profile, i.e. what follows the person around.
  const exposed = repeatable.filter((k) => rows[k].sites !== false && rows[k].profiles !== false);
  const {bits, unknown, groups} = bitsFor(exposed);
  return {
    attributes: keys.length,
    repeatable: repeatable.length,
    exposed: exposed.length,
    bits, unknownEntropy: unknown.length, groups,
    linkSites: link(repeatable, obs.first, obs.otherSite),
    linkRestart: link(repeatable, obs.first, obs.restart),
    linkProfiles: link(repeatable, obs.first, obs.freshProfile),
    linkability: obs.grid ? linkability(obs.grid, repeatable) : null,
    lies: obs.lies || [],
    rows,
  };
}

export function suiteScore(results) {
  const testable = results.filter((r) => r.tracked !== null);
  const tracked = testable.filter((r) => r.tracked);
  const crossSite = tracked.filter((r) => ["cross-site", "bounce", "navigate"].includes(r.journey));
  const respawn = tracked.filter((r) => r.journey.startsWith("respawn"));
  return {cases: results.length, testable: testable.length, tracked: tracked.length, protected: testable.length - tracked.length,
    crossSite: crossSite.length, respawn: respawn.length, inconclusive: results.length - testable.length};
}

const median = (values) => {
  const v = values.filter((x) => typeof x === "number").sort((a, b) => a - b);
  return v.length ? v[Math.floor((v.length - 1) / 2)] : null;
};

const tenth = (v) => v === null ? null : Math.round(v * 10) / 10;

export function costScore(samples) {
  return {loadMs: tenth(median(samples.map((s) => s.ms))), requests: median(samples.map((s) => s.sent)), blocked: median(samples.map((s) => s.blocked)), loads: samples.length};
}

/** One configuration's score card. */
export function scorecard({fingerprint, suite, cost}) {
  const fp = fingerprintScore(fingerprint), st = suiteScore(suite), c = costScore(cost);
  return {
    fingerprint: {bits: fp.bits, exposed: fp.exposed, unknownEntropy: fp.unknownEntropy, attributes: fp.attributes, lies: fp.lies.length,
      linksSites: fp.linkSites?.links ?? null, linksProfiles: fp.linkProfiles?.links ?? null, linksRestart: fp.linkRestart?.links ?? null,
      siteBits: fp.linkSites?.bits ?? null, profileBits: fp.linkProfiles?.bits ?? null,
      linkability: fp.linkability},
    tracking: st,
    cost: c,
  };
}

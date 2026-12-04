// Turns observations into a score card. Pure functions, no I/O.
import fs from "node:fs";

const ENTROPY = JSON.parse(fs.readFileSync(new URL("../data/entropy.json", import.meta.url), "utf8"));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** Published entropy for an attribute, or null when no population study measured it. */
export const entropyOf = (key) => ENTROPY.attributes[key] || null;
export const entropySources = () => ENTROPY.sources;

/**
 * Bits from a set of attribute keys: within each correlation group only the largest published value counts.
 * Returns {bits, unknown: [keys], groups: {group: bits}}.
 */
export function bitsFor(keys) {
  const groups = {}, unknown = [];
  for (const key of keys) {
    const e = entropyOf(key);
    if (!e) { unknown.push(key); continue; }
    groups[e.group] = Math.max(groups[e.group] ?? 0, e.bits);
  }
  const bits = Object.values(groups).reduce((sum, b) => sum + b, 0);
  return {bits: Math.round(bits * 10) / 10, unknown, groups};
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
    lies: obs.lies || [],
    rows,
  };
}

export function suiteScore(results) {
  const testable = results.filter((r) => r.tracked !== null);
  const tracked = testable.filter((r) => r.tracked);
  const crossSite = tracked.filter((r) => ["cross-site", "bounce", "navigate"].includes(r.journey) || r.test === "cookie-sync");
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
      siteBits: fp.linkSites?.bits ?? null, profileBits: fp.linkProfiles?.bits ?? null},
    tracking: st,
    cost: c,
  };
}

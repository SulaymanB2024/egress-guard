// Proof that a value follows this browser, with no list of names or shapes: the visit is made in profile A (home page,
// inner pages, the home page again) and a second time in a fresh profile B. A value is an identifier only when A sends
// it on at least two pages of the visit and B, under the same key, sends something else. A value B sends too is the
// page's own; one A does not repeat is per load. Values are compared in memory and never written. The labelling is the
// differential crawl's (learn/idcrawl/crawl.mjs).
//
// A clock reading rounded to the minute (a radar frame, a cache bucket) differs between A and B only because B ran
// later, so it proves nothing. A moment recorded to the second or finer still counts: it follows the browser.
//
// What this cannot see: a value derived from the machine itself (a fingerprint hash, the network address) is the same
// in A and B, so it reads as the page's own; a value sent on only one page of the visit cannot be repeated.
import {createRequire} from "node:module";

const require = createRequire(import.meta.url);
const {siteOf} = require("../../browser/core/hosts.js");
const {identifierLike} = require("../../browser/core/learner.js");

const MAX_NAMES = 24, MAX_SAMPLES = 24;
const label = (surface, key) => surface === "body" ? key.split(".").map((s) => s.length > 40 || identifierLike(s) ? "*" : s).join(".") : key.length > 60 ? "*" : key;

const DAY_MS = 86400000;
/** Unix time, in seconds or milliseconds, on a whole minute and within a day of `now`. */
function clockBucket(value, now) {
  if (!/^(?:\d{10}|\d{13})$/.test(value)) return false;
  const at = Number(value) * (value.length === 10 ? 1000 : 1);
  return at % 60000 === 0 && Math.abs(at - now) < DAY_MS;
}

/**
 * Per host, from profile A's requests (each with `stage`, and `header` for the Cookie header sent) and profile B's:
 * {proven, unjudged, samples}. `proven` names identifiers the extension let A send (they reached a server, or only this
 * Mac's filter stopped them); `unjudged` names values A repeated under a key B never sent, which prove nothing either
 * way; `samples` are request lines as the record keeps them, for the proven ones. `outcome` and `redact` are the lab's.
 */
export async function prove(a, b, {outcome, redact, now = Date.now()}) {
  const {tokensOf, label: judge} = await import("../../learn/idcrawl/crawl.mjs");
  const store = (requests) => {
    const obs = new Map(), carried = new Map();
    for (const r of requests) {
      let host;
      try { host = new URL(r.url).hostname.toLowerCase(); } catch { continue; }
      for (const t of tokensOf({url: r.url, cookie: r.header, body: r.body})) {
        const key = [host, t.surface, t.key].join("\u0001");
        let o = obs.get(key);
        if (!o) obs.set(key, o = {key, host, party: siteOf(host) || host, surface: t.surface, name: t.key, values: new Set(), third: true});
        o.values.add(t.value);
        const end = outcome(r);
        if (end === "reached" || end === "network") { const k = `${key}\u0001${t.value}`; if (!carried.has(k)) carried.set(k, []); carried.get(k).push(r); }
      }
    }
    return {obs, carried, reach: new Map()};
  };
  const whole = store(a), other = store(b), hosts = {};
  const of = (host) => hosts[host] || (hosts[host] = {proven: new Set(), unjudged: new Set(), samples: new Map()});
  // Each page of A's visit against all its other pages: a value repeated on any two of them is repeated, whether the
  // second is the home page again or an inner page.
  for (const stage of new Set(a.map((r) => r.stage))) {
    const one = store(a.filter((r) => r.stage === stage)), rest = store(a.filter((r) => r.stage !== stage));
    for (const {o, value, kind} of judge(one, rest, other)) {
      const k = `${o.key}\u0001${value}`, went = whole.carried.get(k);
      if (!went || clockBucket(value, now)) continue;
      const name = `${o.surface} ${label(o.surface, o.name)}`;
      if (kind === "persistent") {
        const h = of(o.host);
        h.proven.add(name);
        for (const r of went) {
          const line = `${r.type} ${redact(r.url)}`;
          if (!h.samples.has(line)) { if (h.samples.size >= MAX_SAMPLES) continue; h.samples.set(line, new Set()); }
          h.samples.get(line).add(name);
        }
      } else if (kind === "unlabelled" && rest.obs.get(o.key)?.values.has(value)) of(o.host).unjudged.add(name);
    }
  }
  return Object.fromEntries(Object.entries(hosts).map(([host, h]) => [host, {
    proven: [...h.proven].slice(0, MAX_NAMES), unjudged: [...h.unjudged].filter((n) => !h.proven.has(n)).slice(0, MAX_NAMES),
    samples: [...h.samples].map(([line, names]) => `${line} [${[...names].join(", ")}]`)}]));
}

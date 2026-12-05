// Temporary compatibility for lab/lib/differential.mjs on main.
// Pure in-memory legacy labels only; never called by the immutable HMAC crawl.
// Remove after the real-site owner migrates to createDifferentialRun.
export const MIN_LEN = 8, MAX_LEN = 400, SIMILAR = 0.6;
const BODY_LIMIT = 65536, MAX_TOKENS = 120;

/** (surface, key, value) for every query parameter, cookie and body leaf of one request. */
export function tokensOf(r) {
  const out = [];
  const add = (surface, key, value) => {
    if (out.length >= MAX_TOKENS || value === null || value === undefined) return;
    const v = String(value).trim();
    if (v.length >= MIN_LEN && v.length <= MAX_LEN) out.push({surface, key: String(key).slice(0, 80), value: v});
  };
  try { for (const [k, v] of [...new URL(r.url).searchParams].slice(0, 60)) add("query", k, v); } catch {}
  for (const pair of String(r.cookie || "").split(";").slice(0, 64)) {
    const eq = pair.indexOf("=");
    if (eq > 0) add("cookie", pair.slice(0, eq).trim(), decode(pair.slice(eq + 1).trim()));
  }
  const body = r.body;
  if (typeof body === "string" && body && body.length <= BODY_LIMIT) {
    const walk = (value, at, depth) => {
      if (depth > 6 || out.length >= MAX_TOKENS) return;
      if (typeof value === "string") {
        if (/^\s*[[{]/.test(value)) { try { walk(JSON.parse(value), at, depth + 1); return; } catch {} }
        add("body", at, value);
      } else if (typeof value === "number") add("body", at, String(value));
      else if (Array.isArray(value)) value.slice(0, 50).forEach((v) => walk(v, `${at}[]`, depth + 1));
      else if (value && typeof value === "object") for (const [k, v] of Object.entries(value).slice(0, 100)) walk(v, at ? `${at}.${k}` : k, depth + 1);
    };
    const json = (text) => { try { return {value: JSON.parse(text)}; } catch { return null; } };
    const whole = json(body);
    if (whole) walk(whole.value, "", 0);
    else if (json(body.split("\n", 1)[0])) for (const line of body.split("\n").slice(0, 100)) { const l = json(line); if (l) walk(l.value, "", 0); }
    else if (/^[^=&{}<>\s]{1,100}=/.test(body)) { try { for (const [k, v] of [...new URLSearchParams(body)].slice(0, 100)) add("body", k, v); } catch {} }
  }
  return out;
}
function decode(s) { try { return decodeURIComponent(s); } catch { return s; } }

/** Ratcliff/Obershelp similarity of two strings, 0..1 (Englehardt et al. 2016 use it to tell ids from near-constants). */
export function similarity(a, b) {
  if (a === b) return 1;
  if (!a.length || !b.length) return 0;
  const matches = (x, y) => {
    if (!x.length || !y.length) return 0;
    let best = 0, bi = 0, bj = 0;
    const prev = new Array(y.length + 1).fill(0);
    for (let i = 1; i <= x.length; i++) {
      let diag = 0;
      for (let j = 1; j <= y.length; j++) {
        const keep = prev[j];
        prev[j] = x[i - 1] === y[j - 1] ? diag + 1 : 0;
        if (prev[j] > best) { best = prev[j]; bi = i; bj = j; }
        diag = keep;
      }
    }
    if (!best) return 0;
    return best + matches(x.slice(0, bi - best), y.slice(0, bj - best)) + matches(x.slice(bi), y.slice(bj));
  };
  const x = a.slice(0, 120), y = b.slice(0, 120);
  return 2 * matches(x, y) / (x.length + y.length);
}

// Parts of a compound value ("MCMID|<id>|MCAID|NONE|<time>", "fb.1.<time>.<random>"): a stable id can sit next to a
// timestamp that changes on every visit.
const TOKEN_SPLIT = /[.|:,;&=\s/%]+/;
export const longTokens = (value) => value.split(TOKEN_SPLIT).filter((t) => t.length >= MIN_LEN);
const tokenSet = (values) => new Set([...values].flatMap(longTokens));

/** Label every value of A's first load against A's revisit and B's load. A value that changed between A's loads, or
 *  that B's value resembles, still counts as persistent when one of its parts of MIN_LEN or more characters came back in
 *  A's revisit and appears nowhere in B under the same key (`compound`). */
export function label(a1, a2, b1) {
  const rows = [];
  for (const [k, o] of a1.obs) {
    const again = a2.obs.get(k), other = b1.obs.get(k);
    const againTokens = again ? tokenSet(again.values) : null, otherTokens = other ? tokenSet(other.values) : null;
    const stablePart = (value) => Boolean(againTokens && otherTokens) && longTokens(value).some((t) => againTokens.has(t) && !otherTokens.has(t));
    for (const value of o.values) {
      let kind = "unlabelled", compound = false;
      if (again && again.values.has(value)) {
        if (other) {
          if (other.values.has(value)) kind = "constant";
          else if ([...other.values].some((v) => similarity(v, value) > SIMILAR)) { compound = stablePart(value); kind = compound ? "persistent" : "near"; }
          else kind = "persistent";
        }
      } else if (again) {
        compound = stablePart(value);
        kind = compound ? "persistent" : "ephemeral";
      }
      const reach = o.third ? (a1.reach.get(`${o.party}\u0001${value}`)?.size || 0) : 0;
      rows.push({o, value, kind, compound, shared: kind === "persistent" && reach >= 2});
    }
  }
  return rows;
}


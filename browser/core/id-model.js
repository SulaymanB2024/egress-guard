/* Learned identifier detector. Pure: no browser APIs.
 *
 * Says whether one value a request carries (a query parameter, a cookie, a body field) is an identifier that follows
 * this browser: the same value on every visit, and a different value in another browser. Font lists, file hashes, page
 * titles, callback names, image sizes, site keys and per-load nonces are not.
 *
 * Labels come from behaviour, not from lists or regexes: a differential crawl (learn/idcrawl/crawl.mjs) loads each site
 * twice in one profile and twice in another, and a value is an identifier when it repeats within a profile and differs
 * between them (the method of Randall et al., "Measuring UID smuggling in the wild", IMC 2022, and of PURL, USENIX
 * Security 2024). learn/id_model.py trains a logistic regression on the features below and writes MODEL. The crawl and
 * the companion compute features with this same function, so training and use cannot drift apart.
 *
 * Cost: one pass over the value and a dot product of FEATURES.length weights, a few microseconds per value. */
(function (root) {
  "use strict";

  // Key-name words, by what they usually name. A name is split on punctuation and camelCase into lower-case tokens.
  const NAME_GROUPS = {
    id: ["id", "ids", "uid", "uuid", "guid", "cid", "sid", "vid", "did", "bid", "fid", "xid", "mid", "aid", "eid", "tuid", "puid",
      "user", "userid", "visitor", "device", "client", "anon", "anonymous", "fp", "fingerprint", "browser", "profile", "member",
      "customer", "install", "instance", "gclid", "fbclid", "msclkid", "dclid", "ttclid", "yclid", "ga", "gid", "fbp", "fbc",
      "sync", "match", "partner", "identity", "identities", "person", "tracking", "track", "trk"],
    session: ["session", "sess", "visit", "pageview", "pv", "view", "impression", "imp", "request", "req", "event", "trace", "span"],
    time: ["t", "ts", "time", "timestamp", "date", "dt", "now", "ms", "epoch", "expires", "exp", "ttl", "rnd", "random", "nonce", "cb", "cachebuster", "z"],
    size: ["w", "h", "width", "height", "size", "sz", "crop", "fit", "dpr", "quality", "q", "im", "resize", "scale", "format", "fmt", "auto"],
    text: ["title", "name", "label", "text", "family", "font", "fonts", "query", "search", "keyword", "keywords", "desc", "description",
      "category", "tag", "tags", "section", "url", "uri", "href", "ref", "referrer", "path", "page", "lang", "locale", "hl", "country",
      "place", "placeid", "location", "loc", "geo", "city", "region", "sku", "product"],
    code: ["callback", "jsonp", "fn", "version", "ver", "v", "rev", "build", "release", "features", "feature", "lib", "sdk", "md5",
      "sha", "sha1", "sha256", "hash", "checksum", "integrity", "etag", "seed", "config", "configuration", "property", "container",
      "site", "siteid", "app", "appid", "account", "tid", "key", "apikey", "token", "sig", "signature", "auth", "code", "state", "challenge"],
  };
  const NAME_WORD = new Map();
  for (const [group, words] of Object.entries(NAME_GROUPS)) for (const w of words) if (!NAME_WORD.has(w)) NAME_WORD.set(w, group);
  const GROUPS = Object.keys(NAME_GROUPS);
  const SURFACES = ["query", "cookie", "body"];

  /** Feature names, in the order features() returns them. learn/id_model.py reads this list. */
  const FEATURES = ["len", "loglen", "entropy", "bits", "digits", "lower", "upper", "other", "classes", "hex", "hashlen", "uuid",
    "numeric", "timestamp", "decimal", "gastyle", "dotgroups", "space", "seps", "urlish", "vowels", "alpharun", "transitions",
    "base64", "structured", "keyvalue", "prefixed", ...SURFACES.map((s) => `surface_${s}`), "name_empty", "name_len",
    ...GROUPS.map((g) => `name_${g}`)];

  function tokens(name) {
    return String(name || "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  }

  // A key name's words as the model's vocabulary sees them: no pure numbers, each word once. Cached like nameFeatures.
  const wordCache = new Map();
  function nameTokens(name) {
    const key = String(name || "");
    let out = wordCache.get(key);
    if (out) return out;
    out = [];
    for (const w of tokens(key)) if (!/^[0-9]+$/.test(w) && !out.includes(w)) out.push(w);
    if (wordCache.size >= 2000) wordCache.clear();
    wordCache.set(key, out);
    return out;
  }

  // Key name -> [name_empty, name_len, ...group flags], cached: pages send the same few hundred names over and over.
  const nameCache = new Map();
  function nameFeatures(name) {
    const key = String(name || "");
    let out = nameCache.get(key);
    if (out) return out;
    const words = tokens(key), flags = GROUPS.map(() => 0);
    for (const w of words) { const g = NAME_WORD.get(w); if (g) flags[GROUPS.indexOf(g)] = 1; }
    out = [words.length ? 0 : 1, Math.min(key.length, 40) / 40, ...flags];
    if (nameCache.size >= 2000) nameCache.clear();
    nameCache.set(key, out);
    return out;
  }

  const VOWEL = new Uint8Array(128);
  for (const ch of "aeiouAEIOU") VOWEL[ch.charCodeAt(0)] = 1;
  const counts = new Uint16Array(128), touched = new Uint8Array(128);
  const now = Date.now() / 1000;
  /** Numbers for one value under one key name, on one surface ("query", "cookie" or "body"). */
  function features(value, name = "", surface = "query") {
    const v = String(value ?? "").trim().slice(0, 400), len = v.length, n = len || 1;
    const wide = new Map();   // characters outside ASCII (rare)
    const seen = [];
    let digits = 0, lower = 0, upper = 0, other = 0, vowels = 0, transitions = 0, run = 0, alpharun = 0, prev = -1, dots = 0, seps = 0;
    let hexLower = true, hexUpper = true, spaces = 0, kv = 0;
    for (let i = 0; i < len; i++) {
      let code = v.charCodeAt(i), c;
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < len && (v.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {   // a surrogate pair is one character, as for..of counts it
        const ch = v.slice(i, i + 2); i++;
        wide.set(ch, (wide.get(ch) || 0) + 1);
        c = 3;
      } else if (code < 128) {
        if (!touched[code]) { touched[code] = 1; seen.push(code); }
        counts[code]++;
        c = code >= 48 && code <= 57 ? 0 : code >= 97 && code <= 122 ? 1 : code >= 65 && code <= 90 ? 2 : 3;
      } else {
        const ch = v[i];
        wide.set(ch, (wide.get(ch) || 0) + 1);
        c = 3;
      }
      if (c === 0) digits++; else if (c === 1) lower++; else if (c === 2) upper++; else other++;
      if (c === 1 || c === 2) { run++; if (run > alpharun) alpharun = run; if (VOWEL[code]) vowels++; } else run = 0;
      if (prev >= 0 && c !== prev) transitions++;
      prev = c;
      if (code === 46) dots++;
      else if (code === 44 || code === 124 || code === 59 || code === 58) seps++;
      else if (code === 32) spaces++;
      else if (code === 61 || code === 38) kv++;
      if (!(c === 0 || (code >= 97 && code <= 102))) hexLower = false;
      if (!(c === 0 || (code >= 65 && code <= 70))) hexUpper = false;
    }
    // Characters as for..of yields them: a surrogate pair counts once, so the length the entropy divides by is n.
    let entropy = 0;
    for (const code of seen) { const p = counts[code] / n; entropy -= p * Math.log2(p); counts[code] = 0; touched[code] = 0; }
    for (const k of wide.values()) { const p = k / n; entropy -= p * Math.log2(p); }
    const letters = lower + upper;
    const hex = len >= 8 && (hexLower || hexUpper) ? 1 : 0;
    const numeric = len > 0 && digits === len ? 1 : 0;
    let timestamp = 0;
    if (numeric && (len === 10 || len === 13)) {
      const s = Number(v) / (len === 13 ? 1000 : 1);
      if (Math.abs(s - now) < 5 * 365 * 86400) timestamp = 1;
    }
    const first = v.charCodeAt(0);
    return [
      Math.min(len, 400) / 100, Math.log2(len + 1), entropy, Math.min(entropy * len, 800) / 100,
      digits / n, lower / n, upper / n, other / n, (digits > 0) + (lower > 0) + (upper > 0),
      hex, hex && (len === 16 || len === 20 || len === 32 || len === 40 || len === 64) ? 1 : 0,
      len === 36 && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v) ? 1 : 0,
      numeric, timestamp, dots === 1 && digits === len - 1 && /^\d+\.\d+$/.test(v) ? 1 : 0,
      dots >= 1 && digits >= 14 && /^(?:[A-Za-z]{2,4}\d?\.\d\.)?\d{5,12}\.\d{9,13}$/.test(v) ? 1 : 0,
      Math.min(dots, 8) / 8, spaces ? 1 : 0, Math.min(seps, 10) / 10,
      /^(?:https?:|\/|[a-z]+:\/\/)/i.test(v) || (dots >= 2 && /^[\w-]+(?:\.[\w-]+)+\.[a-z]{2,}(?:\/|$)/i.test(v)) ? 1 : 0,
      letters ? vowels / letters : 0, alpharun / n, transitions / n,
      len >= 16 && lower > 0 && upper > 0 && digits > 0 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(v) ? 1 : 0,
      first === 91 || first === 123 ? 1 : 0, kv ? 1 : 0,
      /^[A-Za-z]{1,6}[._-]\d/.test(v) ? 1 : 0,
      ...SURFACES.map((s) => (s === surface ? 1 : 0)), ...nameFeatures(name),
    ];
  }

  // <model> written by learn/id_model.py; null means no model is trained yet and callers keep their rules.
  const MODEL = null;
  // </model>

  /** Probability that `value` under `name` follows this browser, or null with no model. A model is a standardised
   *  logistic regression over features() plus one weight per key-name word in `vocab` (already divided by its scale,
   *  with the words' absent terms folded into `bias`). */
  function score(value, name = "", surface = "query", model = MODEL) {
    if (!model) return null;
    const x = features(value, name, surface);
    let z = model.bias;
    for (let i = 0; i < x.length; i++) z += model.weights[i] * ((x[i] - model.mean[i]) / model.scale[i]);
    if (model.vocab) for (const t of nameTokens(name)) if (Object.prototype.hasOwnProperty.call(model.vocab, t)) z += model.vocab[t];
    return 1 / (1 + Math.exp(-z));
  }

  /** The model's threshold for one surface: one number for every surface, or one per surface. null means the model
   *  is not used on that surface (it did not beat the hand rules there) and callers keep their rules. */
  function thresholdFor(model, surface) {
    if (typeof model.threshold === "number") return model.threshold;
    return Object.prototype.hasOwnProperty.call(model.threshold, surface) ? model.threshold[surface] : model.threshold.query;
  }

  /** True when the model says identifier; null with no model, or on a surface the model is not used for. */
  function isIdentifier(value, name = "", surface = "query", model = MODEL) {
    if (!model) return null;
    const t = thresholdFor(model, surface);
    return typeof t === "number" ? score(value, name, surface, model) >= t : null;
  }

  const api = {FEATURES, NAME_GROUPS, features, score, isIdentifier, thresholdFor, tokens, nameTokens, MODEL};
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGIdModel = api;
})(typeof globalThis !== "undefined" ? globalThis : this);

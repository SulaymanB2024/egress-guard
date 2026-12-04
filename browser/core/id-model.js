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
  const MODEL = {"version":"20261204","features":["len","loglen","entropy","bits","digits","lower","upper","other","classes","hex","hashlen","uuid","numeric","timestamp","decimal","gastyle","dotgroups","space","seps","urlish","vowels","alpharun","transitions","base64","structured","keyvalue","prefixed","surface_query","surface_cookie","surface_body","name_empty","name_len","name_id","name_session","name_time","name_size","name_text","name_code"],"mean":[0.439342,4.904848,3.633402,1.674406,0.415587,0.400796,0.094533,0.089084,1.839703,0.226194,0.077353,0.126478,0.147008,0.100449,0.012739,0.002566,0.075497,0.05939,0.066062,0.0933,0.245233,0.215643,0.347458,0.065805,0.036294,0.05554,0.015947,0.330767,0.130694,0.538539,0.002475,0.194031,0.236459,0.086427,0.11438,0.025204,0.146091,0.103565],"scale":[0.552462,1.164564,0.795811,2.015829,0.360859,0.322672,0.189282,0.08729,0.715811,0.418366,0.267151,0.332387,0.354113,0.300598,0.112148,0.050593,0.174567,0.236352,0.176459,0.290853,0.174752,0.249044,0.216941,0.247941,0.18702,0.229032,0.125271,0.470489,0.337065,0.498513,0.049683,0.15089,0.424907,0.280993,0.318272,0.156744,0.353198,0.304696],"weights":[-0.310571,0.469805,0.198663,-0.574462,0.360596,-0.043605,-0.260852,-0.763877,-0.208722,0.103697,0.1496,0.272263,-0.127396,-0.123615,0.164435,0.154114,0.287948,-0.451358,0.209604,0.13981,0.090629,0.074106,0.464295,0.337968,0.023415,0.149824,-0.241226,-0.407229,0.833083,-0.178944,-0.137826,-0.082953,0.102188,-0.200654,-0.217169,-0.348267,-0.155172,-0.431776],"bias":-1.141577,"vocab":{"40adobe":-2.56057,"a":-0.51066,"ab":1.13039,"account":-1.91111,"acs":-0.0887,"action":-2.97285,"ad":-1.87408,"ads":1.68902,"adslot":-2.40824,"aff":-2.06815,"agent":-3.60647,"aid":-3.13424,"akacd":-0.94964,"amcv":1.32899,"amp":-5.3944,"an":-2.19792,"analytics":2.63073,"and":-0.40645,"anon":2.57338,"anonymous":3.94262,"api":-1.16136,"apikey":-2.31927,"app":-2.08112,"application":0.08171,"article":-2.63801,"at":-1.704,"attributes":-3.99663,"auth":-1.35887,"author":-0.54181,"awl":-2.12926,"awsalb":-0.96234,"awsalbcors":-0.9079,"b":0.28827,"bi":-3.99129,"bid":0.16091,"bm":-0.46211,"bot":-1.82921,"brand":-2.88715,"browser":2.94535,"build":-3.35274,"c":-1.70065,"c12":-2.73703,"cache":-2.02426,"callback":-2.96203,"canonical":-1.76426,"category":-1.88716,"cb":-2.78324,"cd":0.21691,"cdn":-1.58196,"cf":-0.46211,"cfuvid":4.2215,"ch":-1.14201,"channel":-3.22953,"cid":-1.65569,"client":-0.40874,"clk":-2.06815,"cmp":-3.17911,"cn":2.53125,"code":-2.18249,"collection":-1.37528,"complete":-3.19172,"component":-2.00665,"config":-1.69849,"connect":-4.38442,"connection":-3.89554,"consent":2.24571,"content":-2.37468,"context":2.83205,"cookie":5.70288,"cp":0.21691,"created":-1.98622,"crop":-1.31302,"csid":-0.17815,"cv2f":0.21691,"d":-1.84099,"data":-0.70974,"datadome":-4.86786,"date":-2.04942,"dd":-3.74456,"description":-0.60198,"device":3.82877,"did":2.85014,"disclosure":-1.83577,"dl":-2.43698,"dom":0.74485,"domain":-2.57494,"dpl":-3.84645,"dt":2.28454,"duration":-3.12292,"e":-3.81232,"edge":-0.41472,"en":-2.56052,"end":-0.41119,"env":-2.52365,"environment":-2.57883,"ep":-1.52862,"ets":-2.5342,"event":0.76744,"evjid":-3.57303,"exp":-0.46063,"experience":-1.90737,"f":-5.31041,"f68p":0.21691,"fb":-1.52862,"feature":-0.84299,"fetch":-3.81073,"fie":-0.91393,"fields":-2.5605,"flag":-2.29397,"fp":-7.16915,"fpid":4.491,"fs":0.21691,"fst":-2.63437,"ftr":0.43036,"fw":-0.41197,"g":1.64195,"ga":-1.98021,"gcd":-3.70463,"geo":-3.96801,"gpid":-2.66929,"gpp":-1.71618,"group":-1.81314,"groups":-6.20479,"gtm":-1.44532,"h":-1.42481,"hash":-3.51547,"hdm":-1.68447,"headline":-0.90335,"hfid":-5.08065,"host":-0.92176,"hostname":-2.86061,"href":-2.22637,"http":0.90456,"id":-0.71256,"identifier":2.16274,"ids":2.01248,"iframe":-2.04694,"info":-5.77936,"instance":-3.46687,"interactive":-3.34749,"k":-3.45939,"k1":-3.034,"ketch":-4.18237,"key":-2.70988,"l":1.43952,"label":-3.0517,"last":-3.13576,"layout":-2.38173,"load":-2.8749,"loaded":-1.37966,"local":4.0435,"location":1.32709,"logging":-2.75166,"login":-0.9894,"logo":-2.73141,"lookup":-2.38351,"m":-3.38412,"marketing":1.77448,"mbox":0.14668,"mcorgid":-3.12619,"media":-3.31816,"message":-3.57382,"meta":-2.25445,"metadata":-1.1006,"mid":7.46404,"mosb":4.79093,"ms":-1.01878,"n":-3.35292,"name":0.05602,"nit":-4.80553,"nonce":0.24503,"offer":-2.41434,"oid":-1.38905,"onload":-2.67375,"operation":-3.44044,"optanon":-1.77551,"optimizely":-0.26666,"org":1.32899,"origin":-2.55032,"original":-2.44437,"otgppconsent":-4.09562,"p":-0.44076,"p1":5.28091,"page":0.72284,"pageview":-2.71719,"params":-4.02272,"partner":-3.15229,"path":-2.78888,"pc":-3.935,"pcid":5.34851,"pctx":-4.94179,"perhip":-6.96912,"piano":-3.19528,"pixel":-0.70552,"platform":-2.58742,"player":-1.64042,"previous":-2.71386,"primary":-2.16841,"privacy":-2.06562,"product":-2.24394,"profile":-2.52513,"project":-2.99786,"provider":-2.19836,"publication":-1.42385,"published":-0.98973,"pvi":-6.86463,"pwl":-0.0887,"pxhd":5.53092,"q":-1.10194,"query":2.41643,"r":-3.10083,"rand":-3.97008,"random":-2.16857,"raw":-2.18761,"ray":-1.73114,"rd":0.21691,"reason":-2.91934,"ref":0.78033,"referer":-2.50455,"referrer":-2.03212,"refresh":-2.24952,"release":-3.04411,"render":-3.57287,"req":-0.40484,"request":0.08245,"response":-4.09496,"rgn":0.21691,"rid":-4.27558,"rnd":-5.06835,"route":-3.03215,"s":-0.65657,"schema":-0.69775,"screen":-3.1207,"sdk":2.73979,"section":-2.17064,"secure":0.52239,"seed":-2.88893,"selector":-1.251,"sent":-1.82136,"server":-3.15887,"service":0.50485,"sess":2.28462,"session":2.64071,"shared":3.35907,"sid":1.04796,"site":2.13128,"slugs":-2.13197,"source":0.1308,"sp":-1.65187,"span":-3.73176,"sst":-2.04644,"st":1.44342,"start":-1.54429,"state":0.33507,"status":-3.02641,"sthru":-2.94111,"storage":-2.78034,"sub":-2.00435,"swb":3.95175,"swid":4.75456,"t":0.23991,"tab":-2.77498,"tag":-2.87066,"tags":-0.5057,"tbc":4.58148,"template":-2.46111,"tenant":-6.47718,"test":4.31021,"text":-1.43719,"tft":-2.36467,"tglr":2.32102,"tiba":-0.76018,"tid":-0.88905,"time":-0.34034,"timestamp":-0.30215,"timezone":-3.50501,"timing":-5.02204,"title":2.69655,"tn":0.21691,"token":-1.5205,"trace":0.68293,"tracking":-0.38209,"transaction":-3.43658,"transit":1.77196,"ts":0.55668,"type":-0.2485,"u":1.96963,"ua":-1.11484,"uafvl":-3.36809,"uid":-0.01871,"unique":-0.21164,"unit":-2.1277,"up":0.59704,"updated":-6.10384,"uri":-2.32394,"url":0.55602,"user":1.82386,"usnat":3.27622,"uuid":-0.3748,"v":1.37156,"v1":-4.18237,"val":-4.29808,"value":-1.61281,"vanilla":2.83059,"variables":-1.61112,"variant":0.78593,"ver":-3.06055,"version":0.94931,"vid":1.77356,"video":2.16239,"view":-2.00711,"visit":4.32899,"visitor":3.32518,"web":-2.05784,"website":1.60952,"widgets":-0.91393,"write":-1.14461,"x":-0.27966,"xbc":-0.91948,"xid":2.26173,"zone":-2.35282},"threshold":{"query":0.4269,"cookie":null,"body":null},"trained_on":{"runs":["2026-12-04T20-39-39","2026-12-04T21-45-25"],"rows":10911,"positives":1101},"oof":{"roc_auc":0.8905,"pr_auc":0.5921,"f1":0.4176,"precision":0.2792,"recall":0.8283}};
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

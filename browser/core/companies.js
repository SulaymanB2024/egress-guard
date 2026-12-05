/* Who a blocked address belongs to and what it was for, so the popup and report can name companies instead of hosts.
 * Presentation only: blocking never reads this. Keys are registrable domains; a host matches its longest listed
 * suffix. Unlisted hosts keep their own domain as the name. Purpose: ads, tracking, recording (session replay and
 * fingerprinting). A threat is decided by the block list, never here. */
(function (root) {
  "use strict";
  const A = "ads", T = "tracking", R = "recording";
  const TABLE = [
    ["Google", A, "doubleclick.net googlesyndication.com googleadservices.com googletagservices.com adservice.google.com 2mdn.net admob.com"],
    ["Google", T, "google-analytics.com googletagmanager.com analytics.google.com app-measurement.com"],
    ["Meta", T, "facebook.net facebook.com connect.facebook.net fbcdn.net instagram.com"],
    ["Amazon", A, "amazon-adsystem.com assoc-amazon.com"],
    ["Microsoft", A, "bing.com bat.bing.com ads.microsoft.com"],
    ["Microsoft", R, "clarity.ms"],
    ["X", T, "ads-twitter.com twitter.com x.com t.co"],
    ["TikTok", T, "analytics.tiktok.com tiktok.com tiktokcdn.com"],
    ["LinkedIn", T, "linkedin.com licdn.com"],
    ["Pinterest", T, "pinterest.com ct.pinterest.com pinimg.com"],
    ["Snap", T, "sc-static.net snapchat.com"],
    ["Reddit", T, "redditstatic.com reddit.com"],
    ["Criteo", A, "criteo.com criteo.net"],
    ["Taboola", A, "taboola.com"],
    ["Outbrain", A, "outbrain.com outbrainimg.com"],
    ["The Trade Desk", A, "adsrvr.org"],
    ["Xandr", A, "adnxs.com"],
    ["Magnite", A, "rubiconproject.com"],
    ["PubMatic", A, "pubmatic.com"],
    ["Index Exchange", A, "casalemedia.com indexww.com"],
    ["OpenX", A, "openx.net"],
    ["Sovrn", A, "lijit.com sovrn.com"],
    ["Media.net", A, "media.net"],
    ["Yahoo", A, "yahoo.com advertising.com adtech.de"],
    ["Quantcast", A, "quantserve.com quantcount.com"],
    ["LiveRamp", A, "rlcdn.com"],
    ["Lotame", A, "crwdcntrl.net"],
    ["ID5", A, "id5-sync.com"],
    ["Sharethrough", A, "sharethrough.com"],
    ["TripleLift", A, "3lift.com"],
    ["Teads", A, "teads.tv"],
    ["AdRoll", A, "adroll.com"],
    ["Smart AdServer", A, "smartadserver.com"],
    ["Amobee", A, "turn.com"],
    ["Comscore", T, "scorecardresearch.com comscore.com"],
    ["Nielsen", T, "imrworldwide.com"],
    ["Adobe", T, "omtrdc.net demdex.net everesttech.net 2o7.net"],
    ["Oracle", T, "bluekai.com addthis.com moatads.com"],
    ["Integral Ad Science", T, "adsafeprotected.com"],
    ["DoubleVerify", T, "doubleverify.com"],
    ["Chartbeat", T, "chartbeat.com chartbeat.net"],
    ["Parse.ly", T, "parsely.com"],
    ["Segment", T, "segment.com segment.io"],
    ["Mixpanel", T, "mixpanel.com"],
    ["Amplitude", T, "amplitude.com"],
    ["Heap", T, "heapanalytics.com"],
    ["HubSpot", T, "hs-analytics.net hs-scripts.com hubspot.com hsforms.net"],
    ["Klaviyo", T, "klaviyo.com"],
    ["Braze", T, "braze.com appboycdn.com"],
    ["Branch", T, "branch.io app.link"],
    ["AppsFlyer", T, "appsflyer.com"],
    ["Optimizely", T, "optimizely.com"],
    ["New Relic", T, "nr-data.net newrelic.com"],
    ["Datadog", T, "browser-intake-datadoghq.com"],
    ["Sentry", T, "sentry.io"],
    ["Yandex", T, "mc.yandex.ru yandex.ru"],
    ["Hotjar", R, "hotjar.com hotjar.io"],
    ["FullStory", R, "fullstory.com"],
    ["Mouseflow", R, "mouseflow.com"],
    ["Smartlook", R, "smartlook.com"],
    ["LogRocket", R, "logrocket.com lr-ingest.io"],
    ["Contentsquare", R, "contentsquare.net"],
    ["Quantum Metric", R, "quantummetric.com"],
    ["FingerprintJS", R, "fpjs.io fingerprint.com"],
  ];
  const BY_DOMAIN = new Map();
  for (const [name, purpose, domains] of TABLE) for (const d of domains.split(" ")) BY_DOMAIN.set(d, {name, purpose});

  const LABEL = {ads: "Ads", tracking: "Tracking", recording: "Session recording", threat: "Malware or phishing"};
  // What a block list says about a request it matched, where it says anything specific.
  const LIST_PURPOSE = {threats: "threat", easylist: A, replay: R};

  /** The registrable-looking domain of a host, for unlisted hosts: two labels, three under a two-letter country code. */
  function domainOf(host) {
    const labels = String(host || "").toLowerCase().replace(/\.$/, "").split(".");
    const cc = labels.length > 2 && labels[labels.length - 1].length === 2 && /^(co|com|org|net|ac|gov|edu)$/.test(labels[labels.length - 2]);
    return labels.slice(cc ? -3 : -2).join(".");
  }

  /** The listed company for a host (longest matching suffix), or null. */
  function lookup(host) {
    const labels = String(host || "").toLowerCase().replace(/\.$/, "").split(".");
    for (let i = 0; i < labels.length - 1; i++) {
      const hit = BY_DOMAIN.get(labels.slice(i).join("."));
      if (hit) return hit;
    }
    return null;
  }

  /**
   * Blocked requests ({host, list, count}) as companies: [{name, domain, purposes: [..], count, threat, own}], most
   * requests first, threats first of all. The page's own domain is one entry ("This site") when its own tracker was
   * blocked. Request counts are matches Chrome reported, summed per company.
   */
  function group(blocked, site) {
    const own = site ? domainOf(site) : null;
    const out = new Map();
    for (const b of blocked || []) {
      const hit = lookup(b.host);
      const domain = domainOf(b.host);
      const isOwn = !hit && own && domain === own;
      const key = hit ? hit.name : domain;
      const purpose = LIST_PURPOSE[b.list] || (hit ? hit.purpose : T);
      if (!out.has(key)) out.set(key, {name: isOwn ? "This site" : key, domain, purposes: [], count: 0, threat: false, own: Boolean(isOwn), known: Boolean(hit)});
      const c = out.get(key);
      c.count += Number(b.count) || 0;
      if (purpose === "threat") c.threat = true;
      if (!c.purposes.includes(purpose)) c.purposes.push(purpose);
    }
    const order = [A, T, R, "threat"];
    for (const c of out.values()) c.purposes.sort((a, b) => order.indexOf(a) - order.indexOf(b));
    return [...out.values()].sort((a, b) => Number(b.threat) - Number(a.threat) || b.count - a.count || a.name.localeCompare(b.name));
  }

  /** Requests per purpose, for a bar split by what each request was for. */
  function byPurpose(blocked) {
    const out = {ads: 0, tracking: 0, recording: 0, threat: 0};
    for (const b of blocked || []) {
      const hit = lookup(b.host);
      out[LIST_PURPOSE[b.list] || (hit ? hit.purpose : T)] += Number(b.count) || 0;
    }
    return out;
  }

  /** One or two letters for a company's mark: "Google" → "G", "The Trade Desk" → "TD", "This site" → the page's letter. */
  function initials(name, domain) {
    const words = String(name).replace(/^The /, "").split(/[\s.]+/).filter(Boolean);
    if (name === "This site" && domain) return domain[0].toUpperCase();
    return (words.length > 1 && /^[A-Z]/.test(words[1]) ? words[0][0] + words[1][0] : words[0][0] || "?").toUpperCase();
  }

  /**
   * A company's mark as a DOM node: its own site icon on a light plate when one is bundled (core/marks.js), otherwise
   * its initials on a quiet tile. `c` is a group() entry or {name, domain}. Decorative: callers name the company in text.
   */
  function markNode(c, doc = root.document) {
    const marks = root.EGMarks;
    const node = doc.createElement("span");
    node.className = "mark-tile";
    node.setAttribute("aria-hidden", "true");
    const src = marks && !c.own ? marks.get(c.name) : null;
    if (src) {
      const img = doc.createElement("img");
      img.src = src;
      img.alt = "";
      img.decoding = "async";
      node.append(img);
      node.dataset.kind = "logo";
    } else {
      node.textContent = initials(c.name, c.domain);
      node.dataset.kind = c.own ? "own" : "letters";
    }
    return node;
  }

  const api = Object.freeze({LABEL, lookup, domainOf, group, byPurpose, initials, markNode});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGCompanies = api;
})(globalThis);

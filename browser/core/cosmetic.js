/* Generic ad-slot hiding: a small first-party selector set, applied as one stylesheet (no per-element
 * script work), on by default and switchable off per site from the popup. Pure data and a CSS builder.
 *
 * Rules for adding a selector: it must name an ad container by a convention that ad servers or ad
 * frameworks themselves use (AdSense, Google Publisher Tag, Prebid, AMP, Taboola, Outbrain) or an
 * explicit "advertisement" label; never a word that ordinary content uses ("sponsored", "promo",
 * "banner"). Prefer class, id-prefix or tag-qualified attribute selectors: Chrome matches those from
 * a bucket, so the cost scales with matching elements, not with the whole page. No broad :has()
 * queries or universal attribute selectors; a few exact measured reservations use a native
 * protected-descendant veto. MAX_SELECTORS caps the set. */
(function (root) {
  "use strict";
  const isNode = typeof module !== "undefined" && module.exports;
  const hosts = isNode ? require("./hosts.js") : root.EGHosts;
  const selectors = isNode ? require("./cosmetic-selectors.js") : root.EGCosmeticSelectors;
  const MAX_IMPORTED_RULES = 200000, MAX_SCOPE_NAMES = 128, MAX_PAGE_EXCEPTIONS = 6000;
  const MAX_EXCEPTION_STEPS = 250000;

  // Dedicated ad-serving frame hosts. A URL substring is not a hostname:
  // a perfectly good embed can have an ad domain in a query parameter.
  const AD_FRAME_DOMAINS = Object.freeze(["googlesyndication.com", "doubleclick.net", "amazon-adsystem.com", "adnxs.com",
    // Dedicated host blocks in EasyList, not arbitrary tracking or mixed-use hosts.
    "rubiconproject.com", "pubmatic.com", "openx.net", "adform.net", "smartadserver.com", "bidswitch.net", "contextweb.com"]);
  const AD_FRAME_HOSTS = ["googleads.g.doubleclick.net", "securepubads.g.doubleclick.net", "ad.doubleclick.net",
    "tpc.googlesyndication.com", "pagead2.googlesyndication.com", "aax.amazon-adsystem.com", "s.amazon-adsystem.com", "ib.adnxs.com"];
  const GENERIC_SELECTORS = Object.freeze([
    // Google AdSense and Publisher Tag (GPT) slots.
    "ins.adsbygoogle",
    "div[id^=\"div-gpt-ad\"]",
    "div[id^=\"google_ads_iframe\"]",
    "iframe[id^=\"google_ads_iframe\"]",
    "div[data-google-query-id]",
    "div[data-ad-slot]",
    // Ad-server frames whose host the lists already block: the frame is empty, so hide the box.
    ...AD_FRAME_HOSTS.flatMap(host => [`iframe[src^="https://${host}/"]`, `iframe[src^="//${host}/"]`]),
    // AMP ad elements.
    "amp-ad", "amp-sticky-ad", "amp-embed[type=\"taboola\"]", "amp-embed[type=\"outbrain\"]",
    // Content-recommendation ad widgets.
    "div.OUTBRAIN", "div.trc_related_container", "div[id^=\"taboola-\"]",
    // Explicitly labelled ad containers.
    "aside[aria-label=\"Advertisement\"]", "div[aria-label=\"Advertisement\"]", "section[aria-label=\"Advertisement\"]",
    "div[aria-label=\"advertisement\"]",
    // Common ad-slot class names (also on EasyList's generic list for years).
    ".ad-slot", ".ad-slot-container", ".ad-container", ".ad-wrapper", ".ad-unit", ".adunit", ".ad-placeholder",
    ".ad-banner", ".dfp-ad", ".gpt-ad", ".advertisement", ".ad-label", ".ad__slot", ".ad-slot__label",
  ]);
  const MAX_SELECTORS = 80;

  /** One stylesheet. Each selector is its own rule so a selector Chrome rejects cannot void the others. */
  const cssSelectors = (selectors = GENERIC_SELECTORS) => selectors.slice(0, MAX_SELECTORS);
  function stylesheet(selectors = GENERIC_SELECTORS) { return cssSelectors(selectors).map((s) => `${s}{display:none!important}`).join("\n"); }

  // The real-site audit found these explicit, empty reservations after network
  // blocking (CNN, Fox, USA Today, AOL, NPR and MSN). They are site rules, not
  // global class guesses; the runtime requires an ad-only shell before collapse.
  const REVIEWED_SITE_SLOTS = Object.freeze([
    ["cnn.com", ".ad-slot-header__wrapper"], ["cnn.com", ".ad-slot__ad-wrapper"],
    ["cnn.com", ".container__ads"], ["cnn.com", ".stack__ads"], ["cnn.com", ".zone__ads"],
    ["cnn.com", ".ad-slot-top"],
    // Keep the imported BBC selector's exact identity for source exceptions.
    ["bbc.com", '[data-component="advertisement-block"]'],
    ["foxnews.com", ".vendor-unit"],
    ["usatoday.com", ".gnt_tb.gnt_tbb"], ["usatoday.com", ".gnt_tb.gnt_tbr"],
    ["usatoday.com", ".gnt_x__c.gnt_x__bvd"], ["usatoday.com", ".gnt_x__c.gnt_x__lbl.gnt_x__st"],
    ["aol.com", "#m-banner-bannerAd"],
    ["npr.org", "aside.ad-wrap"],
    ["msn.com", "#displayAdCard"], ["msn.com", 'cs-responsive-card[id^="nativead"]'],
    ["msn.com", "div.ad-banner-wrapper"], ["msn.com", ".native-ad-container"],
    ["msn.com", ".consumption-page-banner-wrapper"],
    ["rottentomatoes.com", "div#header_and_leaderboard"], ["rottentomatoes.com", "aside.adColumn"],
    ["yahoo.com", ".cls-ad-top-center"],
    // Measured empty reservations left after network blocking; a list rule names them, but they sit in a page header.
    ["khou.com", "div.universal-ad__ad"],
    // Repeated measured slots remain site-specific and empty-only. A CSS
    // descendant veto cannot establish that an arbitrary wrapper is empty.
    ["foodnetwork.com", "div.slide-ad-wrapper"], ["foodnetwork.com", "#leaderboard-wrap"], ["foodnetwork.com", "div.rr-ad-wrapper"],
    ["tasteofhome.com", "section.tp-display-ad"], ["tasteofhome.com", ".ad-container-wrapper"],
    ["epicurious.com", 'div[class^="AdsSpacer-"]'], ["bonappetit.com", 'div[class^="AdsSpacer-"]'],
    ["epicurious.com", "div.ad__slot--mid-content"],
    ["epicurious.com", "div.ad.ad--hero.should-hold-space"], ["bonappetit.com", "div.ad.ad--hero.should-hold-space"],
    ["epicurious.com", "div.ad.ad--mid-content.should-hold-space"],
    ["bonappetit.com", "div.ad-stickymidcontent"], ["buzzfeed.com", "div.js-ad-placement.ad-inline"],
  ]);
  // MSN's measured open components contain ads that a document-origin CSS
  // sheet cannot reach. Admit only these observed root/selector pairs, not
  // arbitrary imported rules inside every component on every site.
  const MSN_PAID_TILE = ".me-stripe-tile-content:has(.me-stripe-title-subtitle:has-text(/^ad$/i))";
  const MSN_PAID_RIVER = "h2.heading.c4:has-text(/^Sponsored Content\\s{0,4}$/):has(+ views-native-ad.fetched):upward(1)";
  const MSN_PHONE_PAID_RIVER = MSN_PAID_RIVER.replace("h2.heading.c4", "h2.heading.c1");
  const REVIEWED_SHADOW = Object.freeze([
    ["cs-responsive-feed-layout", "#displayAdCard", false, "native-card"],
    ["cs-responsive-feed-layout", 'cs-responsive-card[id^="nativead"]', false, "native-card"],
    ["cs-feed-layout", 'cs-responsive-card[id^="nativead"]', false, "native-card"],
    ["cs-responsive-infopane", 'cs-responsive-card[id^="nativead"]', false, "native-card"],
    ["entry-point", "div.ad-banner-wrapper", false, "msn-banner"],
    ["document", ".consumption-page-banner-wrapper", false, "msn-banner"],
    ["views-native-ad", ".native-ad-container", false],
    ["me-stripe-tile", MSN_PAID_TILE, true],
    ["above-river-block", MSN_PAID_RIVER, true, "river"],
    ["above-river-block", MSN_PHONE_PAID_RIVER, true, "river"],
  ]);
  const reviewedSiteRules = () => [...REVIEWED_SITE_SLOTS.map(([host, selector]) => `${host}##${selector}`), `msn.com#?#${MSN_PAID_TILE}`, `msn.com#?#${MSN_PAID_RIVER}`, `msn.com#?#${MSN_PHONE_PAID_RIVER}`].join("\n");
  const reviewedSlot = (host, selector) => REVIEWED_SITE_SLOTS.some(([scope, s]) => s === selector && matchesScope(host, scope));
  const isShadowSite = host => matchesScope(host, "msn.com") || matchesScope(host, "rottentomatoes.com");
  function shadowRule(host, shadowHostTag, selector) {
    if (matchesScope(host, "rottentomatoes.com")) return shadowHostTag === "document" && reviewedSlot(host, selector) ? {paid: false, structure: "rt-slot"} : null;
    if (!matchesScope(host, "msn.com")) return null;
    const entry = REVIEWED_SHADOW.find(([tag, s]) => tag === shadowHostTag && s === selector);
    return entry ? {paid: entry[2], collapseHost: entry[2], ...(entry[3] ? {structure: entry[3]} : {}), ...(entry[3] === "river" ? {shadowOnly: true} : {})} : null;
  }

  // Only a real URL hostname, or a GPT-owned id on a not-yet-loaded frame, can
  // establish that a frame is an ad. Unknown media/login/checkout frames stay.
  function adFrame(node) {
    if (!node || !["iframe", "frame"].includes(node.localName)) return false;
    const src = node.getAttribute("src") || node.getAttribute("data-src") || "";
    if (src.length > 4096) return false;
    if (!src || /^about:blank(?:#.*)?$/i.test(src)) return /^google_ads_iframe(?:_|$)/.test(node.id || "");
    try {
      const u = new URL(src, "https://egress.invalid/");
      const pageHost = root.location?.hostname || "";
      const within = (h, d) => h === d || h.endsWith(`.${d}`);
      return /^https?:$/.test(u.protocol) && AD_FRAME_DOMAINS.some(d => within(u.hostname, d) && !within(pageHost, d));
    } catch { return false; }
  }
  const SLOT_NAME = /^(?:div-gpt-ad(?:-|$)|google_ads_iframe(?:_|$)|adsbygoogle$|(?:dfp|gpt)[-_]ad(?:[-_]|$)|ad(?:s)?[-_](?:slot|unit|wrapper|wrap|container|box|placeholder|banner|spacer|rail|leaderboard|sticky|interstitial)(?:[-_]|$)|advertisement(?:[-_](?:container|wrapper|slot))?$)/i;
  function slotMarker(node) {
    if (!node || node.nodeType !== 1) return false;
    if (adFrame(node) || ["amp-ad", "amp-sticky-ad"].includes(node.localName)) return true;
    if (node.hasAttribute("data-ad-slot") || node.hasAttribute("data-ad-unit") || node.hasAttribute("data-google-query-id")) return true;
    if (/^advertisement$/i.test(node.getAttribute("aria-label") || "") || SLOT_NAME.test(node.id || "")) return true;
    let count = 0;
    for (const name of node.classList || []) { if (count++ >= 32) break; if (SLOT_NAME.test(name)) return true; }
    return false;
  }
  const slotLabel = text => {
    const raw = String(text || "");
    if (raw.length > 2048) return false;
    const label = raw.trim();
    return label.length <= 100 && (/^(?:ad|ads|advertisements?|advertising|sponsored(?: content)?|sponsor message)(?:[\s:·-]+(?:ad|ads|advertisements?|advertising|sponsored(?: content)?|sponsor message))*$/i.test(label) ||
      /^advertisements?[\s:·–-]+scroll to continue(?: reading)?$/i.test(label));
  };
  function adClose(node) {
    if (!node || node.localName !== "button" || (node.getAttribute("type") || "").toLowerCase() === "submit" || node.hasAttribute("form") || node.hasAttribute("contenteditable") || node.hasAttribute("role") || node.shadowRoot) return false;
    // A close label is not permission to hide other controls inside it.
    const stack = [node]; let visited = 0, text = "";
    while (stack.length) {
      const c = stack.pop();
      if (++visited > 32) return false;
      if (c.nodeType === 3) {
        if (c.length > 80 - text.length) return false;
        text += c.data ?? c.textContent ?? "";
        if (text.length > 80) return false;
        continue;
      }
      if (c.nodeType !== 1) continue;
      if (c !== node && (!["span", "svg", "g", "path", "use", "circle", "line", "rect"].includes(c.localName) || c.hasAttribute("contenteditable") || c.hasAttribute("tabindex") || c.shadowRoot ||
          (c.hasAttribute("role") && !/^(?:none|presentation)$/.test(c.getAttribute("role"))))) return false;
      const children = c.childNodes || [];
      if (children.length + stack.length + visited > 32) return false;
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
    }
    const label = (node.getAttribute("aria-label") || node.getAttribute("title") || text).trim();
    return label.length <= 40 && /^(?:close|dismiss) (?:this )?ad(?:vertisement)?$/i.test(label);
  }

  // Entity scopes are cosmetic syntax, not an assertion of common ownership and
  // never a network permission. The complete PSL determines the suffix boundary,
  // including independent private tenants and wildcard/exception rules.
  function normalizeScope(value, allowSuffix = false) {
    if (!hosts || typeof value !== "string") return null;
    if (value.endsWith(".*")) {
      const stem = value.slice(0, -2);
      const checked = hosts.normalizeHost(`${stem}.example`);
      return checked && checked.endsWith(".example") ? `${checked.slice(0, -8)}.*` : null;
    }
    // A whole top-level domain ("pl#@#.ad") may narrow hiding through an exception, never widen it.
    if (allowSuffix && /^[a-z]{2,24}$/.test(value)) return value;
    const h = hosts.normalizeHost(value);
    return h && (allowSuffix || !hosts.isSuffixLike(h)) ? h : null;
  }
  function matchesScope(host, scope) {
    const h = hosts && hosts.normalizeHost(host);
    if (!h || typeof scope !== "string") return false;
    if (!scope.endsWith(".*")) return h === scope || h.endsWith(`.${scope}`);
    const suffix = hosts.publicSuffix(h);
    if (!suffix || suffix === h) return false;
    const stem = h.slice(0, -suffix.length - 1), wanted = scope.slice(0, -2);
    return stem === wanted || stem.endsWith(`.${wanted}`);
  }
  const validScopes = (r, allowSuffix = false) => r && Array.isArray(r.include) && Array.isArray(r.exclude) &&
    r.include.length + r.exclude.length <= MAX_SCOPE_NAMES &&
    [...r.include, ...r.exclude].every((s) => normalizeScope(s, allowSuffix) === s);
  const applies = (host, r) => (!r.include.length || r.include.some((d) => matchesScope(host, d))) && !r.exclude.some((d) => matchesScope(host, d));

  // ABP-style exception patterns are a bounded literal/glob language. The
  // matcher advances a finite set of positions; repeated wildcards cannot cause
  // regular-expression backtracking on a hostile URL.
  function patternProgram(pattern) {
    if (typeof pattern !== "string" || pattern.length > 512 || /[^\x20-\x7e]/.test(pattern) ||
        (pattern.startsWith("/") && pattern.endsWith("/")) || (pattern.match(/\*/g) || []).length > 8) return null;
    let anchor = "any", rest = pattern, end = false;
    if (rest.startsWith("||")) { anchor = "domain"; rest = rest.slice(2); }
    else if (rest.startsWith("|")) { anchor = "start"; rest = rest.slice(1); }
    if (rest.endsWith("|")) { rest = rest.slice(0, -1); end = true; }
    if (rest.includes("|")) return null;
    return {anchor, end, tokens: [...rest.toLowerCase().replace(/\*+/g, "*")]};
  }
  function matchesPattern(program, page, budget = {remaining: MAX_EXCEPTION_STEPS, exhausted: false}) {
    if (!program || typeof page !== "string" || page.length > 8192) return true; // fail toward the exemption
    const charge = (steps) => {
      if (!Number.isFinite(budget.remaining) || budget.remaining < steps) { budget.remaining = 0; budget.exhausted = true; return false; }
      budget.remaining -= steps; return true;
    };
    const text = page.toLowerCase(), length = text.length;
    let positions;
    if (program.anchor === "start") { if (!charge(1)) return true; positions = [0]; }
    else if (program.anchor === "domain") {
      const start = text.indexOf("://") + 3;
      if (start < 3) return false;
      const end = text.indexOf("/", start);
      if (!charge((end < 0 ? length : end) - start + 1)) return true;
      positions = [start];
      for (let i = start; i < (end < 0 ? length : end); i++) if (text[i] === ".") positions.push(i + 1);
    } else { if (!charge(length + 1)) return true; positions = Array.from({length: length + 1}, (_, i) => i); }
    for (const token of program.tokens) {
      if (!positions.length) return false;
      if (token === "*") {
        const count = length - positions[0] + 1;
        if (!charge(count)) return true;
        positions = Array.from({length: count}, (_, i) => positions[0] + i); continue;
      }
      if (!charge(positions.length)) return true;
      const next = [];
      for (const pos of positions) {
        const atEnd = pos === length;
        const matched = token === "^" ? atEnd || /[^a-z0-9_.%\-]/.test(text[pos]) : !atEnd && text[pos] === token;
        const value = atEnd ? pos : pos + 1;
        if (matched && next[next.length - 1] !== value) next.push(value);
      }
      positions = next;
    }
    return program.end ? positions.includes(length) : positions.length > 0;
  }
  function parseHideException(line) {
    if (typeof line !== "string" || !line.startsWith("@@")) return null;
    const at = line.lastIndexOf("$");
    if (at < 2) return null;
    const kinds = {generichide: "generic", ghide: "generic", specifichide: "scoped", shide: "scoped", elemhide: "all", ehide: "all"};
    const options = line.slice(at + 1).toLowerCase().split(","), selected = options.filter((o) => kinds[o]);
    const mentioned = options.map((o) => o.split("=", 1)[0].replace(/^~/, "")).filter((o) => kinds[o]);
    if (!mentioned.length) return null;
    const kind = mentioned.length === 1 ? kinds[mentioned[0]] : "all";
    const fail = (error) => ({ok: false, kind, error});
    // Extra request options only narrow where the publisher meant the exception to apply. Ignoring them widens the
    // exception, which hides less; refusing the line would instead switch a whole imported family off everywhere.
    const narrowing = (o) => /^(?:image|script|xhr|xmlhttprequest|1p|3p|first-party|third-party|genericblock|important|document|to=.*)$/.test(o);
    if (selected.length !== 1 || options.some((o) => !kinds[o] && !o.startsWith("domain=") && !narrowing(o))) return fail("unsupported-hide-exception-option");
    if (options.filter((o) => o.startsWith("domain=")).length > 1) return fail("unsupported-hide-exception-scope");
    const include = [], exclude = [];
    const domains = options.find((o) => o.startsWith("domain="));
    if (domains) {
      const values = domains.slice(7).split("|");
      if (!values.length || values.length > MAX_SCOPE_NAMES) return fail("unsupported-hide-exception-scope");
      for (let value of values) {
        const negative = value.startsWith("~");
        if (negative) value = value.slice(1);
        const name = normalizeScope(value, true);
        if (!name) return fail("unsupported-hide-exception-scope");
        (negative ? exclude : include).push(name);
      }
    }
    const pattern = line.slice(2, at);
    if ((!pattern && !domains) || !patternProgram(pattern)) return fail("unsupported-hide-exception-pattern");
    return {ok: true, value: {kind, pattern, include: [...new Set(include)].sort(), exclude: [...new Set(exclude)].sort()}};
  }

  function importPolicy(host, href = "", data = root.EGCosmeticData) {
    const h = hosts && hosts.normalizeHost(host);
    const policy = {host: h, generic: true, scoped: true, excepted: new Set(), reasons: [], sourceExemptions: [], degradedFamilies: [], exceptionSteps: 0, exceptionBudgetExhausted: false};
    const disable = (kind, reason, sourceException = false) => {
      if (kind === "generic" || kind === "all") policy.generic = false;
      if (kind === "scoped" || kind === "all") policy.scoped = false;
      const causes = sourceException ? policy.sourceExemptions : policy.degradedFamilies;
      for (const family of kind === "all" ? ["generic", "scoped"] : [kind]) if (!causes.includes(family)) causes.push(family);
      if (reason && !policy.reasons.includes(reason)) policy.reasons.push(reason);
    };
    if (!h || !hosts.siteOf(h) || !selectors || !data || data.schema !== 1 || !Array.isArray(data.rules) || !Array.isArray(data.exceptions) || data.rules.length > MAX_IMPORTED_RULES) {
      disable("all", "Imported cosmetic data or a registrable page host is unavailable."); return policy;
    }
    const fallback = data.fallback || {};
    if (fallback.generic === true) disable("generic", "A source generic-hiding exception could not be represented.");
    if (fallback.scoped === true) disable("scoped", "A source scoped-hiding exception could not be represented.");
    if (fallback.selectors !== undefined && (!Array.isArray(fallback.selectors) || fallback.selectors.length > MAX_IMPORTED_RULES)) disable("all", "Malformed cosmetic exception fallback.");
    for (const selector of Array.isArray(fallback.selectors) ? fallback.selectors.slice(0, MAX_IMPORTED_RULES) : []) {
      if (selectors.compileSelector(selector).ok) policy.excepted.add(selector);
    }
    if (data.exceptions.length > MAX_IMPORTED_RULES) { disable("all", "Cosmetic exception budget exceeded."); return policy; }
    for (const r of data.exceptions) {
      if (!validScopes(r, true) || typeof r.selector !== "string") { disable("all", "Malformed cosmetic exception scope."); continue; }
      if (applies(h, r) && selectors.compileSelector(r.selector).ok) policy.excepted.add(r.selector);
    }
    let page = "";
    try { const u = new URL(href || `https://${h}/`); if (/^https?:$/.test(u.protocol) && u.hostname === h) page = `${u.protocol}//${u.host}${u.pathname}${u.search}`; } catch { /* keep empty */ }
    const exceptions = data.hideExceptions === undefined ? [] : data.hideExceptions;
    if (!Array.isArray(exceptions) || exceptions.length > MAX_PAGE_EXCEPTIONS) { disable("all", "Malformed cosmetic page exceptions."); return policy; }
    const budget = {remaining: MAX_EXCEPTION_STEPS, exhausted: false};
    for (const r of exceptions) {
      if (!validScopes(r, true) || !["generic", "scoped", "all"].includes(r.kind)) { disable("all", "Malformed cosmetic page exception."); continue; }
      const pattern = patternProgram(r.pattern);
      if (!pattern) { disable(r.kind, "Unsupported cosmetic page exception pattern."); continue; }
      if (!applies(h, r) || (r.kind === "generic" && !policy.generic) || (r.kind === "scoped" && !policy.scoped) || (!policy.generic && !policy.scoped)) continue;
      // Without a usable current URL no path exception can be disproved safely.
      const match = !page || matchesPattern(pattern, page, budget);
      if (budget.exhausted) disable(r.kind, "Cosmetic exception work budget exhausted; the affected imported family is disabled.");
      else if (match) disable(r.kind, `A source ${r.kind}-hiding exception applies to this page.`, true);
    }
    policy.exceptionSteps = MAX_EXCEPTION_STEPS - budget.remaining;
    policy.exceptionBudgetExhausted = budget.exhausted;
    return policy;
  }

  function scopedRules(host, data = root.EGCosmeticData, limit = 200, href = "", policy = importPolicy(host, href, data)) {
    if (!policy.scoped) return [];
    const seen = new Set(), out = [];
    for (const r of data.rules) {
      if (!validScopes(r) || !r.include.length || !applies(policy.host, r) || policy.excepted.has(r.selector) || seen.has(r.selector)) continue;
      // Programs are compiled and serialized with the lists; only the host's
      // validated programs are sent to its content script. Do not reparse text
      // expressions or compile arbitrary page-supplied code.
      const validation = r.program ? {ok: selectors.validProgram(r.program), relational: true} : selectors.validateSelector(r.selector);
      if (!validation.ok) continue;
      seen.add(r.selector);
      out.push({id: `scoped-${out.length}`, kind: "cosmetic", selector: r.selector, source: "scoped", relational: validation.relational === true,
        ...(r.program ? {program: r.program} : {})});
      if (out.length >= Math.max(1, Math.min(limit, 200))) break;
    }
    return out;
  }

  /**
   * A host's scoped rules before any page exception, for the worker to send a page: the page applies its own policy
   * (which can turn the scoped family off for a path) and its selector exceptions are the same as here.
   */
  function hostScopedRules(host, data, limit = 200) {
    const policy = importPolicy(host, "", Object.assign({}, data, {hideExceptions: []}));
    return policy.scoped ? scopedRules(host, data, limit, "", policy) : [];
  }

  function genericIndex(host, href = "", data = root.EGCosmeticData) {
    const policy = importPolicy(host, href, data);
    const index = {ids: new Map(), classes: new Map(), rules: new Map(), policy};
    if (!policy.generic) return index;
    // The page's copy holds unscoped generic rules as one selector per line (genericText), which costs nothing to
    // load; the build keeps the object form when any generic rule is scoped.
    const lines = typeof data.genericText === "string" && data.genericText ? data.genericText.split("\n") : [];
    const list = data.genericRules === undefined ? lines : Array.isArray(data.genericRules) ? lines.concat(data.genericRules) : null;
    if (!Array.isArray(list) || list.length > MAX_IMPORTED_RULES) { policy.generic = false; policy.degradedFamilies.push("generic"); policy.reasons.push("Generic cosmetic rule budget or data shape is invalid."); return index; }
    const seen = new Set();
    for (let i = 0; i < list.length; i++) {
      // A line has no scope, so it passes the scope checks an object rule needs.
      const line = typeof list[i] === "string";
      const selector = line ? list[i] : list[i] && list[i].selector;
      if (!line && (!validScopes(list[i]) || list[i].include.length || !applies(policy.host, list[i]))) continue;
      if (policy.excepted.has(selector) || seen.has(selector)) continue;
      const token = selectors.simpleToken(selector);
      if (!token) continue;
      seen.add(selector);
      const rule = {id: `generic-${i}`, kind: "cosmetic", selector, source: "generic"};
      index.rules.set(rule.id, rule);
      (token.kind === "id" ? index.ids : index.classes).set(token.value, rule);
    }
    return index;
  }
  function genericMatches(index, id, classes) {
    const out = [], seen = new Set();
    const take = (rule) => { if (rule && !seen.has(rule.id)) { out.push(rule); seen.add(rule.id); } };
    if (!index || !index.policy.generic) return out;
    take(index.ids.get(id));
    let count = 0;
    for (const name of classes || []) { if (count++ >= 32) break; take(index.classes.get(name)); }
    return out;
  }

  const api = Object.freeze({GENERIC_SELECTORS, MAX_SELECTORS, MAX_IMPORTED_RULES, MAX_SCOPE_NAMES, MAX_EXCEPTION_STEPS, stylesheet, cssSelectors,
    AD_FRAME_DOMAINS, adFrame, slotMarker, slotLabel, adClose, reviewedSiteRules, reviewedSlot, isShadowSite, shadowRule,
    normalizeScope, matchesScope, patternProgram, matchesPattern, parseHideException, importPolicy, scopedRules, hostScopedRules, genericIndex, genericMatches});
  if (isNode) module.exports = api;
  else root.EGCosmeticList = api;
})(globalThis);

// Functions serialized into an isolated CDP world, not installed in a normal browser.
export function detailLinks() {
  const out = []; let walked = 0;
  const composedMatch = (e, selector) => {
    for (let n = e, i = 0; n && i < 64; n = n.parentElement || n.getRootNode()?.host, i++) if (n.matches(selector)) return true;
    return false;
  };
  const walk = scope => {
    for (const e of scope.querySelectorAll("*")) {
      if (++walked > 90000 || out.length >= 3500) return;
      if (e.shadowRoot) walk(e.shadowRoot);
      if (e.localName !== "a" || !e.href || !/^https?:/.test(e.href)) continue;
      const r = e.getBoundingClientRect();
      if (r.width < 1 || r.height < 1 || !e.checkVisibility({checkOpacity: true, checkVisibilityCSS: true})) continue;
      if (composedMatch(e, 'nav,footer,header,[role="navigation"]')) continue;
      out.push({href: e.href, text: (e.innerText || e.getAttribute("aria-label") || "").trim().length, main: composedMatch(e,'main,article,[role="main"]')});
    }
  };
  walk(document);
  return out;
}

// The same privacy choice as Standard, through the site's visible consent UI.
// Explicit rejection, an applied GPC acknowledgement, or the measured
// optional publisher app promotion qualify only through visible controls.
// Never accept optional cookies, change stored consent directly, or act on an
// account, payment, verification, or subscription prompt.
export function rejectConsent() {
  const reject = /^(?:reject all(?: cookies)?|reject optional cookies|reject non[- ]essential cookies|decline all(?: cookies)?|only necessary(?: cookies)?|necessary cookies only|use (?:only )?necessary cookies|accept only (?:necessary|essential)(?: cookies)?)$/i;
  const dialog = '[role="dialog"],[aria-modal="true"],dialog,#onetrust-banner-sdk,[id*="cookie" i][role="region"]';
  const rtSite = /(?:^|\.)rottentomatoes\.com$/i.test(document.location?.hostname || "");
  const nprSite = /(?:^|\.)npr\.org$/i.test(document.location?.hostname || "");
  const roots = [document];
  if (rtSite) {
    let visited = 0;
    for (let i = 0; i < roots.length && roots.length < 64 && visited < 20000; i++) for (const e of roots[i].querySelectorAll("*")) {
      if (++visited > 20000 || roots.length >= 64) break;
      if (e.shadowRoot?.mode === "open") roots.push(e.shadowRoot);
    }
  }
  const matching = selector => roots.flatMap(scope => Array.from(scope.querySelectorAll(selector)));
  const panels = new Set(matching(dialog));
  const controls = 'button,[role="button"],input[type="button"]';
  const buttons = matching(controls);
  const parent = e => e?.parentElement || e?.getRootNode?.()?.host || null;
  const within = (container, element) => {
    for (let e = element, depth = 0; e && depth < 32; e = parent(e), depth++) if (e === container) return true;
    return false;
  };
  const gpcApplied = message => /\b(?:GPC|Global Privacy Control) (?:detected|signal)\b/i.test(message) && /(?:automatically applied|already applied|preference has been honored)/i.test(message) && /opt(?:ed)?[- ]out/i.test(message);
  const close = /^(?:close|dismiss|[×✕x])$/i;
  const rtApp = message => rtSite && /Bring Rotten Tomatoes with You\s*&\s*Discover Something Fresh/i.test(message.replace(/\s+/g," ")) &&
    /Use the RT app on your phone to read reviews, see scores, and build watchlists anywhere\./i.test(message.replace(/\s+/g," "));
  const nprNotice = message => nprSite && (/Choose your local station/i.test(message) || /Put your donation to work\./i.test(message) && /Donate Now/i.test(message));
  // This acknowledgement is sometimes a publisher div without dialog ARIA.
  // Find only a short visible panel containing the explicit applied notice.
  for (const button of buttons) if (close.test((button.innerText || button.getAttribute("aria-label") || button.getAttribute("title") || "").trim())) {
    for (let p = parent(button), depth = 0; p && depth < 7; p = parent(p), depth++) {
      const message = p.innerText || "";
      if (p === document.body || p === document.documentElement || message.length > 2600) break;
      if (gpcApplied(message) || rtApp(message) || nprNotice(message)) { panels.add(p); break; }
    }
  }
  for (const panel of panels) {
    const message = (panel.innerText || "").slice(0, 4000);
    // The Conde Nast GPC notice acknowledges an already applied opt-out.
    // Its explicit Close control is an acknowledgement, with no consent grant.
    const acknowledged = gpcApplied(message), appPrompt = rtApp(message), stationNotice = nprNotice(message);
    if (!panel.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}) || (!acknowledged && !appPrompt && !stationNotice && !/\b(?:cookie|cookies)\b/i.test(message))) continue;
    if (/\b(?:verify (?:your|you are)|subscribe to continue|sign in to continue|payment required)\b/i.test(message)) continue;
    for (const e of appPrompt ? buttons.filter(e=>within(panel,e)) : panel.querySelectorAll(controls)) {
      const label = (e.innerText || e.value || e.getAttribute("aria-label") || e.getAttribute("title") || "").trim().replace(/\s+/g, " ");
      if (!(reject.test(label) || ((acknowledged || appPrompt || stationNotice) && close.test(label))) || e.disabled || !e.checkVisibility({checkOpacity: true, checkVisibilityCSS: true})) continue;
      const r = e.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
      if (!(x >= 0 && y >= 0 && x < innerWidth && y < innerHeight)) continue;
      let hit = document.elementFromPoint(x, y);
      for (let depth = 0; depth < 8 && hit?.shadowRoot?.elementFromPoint; depth++) {
        const next = hit.shadowRoot.elementFromPoint(x,y); if (!next || next === hit) break; hit = next;
      }
      if (within(e,hit)) return {x, y, label, kind: appPrompt ? "publisher app prompt" : stationNotice ? "publisher station/donation notice" : acknowledged ? "GPC acknowledgement" : "cookie choice"};
    }
  }
  return null;
}

export function installProbe({selectors, programs = [], hosts, party, failures, viewportOnly = false, reviewed = [], reviewedPrograms = []}) {
  const MAX_NODES = 90000, MAX_SAMPLES = 24;
  const simple = new Map(), native = [], unsupported = [];
  for (const s of selectors) {
    if (/^[.#][-\w]+$/.test(s)) simple.set(s, s[0] === "." ? "class" : "id");
    else if (!s.includes("::") && CSS.supports(`selector(${s})`)) native.push(s);
    else unsupported.push(s);
  }
  const complex = [];
  for (let i = 0; i < native.length; i += 64) complex.push(native.slice(i, i + 64));
  const adHosts = new Set(hosts), failed = new Set(failures);
  const seen = new Map(), identities = new WeakMap();
  const placementShapes = new Map();
  let lastBlank = new Map();
  const observedGaps = new Map();
  let next = 0, steps = 0, nodeLimit = false;
  const programOverflow = new Set();
  const adLabel = /^(?:advertisements?|advertising|sponsored(?: content| links?| by)?|paid (?:advertisement|promotion|placement)|promoted)(?:\s*[·:–-])?$/i;
  const marker = /(?:^|[\s_-])(?:ads?(?:[\s_-]?(?:slot|unit|wrapper|wrap|container|box|placeholder|banner|label|block|rail|spacer|leaderboard|footer|sticky|interstitial))|advertisement(?:s)?|dfp[\s_-]?ad|gpt[\s_-]?ad)(?:$|[\s_-]|\d)/i;
  const known = /(?:^|[\s_-])(?:adsbygoogle|div-gpt-ad|google_ads_iframe|outbrain|taboola|trc_related_container)(?:$|[\s_-]|\d)/i;
  const anti = /(?:disable|turn off|whitelist|allowlist|detect(?:ed)?)[\s\S]{0,90}(?:ad[ -]?block(?:er|ing)?)|ad[ -]?block(?:er|ing)?[\s\S]{0,90}(?:detect(?:ed)?|disable|turn off|whitelist|allowlist)|allow ads on fox news|you(?:['’]re| are) using an ad blocker/i;
  const rect = e => e.getBoundingClientRect();
  const disclosureOnly = e => e.matches('a.ad-choices,a.adchoices');
  function shown(e, inView = false) {
    if (!e.isConnected || !e.checkVisibility({checkOpacity: true, checkVisibilityCSS: true})) return false;
    const r = rect(e);
    return r.width >= 1 && r.height >= 1 && (!inView || (r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth));
  }
  function resource(e) {
    try { const u = new URL(e.currentSrc || e.getAttribute("src") || e.getAttribute("data"), location.href); return {host: u.hostname, key: u.origin + u.pathname}; }
    catch { return {}; }
  }
  function adHost(e) {
    const {host} = resource(e);
    if (!host || host === party || host.endsWith(`.${party}`)) return false;
    for (let h = host; h.includes("."); h = h.slice(h.indexOf(".") + 1)) if (adHosts.has(h)) return true;
    return false;
  }
  function isMarker(e) {
    const name = `${e.id || ""} ${e.getAttribute("class") || ""}`;
    return known.test(name) || marker.test(name) || e.hasAttribute("data-ad-slot") || e.hasAttribute("data-ad-unit") || e.hasAttribute("data-google-query-id") || /^(AMP-AD|AMP-STICKY-AD)$/.test(e.tagName);
  }
  const ownLabel = e => {
    const a = [e.getAttribute("aria-label"), e.getAttribute("title"), e.getAttribute("data-ad-label")];
    if (e.childElementCount < 3) {
      // Look only at direct text, never the whole article that mentions a sponsor.
      a.push(Array.from(e.childNodes).filter(n => n.nodeType === 3).map(n => n.textContent).join(" ").trim());
    }
    return a.some(s => s && s.length < 45 && adLabel.test(s.trim()));
  };
  function labelTarget(e) {
    if (isMarker(e)) return e;
    let current = e;
    for (let i = 0; i < 3 && current.parentElement; i++) {
      const p = current.parentElement, r = rect(p);
      if (/^(BODY|HTML|MAIN|NAV|HEADER|FOOTER)$/.test(p.tagName) || r.height > Math.max(900, innerHeight * 1.25) || p.querySelector("form,input,main,nav")) break;
      if (isMarker(p) || (r.height > 50 && p.querySelector("iframe,ins.adsbygoogle,img,picture,video,a[href]"))) return p;
      current = p;
    }
    return e;
  }
  function visibleContent(e, budget = {nodes: 160}) {
    if (--budget.nodes < 0) return true;
    const tag = e.tagName;
    if (tag === "IMG") return e.naturalWidth > 1;
    if (/^(IFRAME|EMBED|OBJECT)$/.test(tag)) return !failed.has(resource(e).key);
    if (/^(VIDEO|CANVAS|SVG)$/.test(tag)) return true;
    const text = (e.innerText || "").trim().split(/\n+/).map(s => s.trim()).filter(s => s && !adLabel.test(s) && !/^ad\s?choices$/i.test(s)).join(" ");
    if (text.length) return true;
    const media = e.querySelectorAll("img,iframe,video,canvas,svg,embed,object,button,input,select,textarea,a[href]");
    for (const m of media) {
      if (--budget.nodes < 0) return true;
      if (!shown(m)) continue;
      if (m.tagName === "IMG" && m.naturalWidth <= 1) continue;
      if (/^(IFRAME|EMBED|OBJECT)$/.test(m.tagName) && failed.has(resource(m).key)) continue;
      if (disclosureOnly(m) || m.closest("a.ad-choices,a.adchoices")) continue;
      if (m.tagName === "A" && !(m.innerText || "").trim() && ![...m.querySelectorAll("img,svg")].some(image => shown(image) && (image.tagName !== "IMG" || image.naturalWidth > 1))) continue;
      return true;
    }
    // A real creative in an open component is not an empty outer card.
    // Only candidate placements pay for this composed-tree check.
    if (e.shadowRoot) for (const child of e.shadowRoot.children) {
      if (child.matches('style,script,link,template,noscript') || !shown(child)) continue;
      if (visibleContent(child, budget)) return true;
    }
    for (const child of e.querySelectorAll("*")) {
      if (--budget.nodes < 0) return true;
      if (child.shadowRoot && shown(child) && visibleContent(child, budget)) return true;
    }
    return /url\(/.test(getComputedStyle(e).backgroundImage);
  }
  const overlayAncestor = e => {
    for (let p = e, i = 0; p && i < 7 && p !== document.body && p !== document.documentElement; p = p.parentElement, i++) {
      const r = rect(p), s = getComputedStyle(p);
      if (/^(fixed|sticky)$/.test(s.position) && r.height >= 35 && r.width >= 80 && !/^(HEADER|NAV)$/.test(p.tagName) && !p.querySelector("nav,form,input") &&
          (p === e || isMarker(p) || reviewed.some(selector => p.matches(selector)))) return p;
    }
    return null;
  };
  function signature(e) {
    // Evidence contains only selector tokens; not the element text, links or URL parameters.
    const token = s => /^[-_A-Za-z][\w-]{0,65}$/.test(s || "") && !/\d{8,}/.test(s) ? s : null;
    return [e.localName, token(e.id) ? `#${e.id}` : "", ...Array.from(e.classList).slice(0, 6).map(token).filter(Boolean).map(s => `.${s}`)].join("");
  }
  function hasPlacementEvidence(e, sources) {
    // The measured Conde Nast recipe grid has ordinary editorial and ad-rail
    // columns. Keep list matches for diagnosis; the mixed grid itself is not
    // placement evidence.
    if (disclosureOnly(e) || ((party === "epicurious.com" || party === "bonappetit.com") && e.matches(".grid-layout--adrail"))) return false;
    if ([...sources].some(s => /^(?:reviewed placement |ad host resource|empty ad ancestor|anti-adblock overlay|fixed\/sticky ad)/.test(s))) return true;
    if (/^(?:A|SPAN|SMALL|LABEL|BUTTON)$/.test(e.tagName)) return false;
    if (sources.has("ad-slot marker")) return true;
    if (!sources.has("paid-placement label")) return false;
    const r = rect(e);
    return r.width >= 80 && r.height >= 50;
  }
  function remember(e, type, sources) {
    let key = identities.get(e);
    if (key == null) { key = ++next; identities.set(e, key); }
    const r = rect(e);
    const placement = hasPlacementEvidence(e, sources);
    const item = {type, placement, selector: signature(e), width: Math.round(r.width), height: Math.round(r.height), y: Math.round(scrollY + r.top),
      shadowHost: e.getRootNode()?.host ? signature(e.getRootNode().host) : null, evidence: [...sources].slice(0, 5)};
    if (placementShapes.size < 8 && !placementShapes.has(key) && [...sources].some(s=>s.startsWith("reviewed placement"))) {
      let budget = 80;
      const shape = (n, depth) => {
        if (--budget < 0 || depth > 6) return null;
        if (n.nodeType === 3) { const t = n.data.trim(); return t ? {textLength:t.length, label:adLabel.test(t) || /^(?:hide|close)(?: ad)?$/i.test(t) ? t : undefined} : null; }
        if (n.nodeType !== 1 || /^(STYLE|SCRIPT|LINK|TEMPLATE|NOSCRIPT)$/.test(n.tagName)) return null;
        const href = n.getAttribute("href"), box = rect(n);
        return {node:signature(n), role:n.getAttribute("role"), size:[Math.round(box.width),Math.round(box.height)],
          href:href == null ? null : href === "" ? "empty" : href === "#" ? "hash" : /^javascript:/i.test(href) ? "script" : "navigation",
          defined:n.localName.includes("-") ? n.matches(":defined") : undefined, background:!!n.style?.getPropertyValue("background-image"),
          children:[...n.childNodes,...(n.shadowRoot?.childNodes || [])].map(c=>shape(c,depth+1)).filter(Boolean)};
      };
      placementShapes.set(key, {selector:item.selector, shape:shape(e,0)});
    }
    // Gaps are the reservations left in the final layout, not transient skeletons
    // that fill in while the page hydrates. Ads/overlays are things seen on the visit.
    if (type === "placeholder") {
      lastBlank.set(key, item);
      if (viewportOnly) observedGaps.set(key, item);
    }
    else if (!seen.has(key) || type === "overlay") seen.set(key, item);
  }
  function scan(failedNow = []) {
    steps++;
    lastBlank = new Map();
    for (const key of failedNow) failed.add(key);
    const entries = new Map(), nodes = [], openRoots = [];
    const add = (e, why) => {
      if (!entries.has(e)) entries.set(e, new Set());
      entries.get(e).add(why);
    };
    const walk = scope => {
      for (const e of scope.querySelectorAll("*")) {
        if (nodes.length >= MAX_NODES) { nodeLimit = true; return; }
        nodes.push(e);
        if (e.shadowRoot) { openRoots.push(e.shadowRoot); walk(e.shadowRoot); }
      }
      // Imported document selectors are diagnostic candidates. Native
      // shadow placements below use their own reviewed markers/label data;
      // running thousands of unrelated document selectors in every open
      // component adds substantial cost and produces editorial matches.
      for (const batch of scope === document ? complex : []) {
        try { for (const e of scope.querySelectorAll(batch.join(","))) {
          let n = 0; for (const s of batch) if (e.matches(s)) { add(e, `EasyList CSS ${s.slice(0, 200)}`); if (++n >= 2) break; }
        }} catch { for (const s of batch) try { for (const e of scope.querySelectorAll(s)) add(e, `EasyList CSS ${s.slice(0, 200)}`); } catch {} }
      }
      for (const s of reviewed) try { for (const e of scope.querySelectorAll(s)) add(e, `reviewed placement ${s}`); } catch {}
      if (globalThis.EGCosmeticSelectors && (scope === document || /^(?:me-stripe-tile|cs-responsive-feed-layout|views-native-ad|above-river-block)$/.test(scope.host?.localName || ""))) for (let i = 0; i < programs.length; i++) {
        const r = globalThis.EGCosmeticSelectors.queryProgram(scope, programs[i], 25);
        if (r.overflow) programOverflow.add(i);
        else for (const {node} of r.matches) add(node, reviewedPrograms.includes(i) ? "reviewed placement disclosure" : "EasyList procedural");
      }
    };
    walk(document);
    for (const e of nodes) {
      if (e.id && simple.has(`#${e.id}`)) add(e, `EasyList #${e.id.slice(0, 70)}`);
      for (const c of e.classList) if (simple.has(`.${c}`)) add(e, `EasyList .${c.slice(0, 70)}`);
      if (isMarker(e)) add(e, "ad-slot marker");
      if (/^(IFRAME|IMG|OBJECT|EMBED|VIDEO|SOURCE)$/.test(e.tagName) && adHost(e)) add(e, "ad host resource");
      if (ownLabel(e) && shown(e)) {
        const target = labelTarget(e), r = rect(target);
        // Tiny carousel dots/disclosure text are not a separate visible ad.
        if (!disclosureOnly(target) && r.width >= 80 && r.height >= 50) add(target, "paid-placement label");
      }
    }
    // A hidden/failed ad frame may leave a visible, unlabelled outer reservation.
    for (const [e, why] of [...entries]) {
      const identified = hasPlacementEvidence(e, why);
      if (shown(e)) { const overlay = overlayAncestor(e); if (overlay) add(overlay, identified ? "fixed/sticky ad" : "fixed/sticky candidate"); }
      if (shown(e) && visibleContent(e)) continue;
      let branch = e, p = e.parentElement;
      for (let i = 0; p && i < 3; i++, branch = p, p = p.parentElement) {
        if (/^(BODY|HTML|MAIN|NAV|HEADER|FOOTER|ARTICLE|FORM)$/.test(p.tagName) || rect(p).height > Math.max(750, innerHeight)) break;
        // Do not call a general grid, carousel or feed a gap merely because an
        // ad occurs somewhere in it; all its other branches must be ad-only.
        if ([...p.children].some(c => c !== branch && !/^(SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/.test(c.tagName) && !entries.has(c) && !ownLabel(c))) break;
        if (shown(p) && rect(p).height > 50 && !visibleContent(p)) add(p, identified ? "empty ad ancestor" : "empty candidate ancestor");
        if (shown(p) && visibleContent(p)) break;
      }
    }
    for (const e of nodes) {
      if (!(e.matches('dialog,[role="dialog"],[role="alertdialog"],[id*="adblock" i],[class*="adblock" i],[id*="ad-block" i],[class*="ad-block" i]')) || !shown(e)) continue;
      const overlay = overlayAncestor(e) || e;
      if (anti.test((e.innerText || "").slice(0, 2000))) add(overlay, "anti-adblock overlay");
    }
    const classified = new Map();
    for (const [e, why] of entries) {
      if (!shown(e, viewportOnly) || disclosureOnly(e)) continue;
      const r = rect(e), content = visibleContent(e);
      if (viewportOnly && content) observedGaps.delete(identities.get(e));
      const overlay = why.has("fixed/sticky ad") || why.has("fixed/sticky candidate") || why.has("anti-adblock overlay") || !!overlayAncestor(e);
      if (!content && r.height > 50) classified.set(e, {type: overlay ? "overlay" : "placeholder", why});
      else if (content || why.has("paid-placement label") || overlay) classified.set(e, {type: overlay ? "overlay" : "ad", why});
    }
    for (const [e, {type, why}] of classified) {
      // Count one slot, not its label, child creative, and wrapper three times.
      let ancestor = false;
      for (let p = e.parentElement || e.getRootNode()?.host, i = 0; p && i < 8; p = p.parentElement || p.getRootNode()?.host, i++) {
        if (classified.has(p)) { ancestor = true; break; }
      }
      if (!ancestor) remember(e, type, why);
    }
    const body = document.body;
    const main = (party === "msn.com" && nodes.find(e => e.matches('cp-article,.consumption-page-content-wrapper.article_content') && shown(e))) ||
      nodes.find(e => e.matches('main,[role="main"]') && shown(e)) || nodes.find(e => e.matches('article') && shown(e) && (e.innerText || "").length > 200);
    const insideNav = e => { for(let n=e.parentElement||e.getRootNode()?.host, i=0;n&&i<64;n=n.parentElement||n.getRootNode()?.host,i++) if(n.matches('nav,[role="navigation"]')) return true; return false; };
    function controlCounts(list) {
      const count = selector => list.filter(e => e.matches(selector) && shown(e)).length;
      const controls = {nav: list.filter(e => e.matches('a[href]') && shown(e) && insideNav(e)).length, search: count('input[type="search"],[role="searchbox"],[role="search"] input'),
        forms: count('form'), headings: count('h1,h2,h3'), articles: count('article')};
      const labels = list.filter(e => e.matches('a,button,[role="button"]') && shown(e)).map(e => [e.innerText, e.getAttribute("aria-label"), e.getAttribute("title")].filter(Boolean).join(" ").slice(0, 140));
      controls.signIn = labels.filter(x => /\b(?:sign|log)[ -]?(?:in|on)\b|\bmy account\b/i.test(x)).length;
      controls.cart = labels.filter(x => /\b(?:cart|basket|checkout|check out|add to bag)\b/i.test(x)).length;
      return controls;
    }
    const controls = controlCounts(nodes), light = nodes.filter(e => e.getRootNode() === document);
    const localNav = nodes.filter(e => e.matches('nav a[href],[role="navigation"] a[href]') && shown(e)).length;
    const lightMain = light.find(e => e.matches('main,[role="main"],article') && shown(e));
    // Earlier baseline captures predate the composed-tree counters. Retain
    // a same-method light DOM count, rather than comparing unlike totals.
    const lightControls = openRoots.length ? controlCounts(light) : controls;
    // body.innerText alone can be zero on real component-based sites (MSN).
    // Keep its original value and add visible open-root text for comparison.
    const shadowText = openRoots.reduce((n, r) => n + [...r.children].filter(e => shown(e)).reduce((m,e)=>m+(e.innerText?.length||0),0), 0);
    const inMain = r => { for (let n = r.host, i = 0; n && i < 64; n = n.parentElement || n.getRootNode()?.host, i++) if (n === main) return true; return false; };
    const mainText = (main?.innerText.length || 0) + (main ? openRoots.filter(inMain).reduce((n,r)=>n+[...r.children].filter(e=>shown(e)).reduce((m,e)=>m+(e.innerText?.length||0),0),0) : 0);
    const text = body?.innerText.length || 0;
    let mid = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
    for (let i = 0; mid?.shadowRoot?.elementFromPoint && i < 8; i++) {
      const deeper = mid.shadowRoot.elementFromPoint(innerWidth / 2, innerHeight / 2);
      if (!deeper || deeper === mid) break; mid = deeper;
    }
    // A gray sad-frame can cover an otherwise responsive document. Record
    // its host, not its URL or contents, to distinguish it from renderer loss.
    const centerFrame = mid && /^(IFRAME|FRAME|EMBED|OBJECT)$/.test(mid.tagName) ? {
      selector: signature(mid), host: resource(mid).host || null, adHost: adHost(mid), failed: failed.has(resource(mid).key),
      width: Math.round(rect(mid).width), height: Math.round(rect(mid).height), covers: rect(mid).width >= .8*innerWidth && rect(mid).height >= .8*innerHeight
    } : null;
    const botPrompt = /quick verification|press\s*&\s*hold to confirm|verify (?:that )?you(?:'re| are) (?:a )?human|confirm you(?:'re| are) (?:a )?human|checking your browser|check the box to continue|\bI am human\b/i;
    let challenge = text < 1500 && botPrompt.test(body?.innerText || ""), obstruction = null;
    for(let p=mid,i=0;!challenge&&p&&i<7&&p!==body;p=p.parentElement||p.getRootNode()?.host,i++) {
      const r=rect(p), modal=/^(fixed|sticky)$/.test(getComputedStyle(p).position)||/^(dialog|alertdialog)$/.test(p.getAttribute("role")||"")||p.getAttribute("aria-modal")==="true";
      const t = (p.innerText || "").slice(0, 2000);
      if (modal && /\b(?:GPC|Global Privacy Control) (?:detected|signal)\b/i.test(t) && /opt(?:ed)?[- ]out/i.test(t)) obstruction = "GPC confirmation prompt";
      if (modal && /Bring Rotten Tomatoes with You\s*&\s*Discover Something Fresh/i.test(t)) obstruction = "Publisher app prompt";
      if (modal && /Choose your local station|Put your donation to work\./i.test(t)) obstruction = "Publisher station/donation notice";
      if(modal&&r.width*r.height>=.12*innerWidth*innerHeight) {
        if (botPrompt.test(t)) challenge=true;
        else if (anti.test(t)) obstruction = "Anti-adblock prompt";
        else if (/\b(?:cookie|cookies)\b/i.test(t) && /\b(?:consent|privacy|accept|reject|preferences)\b/i.test(t)) obstruction = "Consent prompt";
        else if (/\b(?:sign in|log in|sign up|subscribe|donate)\b/i.test(t)) obstruction = "Account or subscription prompt";
      }
    }
    return {text, composedText: text + shadowText, shadowText, mainText, ...controls,
      lightControls: {...lightControls, mainText: lightMain?.innerText.length || 0}, localNav, centerFrame, challenge, obstruction, y: Math.round(scrollY), height: document.scrollingElement?.scrollHeight || 0, viewport: innerHeight, scrollLocked: [body, document.documentElement].some(e => e && /^(hidden|clip)$/.test(getComputedStyle(e).overflowY))};
  }
  function summary() {
    const buckets = {ad: 0, placeholder: 0, overlay: 0};
    const placements = {ad: 0, placeholder: 0, overlay: 0};
    const results = [...seen.values(), ...(viewportOnly ? observedGaps : lastBlank).values()];
    for (const r of results) { buckets[r.type]++; if (r.placement) placements[r.type]++; }
    return {...buckets, placements, samples: results.slice(0, MAX_SAMPLES), placementShapes:[...placementShapes.values()], sampleTotal: results.length, scans: steps, unsupportedSelectors: unsupported.length,
      proceduralPrograms: programs.length, proceduralOverflow: programOverflow.size, nodeLimit};
  }
  globalThis.__egCosmeticAudit = {scan, summary};
}

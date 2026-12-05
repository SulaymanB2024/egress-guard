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

export function installProbe({selectors, programs = [], hosts, party, failures}) {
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
  let lastBlank = new Map();
  let next = 0, steps = 0, nodeLimit = false;
  const programOverflow = new Set();
  const adLabel = /^(?:advertisements?|advertising|sponsored(?: content| links?| by)?|paid (?:advertisement|promotion|placement)|promoted)(?:\s*[·:–-])?$/i;
  const marker = /(?:^|[\s_-])(?:ads?(?:[\s_-]?(?:slot|unit|wrapper|wrap|container|box|placeholder|banner|label|block|rail|spacer|leaderboard|footer|sticky|interstitial))|advertisement(?:s)?|dfp[\s_-]?ad|gpt[\s_-]?ad)(?:$|[\s_-]|\d)/i;
  const known = /(?:^|[\s_-])(?:adsbygoogle|div-gpt-ad|google_ads_iframe|outbrain|taboola|trc_related_container)(?:$|[\s_-]|\d)/i;
  const anti = /(?:disable|turn off|whitelist|allowlist|detect(?:ed)?)[\s\S]{0,90}(?:ad[ -]?block(?:er|ing)?)|ad[ -]?block(?:er|ing)?[\s\S]{0,90}(?:detect(?:ed)?|disable|turn off|whitelist|allowlist)/i;
  const rect = e => e.getBoundingClientRect();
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
  function visibleContent(e) {
    const tag = e.tagName;
    if (tag === "IMG") return e.naturalWidth > 1;
    if (/^(IFRAME|EMBED|OBJECT)$/.test(tag)) return !failed.has(resource(e).key);
    if (/^(VIDEO|CANVAS|SVG)$/.test(tag)) return true;
    const text = (e.innerText || "").trim().split(/\n+/).map(s => s.trim()).filter(s => s && !adLabel.test(s)).join(" ");
    if (text.length) return true;
    const media = e.querySelectorAll("img,iframe,video,canvas,svg,embed,object,button,input,select,textarea,a[href]");
    for (const m of media) {
      if (!shown(m)) continue;
      if (m.tagName === "IMG" && m.naturalWidth <= 1) continue;
      if (/^(IFRAME|EMBED|OBJECT)$/.test(m.tagName) && failed.has(resource(m).key)) continue;
      if (m.tagName === "A" && !(m.innerText || "").trim() && !m.querySelector("img,svg")) continue;
      return true;
    }
    return /url\(/.test(getComputedStyle(e).backgroundImage);
  }
  const overlayAncestor = e => {
    for (let p = e, i = 0; p && i < 7 && p !== document.body && p !== document.documentElement; p = p.parentElement, i++) {
      const r = rect(p), s = getComputedStyle(p);
      if (/^(fixed|sticky)$/.test(s.position) && r.height >= 35 && r.width >= 80 && !/^(HEADER|NAV)$/.test(p.tagName) && !p.querySelector("nav,form,input")) return p;
    }
    return null;
  };
  function signature(e) {
    // Evidence contains only selector tokens; not the element text, links or URL parameters.
    const token = s => /^[-_A-Za-z][\w-]{0,65}$/.test(s || "") && !/\d{8,}/.test(s) ? s : null;
    return [e.localName, token(e.id) ? `#${e.id}` : "", ...Array.from(e.classList).slice(0, 6).map(token).filter(Boolean).map(s => `.${s}`)].join("");
  }
  function remember(e, type, sources) {
    let key = identities.get(e);
    if (key == null) { key = ++next; identities.set(e, key); }
    const r = rect(e), item = {type, selector: signature(e), width: Math.round(r.width), height: Math.round(r.height), y: Math.round(scrollY + r.top),
      shadowHost: e.getRootNode()?.host ? signature(e.getRootNode().host) : null, evidence: [...sources].slice(0, 5)};
    // Gaps are the reservations left in the final layout, not transient skeletons
    // that fill in while the page hydrates. Ads/overlays are things seen on the visit.
    if (type === "placeholder") lastBlank.set(key, item);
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
      for (const batch of complex) {
        try { for (const e of scope.querySelectorAll(batch.join(","))) {
          let n = 0; for (const s of batch) if (e.matches(s)) { add(e, `EasyList CSS ${s.slice(0, 200)}`); if (++n >= 2) break; }
        }} catch { for (const s of batch) try { for (const e of scope.querySelectorAll(s)) add(e, `EasyList CSS ${s.slice(0, 200)}`); } catch {} }
      }
      if (globalThis.EGCosmeticSelectors) for (let i = 0; i < programs.length; i++) {
        const r = globalThis.EGCosmeticSelectors.queryProgram(scope, programs[i], 25);
        if (r.overflow) programOverflow.add(i);
        else for (const {node} of r.matches) add(node, "EasyList procedural");
      }
    };
    walk(document);
    for (const e of nodes) {
      if (e.id && simple.has(`#${e.id}`)) add(e, `EasyList #${e.id.slice(0, 70)}`);
      for (const c of e.classList) if (simple.has(`.${c}`)) add(e, `EasyList .${c.slice(0, 70)}`);
      if (isMarker(e)) add(e, "ad-slot marker");
      if (/^(IFRAME|IMG|OBJECT|EMBED|VIDEO|SOURCE)$/.test(e.tagName) && adHost(e)) add(e, "ad host resource");
      if (ownLabel(e) && shown(e)) add(labelTarget(e), "paid-placement label");
    }
    // A hidden/failed ad frame may leave a visible, unlabelled outer reservation.
    for (const [e, why] of [...entries]) {
      if (shown(e)) { const overlay = overlayAncestor(e); if (overlay) add(overlay, "fixed/sticky ad"); }
      if (shown(e) && visibleContent(e)) continue;
      let branch = e, p = e.parentElement;
      for (let i = 0; p && i < 3; i++, branch = p, p = p.parentElement) {
        if (/^(BODY|HTML|MAIN|NAV|HEADER|FOOTER|ARTICLE|FORM)$/.test(p.tagName) || rect(p).height > Math.max(750, innerHeight)) break;
        // Do not call a general grid, carousel or feed a gap merely because an
        // ad occurs somewhere in it; all its other branches must be ad-only.
        if ([...p.children].some(c => c !== branch && !/^(SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/.test(c.tagName) && !entries.has(c) && !ownLabel(c))) break;
        if (shown(p) && rect(p).height > 50 && !visibleContent(p)) add(p, "empty ad ancestor");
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
      if (!shown(e)) continue;
      const r = rect(e), content = visibleContent(e);
      const overlay = why.has("fixed/sticky ad") || why.has("anti-adblock overlay") || !!overlayAncestor(e);
      if (!content && r.height > 50) classified.set(e, {type: overlay ? "overlay" : "placeholder", why});
      else if (content || why.has("paid-placement label") || overlay) classified.set(e, {type: overlay ? "overlay" : "ad", why});
    }
    for (const [e, {type, why}] of classified) {
      // Count one slot, not its label, child creative, and wrapper three times.
      let ancestor = false;
      for (let p = e.parentElement, i = 0; p && i < 8; p = p.parentElement, i++) {
        if (classified.has(p)) { ancestor = true; break; }
      }
      if (!ancestor) remember(e, type, why);
    }
    const body = document.body, main = nodes.find(e => e.matches('main,[role="main"],article') && shown(e));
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
    const botPrompt = /quick verification|press\s*&\s*hold to confirm|verify (?:that )?you(?:'re| are) (?:a )?human|confirm you(?:'re| are) (?:a )?human|checking your browser/i;
    let challenge = text < 1500 && botPrompt.test(body?.innerText || "");
    for(let p=mid,i=0;!challenge&&p&&i<7&&p!==body;p=p.parentElement||p.getRootNode()?.host,i++) {
      const r=rect(p), modal=/^(fixed|sticky)$/.test(getComputedStyle(p).position)||/^(dialog|alertdialog)$/.test(p.getAttribute("role")||"")||p.getAttribute("aria-modal")==="true";
      if(modal&&r.width*r.height>=.12*innerWidth*innerHeight && botPrompt.test((p.innerText||"").slice(0,1200))) challenge=true;
    }
    return {text, composedText: text + shadowText, shadowText, mainText: main?.innerText.length || 0, ...controls,
      lightControls: {...lightControls, mainText: lightMain?.innerText.length || 0}, localNav, centerFrame, challenge, y: Math.round(scrollY), height: document.scrollingElement?.scrollHeight || 0, viewport: innerHeight, scrollLocked: [body, document.documentElement].some(e => e && /^(hidden|clip)$/.test(getComputedStyle(e).overflowY))};
  }
  function summary() {
    const buckets = {ad: 0, placeholder: 0, overlay: 0};
    const results = [...seen.values(), ...lastBlank.values()];
    for (const r of results) buckets[r.type]++;
    return {...buckets, samples: results.slice(0, MAX_SAMPLES), sampleTotal: results.length, scans: steps, unsupportedSelectors: unsupported.length,
      proceduralPrograms: programs.length, proceduralOverflow: programOverflow.size, nodeLimit};
  }
  globalThis.__egCosmeticAudit = {scan, summary};
}

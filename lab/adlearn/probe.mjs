// Serialized into a disposable headless page's isolated CDP world. Runs only
// in the lab. The only persisted observations are feature bits, geometry,
// weak-label provenance and restricted selector tokens; never page text/URLs.
export function installAdProbe({selectors = [], adHosts = [], failures = [], maxNodes = 14000, maxCandidates = 480} = {}) {
  const M = globalThis.EGAdModel, D = globalThis.EGAdModelDOM, F = globalThis.EGAdModelFeed;
  const hostSet = new Set(adHosts), blocked = new Set(failures), ids = new WeakMap(), targets = new Map(), restored = new Map();
  let sequence = 0;
  const tags = /^(?:div|section|aside|li|article|figure|td|ins|iframe)$/;
  const key = value => { try { const u = new URL(value, location.href); return `${u.origin}${u.pathname}`; } catch { return ""; } };
  const box = e => { const r = e.getBoundingClientRect(); return {x: Math.round(r.x + scrollX), y: Math.round(r.y + scrollY), w: Math.round(r.width), h: Math.round(r.height)}; };
  const shown = e => { const r = e.getBoundingClientRect(); return r.width >= 1 && r.height >= 1 && e.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}); };
  const visibleBox = e => { if (!shown(e)) return null; const b = box(e); return b.w >= 80 && b.h >= 24 && b.w <= Math.max(innerWidth, 2000) && b.h <= 1100 ? b : null; };
  const iab = b => [[300,250],[336,280],[728,90],[970,90],[970,250],[160,600],[300,600],[320,50],[320,100],[468,60],[250,250],[300,50],[180,150]].some(([w,h]) => Math.abs(b.w-w) <= 4 && Math.abs(b.h-h) <= 4);
  function onListHost(e) {
    if (!/^(?:img|iframe|ins)$/.test(e.localName)) return false;
    try { let h = new URL(e.getAttribute("src") || "", location.href).hostname; while (h.includes(".")) { if (hostSet.has(h)) return true; h = h.slice(h.indexOf(".")+1); } } catch {}
    return false;
  }
  function stableSelector(e) {
    if (!/^(?:div|section|aside|li|figure|td)$/.test(e.localName) || e.getRootNode() !== document) return null;
    const tag = e.localName;
    // Restrict retained identity to semantic, short public tokens rather than
    // arbitrary IDs/attributes that could contain an identifier.
    const semantic = /(?:^|[-_])(?:ad|ads|advertisement|sponsor|sponsored|slot|card|tile|banner|feed|placement|promoted)(?:[-_]|$)/i;
    for (const k of ["data-ad-slot", "data-ad-unit", "data-testid", "data-component", "data-type"]) { const v = e.getAttribute(k); if (F.goodToken(v) && semantic.test(v)) return `${tag}[${k}="${v}"]`; }
    if (F.goodToken(e.id) && semantic.test(e.id)) return `${tag}#${e.id}`;
    for (const c of e.classList) if (F.goodToken(c) && semantic.test(c)) return `${tag}.${c}`;
    return null;
  }
  function peer(e) {
    const p = e.parentElement || (e.parentNode?.host ? e.parentNode : null);
    if (!p || p.children.length < 2 || p.children.length > 200) return false;
    let n = 0;
    for (const sib of p.children) { if (sib === e) continue; if (++n > 24) break; if (sib.localName === e.localName && Boolean(sib.querySelector("a[href]")) && Boolean(sib.querySelector("img,picture,svg")) && Boolean(e.querySelector("a[href]"))) return true; }
    return false;
  }
  function seedLabel(e) {
    const t = e.localName;
    if (/^(?:script|style|template|noscript)$/.test(t) || e.childElementCount > 12) return false;
    if (M.disclosure(e.getAttribute("aria-label")) || (/^(?:img|svg|image)$/.test(t) && (M.disclosure(e.getAttribute("alt")) || M.disclosure(e.getAttribute("title"))))) return true;
    if (!/^(?:span|small|label|div|p|text|title|b|strong|em)$/.test(t)) return false;
    // Read only small possible label leaves, including a few split spans.
    const b = e.getBoundingClientRect();
    if (b.width > 320 || b.height > 64 || !shown(e)) return false;
    const txt = e.textContent || "";
    return M.disclosure(txt) || generated(e);
  }
  function generated(e) {
    for (const p of ["::before", "::after"]) { let s = getComputedStyle(e, p).content; if (/^['"]/.test(s || "")) s = s.slice(1, -1); if (M.disclosure(s)) return true; }
    return false;
  }
  function container(seed) {
    // Select the narrowest plausible card shell, not a feed/main/content area.
    // Explicit labels and frames may need one or two levels of promotion.
    let fallback = null;
    for (let e = seed, depth = 0; e && e !== document.body && depth < 7; e = e.parentElement, depth++) {
      if (!tags.test(e.localName)) continue;
      const b = visibleBox(e); if (!b) continue;
      if (e.localName === "iframe" || e.localName === "ins") { fallback ||= e; continue; }
      if (b.h < 45 && !D.marker(e)) continue;
      if (D.marker(e) || (e.querySelector("a[href]") && (e.querySelector("img,picture,svg") || peer(e))) || e.querySelector("iframe")) return e;
      fallback ||= e;
    }
    return fallback;
  }
  // Only valid native EasyList CSS as a weak label. Procedural/unsupported
  // reference coverage is reported separately, never silently called novel.
  const simple = new Set(), complex = [];
  let unsupported = 0;
  for (const s of selectors) {
    if (/^[.#][-\w]+$/.test(s)) simple.add(s);
    else if (!s.includes("::") && CSS.supports(`selector(${s})`)) complex.push(s);
    else unsupported++;
  }
  function scan() {
    const all = [], scopes = [document]; let truncated = false, shadowLimited = false;
    for (let i = 0; i < scopes.length; i++) {
      const scope = scopes[i], start = scope === document ? document.documentElement : scope;
      const walker = document.createTreeWalker(start, NodeFilter.SHOW_ELEMENT);
      let e = scope === document ? walker.currentNode : walker.nextNode();
      for (; e && all.length < maxNodes; e = walker.nextNode()) {
        all.push(e);
        if (e.shadowRoot) { if (scopes.length < 33) scopes.push(e.shadowRoot); else shadowLimited = true; }
      }
      if (e) { truncated = true; break; }
    }
    truncated ||= shadowLimited;
    const ref = new Set(); let queryErrors = 0;
    for (let i = 0; i < complex.length; i += 64) { try { for (const e of document.querySelectorAll(complex.slice(i,i+64).join(","))) ref.add(e); } catch { queryErrors++; } }
    for (const e of all) if (simple.has(`#${e.id}`) || [...e.classList].some(c => simple.has(`.${c}`)) || onListHost(e)) ref.add(e);
    const roots = new Map();
    function add(e, priority) { if (!e || !e.isConnected || !visibleBox(e)) return; roots.set(e, Math.max(priority, roots.get(e) || 0)); }
    // Collect known/list and independent paid signals first. Never use list
    // membership as a model feature. Repeated cards and negative controls
    // provide some candidates on sites with no ads at all.
    for (const e of all) {
      const t = e.localName;
      if (ref.has(e)) add(container(e), 4);
      if (D.marker(e) || (t === "iframe" && M.supplyResource(e.getAttribute("src"), location.href, true))) add(container(e), 4);
      else if ((t === "a" && M.clickThrough(e.getAttribute("href"), location.href)) || seedLabel(e)) add(container(e), 4);
      else if (tags.test(t) && e.childElementCount >= 1 && e.childElementCount <= 15) {
        const b = visibleBox(e);
        if (b && (iab(b) || (t !== "iframe" && e.querySelector("img,picture") && e.querySelector("a[href]") && peer(e)))) add(e, 1);
      }
      if (/^(?:nav|form|video|article|main|header|footer)$/.test(t)) add(e, 2);
    }
    const candidates = [...roots].sort((a,b) => b[1]-a[1]), positives = [], negatives = [], rows = [];
    for (const [e, pri] of candidates.slice(0, maxCandidates)) {
      const b = visibleBox(e); if (!b) continue;
      const result = D.inspect(e), f = {...result.f};
      let listMatch = false, generatedLabel = false, liveMedia = false, failedFrame = false;
      const smallAssets = [];
      // Bounded descendant/ancestor reference and style inspection. An
      // unsupported/overflowed rule is reported; it isn't evidence of absence.
      for (let n = e, depth = 0; n && n !== document.body && depth < 7; n = n.parentElement, depth++) if (ref.has(n)) listMatch = true;
      const sub = document.createTreeWalker(e, NodeFilter.SHOW_ELEMENT); let k = 0;
      for (let n = e; n && ++k <= 72; n = sub.nextNode()) {
        if (ref.has(n)) listMatch = true;
        if (!generatedLabel && /^(?:div|span|small|label|p)$/.test(n.localName)) { const x = n.getBoundingClientRect(); if (x.width <= 320 && x.height <= 80 && shown(n)) generatedLabel = generated(n); }
        if (n.localName === "img" && n.naturalWidth > 0 && shown(n)) liveMedia = true;
        if (smallAssets.length < 2 && /^(?:img|svg)$/.test(n.localName) && shown(n)) {
          const a = box(n);
          if (a.w >= 18 && a.w <= 280 && a.h >= 9 && a.h <= 72 && a.y >= b.y-2 && a.y <= b.y+Math.min(b.h,100)) smallAssets.push(a);
        }
        if (n.localName === "iframe" && shown(n)) { if (blocked.has(key(n.getAttribute("src")))) failedFrame = true; else liveMedia = true; }
      }
      f.disclosureGenerated = generatedLabel; f.iabSize = iab(b); f.peerCard = peer(e); f.shortText = result.textLength <= 160;
      f.emptyBox = result.reason !== "budget" && !liveMedia && !f.link && result.textLength <= 27;
      const known = listMatch || M.hasDisclosure(f) || f.slotMarker && (f.adFrame || failedFrame || f.iabSize);
      const control = /^(?:nav|form|video|article|main|header|footer)$/.test(e.localName) && !listMatch && !M.hasDisclosure(f);
      let weak = null, provenance = "unknown";
      if (control) { weak = 0; provenance = "protected-control"; }
      else if (listMatch && !control) { weak = 1; provenance = "easylist-css-or-host"; }
      else if (M.hasDisclosure(f) && (M.supply(f) || (f.peerCard && f.link))) { weak = 1; provenance = "disclosure-corroborated"; }
      const record = {id: ids.get(e) || ++sequence, f, weak, provenance, listMatch, known, guard: result.authorized === true, shadow: e.getRootNode() !== document, reason: result.reason, b,
        gap: known && f.emptyBox, visible: true, selector: stableSelector(e), smallAssets: M.hasDisclosure(f) ? [] : smallAssets, priority: pri};
      ids.set(e, record.id); targets.set(record.id, e);
      // Prevent nested duplicates. Prefer a high-evidence narrow shell with a
      // safe structure over an encompassing editoral container/label leaf.
      if (known) positives.push([e,record]); else negatives.push([e,record]);
    }
    const chosen = [];
    positives.sort((a,b) => Number(b[1].guard)-Number(a[1].guard) || b[1].priority-a[1].priority || a[1].b.w*a[1].b.h-b[1].b.w*b[1].b.h);
    for (const [e,r] of positives) if (!chosen.some(([n]) => n.contains(e) || e.contains(n))) chosen.push([e,r]);
    for (const [e,r] of [...chosen,...negatives]) rows.push(r);
    // Mark how completely a proposal's current matches were observed. A
    // mixed-use selector can never qualify from just its positive matches.
    const bySelector = new Map();
    for (const r of rows) if (r.selector) { if (!bySelector.has(r.selector)) bySelector.set(r.selector, []); bySelector.get(r.selector).push(r); }
    for (const [selector, rr] of bySelector) {
      let count = -1; try { count = document.querySelectorAll(selector).length; } catch {}
      for (const r of rr) r.allMatchesObserved = count === rr.length && !truncated && candidates.length <= maxCandidates;
    }
    return {rows, metrics: {visibleAds: chosen.filter(([,r]) => !r.gap).length, gapLike: chosen.filter(([,r]) => r.gap).length,
      gapArea: chosen.filter(([,r]) => r.gap).reduce((sum,[,r]) => sum+r.b.w*r.b.h,0), candidateCount: rows.length}, coverage: {nodes: all.length, shadowRoots: scopes.length-1, candidates: candidates.length, truncated: truncated || candidates.length > maxCandidates, unsupported, queryErrors}};
  }
  let controls = [];
  function controlSnapshot(initial = false) {
    const target = 'nav,header,footer,main,article p,article h1,article h2,main p,main h1,main h2,[role="main"] p,[role="main"] h1,[role="main"] h2,form,input,select,textarea,button,video,audio,[role="navigation"],[role="search"],[role="main"],[role="dialog"]';
    if (initial) controls = [...document.querySelectorAll(target)].slice(0, 3000).filter(shown);
    const counts = {total: controls.length, visible: controls.filter(shown).length, nav: 0, forms: 0, video: 0, articleText: 0};
    for (const e of controls) if (shown(e)) {
      if (e.matches('nav,[role="navigation"]')) counts.nav++;
      if (e.matches('form,input,select,textarea,button,[role="search"]')) counts.forms++;
      if (e.matches('video,audio')) counts.video++;
      if (e.matches('article p,article h1,article h2,main p,main h1,main h2,[role="main"] p,[role="main"] h1,[role="main"] h2')) counts.articleText += (e.innerText || "").length;
    }
    return counts;
  }
  function trial(candidateIds) {
    // A normal, reversible CSS hide in the disposable lab only. Do not alter
    // browser/site APIs, script observations, prompts, access checks or frames.
    const applied = [], rejected = [], collapses = [];
    for (const id of candidateIds.slice(0, 48)) {
      const e = targets.get(id);
      if (!e || !shown(e) || !D.authorize(e) || [...restored.keys()].some(n => n.contains(e) || e.contains(n))) { rejected.push(id); continue; }
      const parent = e.parentElement, targetBefore = box(e), parentBefore = box(parent);
      let peer = e.nextElementSibling;
      while (peer && !shown(peer)) peer = peer.nextElementSibling;
      const peerBefore = peer ? box(peer) : null;
      restored.set(e, [e.style.getPropertyValue("display"), e.style.getPropertyPriority("display")]);
      e.style.setProperty("display", "none", "important");
      const parentAfter = box(parent), peerAfter = peer && shown(peer) ? box(peer) : null;
      if (!shown(e) && e.getBoundingClientRect().height === 0 && e.getBoundingClientRect().width === 0) {
        applied.push(id);
        const reclaimed = Math.max(parentBefore.h - parentAfter.h, peerBefore && peerAfter ? peerBefore.y - peerAfter.y : 0);
        // A hidden child is not automatically a collapsed reservation. Only
        // credit a measured height change; grid/remaining reservations are unknown.
        collapses.push({id, height: targetBefore.h, reclaimed, verified: reclaimed >= targetBefore.h - 4});
      } else rejected.push(id);
    }
    return {applied, rejected, collapses};
  }
  function undo() {
    for (const [e,[v,p]] of restored) { if (v) e.style.setProperty("display",v,p); else e.style.removeProperty("display"); }
    const visible = [...restored.keys()].filter(shown).length; const total = restored.size; restored.clear(); return {visible,total};
  }
  globalThis.__adLearnLab = Object.freeze({scan, controlSnapshot, trial, undo});
}

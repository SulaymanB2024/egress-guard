/* Closes a full-page box that appeared although the person clicked nothing (Chrome, top frame, isolated world).
 *
 * A box counts when it covers most of the window over a page that has content of its own, no click or key press came in
 * the five seconds before it could have appeared, and core/uninvited.js reads it as a request. Its own close button is
 * pressed, or it is hidden and scrolling is given back. Nothing that agrees, subscribes or signs in is ever pressed.
 *
 * No polling. A check is three to seven hit tests in idle time, and runs only after something that could show a box:
 * page load (seven checks in the first minute), a child added to body, body or html restyled (scroll locks), a scroll
 * ending, focus moving by itself, the pointer leaving the window, or five seconds after the last click. The box's words
 * are read only once something covers the page.
 *
 * Off on Relaxed and paused sites, during a repair, on sign-in, account and checkout addresses, and on sites where the
 * person put a box back. What was closed is kept in this page's memory only, as content.js keeps its hides:
 *   {type: "uninvited-status"} -> {on, stopped, closed: [{id, how, ask, said, at, undone}]}
 *   {type: "uninvited-undo", id?} -> {ok, restored}; restored false means only a reload can bring the box back. */
(function (root) {
  "use strict";
  const B = root.chrome, U = root.EGUninvited;
  if (!B || !B.runtime || !U || root.top !== root || typeof document === "undefined") return;
  // The worker adds this file only while the setting is on, and to tabs already open when it is switched on. A second
  // copy does nothing; a copy cut off by an extension update gives back what it hid and makes way.
  if (root.__EGUninvited) { if (root.__EGUninvited.live()) return; root.__EGUninvited.retire(); }

  const OPENED_MS = 5000, GAP_MS = 400, RETURNS = 3, MAX_CLOSES = 8, BEHIND = 400, MAX_NODES = 1500;
  const STARTS = [300, 1500, 3000, 6000, 10000, 20000, 40000];
  const POINTS = [[.5, .5], [.3, .35], [.7, .35], [.3, .7], [.7, .7], [.06, .5], [.94, .5]], ENOUGH = 5;
  const UI = "data-eg-page-ui", SCROLL_KEYS = new Set([" ", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "PageUp", "PageDown", "Home", "End", "Shift", "Control", "Alt", "Meta"]);
  const PAGE = "main, [role=main], [role=feed], [role=navigation], nav, article, video";
  const FURNITURE = "nav, header, footer, aside:not([role=dialog]), [role=navigation], [role=banner], [role=contentinfo], [role=toolbar]";
  const FIELDS = "input:not([type=hidden]):not([type=button]):not([type=submit]):not([type=image]):not([type=reset])";
  const BUTTONS = "button, [role=button], input[type=button], input[type=submit]";

  const now = () => performance.now();
  let on = false, stopped = false, busy = false, timer = null, lastCheck = -1e9, dueAt = Infinity;
  let gesture = -1e9, scrollKey = -1e9, clearAt = 0, address = location.href, nextId = 0, bodySeen = null, configRun = 0;
  // Added to a page the person has already clicked in: they may have opened whatever covers it, so that counts as a click now.
  if (document.body && navigator.userActivation?.hasBeenActive) gesture = now();
  const theirs = new WeakSet(), returns = new Map(), closed = [], starts = [];
  const cost = {checks: 0, ms: 0, max: 0, covers: 0};

  // ---- reading the page -----------------------------------------------------------------------------------------------
  function shadowOf(el) {
    if (el.shadowRoot) return el.shadowRoot;
    try { return el instanceof HTMLElement && B.dom && B.dom.openOrClosedShadowRoot(el) || null; } catch { return null; }
  }
  const up = (n) => n.parentElement || (n.getRootNode().host || null);
  function inside(outer, n) { for (; n; n = up(n)) if (n === outer) return true; return false; }
  function hitAt(x, y) {
    let n = document.elementFromPoint(x, y);
    for (let i = 0; n && i < 8; i++) { const s = shadowOf(n), m = s && s.elementFromPoint(x, y); if (!m || m === n) break; n = m; }
    return n;
  }
  function layerAt(x, y) {
    let hit = null;
    for (let n = hitAt(x, y); n && n !== document.body && n !== document.documentElement; n = up(n)) {
      const s = getComputedStyle(n);
      if (s.position === "fixed" || (n.localName === "dialog" && n.open) || (s.position === "absolute" && Number(s.zIndex) >= 100)) hit = n;
    }
    return hit;
  }
  /** Every element of a layer, through shadow roots, bounded. */
  function parts(layers) {
    const out = [], stack = [...layers].reverse();
    while (stack.length && out.length < MAX_NODES) {
      const n = stack.pop(); out.push(n);
      const kids = [...n.children, ...(shadowOf(n)?.children || [])];
      for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
    }
    return out;
  }
  const shown = (el) => { const r = el.getBoundingClientRect(); return r.width > 4 && r.height > 4 && el.checkVisibility({opacityProperty: true, visibilityProperty: true}); };
  const textOf = (nodes, visible = true) => {
    const out = [];
    for (const n of nodes) {
      if (/^(?:script|style|noscript|template|option)$/.test(n.localName)) continue;
      let own = "";
      for (const c of n.childNodes) if (c.nodeType === 3) own += c.data;
      if (own.trim() && (!visible || n.checkVisibility({visibilityProperty: true}))) out.push(own);
      const hint = n.getAttribute("placeholder"); if (hint) out.push(hint);
    }
    return U.tidy(out.join(" "));
  };
  const labelOf = (el) => U.tidy(el.getAttribute("aria-label") || el.textContent || el.value || el.getAttribute("title") || "").slice(0, 80);
  const names = (el) => `${el.id || ""} ${el.getAttribute("class") || ""} ${el.getAttribute("data-testid") || ""}`;

  /** The layers over the window, or null. Most pages stop at the third point with nothing found. */
  function covering() {
    const layers = new Map(); let hits = 0, missed = 0;
    for (const [x, y] of POINTS) {
      const l = layerAt(x * innerWidth, y * innerHeight);
      if (l && !l.matches(FURNITURE)) { hits++; layers.set(l, true); }
      else if (++missed > POINTS.length - ENOUGH) return null;
    }
    const list = [...layers.keys()];
    return list.some((l) => l.hasAttribute(UI) || l.closest(`[${UI}]`)) ? null : list;
  }
  /** Whether a page of its own lies behind the layers: at least 400 readable characters, pictures counting a little. */
  function pageBehind(layers) {
    let seen = 0, text = 0, pictures = 0;
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_ELEMENT, (n) =>
      layers.some((l) => l === n) || /^(?:script|style|noscript|template)$/.test(n.localName) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT);
    for (let n = walk.nextNode(); n && seen++ < 6000; n = walk.nextNode()) {
      if (n.localName === "img" && n.width > 100 && n.height > 80) pictures = Math.min(200, pictures + 40);
      let own = 0;
      for (const c of n.childNodes) if (c.nodeType === 3) own += c.data.trim().length;
      if (own && n.checkVisibility()) text += own;
      if (text >= 200 && text + pictures >= BEHIND) return true;
    }
    return false;
  }
  function read(layers) {
    const nodes = parts(layers), frames = nodes.filter((n) => n.localName === "iframe");
    return {nodes, text: textOf(nodes),
      marks: [...layers, ...layers.flatMap((l) => [...l.children]), ...frames].map((n) => `${names(n)} ${n.getAttribute("aria-label") || ""} ${n.title || ""} ${n.localName === "iframe" ? n.src : ""}`).join(" ").slice(0, 4000),
      buttons: nodes.filter((n) => n.matches(BUTTONS) && shown(n)).map(labelOf).filter((l) => l && !U.way(l)),
      lang: document.documentElement.lang || "", links: nodes.filter((n) => n.localName === "a").length,
      fields: nodes.filter((n) => n.matches(FIELDS)).length,
      editor: nodes.length >= MAX_NODES || nodes.some((n) => n.localName === "textarea" || n.isContentEditable)};
  }
  /** {layers, ask, text, nodes} for a box to close, {layers, leave} for one to leave, or null when nothing covers the page. */
  function look() {
    if (!document.body || document.fullscreenElement) return null;
    const layers = covering(), at = now();
    if (!layers) { clearAt = at; return null; }
    cost.covers++;
    // The box appeared after the last clear check. Any click from five seconds before that until now may have opened it.
    const acted = gesture > clearAt - OPENED_MS || (navigator.userActivation?.isActive && at - scrollKey > OPENED_MS);
    if (acted || layers.some((l) => theirs.has(l))) { for (const l of layers) theirs.add(l); return {layers, leave: "you opened it"}; }
    if (layers.some((l) => l.matches(PAGE) || l.querySelector(PAGE))) return {layers, leave: "it is the page"};
    const box = read(layers), verdict = U.judge(box);
    if (verdict.leave) return {layers, leave: verdict.leave};
    if (!pageBehind(layers)) return {layers, leave: "it is the page"};
    return {layers, ask: verdict.ask, text: box.text, nodes: box.nodes};
  }

  // ---- closing --------------------------------------------------------------------------------------------------------
  function closer(box) {
    let best = null, rank = 0;
    for (const el of box.nodes) {
      const control = el.matches(`${BUTTONS}, a, [onclick], [tabindex]`) || (el.children.length === 0 && getComputedStyle(el).cursor === "pointer");
      if (!control || !shown(el)) continue;
      const label = labelOf(el);
      let score = U.way(label);
      // A bare letter x may be the social network. It closes only from the box's upper part.
      if (!score && /^x$/i.test(label) && !el.closest("a[href]")) { const r = el.getBoundingClientRect(); if (r.top < innerHeight / 2 && r.width < 80) score = 2; }
      if (!score && !label && U.namedClose(names(el))) score = 2;
      if (score <= rank) continue;
      const target = el.closest(`${BUTTONS}, a`) || el, link = target.closest("a[href]");
      if (link && !/^(?:#|javascript:)/i.test(link.getAttribute("href"))) continue;
      if (target.form && /^(?:submit|image)$/.test(target.type)) continue;       // it would send the form
      if (target !== el && !U.way(labelOf(target)) && labelOf(target)) continue;  // the icon of a button that says something else
      best = target; rank = score;
    }
    return best;
  }
  const ATTRIBUTES = ["style", "class", "hidden", "open", "aria-hidden", "inert"];
  /** The layers and what holds them, so a box its own button removed can be put back. */
  function snapshot(layers) {
    const nodes = new Set();
    for (const l of layers) for (let n = l; n && n !== document.body && n !== document.documentElement; n = n.parentElement) nodes.add(n);
    return [...nodes].map((node) => ({node, parent: node.parentNode, next: node.nextSibling, modal: node.matches("dialog:modal"),
      attributes: ATTRIBUTES.map((a) => [a, node.getAttribute(a)])}));
  }
  function putBack(saved) {
    for (const s of saved) if (!s.node.isConnected && s.parent && s.parent.isConnected) s.parent.insertBefore(s.node, s.next && s.next.parentNode === s.parent ? s.next : null);
    for (const s of saved) {
      if (s.modal) { if (s.node.isConnected && !s.node.open) try { s.node.showModal(); } catch { /* the page changed it */ } }
      else for (const [a, v] of s.attributes) if (v === null) s.node.removeAttribute(a); else if (s.node.getAttribute(a) !== v) s.node.setAttribute(a, v);
    }
  }
  function setStyle(entry, el, name, value) {
    entry.styles.push([el, name, el.style.getPropertyValue(name), el.style.getPropertyPriority(name), value]);
    el.style.setProperty(name, value, "important");
  }
  function hide(entry, layer) {
    if (layer.matches("dialog:modal")) { layer.close(); entry.modals.push(layer); }   // hidden but still modal, it would block the page
    setStyle(entry, layer, "display", "none");
    entry.layers.push(layer);
    for (let n = layer; n && n !== document.body; n = n.parentElement) for (const s of n.parentElement?.children || [])
      if (s !== n && s.hasAttribute("inert")) { s.removeAttribute("inert"); entry.inert.push(s); }
  }
  function unlockScroll(entry) {
    const page = Math.max(document.documentElement.scrollHeight, document.body.scrollHeight);
    if (page <= innerHeight + 50) return;   // the page never scrolled as a whole
    for (const el of [document.documentElement, document.body]) {
      const s = getComputedStyle(el);
      if (/hidden|clip/.test(s.overflowY)) setStyle(entry, el, "overflow-y", "visible");
      if (s.position === "fixed") {
        const top = -parseFloat(s.top) || 0;
        setStyle(entry, el, "position", "static");
        if (top > 0) root.scrollTo(0, top);
      }
    }
  }
  function release(entry) {
    entry.watch?.disconnect(); entry.watch = null;
    for (const [el, name, value, priority, ours] of entry.styles.reverse())
      if (el.style.getPropertyValue(name) === ours) { if (value) el.style.setProperty(name, value, priority); else el.style.removeProperty(name); }
    for (const el of entry.inert) if (el.isConnected) el.setAttribute("inert", "");
    for (const el of entry.modals) if (el.isConnected && !el.open) try { el.showModal(); } catch { /* the page changed it */ }
    entry.styles = []; entry.inert = []; entry.modals = [];
  }
  /** A site may reuse the hidden box for something the person opens. Then it must come back at once. */
  function guard(entry) {
    entry.watch = new MutationObserver((changes) => {
      const restyled = changes.some((m) => m.type === "attributes" && entry.layers.includes(m.target));
      const theirsNow = restyled && now() - gesture < OPENED_MS;
      if (!theirsNow && !changes.some((m) => m.type !== "attributes")) return;
      const holds = theirsNow ? "" : textOf(parts(entry.layers), false);   // hidden, so judged by what the nodes hold
      if (!theirsNow && (!holds || holds === entry.held || !U.judge({text: holds}).leave)) return;
      if (theirsNow) for (const l of entry.layers) theirs.add(l);
      release(entry); entry.undone = true; schedule(50);
    });
    for (const l of entry.layers) entry.watch.observe(l, {childList: true, characterData: true, subtree: true, attributes: true, attributeFilter: ["class", "style", "hidden", "open"]});
  }
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const key = (box) => `${box.ask} ${box.text.slice(0, 60)}`;

  async function close(box) {
    const seen = (returns.get(key(box)) || 0) + 1;
    if (seen > RETURNS || closed.length >= MAX_CLOSES) { stopped = true; return; }   // the site keeps putting it back: leave it
    returns.set(key(box), seen);
    const entry = {id: ++nextId, how: "hidden", ask: box.ask, said: box.text.slice(0, 80), at: Date.now(), undone: false, layers: [], styles: [], inert: [], modals: [], saved: null, watch: null};
    const button = closer(box);
    if (button) {
      const saved = snapshot(box.layers), pressedAt = now();
      button.click();
      await wait(700);
      const rest = covering();
      if (!on || gesture > pressedAt) { closed.push({...entry, how: "pressed", saved}); return; }
      if (!rest || !rest.some((l) => box.layers.some((b) => inside(b, l) || inside(l, b)))) { closed.push({...entry, how: "pressed", saved}); return; }
    }
    for (const l of box.layers) if (l.isConnected) hide(entry, l);
    // A separate backdrop, or a second half of the same box, is left with nothing to say.
    for (let i = 0; i < 3; i++) {
      const rest = covering();
      if (!rest || rest.some((l) => l.matches(PAGE) || l.querySelector(`${PAGE}, iframe, img, canvas, ${FIELDS}`) || textOf(parts([l])).length > 20)) break;
      for (const l of rest) hide(entry, l);
    }
    unlockScroll(entry);
    entry.held = textOf(parts(entry.layers), false);
    closed.push(entry); guard(entry);
  }

  async function check() {
    timer = null; dueAt = Infinity;
    if (!live()) { retire(); return; }   // cut off from the extension, it could be neither switched off nor undone
    if (!on || stopped || busy || document.visibilityState !== "visible") return;
    if (location.href !== address) { address = location.href; begin(); }   // a single-page app went to another page
    if (U.purposeful(address)) return;
    const from = now(); let box = null;
    try { box = look(); } catch { /* a page mid-teardown */ }
    const spent = now() - from; cost.checks++; cost.ms += spent; cost.max = Math.max(cost.max, spent);
    lastCheck = now();
    if (!box || !box.ask) return;
    busy = true;
    try { await close(box); } finally { busy = false; }
    schedule(1200);   // a site that puts it back does so soon
  }
  function schedule(ms = 0) {
    if (!on || stopped) return;
    const at = Math.max(now() + ms, lastCheck + GAP_MS);
    if (timer !== null && dueAt <= at) return;
    clearTimeout(timer); dueAt = at;
    timer = setTimeout(() => { if (root.requestIdleCallback) requestIdleCallback(check, {timeout: 500}); else check(); }, at - now());
  }

  // ---- when to look ---------------------------------------------------------------------------------------------------
  function begin() {
    for (const t of starts.splice(0)) clearTimeout(t);
    for (const ms of STARTS) starts.push(setTimeout(schedule, ms));
    if (document.body && bodySeen !== document.body) {
      bodySeen = document.body; watcher.disconnect();
      watcher.observe(document.body, {childList: true, attributes: true, attributeFilter: ["class", "style"]});
      watcher.observe(document.documentElement, {childList: true, attributes: true, attributeFilter: ["class", "style"]});
    }
  }
  const watcher = new MutationObserver(() => { if (document.body !== bodySeen) begin(); schedule(150); });
  function person(e) {
    if (!e.isTrusted) return;
    if (e.type === "keydown" && SCROLL_KEYS.has(e.key) && !(e.key === " " && e.target?.closest?.("button, a, input, select, textarea, summary, [role], [tabindex]"))) { scrollKey = now(); return; }
    gesture = now();
    schedule(OPENED_MS + 200);   // so that a box arriving later is known to have come by itself
  }
  for (const t of ["pointerdown", "pointerup", "keydown"]) addEventListener(t, person, {capture: true, passive: true});
  addEventListener("scrollend", () => schedule(200), {capture: true, passive: true});
  addEventListener("focusin", () => { if (now() - gesture > OPENED_MS) schedule(200); }, true);
  document.addEventListener("mouseleave", () => schedule(300));
  document.addEventListener("visibilitychange", () => schedule(300));
  for (const t of ["popstate", "hashchange", "pageshow"]) addEventListener(t, () => schedule(300));

  // ---- setting, pause, undo -------------------------------------------------------------------------------------------
  const site = () => root.EGHosts?.siteOf(location.hostname.toLowerCase()) || location.hostname.toLowerCase();
  function restoreAll() { for (const e of closed) if (!e.undone && e.how === "hidden") { release(e); e.undone = true; } }
  const RETRY = [1000, 3000, 8000, 20000];   // tabs restored with the browser ask before the worker has loaded its modes
  async function configure(attempt = 0) {
    const run = ++configRun; let next = false, known = true;
    try {
      const setting = U.settings((await B.storage.local.get(U.KEY))[U.KEY]);
      if (setting.on && !setting.sites.includes(site())) {
        const reply = await B.runtime.sendMessage({type: "guard-config"});
        // A paused site answers "relaxed". No answer, or a mode not known yet, is a no for now.
        known = Boolean(reply && reply.mode && reply.mode !== "unknown");
        next = Boolean(reply && ["standard", "strict", "noscript", "isolated"].includes(reply.mode) && !(reply.compatibilityUntil > Date.now()));
      }
    } catch { known = false; /* worker asleep or extension reloaded */ }
    if (run !== configRun) return;
    if (!known && attempt < RETRY.length) setTimeout(() => { if (run === configRun) configure(attempt + 1); }, RETRY[attempt]);
    if (on === next) return;
    if (next) { on = true; begin(); schedule(); } else end();
  }
  function end() {
    restoreAll(); on = false;
    clearTimeout(timer); timer = null; dueAt = Infinity; for (const t of starts.splice(0)) clearTimeout(t); watcher.disconnect(); bodySeen = null;
  }
  function live() { try { return Boolean(B.runtime?.id); } catch { return false; } }
  function retire() { stopped = true; configRun++; end(); }
  function status() {
    return {on: on && !stopped && !U.purposeful(location.href), stopped, closed: closed.map(({id, how, ask, said, at, undone}) => ({id, how, ask, said, at, undone})), cost: {...cost}};
  }
  async function undo(id) {
    const entry = [...closed].reverse().find((e) => !e.undone && (id === undefined || e.id === id));
    if (!entry) return {ok: false, restored: false};
    stopped = true;              // the person wants the site's boxes: nothing more is closed here
    entry.undone = true;
    const layers = entry.how === "pressed" ? entry.saved.map((s) => s.node) : entry.layers;
    for (const l of layers) theirs.add(l);
    if (entry.how === "pressed") putBack(entry.saved); else release(entry);
    const restored = Boolean(covering()?.some((l) => layers.some((b) => inside(b, l) || inside(l, b))) && textOf(parts(layers.slice(0, 1))).length > 0 || layers.some((l) => l.isConnected && l.matches("dialog[open]")));
    if (!B.extension?.inIncognitoContext) try {   // a private window leaves no site name behind; there it lasts for this page
      const raw = (await B.storage.local.get(U.KEY))[U.KEY];
      await B.storage.local.set({[U.KEY]: U.withSite(raw, site())});
    } catch { /* this page still stays as the person left it */ }
    return {ok: true, restored};
  }
  B.runtime.onMessage.addListener((message, sender, reply) => {
    if (!message || (sender && sender.id && sender.id !== B.runtime.id)) return undefined;
    switch (message.type) {
      case "uninvited-status": reply(status()); return false;
      case "uninvited-undo": undo(message.id).then(reply, () => reply({ok: false, restored: false})); return true;
      // content.js answers these; here they only say that this page's protection changed.
      case "restore-page": stopped = true; restoreAll(); return undefined;
      case "resume": stopped = false; configure(); return undefined;
      case "generic": case "clean-enabled": case "compatibility-changed": configure(); return undefined;
      default: return undefined;
    }
  });
  B.storage?.onChanged?.addListener((changes, area) => {
    if (area !== "local" || !changes[U.KEY]) return;
    // An undo writes this too. The page it was pressed on has already stopped, and its boxes are back.
    configure();
  });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => configure(), {once: true}); else configure();
  root.__EGUninvited = Object.freeze({status, undo, live, retire, look: () => { const b = look(); return b && {ask: b.ask || null, leave: b.leave || null, text: b.text || ""}; }});
})(globalThis);

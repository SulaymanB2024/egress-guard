/* Cards a page itself labels as paid: "Promoted", "Sponsored" and the like. No browser APIs, network or storage.
 * Only an explicit label counts. Unlabelled affiliate links and a publisher's own promotions are deliberately
 * not guessed at: telling them from ordinary content needs brand knowledge, and a wrong guess hides real content.
 * The content script owns the only action, a reversible local hide. */
(function (root) {
  "use strict";
  const semantic = root.EGSemantic || (typeof require === "function" ? require("./semantic.js") : null);
  const EXTRA = new Set(["paid content", "paid post", "paid for content", "partner content", "sponsored post", "promoted post", "promoted deal",
    "sponsored ad", "sponsored listing", "sponsored result", "sponsored results", "sponsored products"]);
  // "Presented by" is not here: talks, events and podcasts use it for their own authors.
  const PATTERNS = [/^(?:sponsored|promoted|paid for) by [\p{L}\p{N}][\p{L}\p{N} &'.-]{0,30}$/iu,
    /^paid (?:partnership|promotion) with [\p{L}\p{N}][\p{L}\p{N} &'.-]{0,30}$/iu, /^(?:[Ss]ponsored|SPONSORED|Ad|AD) ?[·•|] ?\S[^!?]{0,40}$/u];
  // These caption an ad slot among other content; they do not label the card around them.
  const SLOT_CAPTIONS = new Set(["advertisement", "publicité", "anzeige", "publicidad", "publicidade"]);
  const ATTRIBUTES = ["data-sponsored", "data-promoted", "data-is-sponsored", "data-is-promoted"];
  // Recommendation networks whose whole container is the "Around the web" block.
  const NETWORK_CLASSES = new Set(["trc_related_container", "trc_rbox_container", "OUTBRAIN", "ob-widget"]);
  const SKIP = new Set(["script", "style", "noscript", "template", "svg", "textarea", "select", "iframe"]);
  // A label in any of these is a control, a filter or page furniture, not a card's disclosure.
  const CONTROL_TAGS = new Set(["h1", "nav", "menu", "button", "select", "option", "label", "summary", "dialog", "table", "header", "footer", "input", "figcaption", "p"]);
  const CONTROL_ROLES = new Set(["menu", "menubar", "menuitem", "tab", "tablist", "option", "listbox", "checkbox", "radio", "combobox", "navigation", "search", "toolbar", "dialog", "alertdialog", "banner", "contentinfo"]);
  const BOUNDARY_TAGS = new Set(["html", "body", "main", "nav", "header", "footer", "form", "table"]);
  const BOUNDARY_ROLES = new Set(["main", "feed", "navigation", "dialog", "banner", "contentinfo", "search"]);
  const CARD_TAGS = new Set(["div", "li", "article", "section", "aside", "a"]);
  const MAX_SCAN = 60000, MAX_DEPTH = 9, MAX_CARD_TEXT = 1500, MAX_CARD_NODES = 200, MAX_MATCHES = 100;

  const tidy = s => String(s || "").replace(/\s+/g, " ").trim();
  function isLabel(text) {
    if (typeof text !== "string" || text.length > 120) return false;
    const t = tidy(text).replace(/^[([] ?| ?[)\]:]$/g, "");
    if (!t || t.length > 60) return false;
    const lower = t.toLowerCase();
    // Not "AD": capitals alone are as often someone's initials.
    if (SLOT_CAPTIONS.has(lower)) return false;
    return t === "Ad" || Boolean(semantic?.disclosure(t)) || EXTRA.has(lower) || PATTERNS.some(p => p.test(t));
  }
  const roles = n => String(n.getAttribute("role") || "").toLowerCase().split(/\s+/);
  const kids = n => Array.from(n.children || []);
  const editable = n => { const v = n.getAttribute("contenteditable"); return v !== null && v !== "false"; };
  const attributed = n => ATTRIBUTES.some(a => n.hasAttribute(a) && /^(?:true|1)$/i.test(n.getAttribute(a))) ||
    (n.hasAttribute("aria-label") && isLabel(n.getAttribute("aria-label")));
  const network = n => (n.getAttribute("id") || "").startsWith("taboola-") || String(n.getAttribute("class") || "").split(/\s+/).some(c => NETWORK_CLASSES.has(c));
  const heading = n => /^h[2-6]$/.test(n.localName);

  /** Bounded summary of what a node holds; null when it is too big to be one card. */
  function measure(node, maxNodes = MAX_CARD_NODES, maxText = MAX_CARD_TEXT) {
    const stack = [node], out = {text: 0, links: new Set(), headlines: new Set(), linkText: 0, picture: false, heading: false, control: false};
    let seen = 0;
    while (stack.length) {
      const n = stack.pop();
      if (n.nodeType === 3) { out.text += tidy(n.data ?? n.textContent).length; if (out.text > maxText) return null; continue; }
      if (n.nodeType !== 1) continue;
      if (++seen > maxNodes) return null;
      const tag = n.localName;
      // A card with a page title, the main region or a field to type in is content or a form, never an ad tile.
      if (tag === "h1" || tag === "main" || tag === "nav" || tag === "textarea" || tag === "select" || editable(n) ||
          (tag === "input" && !/^(?:hidden|button|submit|image)$/i.test(n.getAttribute("type") || "text")) ||
          roles(n).some(r => r === "main" || r === "feed")) out.control = true;
      if (tag === "img" || tag === "picture" || tag === "video") out.picture = true;
      if (heading(n)) out.heading = true;
      if (tag === "a" && n.getAttribute("href")) {
        const length = tidy(n.textContent).length;
        out.links.add(n.getAttribute("href")); out.linkText = Math.max(out.linkText, length);
        if (length >= 25) out.headlines.add(n.getAttribute("href"));
      }
      if (tag === "script" || tag === "style" || tag === "template" || tag === "noscript" || tag === "svg") continue;
      for (const c of n.childNodes || []) stack.push(c);
    }
    return out;
  }
  const classes = n => String(n.getAttribute("class") || "").split(/\s+/).filter(Boolean);
  const itemTag = n => n.localName === "li" || n.localName === "article" || roles(n).includes("article") || n.localName.includes("-");
  /** Siblings built like this node: what makes it one item of a list or grid. */
  function peers(n) {
    const mine = new Set(classes(n));
    return kids(n.parentElement || {}).filter(s => s !== n && s.localName === n.localName && (itemTag(n) || classes(s).some(c => mine.has(c))));
  }
  function forbidden(n) {
    return !n || BOUNDARY_TAGS.has(n.localName) || editable(n) || roles(n).some(r => BOUNDARY_ROLES.has(r));
  }
  function inControl(start) {
    for (let n = start; n; n = n.parentElement) {
      if (n.localName === "body") return false;
      if (CONTROL_TAGS.has(n.localName) || editable(n) || roles(n).some(r => CONTROL_ROLES.has(r))) return true;
      if (n.localName === "a" && /\/(?:tags?|category|categories|topics?|filter)\//i.test(n.getAttribute("href") || "")) return true;
    }
    return false;
  }
  function tooTall(n) {
    const height = n.getBoundingClientRect?.().height || 0;
    return height > Math.max(900, (root.innerHeight || 800) * 1.2);
  }
  // A grid cell that only wraps the card goes too, so the grid closes up.
  function outermost(node) {
    let n = node;
    while (n.parentElement && kids(n.parentElement).length === 1 && !forbidden(n.parentElement) && !tooTall(n.parentElement)) n = n.parentElement;
    return n;
  }

  /** The smallest list or grid item around a label, or null. */
  function cardFor(label) {
    for (let n = label, depth = 0; n && depth < MAX_DEPTH; n = n.parentElement, depth++) {
      if (forbidden(n)) return null;
      if (!CARD_TAGS.has(n.localName) && !itemTag(n)) continue;
      const same = peers(n);
      if (same.length < (itemTag(n) || attributed(n) ? 1 : 2)) continue;
      const data = measure(n);
      // Three or more headline links make a list of things, not one paid card.
      if (!data || data.headlines.size > 2) return null;
      const linked = data.links.size > 0 || n.localName === "a" && n.getAttribute("href");
      if (!linked || !(data.picture || data.heading || itemTag(n) && data.linkText >= 15 || attributed(n))) continue;
      return data.control || tooTall(n) ? null : outermost(n);
    }
    return null;
  }
  /** A heading that says "Sponsored" over its own short list: the whole block. */
  function blockFor(title) {
    for (let n = title.parentElement, depth = 0; n && depth < 3; n = n.parentElement, depth++) {
      if (forbidden(n)) return null;
      const data = measure(n, 400, 2500);
      if (!data) return null;
      // Text ahead of the heading means it closes a longer piece, which is content in its own right.
      if (tidy(n.textContent).indexOf(tidy(title.textContent)) > 60) return null;
      if (data.links.size >= 2 && data.picture) return data.control || tooTall(n) ? null : outermost(n);
    }
    return null;
  }

  /** Label elements under scope (inclusive), by short text, aria-label, data attribute or network container. */
  function labels(scope) {
    const out = [], stack = [scope.documentElement || scope];
    let seen = 0;
    while (stack.length && seen++ < MAX_SCAN) {
      const n = stack.pop();
      if (!n) continue;
      if (n.nodeType === 3) {
        const value = n.data ?? n.textContent;
        const host = n.parentElement || n.parentNode;
        if (host?.nodeType === 1 && value.length <= 120 && isLabel(value) && isLabel(host.textContent)) out.push({node: host, kind: "text"});
        continue;
      }
      if (n.nodeType !== 1 || SKIP.has(n.localName) || n.hasAttribute("data-eg-page-ui")) continue;
      if (network(n)) { out.push({node: n, kind: "network"}); continue; }
      if (attributed(n)) out.push({node: n, kind: "attribute"});
      const children = n.childNodes || [];
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
    }
    return out;
  }

  function target({node, kind}) {
    if (kind === "network") {
      const data = !forbidden(node) && measure(node, 1500, 20000);
      return data && !data.control ? outermost(node) : null;
    }
    // Decoy or template labels that are not rendered say nothing about the card.
    if (kind === "text" && node.getClientRects && node.getClientRects().length === 0) return null;
    if (inControl(node)) return null;
    for (let n = node, i = 0; n && i < 3; n = n.parentElement, i++) // A section headed just "Promoted" is usually teams, staff or plans that moved up.
      if (heading(n)) return tidy(n.textContent).toLowerCase() === "promoted" ? null : blockFor(n);
    return cardFor(node);
  }

  /** Every card under scope that carries a paid label. A feed that is mostly labelled is left alone. */
  function find(scope) {
    const found = new Set();
    for (const label of labels(scope)) {
      const card = target(label);
      if (card) found.add(card);
      if (found.size >= MAX_MATCHES) break;
    }
    const groups = new Map();
    for (const card of found) groups.set(card.parentElement, (groups.get(card.parentElement) || 0) + 1);
    return [...found].filter(card => {
      const total = kids(card.parentElement).length;
      return !(total >= 8 && groups.get(card.parentElement) > total * 0.6) && ![...found].some(other => other !== card && other.contains(card));
    });
  }
  /** Whether a hidden card still carries its label (recycled feed nodes get new content). */
  const labelled = node => labels(node).some(label => {
    if (label.kind !== "text") return true;
    // Reused nodes often switch a badge off instead of removing it. The card itself is excluded: we hid it.
    for (let n = label.node; n && n !== node; n = n.parentElement) if (n.hasAttribute("hidden") || root.getComputedStyle?.(n).display === "none") return false;
    return true;
  });

  const api = Object.freeze({isLabel, find, labelled});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGPromoted = api;
})(globalThis);

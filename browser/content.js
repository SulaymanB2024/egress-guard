/* Top-frame content script: applies this site's validated cosmetic rules reversibly and runs the
 * "Block this element" picker. Page data is only ever written with textContent. The hide/restore
 * record pattern and protected-structure checks come from the earlier page-controls candidate. */
(function (root) {
  "use strict";
  if (root.__EGCosmetic) return;
  // Firefox exposes promise-based `browser`; Chrome exposes `chrome` and needs sendResponse for async replies.
  const B = root.browser || root.chrome;
  // Chrome now also exposes browser.*. Detect the build manifest rather than treating
  // that namespace as Firefox; otherwise Chrome would reintroduce page-visible styles.
  const chromeStyle = Boolean(root.chrome) && !(B.runtime.getManifest?.().browser_specific_settings?.gecko);
  const picker = root.EGPicker;
  const MAX_PER_RULE = 25;
  const MAX_REVIEWED_PER_RULE = 96, REVIEWED_PER_TASK = 4;
  const MAX_TASKS_PER_TURN = 12;
  const MAX_DIRTY_ROOTS = 32;
  const MAX_RECORDS = 500;
  const MAX_WALK = 3000;
  const GENERIC_NODES_PER_TASK = 96, MAX_GENERIC_DEPTH = 64, MAX_GENERIC_NODES = 50000;
  const PROTECTED_TAGS = new Set(["html", "head", "body", "main", "nav", "header", "footer", "form", "video", "audio", "dialog", "input", "textarea", "select", "button"]);
  const PROTECTED_INSIDE = new Set(["main", "nav", "header", "footer", "form", "video", "audio", "input", "textarea", "select", "button", "dialog", "iframe"]);
  const PROTECTED_ROLES = new Set(["main", "navigation", "banner", "contentinfo", "search", "dialog", "alertdialog", "textbox", "searchbox", "combobox",
    "button", "menu", "menubar", "menuitem", "menuitemcheckbox", "menuitemradio", "tab", "checkbox", "radio", "switch", "slider", "spinbutton", "listbox", "option"]);
  const PROTECTED_CONTEXT = new Set(["nav", "form", "video", "audio", "dialog", "button", "input", "textarea", "select"]);
  const SLOT_CONTAINERS = new Set(["div", "aside", "section", "span", "ins", "amp-ad", "amp-sticky-ad", "iframe", "frame"]);
  const SLOT_INERT = new Set(["script", "style", "template", "noscript", "link"]);
  const SLOT_NON_AD_CONTENT = new Set(["article", "h1", "h2", "h3", "h4", "h5", "h6", "picture", "img", "canvas", "svg", "object", "embed", "video", "audio"]);
  const MAX_SLOT_WALK = 160, MAX_SLOT_ANCESTORS = 3;
  // The measured three-card MSN sponsored river has 771 composed nodes.
  // Only its exact paid-only structure may use this larger physical bound.
  const MAX_PAID_RIVER_WALK = 1024;
  // Observed nativead slots have 238 nodes and their own Sponsored field.
  // This bound follows that independent paid qualification, never a brand.
  const MAX_PAID_NATIVE_WALK = 320;
  const KNOWN_AD_COMPONENTS = new Set(["amp-ad", "amp-sticky-ad"]);
  const essentialText = /^(?:log[ -]?in|sign[ -]?in|sign[ -]?up|my account|menu|search|cart|shopping cart|basket|checkout|check out|add to (?:cart|bag|basket)|subscribe|manage subscription|newsletter|donate|support us|(?:your )?privacy choices|cookie settings|(?:accept|reject) cookies|opt out)(?:\s|$|[(:])/i;
  const essentialHref = /\/(?:login|log-in|signin|sign-in|register|account|checkout|cart|basket|search|subscribe|subscription|donate|privacy|privacy-choices|consent)(?:[/?#]|$)/i;
  const ignSite = /(?:^|\.)ign\.com$/i.test(root.location?.hostname || "");
  // Open-root discovery is limited to these reviewed MSN component hosts.
  const SHADOW_TAGS = ["entry-point", "me-stripe-tile", "cs-responsive-feed-layout", "cs-feed-layout", "cs-responsive-infopane", "views-native-ad", "above-river-block"];
  const MAX_SHADOW_ROOTS = 128, MAX_SHADOW_NODES = 20000, MAX_SHADOW_ROOT_NODES = 2048, MAX_SHADOW_DEPTH = 24;
  const UI = "data-eg-page-ui";
  const CSS = `
    :host { all: initial; display: block; font: 13px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; color: #1b1f1d; }
    * { box-sizing: border-box; }
    .row { display: flex; align-items: center; flex-wrap: wrap; gap: 6px 10px; padding: 6px 10px; background: #f4f4f0; border: 1px dashed #b8beb6; border-radius: 6px; }
    .label { flex: 1; min-width: 120px; }
    .panel { background: #fff; border: 1px solid #b8beb6; border-radius: 8px; box-shadow: 0 4px 20px #0002; padding: 10px 12px; max-width: 360px; }
    .code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; background: #f4f4f0; padding: 2px 4px; border-radius: 4px; }
    p { margin: 0 0 8px; }
    button { font: inherit; font-weight: 600; border: 1px solid #8a948c; border-radius: 5px; padding: 4px 10px; min-height: 32px; color: #183d2e; background: #fff; cursor: pointer; margin-right: 6px; }
    button:focus-visible { outline: 3px solid #2f6f58; outline-offset: 2px; }
  `;

  let rules = [], scoped = [], site = null, paused = false, observer = null, timer = null;
  let fullScan = false, tasks = [], taskAt = 0;
  const dirtyRoots = new Set();
  // Built-in ad-slot hiding (Chrome build only: core/cosmetic.js is not in the Firefox manifest).
  // Requested at document_start, removed again if this site has it switched off.
  const generic = root.EGCosmeticList || null;
  const procedural = root.EGCosmeticSelectors || null;
  const builtinSelectors = generic ? generic.cssSelectors() : [];
  const builtinQuery = builtinSelectors.join(",");
  const semantic = root.EGSemantic || null;
  // Cards the page labels as promoted follow the same per-site switch as other ad hiding.
  const promoted = root.EGPromoted || null;
  let promotedWanted = true;
  const promotedOn = () => Boolean(promoted) && promotedWanted && !genericPaused && !semanticMuted && !compatibilityActive() && !sensitivePage();
  // "Restore this page" lifts the stylesheet for this load. Discovery backpressure
  // does not undo this independent, browser-enforced CSS policy.
  let genericStyle = null, genericWanted = Boolean(generic), genericPaused = false;
  let styleTarget = null, styleWork = Promise.resolve(), styleError = null, styleQueued = 0;
  const records = new Map();           // node -> record
  const automaticRows = new WeakMap(); // only rows actually created for automatic hide records
  let revealed = new WeakSet();        // shown by the user for this page load
  const protectedHits = new Set();     // rule ids that matched protected structure
  const overbroad = new Set();         // rule ids matching more than MAX_PER_RULE elements
  let indexed = null, importedPolicy = null, hostScoped = null;
  const validScoped = (r) => r && r.kind === "cosmetic" && r.source === "scoped" && typeof r.selector === "string" && typeof r.id === "string" &&
    (!r.program || (procedural && procedural.validProgram(r.program)));
  const genericCounts = new Map(), reviewedCounts = new Map(), genericLimits = new Set();
  let genericVisited = 0;
  const shadowRules = new Map(), composedSlots = new Map(), shadowOnlyRules = new Set(), shadowRoots = new Map(), shadowDirty = new Set(), shadowPins = new Map();
  const shadowQueued = new Map(), shadowReviewQueued = new Map(), shadowScheduled = new Set(), shadowCounts = new Map();
  let shadowVisited = 0, transientScheduled = 0;
  let pick = null, toast = null;
  const documentId = root.crypto && typeof root.crypto.randomUUID === "function" ? root.crypto.randomUUID() : `doc-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  let domGeneration = 0, nextCandidate = 0, semanticMuted = false;
  const candidates = new Map();
  const MAX_CANDIDATES = 24;
  const MAX_CANDIDATE_AGE = 120000;
  const currentHref = () => root.location && typeof root.location.href === "string" ? root.location.href : "";
  let lastHref = currentHref();

  // One top-frame lease shared with the later link guard in Chrome's isolated
  // world. Nothing is stored by the page. The worker owns tab scope and reloads.
  let compatibility = null, compatibilityTimer = null, compatibilityRevision = 0;
  const MAX_COMPATIBILITY_MS = 10 * 60 * 1000;
  function exactOrigin(message) {
    if (root.top !== root) return false;
    try {
      const url = new URL(currentHref());
      return url.protocol === "https:" && !url.username && !url.password && url.origin === message.compatibilityOrigin &&
        url.hostname.replace(/\.$/, "") === message.compatibilityHost;
    } catch { return false; }
  }
  function stopCompatibility() {
    if (!compatibility) return;
    clearTimeout(compatibilityTimer);
    compatibilityTimer = null;
    compatibility = null;
    if (observer && !paused) enqueue(document, true);
  }
  function compatibilityActive() {
    if (!compatibility) return false;
    const now = Date.now();
    if (now < compatibility.started || now >= compatibility.compatibilityUntil || !exactOrigin(compatibility)) stopCompatibility();
    return Boolean(compatibility);
  }
  function updateCompatibility(message, initial = false) {
    if (!message || initial && compatibilityRevision !== 0 || !exactOrigin(message)) return {ok: false};
    const {compatibilityUntil, compatibilityHost, compatibilityOrigin} = message;
    const now = Date.now();
    if (!Number.isSafeInteger(compatibilityUntil) || compatibilityUntil !== 0 &&
        (compatibilityUntil <= now || compatibilityUntil - now > MAX_COMPATIBILITY_MS)) return {ok: false};
    if (!initial) compatibilityRevision++;
    if (compatibilityUntil === 0) stopCompatibility();
    else {
      clearTimeout(compatibilityTimer);
      compatibility = {compatibilityUntil, compatibilityHost, compatibilityOrigin, started: now};
      const lease = compatibility;
      compatibilityTimer = setTimeout(() => { if (compatibility === lease) stopCompatibility(); }, compatibilityUntil - now);
      // Only automatic classification is suspended. User hides, explicitly
      // reviewed model choices and ad-list decisions stay in force.
      for (const record of [...records.values()]) if (record.source === "native" || record.source === "promoted") release(record);
    }
    return {ok: true, compatibilityUntil, compatibilityHost, compatibilityOrigin};
  }

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function uiHost(tag) {
    const node = document.createElement(tag);
    node.setAttribute(UI, "");
    const shadow = node.attachShadow({mode: "closed"});
    shadow.append(element("style", CSS));
    return {node, shadow};
  }

  // Walks out of shadow roots too, so clicks inside the companion's own UI are recognized.
  const inUi = (node) => {
    for (let n = node; n; n = n.parentElement || (n.parentNode && n.parentNode.host) || null) if (n.hasAttribute && n.hasAttribute(UI)) return true;
    return false;
  };

  /** Never hide page structure, media, forms or editors, or anything containing them or focus. */
  function safe(node, adShell = false, automatic = false, reviewed = false, disclosureButton = null) {
    if (!node.isConnected || !node.parentElement || inUi(node)) return false;
    if (PROTECTED_TAGS.has(node.localName) || protectedRole(node) || editable(node) || essentialLink(node) || (automatic && (unknownComponent(node) || node.assignedSlot))) return false;
    if (document.activeElement && document.activeElement !== document.body && node.contains(document.activeElement)) return false;
    let depth = 0;
    for (let parent = node.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
      if (++depth > MAX_GENERIC_DEPTH || PROTECTED_CONTEXT.has(parent.localName) || editable(parent) || essentialLink(parent) || (automatic && (unknownComponent(parent) || parent.assignedSlot)) ||
          (!adShell && (parent.localName === "header" || parent.localName === "footer" || roleTokens(parent).some(r => r === "banner" || r === "contentinfo"))) ||
          contextRole(parent)) return false;
    }
    if (node.children.length > MAX_WALK) return false;
    const stack = Array.from(node.children);
    let seen = 0;
    while (stack.length) {
      const child = stack.pop();
      if (++seen > MAX_WALK) return false;
      // A verified ad-only shell may contain a dedicated ad frame or its
      // dismiss button. Arbitrary iframes, players, checkout and login controls
      // retain exactly the same protection as manual rules.
      if (adShell && reviewed && ownedAutomaticRow(child, node)) continue;
      if (adShell && generic && (generic.adFrame(child) || generic.adClose(child))) continue;
      if ((PROTECTED_INSIDE.has(child.localName) && child !== disclosureButton) || protectedRole(child) || editable(child) || essentialLink(child) || (automatic && unknownComponent(child))) return false;
      const children = child.children;
      if (children.length + stack.length + seen > MAX_WALK) return false;
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
    }
    return true;
  }
  const roleTokens = n => String(n.getAttribute("role") || "").toLowerCase().split(/\s+/);
  const protectedRole = n => roleTokens(n).some(r => PROTECTED_ROLES.has(r));
  // An ad leaf may sit inside main or a reviewed header; never hide a
  // control, editor or navigation branch inside either context.
  const contextRole = n => roleTokens(n).some(r => PROTECTED_ROLES.has(r) && !["main", "banner", "contentinfo"].includes(r));
  const editable = (n) => n.isContentEditable === true || (n.getAttribute("contenteditable") !== null && n.getAttribute("contenteditable") !== "false");
  const unknownComponent = n => Boolean(n.shadowRoot) || (n.localName.includes("-") && !KNOWN_AD_COMPONENTS.has(n.localName));
  function smallText(node, max = 256, maxNodes = 64) {
    const stack = [node]; let text = "", seen = 0;
    while (stack.length) {
      const n = stack.pop();
      if (++seen > maxNodes) return null;
      if (n.nodeType === 3) {
        if (n.length > max - text.length) return null;
        text += n.data ?? n.textContent ?? "";
        if (text.length > max) return null;
      } else if (n.nodeType === 1 && !SLOT_INERT.has(n.localName)) {
        if (unknownComponent(n)) return null;
        const children = n.childNodes || [];
        if (children.length + stack.length + seen > maxNodes) return null;
        for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
      }
    }
    return text;
  }
  // Not all navigation, account and purchase controls are actual buttons or
  // descendants of <nav>; preserve labelled links and explicitly named routes.
  function essentialLink(n) {
    if (n.localName !== "a" && !roleTokens(n).some(r => r === "link" || r === "button")) return false;
    const href = n.getAttribute("href") || "";
    if (href.length > 4096 || essentialHref.test(href)) return true;
    const label = n.getAttribute("aria-label") || n.getAttribute("title") || smallText(n);
    return label === null || label.length > 4096 || essentialText.test(label.trim().replace(/\s+/g, " "));
  }

  // IGN's observed paid feed card has a disclosure button, not a purchase or
  // playback control. Exempt only that button from the native-card veto; the
  // normal bounded walk still checks every descendant and all other controls.
  function ignDisclosureButton(node) {
    const host = root.location?.hostname || site;
    if (!ignSite || !node.matches("div.content-item.promoted-item") || node.children.length !== 1) return null;
    const link = node.children[0];
    if (!link.matches("a.item-body")) return null;
    try {
      const url = new URL(link.getAttribute("href") || "", currentHref());
      if (url.protocol !== "https:" || url.hostname !== host || !url.pathname.startsWith("/articles/")) return null;
    } catch { return null; }
    const stack = [link]; let button = null, seen = 0;
    while (stack.length) {
      const child = stack.pop();
      if (++seen > MAX_SLOT_WALK || child.children.length + stack.length + seen > MAX_SLOT_WALK) return null;
      if (child.localName === "button") { if (button) return null; button = child; }
      for (const n of child.children) stack.push(n);
    }
    if (!button) return null;
    const inner = button.parentElement, outer = inner?.parentElement;
    if (!button.matches("button.sponsor-disclosure") || button.getAttribute("type") !== "button" ||
        ["role", "form", "formaction", "aria-label", "title"].some(name => button.hasAttribute(name)) ||
        inner?.localName !== "object" || inner.getAttribute("title") !== "Sponsored" || inner.children.length !== 1 ||
        outer?.localName !== "object" || ![...outer.classList].includes("item-more-data") || outer.getAttribute("title") !== "Disclosure" || outer.children.length !== 1 ||
        [inner, outer].some(n => n.hasAttribute("data") || n.hasAttribute("type")) || smallText(button, 80, 20)?.trim() !== "Promoted") return null;
    return button;
  }
  const nativeCardSafe = node => safe(node, false, true, false, ignDisclosureButton(node));

  // No layout read for ordinary content. Called only beside a known ad marker,
  // after checking that the wrapper has no other branches or material text.
  const materialBackground = value => Boolean(value && String(value).trim().toLowerCase() !== "none");
  function shellAppearance(node, measureReservation = false) {
    const pixels = value => /^\d+(?:\.\d+)?px$/.test(value || "") && parseFloat(value) > 50;
    if (materialBackground(node.style?.getPropertyValue("background-image"))) return {clear: false, reserved: false};
    const known = generic.slotMarker(node) || pixels(node.style?.getPropertyValue("height")) || pixels(node.style?.getPropertyValue("min-height"));
    if (typeof root.getComputedStyle !== "function" || generic.adFrame(node)) return {clear: true, reserved: known};
    try {
      const s = root.getComputedStyle(node);
      return {clear: !materialBackground(s.backgroundImage), reserved: known || (measureReservation && (pixels(s.minHeight) || pixels(s.height)))};
    } catch { return {clear: false, reserved: false}; }
  }

  /** Verify an ad reservation structurally, not just by a class substring or
   * by a currently blank grid cell. Never swallow another content branch. */
  function adOnlyShell(node, anchor = node, reviewed = false) {
    if (!generic || !node || !anchor || !node.contains(anchor) || !SLOT_CONTAINERS.has(node.localName) ||
        !(reviewed || generic.slotMarker(anchor))) return false;
    if (node !== anchor) {
      let branch = anchor;
      for (let depth = 0; branch && branch.parentElement !== node && depth < MAX_SLOT_ANCESTORS; depth++) branch = branch.parentElement;
      if (!branch || branch.parentElement !== node || node.children.length > MAX_SLOT_WALK) return false;
      for (const c of node.children) {
        if (reviewed && ownedAutomaticRow(c, node)) continue;
        if (c === branch || SLOT_INERT.has(c.localName) || generic.slotMarker(c) || generic.adClose(c)) continue;
        if (c.children.length || !generic.slotLabel(smallText(c, 100, 8))) return false;
      }
    }
    const stack = [node]; let walked = 0, label = "", textUnits = 0;
    while (stack.length) {
      const c = stack.pop();
      if (++walked > MAX_SLOT_WALK) return false;
      if (c.nodeType === 3) {
        if (c.length > 2048 - textUnits) return false;
        const value = String(c.data ?? c.textContent ?? "");
        if ((textUnits += value.length) > 2048) return false;
        const t = value.trim();
        if (t) { if (label.length + t.length > 100) return false; label += ` ${t}`; }
        continue;
      }
      if (c.nodeType !== 1 || SLOT_INERT.has(c.localName)) continue;
      if (reviewed && ownedAutomaticRow(c, node)) continue;
      if (generic.adFrame(c) || generic.adClose(c)) continue;
      if (c.localName === "iframe" || c.localName === "frame" || PROTECTED_TAGS.has(c.localName) ||
          SLOT_NON_AD_CONTENT.has(c.localName) || protectedRole(c) || editable(c) || unknownComponent(c) || materialBackground(c.style?.getPropertyValue("background-image")) ||
          /\b(?:sign[ -]?in|log[ -]?in|checkout|cart|search|navigation|menu)\b/i.test(c.getAttribute("aria-label") || "") ||
          (c.localName === "a" && c.hasAttribute("href"))) return false;
      const children = c.childNodes || [];
      if (children.length + stack.length + walked > MAX_SLOT_WALK) return false;
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
    }
    return !label.trim() || generic.slotLabel(label);
  }

  function ownsDisplay(record) {
    return record.node.style.getPropertyValue("display") === "none" && record.node.style.getPropertyPriority("display") === "important";
  }

  // A reviewed empty reservation may already contain our reversible review
  // row for a child. Ignore ONLY the owned row, never its underlying DOM,
  // a manual row, a user-revealed record or a page-supplied lookalike.
  function ownedAutomaticRow(row, shell) {
    const record = automaticRows.get(row);
    return Boolean(record && records.get(record.node) === record && record.placeholder === row && record.hidden && ownsDisplay(record) &&
      row.parentElement === record.node.parentElement && shell.contains(record.node));
  }

  function setHidden(record, hidden) {
    if (hidden) {
      revealed.delete(record.node);
      record.display = record.node.style.getPropertyValue("display");
      record.priority = record.node.style.getPropertyPriority("display");
      record.node.style.setProperty("display", "none", "important");
    } else {
      revealed.add(record.node);
      restoreDisplay(record);
    }
    record.hidden = hidden;
    if (record.label) {
      record.label.textContent = hidden ? (record.source === "native" || record.source === "model" ? "Paid placement hidden on this page." : record.source === "generic" ? "Hidden by an imported ad rule." : record.source === "scoped" ? "Hidden by a rule for this site." : "Hidden by your rule for this site.") : "Shown for this page load.";
      record.button.textContent = hidden ? "Show" : "Hide again";
      record.button.setAttribute("aria-expanded", String(!hidden));
    }
  }

  function restoreDisplay(record) {
    if (!ownsDisplay(record)) return;
    if (record.display) record.node.style.setProperty("display", record.display, record.priority);
    else record.node.style.removeProperty("display");
  }

  function release(record) {
    if (records.get(record.node) !== record) return;
    restoreDisplay(record);
    if (record.placeholder) { automaticRows.delete(record.placeholder); record.placeholder.remove(); }
    records.delete(record.node);
    if (record.reviewed && record.source === "scoped" && !record.shadow) {
      const count = (reviewedCounts.get(record.ruleId) || 1) - 1;
      if (count > 0) reviewedCounts.set(record.ruleId, count); else reviewedCounts.delete(record.ruleId);
    }
    if (record.shadow) {
      pinShadowDependencies(record.shadow.dependencies, -1);
      const count = (shadowCounts.get(record.ruleId) || 1) - 1;
      if (count > 0) shadowCounts.set(record.ruleId, count); else shadowCounts.delete(record.ruleId);
    }
    if (record.source === "generic") {
      const count = (genericCounts.get(record.ruleId) || 1) - 1;
      if (count > 0) genericCounts.set(record.ruleId, count); else genericCounts.delete(record.ruleId);
    }
  }

  function hide(node, rule) {
    if (records.size >= MAX_RECORDS) return false;
    // Hides from lists add no row to the page; only the user's own rules and reviewed native choices get one.
    if (rule.silent || rule.source === "generic" || rule.source === "scoped") {
      // Obvious empty ad slots do not need an injected review row replacing
      // the advertisement. They are still reversible via Restore or Pause.
      const record = {node, parent: rule.shadow ? node.parentNode : node.parentElement, placeholder: null, label: null, button: null, ruleId: rule.id,
        source: rule.source || "slot", silent: Boolean(rule.silent), anchor: rule.anchor || node, reviewed: Boolean(rule.reviewed),
        seed: rule.seed || null, shadow: rule.shadow || null, hidden: false, display: "", priority: ""};
      records.set(node, record);
      if (record.reviewed && record.source === "scoped" && !record.shadow) reviewedCounts.set(record.ruleId, (reviewedCounts.get(record.ruleId) || 0) + 1);
      if (record.shadow) {
        pinShadowDependencies(record.shadow.dependencies, 1);
        shadowCounts.set(record.ruleId, (shadowCounts.get(record.ruleId) || 0) + 1);
      }
      if (record.source === "generic") genericCounts.set(record.ruleId, (genericCounts.get(record.ruleId) || 0) + 1);
      setHidden(record, true);
      return true;
    }
    const {node: placeholder, shadow} = uiHost("egress-guard-hidden");
    placeholder.style.setProperty("display", "block", "important");
    placeholder.style.setProperty("margin", "6px 0", "important");
    const row = element("div", null, "row");
    const label = element("span", null, "label");
    const button = element("button");
    button.type = "button";
    const record = {node, placeholder, label, button, ruleId: rule.id, source: rule.source || "user", seed: rule.seed || null, fingerprint: rule.fingerprint || null, hidden: false, display: "", priority: ""};
    button.addEventListener("click", () => { if (records.get(node) === record && (record.hidden || (record.source === "native" || record.source === "model" ? nativeCardSafe(node) : safe(node, false, record.source !== "user")))) setHidden(record, !record.hidden); });
    row.append(label, button);
    shadow.append(row);
    node.before(placeholder);
    records.set(node, record);
    if (["native", "model"].includes(record.source)) automaticRows.set(placeholder, record);
    if (record.source === "generic") genericCounts.set(record.ruleId, (genericCounts.get(record.ruleId) || 0) + 1);
    setHidden(record, true);
    return true;
  }

  const activeRules = () => rules.concat(genericWanted && !genericPaused ? scoped : []);
  const indexedOn = () => genericWanted && !genericPaused && indexed && indexed.policy.generic && indexed.rules.size > 0;
  const collapseOn = () => genericWanted && !genericPaused && importedPolicy && importedPolicy.generic;
  const shadowOn = () => !paused && genericWanted && !genericPaused && (shadowRules.size > 0 || composedSlots.size > 0);
  let nextSlot = 0;
  const hiddenAncestor = node => {
    for (let p = node.parentElement, i = 0; p && i < 8; p = p.parentElement, i++) if (records.get(p)?.hidden) return true;
    return false;
  };
  function coveredByCSS(node) {
    // A document USER-origin stylesheet does not penetrate a shadow root.
    if (!genericStyle || !builtinQuery || node.getRootNode?.().host) return false;
    try { return node.matches(builtinQuery); }
    catch { return builtinSelectors.some(s => { try { return node.matches(s); } catch { return false; } }); }
  }
  function collapseSlot(anchor, rule = null) {
    if (!generic) return false;
    const reviewed = Boolean(rule && generic.reviewedSlot?.(root.location?.hostname || site, rule.selector));
    if (!(reviewed || generic.slotMarker(anchor)) || revealed.has(anchor)) return false;
    let target = adOnlyShell(anchor, anchor, reviewed) && safe(anchor, true, true, reviewed) && shellAppearance(anchor).clear ? anchor : null;
    // Only known or reviewed ad-only shells may promote to reserved ancestors.
    if (!rule || reviewed && !generic.matchesScope(root.location?.hostname || site, "bonappetit.com")) for (let p = anchor.parentElement, i = 0; p && i < MAX_SLOT_ANCESTORS; p = p.parentElement, i++) {
      if (!adOnlyShell(p, anchor, reviewed) || !safe(p, true, true, reviewed) || revealed.has(p)) break;
      const appearance = shellAppearance(p, true);
      if (!appearance.clear) break;
      if (appearance.reserved) target = p;
    }
    if (!target) return false;
    if (records.has(target) || hiddenAncestor(target)) return true;
    // Prefer the existing USER-origin sheet to DOM writes for its exact slots.
    if (coveredByCSS(target)) return true;
    if (reviewed && (reviewedCounts.get(rule.id) || 0) >= MAX_REVIEWED_PER_RULE) { genericLimits.add("reviewed-slot-records"); return true; }
    const previous = reviewed && target !== anchor ? records.get(anchor) : null;
    const hidden = hide(target, {...(rule || {id: `slot-${++nextSlot}`, source: "slot"}), silent: true, anchor, reviewed});
    if (hidden && previous?.silent && previous.reviewed && !previous.shadow) release(previous);
    return hidden;
  }

  // Shadow work is deliberately separate from the generic and manual lanes.
  // A root is admitted for discovery/observation, not for arbitrary selectors.
  function treeRoot(node) {
    if (node?.getRootNode) return node.getRootNode();
    for (let n = node; n; n = n.parentNode) if (n.host || !n.parentNode) return n;
    return null;
  }
  const openRoot = host => {
    const scope = host?.shadowRoot;
    return scope?.mode === "open" && scope.host === host ? scope : null;
  };
  const liveShadow = scope => Boolean(scope?.host?.isConnected && openRoot(scope.host) === scope && !inUi(scope.host));
  const shadowParents = node => {
    const parent = node.parentElement || node.parentNode?.host || null;
    const slot = node.assignedSlot;
    return slot && slot !== parent ? [slot, ...(parent ? [parent] : [])] : parent ? [parent] : [];
  };
  function composedContains(target, node) {
    const stack = node ? [node] : [], seen = new Set();
    while (stack.length) {
      const n = stack.pop();
      if (n === target) return true;
      if (seen.has(n)) continue;
      if (seen.size >= MAX_GENERIC_DEPTH) return true; // uncertain focus: preserve
      seen.add(n); stack.push(...shadowParents(n));
    }
    return false;
  }
  function shadowFocused(node) {
    for (let focus = document.activeElement, depth = 0; focus && focus !== document.body; depth++) {
      if (depth >= MAX_SHADOW_DEPTH || composedContains(node, focus)) return true;
      focus = openRoot(focus)?.activeElement || null;
    }
    return false;
  }
  function clearShadowQueues() { shadowQueued.clear(); shadowReviewQueued.clear(); shadowScheduled.clear(); transientScheduled = 0; }
  function clearShadowDiscovery() { shadowRoots.clear(); shadowDirty.clear(); clearShadowQueues(); shadowPins.clear(); }
  function removeShadowScope(scope) {
    shadowRoots.delete(scope); shadowDirty.delete(scope); shadowQueued.delete(scope); shadowReviewQueued.delete(scope); shadowScheduled.delete(scope);
  }
  function pruneShadowRoots() {
    for (const scope of shadowRoots.keys()) if (!liveShadow(scope)) removeShadowScope(scope);
  }
  function shadowCharge(count = 1) {
    if (shadowVisited + count > MAX_SHADOW_NODES) { genericLimits.add("shadow-nodes"); return false; }
    shadowVisited += count; return true;
  }
  function shadowDepth(scope) {
    let depth = 0;
    for (; scope?.host; scope = treeRoot(scope.host)) if (++depth > MAX_SHADOW_DEPTH || !liveShadow(scope)) return 0;
    return depth;
  }
  function enqueueShadow(scope, depth, transient = false) {
    if (!shadowRules.size) return; // document slots only watch verified dependencies
    if (shadowScheduled.has(scope)) return;
    if (transient && transientScheduled >= MAX_SHADOW_ROOTS) return;
    if (transient) transientScheduled++;
    shadowScheduled.add(scope);
    const tag = scope.host.localName;
    const queue = shadowRules.has(tag) || /^(?:consumption-page|cs-super-container|cs-personalized-feed)$/.test(tag) ? shadowReviewQueued : shadowQueued;
    queue.set(scope, {kind: "shadow", scope, depth, transient, stack: [{node: scope, at: 0}], visited: 0, ruleAt: 0, matches: null, at: 0});
  }
  const discoveryOnly = scope => !shadowPins.has(scope) && !shadowRules.has(scope.host.localName);
  function reserveShadowCapacity(missing, required) {
    const excess = missing - (MAX_SHADOW_ROOTS - shadowRoots.size);
    if (excess <= 0) return true;
    genericLimits.add("shadow-roots");
    const evict = [];
    for (const scope of shadowRoots.keys()) {
      if (discoveryOnly(scope) && !required.has(scope)) evict.push(scope);
      if (evict.length === excess) break;
    }
    // Prefer live hide dependencies over completed, unpinned feed roots.
    if (evict.length < excess) for (const scope of shadowRoots.keys()) {
      if (!shadowPins.has(scope) && !required.has(scope) && !evict.includes(scope) &&
          !shadowQueued.has(scope) && !shadowReviewQueued.has(scope) && !shadowDirty.has(scope)) evict.push(scope);
      if (evict.length === excess) break;
    }
    if (evict.length !== excess) return false;
    for (const scope of evict) removeShadowScope(scope);
    return true;
  }
  function registerShadow(host, depth, schedule = true) {
    const scope = openRoot(host);
    if (!shadowOn() || !liveShadow(scope)) return false;
    if (depth === undefined) depth = shadowDepth(scope);
    if (!depth || depth > MAX_SHADOW_DEPTH) { genericLimits.add("shadow-depth"); return false; }
    const fresh = !shadowRoots.has(scope);
    if (fresh) {
      if (shadowRoots.size >= MAX_SHADOW_ROOTS) {
        genericLimits.add("shadow-roots");
        if (!shadowRules.has(host.localName)) {
          // Discover through unretained roots; hides require observed dependencies.
          enqueueShadow(scope, depth, true);
          return false;
        }
        if (!reserveShadowCapacity(1, new Set([scope]))) return false;
      }
      shadowRoots.set(scope, depth);
    }
    if (fresh || schedule) enqueueShadow(scope, depth);
    return true;
  }
  // A reviewed match may depend on nested open roots or a composed ancestor
  // outside its own query root. Verify first, then reserve all observation
  // dependencies atomically; never hide when any cannot be watched. Pin them
  // only for the lifetime of the corresponding reversible hide record.
  function reserveShadowDependencies(dependencies) {
    const missing = [];
    for (const scope of dependencies) {
      if (!liveShadow(scope)) return false;
      if (!shadowRoots.has(scope)) {
        const depth = shadowDepth(scope);
        if (!depth) { genericLimits.add("shadow-depth"); return false; }
        missing.push([scope, depth]);
      }
    }
    if (!reserveShadowCapacity(missing.length, dependencies)) return false;
    for (const [scope, depth] of missing) { shadowRoots.set(scope, depth); enqueueShadow(scope, depth); }
    return true;
  }
  function pinShadowDependencies(dependencies, delta) {
    for (const scope of dependencies || []) {
      const count = (shadowPins.get(scope) || 0) + delta;
      if (count > 0) shadowPins.set(scope, count); else shadowPins.delete(scope);
    }
  }
  function dirtyShadow(scope) {
    if (!shadowOn()) return;
    for (const record of records.values()) if (record.shadow?.dependencies.has(scope)) record.shadow.dirty = true;
    // A mutation in an ad card's own root can change its enclosing feed
    // root's reservation. Recheck those registered ancestor roots too.
    for (let depth = 0; scope?.host && depth < MAX_SHADOW_DEPTH; depth++, scope = treeRoot(scope.host)) {
      if (shadowRoots.has(scope)) shadowDirty.add(scope);
    }
    if (shadowDirty.size && timer === null) timer = setTimeout(scan, 150);
  }
  const linkLike = n => n.localName === "a" || roleTokens(n).some(r => r === "link" || r === "button");
  function shadowLinkSafe(link) {
    const href = link.getAttribute("href") || "", label = link.getAttribute("aria-label") || link.getAttribute("title") || "";
    if (href.length > 4096 || essentialHref.test(href) || label.length > 4096 || essentialText.test(label.trim())) return false;
    // Split labels and slotted text also count; never read unbounded
    // textContent (which can include script/style text outside the walk).
    let text = "";
    const stack = [link], seen = new Set();
    while (stack.length) {
      const c = stack.pop();
      if (seen.has(c)) continue;
      if (seen.size >= MAX_SLOT_WALK || !shadowCharge()) return false;
      seen.add(c);
      if (c.nodeType === 3) {
        if (c.length > 2048 - text.length) return false;
        text += c.data ?? c.textContent ?? "";
        if (text.length > 2048) return false;
      } else if (c.nodeType === 1 && !SLOT_INERT.has(c.localName)) {
        const lists = [c.childNodes || [], openRoot(c)?.childNodes || []];
        if (c.localName === "slot" && c.assignedNodes) { try { lists.push(c.assignedNodes()); } catch { return false; } }
        for (let k = lists.length - 1; k >= 0; k--) {
          const list = lists[k];
          if (list.length + stack.length + seen.size > MAX_SLOT_WALK) return false;
          for (let i = list.length - 1; i >= 0; i--) stack.push(list[i]);
        }
      }
    }
    return !essentialText.test(text.trim().replace(/\s+/g, " "));
  }
  function shadowSafe(node, empty, dependencies, allowBannerRole = false, maxNodes = MAX_SLOT_WALK, paidNative = false) {
    if (!node?.isConnected || !node.parentNode || inUi(node) || shadowFocused(node)) return false;
    const depend = c => { const scope = treeRoot(c); if (scope?.host) dependencies.add(scope); };
    depend(node);
    const parents = shadowParents(node), seenParents = new Set();
    let feedNavigation = null;
    while (parents.length) {
      const parent = parents.pop();
      if (seenParents.has(parent) || parent === document.body || parent === document.documentElement) continue;
      // MSN marks the whole measured feed as navigation. Only an already
      // qualified native paid child may remain separate from that container;
      // the navigation itself and every other interactive ancestor stay.
      const feedAncestor = paidNative && !feedNavigation && parent.matches('div.desktop-feed[role="navigation"]');
      if (seenParents.size >= MAX_GENERIC_DEPTH || !shadowCharge() || PROTECTED_CONTEXT.has(parent.localName) || editable(parent) || linkLike(parent) || contextRole(parent) && !feedAncestor) return false;
      if (feedAncestor) feedNavigation = parent;
      seenParents.add(parent); depend(parent); parents.push(...shadowParents(parent));
    }
    // Inspect light, open-shadow and slotted content. Unknown components,
    // protected controls and essential links veto automatic hiding.
    const stack = [node], seen = new Set(), links = [];
    let label = "", textUnits = 0;
    while (stack.length) {
      const c = stack.pop();
      if (seen.has(c)) continue;
      if (seen.size >= maxNodes || !shadowCharge()) return false;
      seen.add(c);
      if (c.nodeType === 3) {
        if (c.length > 2048 - textUnits) return false;
        const text = String(c.data ?? c.textContent ?? "");
        if ((textUnits += text.length) > 2048) return false;
        const t = text.trim();
        if (empty && t) { if (label.length + t.length > 100) return false; label += ` ${t}`; }
        else if (!empty && t.length <= 65 && essentialText.test(t)) return false;
        continue;
      }
      if (c.nodeType !== 1 || SLOT_INERT.has(c.localName)) continue;
      if (paidNative && c !== node && (c.localName === "article" || c.localName === "cs-responsive-card" || roleTokens(c).includes("article"))) return false;
      if (empty && (generic.adFrame(c) || generic.adClose(c))) continue;
      // Verified non-navigating ad labels.
      if (empty && c.localName === "a" && !c.hasAttribute("href") && !c.hasAttribute("role") && !editable(c) &&
          !c.hasAttribute("form") && !essentialLink(c) && (!c.hasAttribute("tabindex") || c.getAttribute("tabindex") === "-1")) {
        const host = treeRoot(c)?.host?.localName;
        if (host === "ad-unit" && !c.children.length && smallText(c, 40, 8)?.trim() === "Advertise With Us") continue;
        if (host === "display-ads" && c.matches("a.adSlugDisabled") && c.children.length <= 1 &&
            [...c.children].every(n=>n.localName === "span" && !n.children.length && !n.hasAttribute("role") && !n.hasAttribute("aria-label") && !editable(n) && !n.hasAttribute("tabindex")) &&
            generic.slotLabel(smallText(c, 80, 8))) continue;
      }
      const adBannerRole = allowBannerRole && c === node && roleTokens(c).every(r => r === "banner");
      if (PROTECTED_TAGS.has(c.localName) || PROTECTED_INSIDE.has(c.localName) || protectedRole(c) && !adBannerRole || editable(c) ||
          c.localName === "frame" || (empty && (SLOT_NON_AD_CONTENT.has(c.localName) || materialBackground(c.style?.getPropertyValue("background-image")))) ||
          /\b(?:sign[ -]?in|log[ -]?in|checkout|cart|search|navigation|menu)\b/i.test(c.getAttribute("aria-label") || "")) return false;
      if (linkLike(c)) { if (empty || c.getAttribute("role") === "button") return false; links.push(c); }
      const scope = openRoot(c);
      if (c.localName.includes("-") && !scope) return false;
      depend(c);
      if (scope) dependencies.add(scope);
      const lists = [c.childNodes || []];
      if (scope) lists.push(scope.childNodes || []);
      if (c.localName === "slot" && c.assignedNodes) { try { lists.push(c.assignedNodes()); } catch { return false; } }
      for (const children of lists) {
        if (children.length + stack.length + seen.size > maxNodes) return false;
        for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
      }
    }
    return links.every(shadowLinkSafe) && (!empty || !label.trim() || generic.slotLabel(label));
  }
  function shadowBranches(parent) {
    // Do not depend on computed visibility: an inactive or lazy-loaded
    // sibling is not proof that it is an ad. Allow only inert/blank nodes.
    const list = parent.childNodes || [], branches = [];
    if (list.length > MAX_SLOT_WALK || !shadowCharge(list.length)) return null;
    for (const child of list) {
      if (child.nodeType === 1) { if (!SLOT_INERT.has(child.localName)) branches.push(child); }
      else if (child.nodeType === 3) {
        if (child.length > 2048) return null;
        const value = String(child.data ?? child.textContent ?? "");
        if (value.length > 2048 || value.trim()) return null;
      } else if (child.nodeType !== 8) return null;
    }
    return branches;
  }
  function soleTileBranch(scope, inner) {
    // Allow inert stylesheet/template siblings, but no other rendered branch
    // or slotted light content when projecting to the component host.
    const only = (parent, branch) => {
      const children = shadowBranches(parent);
      return children && (branch ? children.length === 1 && children[0] === branch : !children.length);
    };
    if (!only(scope.host, null)) return false;
    for (let branch = inner, depth = 0; branch?.parentNode && depth < MAX_SHADOW_DEPTH; depth++) {
      const parent = branch.parentNode;
      if (!only(parent, branch)) return false;
      if (parent === scope) return true;
      if (parent.localName === "slot" || openRoot(parent)) return false;
      branch = parent;
    }
    return false;
  }
  function soleRiverBranch(scope, inner) {
    if (inner.localName !== "div" || inner.parentNode !== scope || !soleTileBranch(scope, inner)) return false;
    const parts = shadowBranches(inner);
    if (!parts || parts.length !== 2) return false;
    const [heading, view] = parts;
    if (!heading.matches("h2.heading.c4,h2.heading.c1") || smallText(heading, 100, 8)?.trim() !== "Sponsored Content" || !view.matches("views-native-ad.fetched")) return false;
    const viewRoot = openRoot(view), light = shadowBranches(view), contents = viewRoot && shadowBranches(viewRoot);
    if (!light || light.length || !contents || contents.length !== 1 || !contents[0].matches("div.native-ad-container")) return false;
    const cards = shadowBranches(contents[0]);
    return Boolean(cards && cards.length && cards.every(c => c.localName === "responsive-views-ad-card" && openRoot(c)));
  }
  function adBannerOnly(node) {
    const parts = shadowBranches(node);
    return node.matches("div.ad-banner-wrapper") && parts?.some(c => c.matches("div.display-ads-container")) &&
      parts.every(c => c.matches("div.display-ads-container,div.ad-banner-placeholder.shimmer"));
  }
  function paidNativeCard(node) {
    // Populated native cards require their own paid disclosure.
    const stack = [node]; let walked = 0;
    while (stack.length) {
      const c = stack.pop();
      if (++walked > MAX_SLOT_WALK || !shadowCharge()) return false;
      if (c.nodeType !== 1 || SLOT_INERT.has(c.localName)) continue;
      const name = `${c.id || ""} ${c.getAttribute("class") || ""}`;
      if (/(?:attribution|sponsor|ad[-_]?label|disclosure|ad[-_]?badge)/i.test(name)) {
        const label = c.getAttribute("aria-label") || smallText(c, 65, 8);
        if (label && /^(?:sponsored(?: content)?|advertisement|ad|paid (?:placement|promotion))$/i.test(label.trim())) return true;
      }
      const lists = [c.childNodes || [], openRoot(c)?.childNodes || []];
      for (const list of lists) {
        if (list.length + stack.length + walked > MAX_SLOT_WALK) return false;
        for (const child of list) stack.push(child);
      }
    }
    return false;
  }
  function shadowTarget(scope, inner, rule, info) {
    if (!inner?.isConnected || treeRoot(inner) !== scope || (scope !== document && !liveShadow(scope))) return null;
    const accept = (node, empty, appearance = false, allowBannerRole = false, maxNodes = MAX_SLOT_WALK, paidNative = false) => {
      const dependencies = new Set(scope === document ? [] : [scope]);
      return shadowSafe(node, empty, dependencies, allowBannerRole, maxNodes, paidNative) && (!appearance || shellAppearance(node).clear) && reserveShadowDependencies(dependencies) ? {node, dependencies} : null;
    };
    if (info.structure === "msn-banner") return accept(inner, true, true) || (adBannerOnly(inner) ? accept(inner, true, true, true) : null);
    if (info.structure === "rt-slot") {
      const parts = shadowBranches(inner), wrapper = parts?.length === 1 && parts[0];
      const units = wrapper && wrapper.matches(inner.localName === "aside" ? "div.adColumn__content" : "#top_leaderboard_wrapper.leaderboard_wrapper") && shadowBranches(wrapper);
      return units?.length && units.every(c => c.localName === "ad-unit" && openRoot(c)) ? accept(inner, true, true) : null;
    }
    if (info.structure === "river") {
      if (!soleRiverBranch(scope, inner)) return null;
      const host = scope.host, parent = host.parentElement;
      const branches = parent?.localName === "div" && !openRoot(parent) && shadowBranches(parent);
      const target = accept(host, false, false, false, MAX_PAID_RIVER_WALK);
      if (!target) return null;
      if (branches?.length === 1 && branches[0] === host) {
        if (protectedRole(parent) || parent.hasAttribute("tabindex") || parent.hasAttribute("aria-label") || shadowFocused(parent) || !shellAppearance(parent).clear) return null;
        return {...target, node: parent};
      }
      return target;
    }
    if (info.structure === "native-card") {
      if (inner.localName !== "cs-responsive-card" || !openRoot(inner)) return null;
      return accept(inner, true, true) || (paidNativeCard(inner) ? accept(inner, false, true, false, MAX_PAID_NATIVE_WALK, true) : null);
    }
    if (info.paid) {
      if (info.collapseHost && soleTileBranch(scope, inner)) { const target = accept(scope.host, false); if (target) return target; }
      return accept(inner, false);
    }
    if (rule.selector === "#displayAdCard" || rule.selector === 'cs-responsive-card[id^="nativead"]') {
      if (inner.localName !== "cs-responsive-card" || !openRoot(inner)) return null;
    } else if (!SLOT_CONTAINERS.has(inner.localName)) return null;
    return accept(inner, true, true);
  }
  function shadowEntry(scope, rule) {
    if (!rule || !shadowOn() || rule.source !== "scoped") return null;
    if (scope === document) return composedSlots.get(rule.id);
    return liveShadow(scope) && shadowRules.get(scope.host.localName)?.find(entry => entry.rule.id === rule.id && entry.rule.selector === rule.selector);
  }
  function validShadowRecord(record, rule) {
    const {scope, inner, selector} = record.shadow, entry = shadowEntry(scope, rule);
    if (!entry || selector !== rule.selector || record.parent !== record.node.parentNode || !ownsDisplay(record)) return false;
    try {
      const matched = rule.program ? procedural.matchProgram(record.seed, rule.program) : inner.matches(rule.selector) ? inner : null;
      const target = matched === inner && shadowTarget(scope, inner, rule, entry.info);
      if (!target || target.node !== record.node) return false;
      pinShadowDependencies(target.dependencies, 1);
      pinShadowDependencies(record.shadow.dependencies, -1);
      record.shadow.dependencies = target.dependencies;
      record.shadow.dirty = false;
      return true;
    } catch { return false; }
  }
  function hideShadowMatch(scope, rule, info, {node: inner, seed}) {
    if (records.has(inner) || revealed.has(inner) || records.has(scope.host) || revealed.has(scope.host)) return;
    const limit = info.structure === "native-card" || scope === document ? MAX_REVIEWED_PER_RULE : MAX_PER_RULE;
    if ((shadowCounts.get(rule.id) || 0) >= limit) { genericLimits.add("shadow-rule-records"); return; }
    try {
      if (rule.program ? procedural.matchProgram(seed, rule.program) !== inner : !inner.matches(rule.selector)) return;
    } catch { return; }
    const target = shadowTarget(scope, inner, rule, info);
    if (!target) { protectedHits.add(rule.id); return; }
    const {node, dependencies} = target;
    if (records.has(node) || revealed.has(node)) return;
    const parents = shadowParents(node), seen = new Set();
    while (parents.length) {
      const p = parents.pop();
      if (seen.has(p)) continue;
      if (seen.size >= MAX_GENERIC_DEPTH || !shadowCharge() || records.get(p)?.hidden) return;
      seen.add(p); parents.push(...shadowParents(p));
    }
    hide(node, {...rule, seed: seed || inner, silent: true, shadow: {scope, inner, selector: rule.selector, dependencies}});
  }

  function shadowTask(task) {
    const {scope} = task;
    if (!shadowOn() || !liveShadow(scope) || (!task.transient && !shadowRoots.has(scope)) || shadowDirty.has(scope)) return true;
    let consumed = 0;
    while (task.stack.length && consumed < GENERIC_NODES_PER_TASK) {
      const frame = task.stack[task.stack.length - 1], children = frame.node.childNodes || [];
      if (frame.at >= children.length) { task.stack.pop(); continue; }
      const node = children[frame.at++]; consumed++;
      if (++task.visited > MAX_SHADOW_ROOT_NODES) { genericLimits.add("shadow-root-nodes"); return true; }
      if (!shadowCharge()) return true;
      if (node.nodeType !== 1 || inUi(node) || SLOT_INERT.has(node.localName)) continue;
      if (openRoot(node)) registerShadow(node, task.depth + 1);
      if (node.childNodes?.length) {
        if (task.stack.length >= MAX_GENERIC_DEPTH) { genericLimits.add("shadow-depth"); return true; }
        task.stack.push({node, at: 0});
      }
    }
    if (task.stack.length) return false;
    const entries = shadowRules.get(scope.host.localName) || [];
    let matched = 0;
    while (task.ruleAt < entries.length && matched < 4) {
      const {rule, info} = entries[task.ruleAt];
      if (!task.matches) {
        // A bounded traversal first ensures native queries cannot be issued on
        // an unbounded root. Account for query/predicate traversal as well.
        if (!shadowCharge(task.visited * (rule.program ? 2 : 1))) return true;
        let result;
        try {
          if (rule.program) result = procedural.queryProgram(scope, rule.program, MAX_PER_RULE);
          else {
            const nodes = scope.querySelectorAll(rule.selector);
            const limit = info.structure === "native-card" ? MAX_REVIEWED_PER_RULE : MAX_PER_RULE;
            result = {overflow: nodes.length > limit, matches: nodes.length > limit ? [] : Array.from(nodes, node => ({node, seed: node}))};
          }
        } catch { result = {overflow: true, matches: []}; }
        if (result.overflow) { overbroad.add(rule.id); genericLimits.add("shadow-rule-matches"); }
        task.matches = result.matches; task.at = 0;
      }
      while (task.at < task.matches.length && matched++ < 4) hideShadowMatch(scope, rule, info, task.matches[task.at++]);
      if (task.at < task.matches.length) return false;
      task.ruleAt++; task.matches = null;
    }
    return task.ruleAt === entries.length;
  }
  function refreshImported() {
    for (const record of records.values()) if (record.shadow) record.shadow.dirty = true;
    const host = root.location && root.location.hostname || site;
    indexed = generic && generic.genericIndex ? generic.genericIndex(host, currentHref()) : null;
    importedPolicy = indexed ? indexed.policy : null;
    // The worker sends this site's scoped rules with the page's rules; the page's own policy still decides whether
    // they apply at this address. Without them (an older worker or a test), they are found in the page's data.
    if (Array.isArray(hostScoped)) scoped = importedPolicy && importedPolicy.scoped ? hostScoped : [];
    else scoped = generic && generic.scopedRules ? generic.scopedRules(host, undefined, 200, currentHref(), importedPolicy || undefined) : [];
    shadowRules.clear(); composedSlots.clear(); shadowOnlyRules.clear();
    if (importedPolicy?.scoped && generic?.isShadowSite?.(host)) for (const rule of scoped) {
      const info = generic.shadowRule(host, "document", rule.selector);
      if (info && !rule.program) composedSlots.set(rule.id, {rule, info});
    }
    if (importedPolicy?.scoped && generic?.isShadowSite?.(host)) for (const tag of SHADOW_TAGS) {
      const entries = [];
      for (const rule of scoped) {
        const info = generic.shadowRule(host, tag, rule.selector);
        if (info && Boolean(rule.program) === info.paid) {
          entries.push({rule, info});
          if (info.shadowOnly) shadowOnlyRules.add(rule.id);
        }
      }
      if (entries.length) shadowRules.set(tag, entries);
    }
    if (!shadowOn()) clearShadowDiscovery();
    genericLimits.clear();
  }
  function noticeLocation() {
    if (lastHref === currentHref()) return false;
    compatibilityActive();
    lastHref = currentHref(); invalidateCandidates(); refreshImported();
    for (const record of [...records.values()]) if (record.source === "native" || record.source === "model") release(record);
    tasks = []; taskAt = 0; fullScan = true; dirtyRoots.clear(); shadowDirty.clear(); clearShadowQueues();
    enqueue(document, true);
    return true;
  }
  function observe() {
    if (!observer || paused || !document.documentElement) return;
    const options = {childList: true, subtree: true, characterData: true, attributes: true,
      attributeFilter: [...new Set(["class", "id", "hidden", "role", "contenteditable", "aria-label", "title", "href", "type", "autocomplete"].concat(collapseOn() ? ["src", "data-src", "data-ad-slot", "data-ad-unit", "data-google-query-id"] : [], attrNames()))]};
    if (shadowOn()) options.attributeFilter = [...new Set([...options.attributeFilter, "slot", "name", "title", "src", "data-src", "form", "tabindex"])];
    observer.observe(document.documentElement, options);
    if (shadowOn()) for (const scope of shadowRoots.keys()) if (liveShadow(scope)) observer.observe(scope, shadowPins.has(scope) ?
      {...options, attributeFilter: [...options.attributeFilter, "style"]} : options);
    // Watch style-only changes on known collapsed shells, not every animated
    // element of an otherwise clean page.
    for (const record of records.values()) if (record.silent && record.node.isConnected) observer.observe(record.node, {attributes: true, subtree: true, attributeFilter: ["style", "form", "tabindex"]});
    // These attributes can turn a paid disclosure into an associated control
    // or loaded object. Watch only the reviewed native cards that admit it.
    for (const record of records.values()) if ((record.source === "native" || record.source === "model") && ignDisclosureButton(record.node))
      observer.observe(record.node, {attributes: true, subtree: true, attributeFilter: ["form", "formaction", "data"]});
  }
  function enqueue(scope = document, complete = false) {
    if (complete || scope === document || dirtyRoots.size >= MAX_DIRTY_ROOTS) { fullScan = true; dirtyRoots.clear(); }
    else if (!fullScan && scope) {
      for (const existing of dirtyRoots) if (existing.contains && existing.contains(scope)) return;
      for (const existing of dirtyRoots) if (scope.contains && scope.contains(existing)) dirtyRoots.delete(existing);
      dirtyRoots.add(scope);
    }
    if (!paused && timer === null) timer = setTimeout(scan, 150);
  }
  function prepareTasks() {
    const complete = fullScan, scopes = complete ? [document] : [...dirtyRoots].filter((n) => n.isConnected);
    const lightScan = scopes.length || !shadowDirty.size;
    fullScan = false; dirtyRoots.clear();
    clearShadowQueues(); shadowVisited = 0;
    if (shadowOn()) pruneShadowRoots();
    const live = new Map(activeRules().map((r) => [r.id, r]));
    // Checking records is bounded and separate from finding new matches. Workload never restores them en masse.
    for (const record of records.values()) {
      const rule = live.get(record.ruleId) || (indexedOn() ? indexed.rules.get(record.ruleId) : null);
      // Skip clean pinned records.
      if (record.shadow?.dependencies.size && !record.shadow.dirty && rule && record.node.isConnected && record.parent === record.node.parentNode && ownsDisplay(record)) continue;
      tasks.push({kind: "record", record, rule});
    }
    // :has() can change an ancestor outside the mutation's immediate subtree.
    // Schedule each applicable relational rule once for the document, within the
    // same bounded task queue, rather than missing the changed outer container.
    if (lightScan) for (const rule of live.values()) if (rule.relational && !rule.program) tasks.push({kind: "rule", scope: document, rule});
    for (const scope of scopes) {
      for (const rule of live.values()) if (!rule.relational) tasks.push({kind: "rule", scope, rule});
      if (indexedOn() || collapseOn() || shadowOn()) tasks.push({kind: "generic", scope, stack: [{node: scope === document ? document.documentElement : scope, child: -1}], visited: 0});
      // Before the native classifier: what both recognise closes up instead of leaving a review bar.
      if (promotedOn()) tasks.push({kind: "promoted", scope});
      if (semantic && genericWanted && !genericPaused && !semanticMuted && !compatibilityActive()) tasks.push({kind: "native", scope});
    }
    if (!lightScan && shadowDirty.size) for (const {rule} of composedSlots.values()) tasks.push({kind: "rule", scope: document, rule});
    // Site-only procedural work follows CSS/token discovery, sharing the same
    // yielded queue instead of adding a load-time observer or polling loop.
    if (lightScan) for (const rule of live.values()) if (rule.source === "scoped" && rule.program && !shadowOnlyRules.has(rule.id)) tasks.push({kind: "rule", scope: document, rule});
    if (shadowOn()) for (const scope of complete ? shadowRoots.keys() : shadowDirty) {
      if (liveShadow(scope)) registerShadow(scope.host, shadowRoots.get(scope));
    }
    shadowDirty.clear();
  }
  function genericTask(task) {
    if ((!indexedOn() && !collapseOn() && !shadowOn()) || !task.stack.length || (task.scope !== document && !task.scope.isConnected)) return true;
    const discoverShadow = shadowOn() && shadowRules.size > 0;
    let consumed = 0, slotChecks = 0;
    const started = Date.now();
    while (task.stack.length && consumed < GENERIC_NODES_PER_TASK) {
      if (slotChecks >= 8 || (slotChecks && Date.now() - started >= 8)) return false;
      if (records.size >= MAX_RECORDS) { genericLimits.add("hide-records"); return true; }
      if (task.visited >= MAX_GENERIC_NODES) { genericLimits.add("subtree-nodes"); return true; }
      const frame = task.stack[task.stack.length - 1], node = frame.node;
      if (!node || !node.isConnected || inUi(node)) { task.stack.pop(); consumed++; task.visited++; continue; }
      if (frame.child === -1) {
        frame.child = 0; task.visited++; genericVisited++; consumed++;
        if (discoverShadow && openRoot(node)) registerShadow(node, 1);
        if (!records.has(node) && !revealed.has(node)) {
          const classes = node.classList || [];
          if (classes.length > 32) genericLimits.add("class-tokens");
          const matches = indexedOn() ? generic.genericMatches(indexed, node.id || "", classes) : [];
          // Reuse the indexed pass. Do not run an extra document-wide query or
          // style measurement for every element of an otherwise clean page.
          const slot = collapseOn() && (matches.length || node.localName === "iframe" || node.localName === "frame" ||
            node.localName === "amp-ad" || node.localName === "amp-sticky-ad" || node.localName === "ins" ||
            (node.id || "").startsWith("div-gpt-ad") || node.hasAttribute("data-ad-slot") || node.hasAttribute("data-ad-unit") || node.hasAttribute("data-google-query-id"));
          if (slot) slotChecks++;
          if ((slot && (hiddenAncestor(node) || collapseSlot(node))) || (matches.length && coveredByCSS(node))) { /* CSS or an ad-only ancestor already hides this unit; no replacement row */ }
          else if (matches.length && safe(node, false, true)) for (const rule of matches) {
            if ((genericCounts.get(rule.id) || 0) >= MAX_PER_RULE) { genericLimits.add("per-selector-records"); continue; }
            if (hide(node, rule)) break;
          }
          else for (const rule of matches) if (protectedHits.size < 500) protectedHits.add(rule.id);
          // This measured feed is beyond native discovery's document cap.
          // Reuse the existing indexed walk, without widening that cap or
          // admitting arbitrary publisher controls as paid placements.
          if (!records.has(node) && ignSite && semantic && !semanticMuted && !compatibilityActive() && node.localName === "div" && node.matches("div.content-item.promoted-item") && !sensitivePage()) {
            const data = describeCard(node);
            if (data?.classification === "paid-placement" && data.confidence === "high")
              hide(node, {id: `native-${++nextCandidate}`, source: "native", fingerprint: fingerprint(node)});
          }
        }
      }
      const children = node.children || [];
      if (frame.child >= children.length) { task.stack.pop(); continue; }
      if (task.stack.length >= MAX_GENERIC_DEPTH) { genericLimits.add("subtree-depth"); task.stack.pop(); continue; }
      task.stack.push({node: children[frame.child++], child: -1});
    }
    return task.stack.length === 0;
  }
  function scan() {
    timer = null;
    if (paused) return;
    if (observer) observer.disconnect();
    if (taskAt >= tasks.length && !shadowReviewQueued.size && !shadowQueued.size) { tasks = []; taskAt = 0; prepareTasks(); }
    const started = Date.now();
    for (let count = 0; (taskAt < tasks.length || shadowReviewQueued.size || shadowQueued.size) && count < MAX_TASKS_PER_TURN && Date.now() - started < 12; count++) {
      // Revalidate existing records first. Then prioritize newly found exact
      // reviewed roots over remaining light/discovery work, in the same time-
      // sliced scan. Discovery agendas are maps capped with the live roots.
      const agenda = tasks[taskAt]?.kind === "record" ? null : shadowReviewQueued.size ? shadowReviewQueued : taskAt >= tasks.length ? shadowQueued : null;
      if (agenda) {
        const [scope, task] = agenda.entries().next().value;
        if (shadowTask(task)) agenda.delete(scope); else break;
        continue;
      }
      const task = tasks[taskAt++];
      if (task.kind === "record") {
        const {record, rule} = task;
        if (records.get(record.node) !== record) continue;
        if (record.shadow) { if (!validShadowRecord(record, rule)) release(record); continue; }
        if (record.source === "promoted") { if (!record.node.isConnected || !ownsDisplay(record) || !promoted.labelled(record.node)) release(record); continue; }
        const semanticRecord = record.source === "native" || record.source === "model";
        const slotRecord = record.source === "slot";
        const validShell = !record.silent || (record.parent === record.node.parentElement && ownsDisplay(record) && adOnlyShell(record.node, record.anchor, record.reviewed) && shellAppearance(record.node).clear);
        const stillMatches = () => {
          if (!rule) return false;
          if (rule.source === "scoped" && rule.program) return procedural && procedural.matchProgram(record.seed || record.node, rule.program) === record.node;
          try { return (record.reviewed ? record.anchor : record.node).matches(rule.selector); } catch { return false; }
        };
        if (!validShell || !(semanticRecord ? nativeCardSafe(record.node) : safe(record.node, record.silent, record.source !== "user", record.reviewed)) || (record.placeholder && record.placeholder.parentElement !== record.node.parentElement) ||
            (slotRecord ? !collapseOn() : semanticRecord ? record.stale || fingerprint(record.node) !== record.fingerprint : !stillMatches())) release(record);
      } else if (task.kind === "generic") {
        if (!genericTask(task)) { taskAt--; break; }
      } else if (task.kind === "promoted") {
        if (!promotedOn() || (task.scope !== document && !task.scope.isConnected)) continue;
        for (const node of promoted.find(task.scope)) {
          const focused = document.activeElement && document.activeElement !== document.body && node.contains(document.activeElement);
          // No review row: the grid closes up. Restore this page or Pause brings the cards back.
          if (!records.has(node) && !revealed.has(node) && !inUi(node) && !focused) hide(node, {id: "promoted", source: "promoted", silent: true});
        }
      } else if (task.kind === "native") {
        if (semanticMuted || !genericWanted || genericPaused || compatibilityActive() || sensitivePage()) continue;
        for (const node of collectCards(task.scope, true)) {
          if (records.has(node) || revealed.has(node) || !nativeCardSafe(node)) continue;
          const data = describeCard(node);
          if (data && data.classification === "paid-placement" && data.confidence === "high") {
            hide(node, {id: `native-${++nextCandidate}`, source: "native", fingerprint: fingerprint(node)});
          }
        }
      } else {
        const {rule, scope} = task;
        if (scope !== document && !scope.isConnected) continue;
        // A task queued before a setting/rule change cannot resurrect a removed policy.
        if (!activeRules().some((r) => r.id === rule.id && r.selector === rule.selector)) continue;
        const reviewed = rule.source === "scoped" && generic?.reviewedSlot?.(root.location?.hostname || site, rule.selector);
        const limit = reviewed ? MAX_REVIEWED_PER_RULE : MAX_PER_RULE;
        if (!task.matches) {
          if (rule.source === "scoped" && rule.program) {
            if (!procedural) continue;
            const result = procedural.queryProgram(scope, rule.program, MAX_PER_RULE);
            if (result.overflow) { overbroad.add(rule.id); continue; }
            task.matches = result.matches;
          } else {
            try {
              const nodes = scope.querySelectorAll ? scope.querySelectorAll(rule.selector) : [], self = scope.nodeType === 1 && scope.matches(rule.selector);
              if (nodes.length + Number(self) > limit) { overbroad.add(rule.id); continue; }
              task.matches = Array.from(nodes, node => ({node, seed: null}));
              if (self) task.matches.unshift({node: scope, seed: null});
            } catch { continue; }
          }
          task.matchAt = 0; overbroad.delete(rule.id);
        }
        let processed = 0;
        while (task.matchAt < task.matches.length && (!reviewed || (processed < REVIEWED_PER_TASK && (processed === 0 || Date.now() - started < 12)))) {
          const {node, seed} = task.matches[task.matchAt++]; processed++;
          if (revealed.has(node)) continue;
          // Reviewed batches yield; an old query is not permission to hide a
          // node whose selector or content changed in the meantime.
          if (reviewed) { try { if (!node.isConnected || !node.matches(rule.selector)) continue; } catch { continue; } }
          const existing = records.get(node);
          if (existing) {
            // The slot may have remained hidden while its formerly mixed
            // parent lost the other content. Reconsider only reviewed shells.
            if (reviewed && existing.silent && existing.reviewed && !existing.shadow) collapseSlot(node, rule);
            continue;
          }
          const selected = seed ? {...rule, seed} : rule;
          const composed = composedSlots.get(rule.id);
          if (composed) { hideShadowMatch(document, rule, composed.info, {node, seed: seed || node}); continue; }
          if (rule.source === "scoped" && collapseSlot(node, selected)) continue;
          if (rule.source === "scoped" && coveredByCSS(node)) continue;
          if (reviewed) continue; // reviewed reservation acquired other content
          if (!safe(node, false, rule.source === "scoped")) { protectedHits.add(rule.id); continue; }
          hide(node, selected);
        }
        if (task.matchAt < task.matches.length) { taskAt--; break; }
      }
    }
    observe();
    if (taskAt < tasks.length || shadowReviewQueued.size || shadowQueued.size || fullScan || dirtyRoots.size || shadowDirty.size) timer = setTimeout(scan, 32);
  }

  function attrNames() {
    const names = new Set();
    for (const r of activeRules()) {
      for (const m of r.selector.matchAll(/\[([a-z][a-z0-9_:-]*)/g)) names.add(m[1]);
      if (r.program && r.selector.includes(":matches-css(")) names.add("style");
    }
    return [...names].slice(0, 100);
  }

  function onMutations(mutations) {
    if (paused) return;
    const watchedShadow = shadowOn() || shadowRoots.size > 0;
    noticeLocation();
    for (const m of mutations) {
      if (inUi(m.target)) continue;
      if (watchedShadow || shadowOn()) {
        const scope = treeRoot(m.target);
        if (scope?.host) { dirtyShadow(scope); continue; }
      }
      const target = m.target.nodeType === 1 ? m.target : m.target.parentElement;
      if (!target) continue;
      const changes = (node) => node === target || node.contains(target) || (m.type === "attributes" && target.contains(node)) ||
        [...(m.addedNodes || []), ...(m.removedNodes || [])].some((n) => n === node || n.contains && n.contains(node));
      for (const c of candidates.values()) if (changes(c.node)) c.stale = true;
      for (const record of records.values()) if ((record.source === "native" || record.source === "model") && changes(record.node)) record.stale = true;
      if (watchedShadow || shadowOn()) for (const record of records.values()) if (record.shadow &&
        (!record.node.isConnected || composedContains(record.node, target) ||
          (m.type === "attributes" && composedContains(target, record.node)) ||
          [...(m.addedNodes || []), ...(m.removedNodes || [])].some(n => composedContains(n, record.node) || composedContains(record.node, n)))) record.shadow.dirty = true;
      // Preserve scoped/sibling/nth selectors by scanning the changed node's parent subtree.
      enqueue(target.parentElement || target);
    }
  }

  function setRules(list, reportStatus = true) {
    noticeLocation();
    rules = Array.isArray(list) ? list.filter((r) => r && r.kind === "cosmetic" && typeof r.selector === "string" && typeof r.id === "string") : [];
    protectedHits.clear();
    applyGeneric(); // Recovery broadcasts retry a previously rejected stylesheet operation.
    if (!observer && (rules.length || scoped.length || indexedOn() || collapseOn() || shadowOn() || semantic || promoted) && typeof root.MutationObserver === "function") observer = new root.MutationObserver(onMutations);
    tasks = []; taskAt = 0; fullScan = true; dirtyRoots.clear(); shadowDirty.clear(); clearShadowQueues();
    clearTimeout(timer); timer = null;
    scan();
    if (reportStatus) return status();
  }

  function applyGeneric() {
    const on = Boolean(generic) && genericWanted && !genericPaused;
    if (chromeStyle && generic) {
      if (styleTarget === on && (styleQueued > 0 || !styleError)) return;
      styleTarget = on;
      styleQueued++;
      // Only the worker can insert a USER-origin sheet. No distinctive style element is
      // exposed in Chrome's shared page DOM and content cannot submit arbitrary CSS.
      styleWork = styleWork.then(async () => {
        try {
          const reply = await B.runtime.sendMessage({type: "cosmetic-style", on});
          if (!reply || reply.ok !== true || reply.on !== on) throw new Error("The built-in stylesheet could not be applied.");
          genericStyle = on ? {remote: true} : null; styleError = null;
        } catch (e) { styleError = String(e && e.message || e); }
        finally { styleQueued--; }
      });
      return;
    }
    if (on && !genericStyle) {
      genericStyle = document.createElement("style");
      genericStyle.setAttribute(UI, "");
      genericStyle.textContent = generic.stylesheet();
      (document.head || document.documentElement).append(genericStyle);
    } else if (!on && genericStyle) {
      genericStyle.remove();
      genericStyle = null;
    }
  }

  function setGeneric(on, reportStatus = true) {
    genericWanted = Boolean(on); promotedWanted = Boolean(on); applyGeneric();
    if (!promotedWanted) for (const record of [...records.values()]) if (record.source === "promoted") release(record);
    if (!genericWanted) {
      // Whole-site Pause uses this same switch. Previously selected semantic hides
      // must not survive a user action that restores this site's automatic hiding.
      if (observer) observer.disconnect();
      for (const record of [...records.values()]) if (["native", "model", "generic", "scoped", "slot"].includes(record.source)) release(record);
      clearShadowDiscovery();
      invalidateCandidates(); observe();
    }
    enqueue(document, true);
    if (reportStatus) return status();
  }

  /** Ad slots the built-in stylesheet hides right now (counted only when the popup asks). */
  function genericCount() {
    if (!genericStyle) return 0;
    let count = 0;
    for (const selector of builtinSelectors) { try { count += document.querySelectorAll(selector).length; } catch {} }
    return count;
  }

  let pausedReason = "";
  function restorePage(reason = "Restored for this page load.") {
    paused = true; pausedReason = reason;
    if (observer) observer.disconnect();
    clearTimeout(timer); timer = null;
    tasks = []; taskAt = 0; fullScan = false; dirtyRoots.clear(); clearShadowDiscovery();
    invalidateCandidates();
    for (const record of [...records.values()]) release(record);
    revealed = new WeakSet();
    applyGeneric();
    return status();
  }

  function resume() { paused = false; pausedReason = ""; genericPaused = false; semanticMuted = false; applyGeneric(); fullScan = true; scan(); return status(); }

  function status() {
    noticeLocation();
    const values = [...records.values()];
    return {
      site, paused, reason: pausedReason, rules: rules.length,
      compatibilityUntil: compatibilityActive() ? compatibility.compatibilityUntil : 0,
      hidden: values.filter((r) => r.hidden).length, shown: values.filter((r) => !r.hidden).length,
      protectedRules: [...protectedHits], overbroadRules: [...overbroad], picking: Boolean(pick),
      generic: generic ? {available: true, on: Boolean(genericStyle), wanted: genericWanted, slots: genericCount(), error: styleError, pending: styleQueued > 0, scopedRules: scoped.length} : {available: false},
      imported: {genericRules: indexed ? indexed.rules.size : 0, scopedRules: scoped.length,
        genericEnabled: Boolean(importedPolicy && importedPolicy.generic && genericWanted && !genericPaused),
        scopedEnabled: Boolean(importedPolicy && importedPolicy.scoped && genericWanted && !genericPaused),
        exceptionSteps: importedPolicy ? importedPolicy.exceptionSteps : 0,
        exceptionBudgetExhausted: Boolean(importedPolicy && importedPolicy.exceptionBudgetExhausted),
        sourceExemptions: importedPolicy ? [...importedPolicy.sourceExemptions] : [],
        degradedFamilies: importedPolicy ? [...importedPolicy.degradedFamilies] : [],
        reasons: importedPolicy ? [...importedPolicy.reasons] : [], limits: [...genericLimits], visited: genericVisited,
        ...(shadowRules.size || composedSlots.size ? {shadowRoots: shadowRoots.size, shadowVisited} : {})},
      semantic: {available: Boolean(semantic), hidden: values.filter((r) => r.hidden && (r.source === "native" || r.source === "model")).length, paused: semanticMuted, documentId, domGeneration},
      workPending: taskAt < tasks.length || shadowReviewQueued.size > 0 || shadowQueued.size > 0 || fullScan || dirtyRoots.size > 0 || shadowDirty.size > 0,
    };
  }

  // ---- Bounded native-ad candidates --------------------------------------------------------
  const CARD_TAGS = new Set(["article", "li", "div", "section"]);
  const TEXT_SKIP = new Set(["script", "style", "noscript", "template", "form", "input", "textarea", "select", "iframe", "svg"]);
  function textOf(node, maxChars = 1200, maxNodes = 160) {
    const stack = [node]; let text = "", seen = 0;
    while (stack.length) {
      const n = stack.pop();
      if (++seen > maxNodes) return {text: text.trim(), overflow: true};
      if (n.nodeType === 3) { text += ` ${n.textContent || ""}`; if (text.length > maxChars) return {text: text.slice(0, maxChars).trim(), overflow: true}; }
      else if (n.nodeType === 1 && !inUi(n) && !TEXT_SKIP.has(n.localName) && !editable(n) && !protectedRole(n)) stack.push(...[...n.childNodes].reverse());
    }
    return {text: text.replace(/\s+/g, " ").trim(), overflow: false};
  }
  function fingerprint(node) {
    const value = textOf(node);
    const stack = [node], structure = []; let seen = 0;
    while (stack.length && seen++ < 160) {
      const n = stack.pop();
      if (n.nodeType !== 1 || inUi(n) || TEXT_SKIP.has(n.localName) || editable(n)) continue;
      structure.push([n.localName, n.getAttribute("role"), n.getAttribute("aria-label"), n.getAttribute("href"), n.className || ""]);
      stack.push(...n.children);
    }
    return JSON.stringify([node.id || "", value.overflow, value.text, structure]);
  }
  function sensitivePage() {
    if (!semantic) return "Native-ad classification is unavailable.";
    if (semantic.sensitiveLocation(currentHref())) return "Classification is disabled on account, message, payment, medical and other sensitive pages.";
    try { if (document.querySelector('input[type="password"], input[autocomplete="current-password"], input[autocomplete="new-password"]')) return "Classification is disabled on pages with password fields."; } catch { /* no usable document */ }
    return null;
  }
  function peers(node) {
    if (!node.parentElement) return 0;
    const classes = [...node.classList].filter((c) => !c.startsWith("eg-"));
    return [...node.parentElement.children].slice(0, 100).filter((n) => n !== node && n.localName === node.localName &&
      (node.localName === "article" || node.localName === "li" || classes.some((c) => n.classList.includes ? n.classList.includes(c) : n.classList.contains(c)))).length;
  }
  function describeCard(node) {
    const value = textOf(node);
    if (value.overflow || value.text.length < 12 || !CARD_TAGS.has(node.localName)) return null;
    const stack = [node], disclosures = [], relations = new Set(); let seen = 0, hasLink = false, nestedCards = 0;
    while (stack.length && seen++ < 160) {
      const n = stack.pop();
      if (n.nodeType !== 1 || inUi(n) || TEXT_SKIP.has(n.localName) || editable(n)) continue;
      if (n !== node && (["article", "li"].includes(n.localName) || /(?:^|\s)(?:article|listitem)(?:\s|$)/.test(n.getAttribute("role") || ""))) nestedCards++;
      const label = n.getAttribute("aria-label") || "";
      // Headlines are not disclosures: an article entitled "Sponsored" is an ordinary article.
      let heading = false;
      for (let a = n; a && a !== node.parentElement; a = a.parentElement) if (/^h[1-6]$/.test(a.localName)) { heading = true; break; }
      if (!heading && semantic.disclosure(label)) disclosures.push(label);
      const inside = [...n.children]; let checked = 0;
      while (!heading && inside.length && checked++ < 20) { const child = inside.pop(); if (/^h[1-6]$/.test(child.localName)) heading = true; else inside.push(...child.children); }
      if (!heading && ["span", "small", "a", "label", "div", "p"].includes(n.localName)) {
        const short = textOf(n, 80, 20);
        if (!short.overflow && semantic.disclosure(short.text)) disclosures.push(short.text);
      }
      if (n.localName === "a" && n.hasAttribute("href")) {
        hasLink = true;
        try {
          const dest = new URL(n.getAttribute("href"), currentHref() || `https://${site || "invalid.example"}/`);
          const own = root.location && root.location.hostname || site;
          if (/^https?:$/.test(dest.protocol)) relations.add(dest.hostname === own ? "same-host" : "other-host");
        } catch { /* only a relationship, never a URL, leaves this adapter */ }
      }
      stack.push(...n.children);
    }
    const structure = {tag: node.localName, repeatedPeers: peers(node), hasLink, textLength: value.text.length, nestedCards};
    const protectedNode = !nativeCardSafe(node);
    const result = semantic.classify({disclosures, structure, protected: protectedNode});
    return {
      kind: "card", disclosures: [...new Set(disclosures)].slice(0, 4).map((s) => s.slice(0, 80)),
      accessibleLabel: semantic.sanitizeText(node.getAttribute("aria-label") || "", 160), structure,
      destinationRelation: relations.size > 1 ? "mixed" : [...relations][0] || "none",
      classification: result.category, confidence: result.confidence,
      // Protected cards never export their text. No form values, attributes or URL values are exported.
      ...(protectedNode ? {} : {text: semantic.sanitizeText(value.text, 400)}),
    };
  }
  function collectCards(scope, disclosuresOnly = false) {
    if (!semantic) return [];
    const found = new Set(), stack = [scope]; let seen = 0, considered = 0;
    while (stack.length && seen++ < 2000 && found.size < MAX_CANDIDATES) {
      const n = stack.pop();
      if (n.nodeType !== 1 && n !== document) continue;
      if (n.nodeType === 1 && (inUi(n) || TEXT_SKIP.has(n.localName) || editable(n) || n.hidden || n.style.getPropertyValue("display") === "none")) continue;
      if (n.nodeType === 1 && CARD_TAGS.has(n.localName) && peers(n) >= 1 && !records.has(n) && !revealed.has(n)) {
        if (++considered > 100) break;
        const data = describeCard(n);
        // Prefer card boundaries over a repeated column/feed that mixes several cards.
        if (data && !data.structure.nestedCards && (!disclosuresOnly || data.classification === "paid-placement")) { found.add(n); continue; }
      }
      stack.push(...[...n.children].reverse());
    }
    return [...found];
  }
  function invalidateCandidates() { candidates.clear(); domGeneration++; }
  function semanticCandidates() {
    noticeLocation();
    invalidateCandidates();
    const disabledReason = paused ? "Hiding is paused for this page." : sensitivePage();
    const response = {ok: true, documentId, domGeneration, site, candidates: []};
    if (disabledReason) return {...response, disabledReason};
    for (const node of collectCards(document)) {
      const data = describeCard(node);
      if (!data) continue;
      const id = `c${++nextCandidate}`;
      candidates.set(id, {node, fingerprint: fingerprint(node), data, href: lastHref, at: Date.now(), stale: false});
      response.candidates.push({id, ...data});
    }
    return response;
  }
  function semanticApply(message) {
    if (!semantic || paused || sensitivePage()) return {ok: false, error: "Classification cannot be applied on this page."};
    if (message.documentId !== documentId || message.domGeneration !== domGeneration || !Array.isArray(message.labels) || message.labels.length > MAX_CANDIDATES) return {ok: false, error: "The candidate snapshot is stale or invalid. Scan this page again."};
    const used = new Set(), pending = [];
    for (const label of message.labels) {
      if (!label || Object.keys(label).some((k) => k !== "id" && k !== "category") || typeof label.id !== "string" || used.has(label.id) || !semantic.CATEGORIES.includes(label.category)) return {ok: false, error: "Only unique candidate IDs and supported categories are accepted."};
      used.add(label.id); pending.push(label);
    }
    let applied = 0; const rejected = [];
    if (observer) observer.disconnect();
    for (const label of pending) {
      const c = candidates.get(label.id);
      if (!c || c.stale || c.href !== currentHref() || Date.now() - c.at > MAX_CANDIDATE_AGE || !c.node.isConnected || fingerprint(c.node) !== c.fingerprint) { rejected.push({id: label.id, reason: "stale"}); continue; }
      if (label.category !== "paid-placement") continue;
      if (c.data.classification === "essential-commerce" || !nativeCardSafe(c.node) || revealed.has(c.node)) { rejected.push({id: label.id, reason: "protected"}); continue; }
      if (!records.has(c.node) && hide(c.node, {id: `model-${label.id}`, source: "model", fingerprint: c.fingerprint})) applied++;
      candidates.delete(label.id);
    }
    observe();
    return {ok: true, applied, rejected, ...status().semantic};
  }
  function semanticRestore() {
    semanticMuted = true; invalidateCandidates();
    if (observer) observer.disconnect();
    for (const record of [...records.values()]) if (["native", "model", "promoted"].includes(record.source)) { revealed.add(record.node); release(record); }
    observe();
    return {ok: true, ...status().semantic};
  }

  // ---- "Block this element" -------------------------------------------------
  function describe(node) {
    const ancestry = [];
    for (let n = node, depth = 0; n && n.localName !== "body" && depth < 5; n = n.parentElement, depth++) {
      let index = 1;
      for (let s = n.previousElementSibling; s; s = s.previousElementSibling) if (s.localName === n.localName) index++;
      ancestry.push({tag: n.localName, id: n.id || "", index});
      if (depth > 0 && n.id) break;
    }
    return {
      tag: node.localName, id: node.id || "", classes: [...node.classList],
      attrs: [...node.attributes].filter((a) => a.name.startsWith("data-")).map((a) => ({name: a.name, value: a.value})), ancestry,
    };
  }

  /** First candidate that matches the element, at most MAX_PER_RULE elements, and nothing protected. */
  function proposal(node, {positional = true} = {}) {
    for (const selector of picker.candidates(describe(node))) {
      if (!positional && selector.includes(":nth-of-type(")) continue;
      let matches;
      try { matches = [...document.querySelectorAll(selector)]; } catch { continue; }
      if (!matches.includes(node) || matches.length > MAX_PER_RULE || !matches.every(safe)) continue;
      // A shared attribute is no stronger evidence than a shared class. Multiple matches
      // require independent paid-placement evidence; otherwise keep searching for one card.
      if (matches.length > 1 && !matches.every((n) => semantic && describeCard(n)?.classification === "paid-placement")) continue;
      return {selector, count: matches.length};
    }
    return null;
  }

  function targetFrom(event) {
    for (let n = event.target; n && n !== document.body; n = n.parentElement) {
      if (n.nodeType === 1 && !inUi(n)) return n;
    }
    return null;
  }

  function startPicker() {
    stopPicker();
    const {node: host, shadow} = uiHost("egress-guard-picker");
    host.style.cssText = "position:fixed!important;left:16px!important;bottom:16px!important;z-index:2147483647!important;display:block!important";
    const panel = element("section", null, "panel");
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-label", "Block an element");
    const text = element("p", "Click the ad or element to block on this site. Press Escape to cancel.");
    const code = element("p", "", "code");
    code.hidden = true;
    const actions = element("div");
    const create = element("button", "Create rule"); create.type = "button"; create.hidden = true;
    const cancel = element("button", "Cancel"); cancel.type = "button";
    actions.append(create, cancel);
    panel.append(text, code, actions);
    shadow.append(panel);
    document.documentElement.append(host);
    pick = {host, text, code, create, proposal: null, chosen: null};
    cancel.addEventListener("click", () => stopPicker());
    create.addEventListener("click", (event) => {
      if (event.isTrusted !== true || !pick || !pick.proposal) return; // only a real user activation creates a rule
      commit(pick.proposal.selector);
    });
    document.addEventListener("click", onPickClick, true);
    document.addEventListener("keydown", onPickKey, true);
  }

  function onPickClick(event) {
    if (!pick || inUi(event.target)) return;
    event.preventDefault(); event.stopPropagation();
    if (event.isTrusted !== true) return;
    const node = targetFrom(event);
    if (!node) return;
    // Prefer the nearest container with an attribute or id (the ad card, not its heading);
    // fall back to a position under an id'd ancestor for the clicked element itself.
    let result = null;
    for (let n = node, depth = 0; n && n !== document.body && !result && depth < 6; n = n.parentElement, depth++) {
      if (safe(n)) result = proposal(n, {positional: false});
    }
    if (!result && safe(node)) result = proposal(node);
    pick.proposal = result;
    if (!result) {
      pick.text.textContent = "No specific, safe rule fits that element. Try a different spot, or Cancel.";
      pick.code.hidden = true; pick.create.hidden = true;
      return;
    }
    pick.text.textContent = `Hide ${result.count === 1 ? "this element" : `these ${result.count} elements`} on ${site || "this site"} from now on?`;
    pick.code.textContent = result.selector;
    pick.code.hidden = false; pick.create.hidden = false;
  }

  function onPickKey(event) { if (pick && event.key === "Escape") stopPicker(); }

  function stopPicker() {
    document.removeEventListener("click", onPickClick, true);
    document.removeEventListener("keydown", onPickKey, true);
    if (pick) pick.host.remove();
    pick = null;
  }

  async function commit(selector) {
    stopPicker();
    const reply = await B.runtime.sendMessage({type: "add-cosmetic", selector});
    if (!reply || reply.error || !reply.value) { showToast(reply && reply.error ? reply.error : "The rule was not saved.", null); return status(); }
    if (!rules.some((r) => r.id === reply.value.id)) setRules([...rules, reply.value]);
    showToast("Rule added for this site.", reply.value.id);
    return status();
  }

  async function undo(id) {
    const reply = await B.runtime.sendMessage({type: "undo-cosmetic", id});
    setRules(rules.filter((r) => r.id !== id));
    clearToast();
    return reply;
  }

  function showToast(message, ruleId) {
    clearToast();
    const {node: host, shadow} = uiHost("egress-guard-toast");
    host.style.cssText = "position:fixed!important;left:16px!important;bottom:16px!important;z-index:2147483647!important;display:block!important";
    const panel = element("section", null, "panel");
    panel.setAttribute("role", "status");
    panel.append(element("p", message));
    if (ruleId) {
      const button = element("button", "Undo"); button.type = "button";
      button.addEventListener("click", () => undo(ruleId));
      panel.append(button);
    }
    const close = element("button", "Dismiss"); close.type = "button";
    close.addEventListener("click", clearToast);
    panel.append(close);
    shadow.append(panel);
    document.documentElement.append(host);
    toast = {host, ruleId};
  }

  function clearToast() { if (toast) toast.host.remove(); toast = null; }

  // ---- wiring ---------------------------------------------------------------
  function onMessage(message) {
    if (!message || typeof message !== "object") return undefined;
    switch (message.type) {
      case "rules-changed": return Promise.resolve(setRules(message.rules));
      case "status": return Promise.resolve(status());
      case "restore-page": genericPaused = true; return Promise.resolve(restorePage());
      case "resume": return Promise.resolve(resume());
      case "start-picker": startPicker(); return Promise.resolve(status());
      case "generic": return Promise.resolve(setGeneric(message.on));
      case "page-location": noticeLocation(); return Promise.resolve(status());
      case "semantic-candidates": return Promise.resolve(semanticCandidates());
      case "semantic-apply": return Promise.resolve(semanticApply(message));
      case "semantic-restore": return Promise.resolve(semanticRestore());
      default: return undefined;
    }
  }
  B.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender && sender.id && B.runtime.id && sender.id !== B.runtime.id) return undefined;
    if (message?.type === "compatibility-changed") {
      if (!B.runtime.id || sender?.id !== B.runtime.id || sender.tab ||
          sender.url && !sender.url.startsWith("chrome-extension://" + B.runtime.id + "/")) return undefined;
      const ack = updateCompatibility(message);
      if (!chromeStyle) return Promise.resolve(ack);
      sendResponse(ack);
      return false;
    }
    const reply = onMessage(message);
    if (!reply || !chromeStyle) return reply;
    reply.then(sendResponse, () => sendResponse(null));
    return true;
  });

  applyGeneric();
  if (typeof root.addEventListener === "function") for (const event of ["popstate", "hashchange", "pageshow"]) root.addEventListener(event, noticeLocation);
  if (root.top === root && chromeStyle && typeof root.addEventListener === "function") {
    // A back/forward-cache restore reuses the old JS heap without running
    // startup again. Clear the hint before freezing. Only a fresh response
    // for this visit may restore it, never a reply overtaken by Undo.
    root.addEventListener("pagehide", event => {
      if (!event.isTrusted || !event.persisted) return;
      compatibilityRevision++;
      stopCompatibility();
    }, true);
    root.addEventListener("pageshow", async event => {
      if (!event.isTrusted || !event.persisted) return;
      const revision = ++compatibilityRevision;
      stopCompatibility();
      try {
        const reply = await B.runtime.sendMessage({type: "guard-config"});
        if (revision === compatibilityRevision && reply?.compatibilityUntil) updateCompatibility(reply);
      } catch { /* No worker confirmation. Keep normal cleaning. */ }
    }, true);
  }
  document.addEventListener("focusin", () => {
    for (const record of [...records.values()]) if (record.shadow ? shadowFocused(record.node) : document.activeElement && record.node.contains(document.activeElement)) release(record);
  }, true);
  const ready = B.runtime.sendMessage({type: "page-rules"}).then((reply) => {
    site = reply && reply.site ? reply.site : null;
    hostScoped = reply && Array.isArray(reply.scoped) ? reply.scoped.filter(validScoped).slice(0, 200) : null;
    refreshImported();
    if (reply && reply.generic === false) setGeneric(false, false);
    if (reply?.compatibilityUntil) updateCompatibility(reply, true);
    // No caller consumes the boot status. Counting every CSS selector is an
    // on-demand popup operation, not part of starting protection.
    const apply = () => setRules(reply && reply.rules, false);
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", apply, {once: true});
    else apply();
  }).catch(() => {});

  root.__EGCosmetic = Object.freeze({ready, setRules, setGeneric, restorePage, resume, status, startPicker, stopPicker, proposal, commit, undo,
    semanticCandidates, semanticApply, semanticRestore,
    compatibilityActive, initialCompatibility: reply => updateCompatibility(reply, true)});
})(globalThis);

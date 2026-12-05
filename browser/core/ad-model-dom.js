/* Bounded, read-only candidate guard. Only call on an already matched, site-scoped
 * candidate; no observers, layout reads, page-world hooks, or global DOM scanning. */
(function (root) {
  "use strict";
  const M = typeof module !== "undefined" && module.exports ? require("./ad-model.js") : root.EGAdModel;
  const tags = new Set(["html", "body", "main", "article", "nav", "header", "footer", "form", "input", "button", "textarea", "select", "option", "video", "audio", "canvas", "dialog", "details", "summary", "h1", "object", "embed"]);
  const roles = /(?:^|\s)(?:main|article|navigation|search|form|button|textbox|combobox|dialog|alertdialog|alert|menu|menubar|menuitem|tab|tablist|banner|contentinfo|application|region|status|slider|progressbar|switch)(?:\s|$)/i;
  const essential = /(?:^|[\s/_.?&=-])(?:sign[\s_-]?(?:in|up|out)|log[\s_-]?(?:in|out)|account|register|checkout|basket|cart|payment|subscribe|subscription|search|consent|privacy|settings|support|help|paywall|captcha|verify|player|ad[\s_-]?block(?:er)?|anti[\s_-]?ad[\s_-]?block(?:er)?|disable[\s_-]?ad[\s_-]?block(?:er)?)(?:$|[\s/_.?&=-])/i;
  const safeTag = /^(?:div|section|aside|li|figure|td)$/;
  const slot = /(?:^|[-_\s])(?:ad(?:s|slot|unit|container|vert(?:isement)?)?|advertisement|sponsored|sponsor|gpt|prebid|aps|tam|taboola|outbrain)(?:$|[-_\s])/i;
  const attrs = ["data-ad-slot", "data-ad-unit", "data-ad-client", "data-google-query-id", "data-gpt-slot", "data-prebid-ad-unit", "data-aps-slot-id"];
  const sensitive = /(?:^|\/)(?:log-?in|sign-?in|sign-?up|register|accounts?|checkout|payments?|cart|basket|banking|mail|inbox|messages?|chat|settings|private|health|patients?|medical|auth)(?:\/|[._-]|$)/i;
  function sensitivePage(href) {
    try { const u = new URL(href); return !/^https?:$/.test(u.protocol) || !!(u.username || u.password) || sensitive.test(u.pathname) || /^(?:mail|webmail|banking|account|accounts|auth|login)\./i.test(u.hostname); } catch { return true; }
  }
  function marker(n) {
    return attrs.some(k => n.hasAttribute(k)) || slot.test(`${(n.getAttribute("id") || "").slice(0, 256)} ${(n.getAttribute("class") || "").slice(0, 512)}`) || n.localName === "ins" && /adsbygoogle/.test(n.getAttribute("class") || "");
  }
  function protection(n, {ancestor = false} = {}) {
    const t = n.localName || "", role = n.getAttribute("role") || "";
    // A feed card may be a descendant of <main>; an entire main or an article
    // never is a learned target. Article-body descendants are also protected.
    if (tags.has(t) && !(ancestor && t === "main") || roles.test(role) && !(ancestor && /^(?:main|region)$/i.test(role))) return true;
    if (t.includes("-") || n.shadowRoot || n.assignedSlot || n.isContentEditable || n.hasAttribute("contenteditable") || n.hasAttribute("aria-modal") || n.hasAttribute("data-eg-page-ui")) return true;
    const identity = `${(n.getAttribute("id") || "").slice(0, 256)} ${(n.getAttribute("class") || "").slice(0, 512)} ${(n.getAttribute("aria-label") || "").slice(0, 256)}`;
    if (essential.test(identity)) return true;
    if (t === "a" && (essential.test((n.getAttribute("href") || "").slice(0, 4096)) || essential.test((n.getAttribute("title") || "").slice(0, 256)))) return true;
    return false;
  }
  // Bounded text for split labels/link safety; never fetch an arbitrary subtree's
  // textContent in a per-candidate runtime check.
  function smallText(node, maxChars = 100, maxNodes = 32) {
    const stack = [node]; let result = "", seen = 0;
    while (stack.length) {
      const current = stack.pop();
      if (++seen > maxNodes) return null;
      if (current.nodeType === 3) { const value = current.nodeValue || ""; if (result.length + value.length > maxChars) return null; result += value; }
      else {
        if (current.childNodes.length + stack.length + seen > maxNodes) return null;
        for (let i = current.childNodes.length - 1; i >= 0; i--) stack.push(current.childNodes[i]);
      }
    }
    return result;
  }
  function inspect(n, {maxNodes = 72, base = n?.ownerDocument?.location?.href || ""} = {}) {
    maxNodes = Math.max(1, Math.min(72, Number.isInteger(maxNodes) ? maxNodes : 72));
    const f = {disclosureText: false, disclosureAsset: false, slotMarker: false, adFrame: false, adClick: false, adResource: false, externalFrame: false, media: false, link: false};
    let protectedReason = "", nodes = 0, textLength = 0, paragraphLength = 0, links = 0, dedicatedMarker = false;
    const tree = n?.getRootNode?.();
    if (!n || n.nodeType !== 1 || !n.isConnected || (!n.parentElement && !tree?.host) || sensitivePage(base)) return {f, safe: false, reason: "context", nodes};
    if (!safeTag.test(n.localName)) protectedReason = "target";
    if (tree && tree !== n.ownerDocument) protectedReason ||= "shadow-context";
    const focus = n.ownerDocument.activeElement;
    if (focus && focus !== n.ownerDocument.body && n.contains(focus)) protectedReason ||= "focus";
    for (let p = n.parentElement, depth = 0; p && p.localName !== "body"; p = p.parentElement) {
      if (++depth > 32 || protection(p, {ancestor: true})) { protectedReason ||= "ancestor"; break; }
    }
    const walk = [n];
    while (walk.length) {
      const e = walk.pop();
      if (++nodes > maxNodes) { protectedReason ||= "budget"; break; }
      if (protection(e)) protectedReason ||= "protected-descendant";
      const t = e.localName;
      if (t === "script" || t === "style" || t === "template" || t === "noscript") continue;
      if (marker(e)) f.slotMarker = true;
      if (attrs.some(k => e.hasAttribute(k)) || /^(?:div-gpt-ad|gpt-ad|google_ads_iframe)(?:[-_]|$)/i.test((e.getAttribute("id") || "").slice(0, 256))) dedicatedMarker = true;
      // A short leaf's exact text or a short disclosure assembled from spans;
      // count direct text once rather than repeatedly reading a subtree.
      let own = "";
      if (e.childNodes.length > maxNodes) { protectedReason ||= "budget"; break; }
      for (const c of e.childNodes) if (c.nodeType === 3) { const v = c.nodeValue || ""; if (v.length > 512) protectedReason ||= "editorial-or-large"; own += v.slice(0, 512); if (own.length > 1200) { protectedReason ||= "editorial-or-large"; break; } }
      textLength += own.trim().length;
      if (t === "p") { const p = smallText(e, 320, 48); paragraphLength += p === null ? 321 : p.trim().length; }
      if (/\b(?:ad[ -]?block(?:er)?|paywall|access denied|disable (?:your |the )?ad|subscribe to (?:read|continue))\b/i.test(own)) protectedReason ||= "site-access-or-support";
      if (own.length <= 100 && M.disclosure(own)) f.disclosureText = true;
      if (/^(?:span|small|label|text|title|b|strong|em)$/.test(t) && e.childElementCount <= 12) {
        const text = smallText(e); if (M.disclosure(text)) f.disclosureText = true;
      }
      if (M.disclosure(e.getAttribute("aria-label")) || ((t === "img" || t === "svg" || t === "image") && ["alt", "title"].some(k => M.disclosure(e.getAttribute(k))))) f.disclosureAsset = true;
      if (t === "a") { f.link = true; links++; if (M.clickThrough(e.getAttribute("href"), base)) f.adClick = true; const label = smallText(e, 256, 48); if (label === null || essential.test(label.trim())) protectedReason ||= "essential-link"; }
      if (t === "img" || t === "picture" || t === "svg" || t === "video") f.media = true;
      if (t === "iframe") {
        let u; try { u = new URL(e.getAttribute("src") || "", base); } catch {}
        if (u && u.origin !== new URL(base).origin) f.externalFrame = true;
        if (M.supplyResource(e.getAttribute("src"), base, true)) f.adFrame = true;
        else protectedReason ||= "unknown-frame";
      }
      if (t === "img" && M.supplyResource(e.getAttribute("src"), base)) f.adResource = true;
      if (e.children.length + walk.length + nodes > maxNodes) { protectedReason ||= "budget"; break; }
      for (let i = e.children.length - 1; i >= 0; i--) walk.push(e.children[i]);
    }
    if (textLength > 1200 || paragraphLength > 320 || links > 6) protectedReason ||= "editorial-or-large";
    const labelOnly = smallText(n, 100, maxNodes);
    // A separately corroborated, truly empty ad reservation has only its
    // exact disclosure (or an aria label) and no link/media/frame/controls.
    // Do not confuse a "short" editorial paragraph or unloaded image with it.
    f.emptyBox = labelOnly !== null && (!labelOnly.trim() || M.disclosure(labelOnly)) && !f.link && !f.media && !f.externalFrame && !f.adFrame;
    const firstParty = dedicatedMarker && M.hasDisclosure(f) && f.link && f.media && links <= 3;
    return {f, safe: !protectedReason, authorized: !protectedReason && (M.corroborated(f) || firstParty), reason: protectedReason || null, nodes, textLength: Math.min(textLength, 2000), links: Math.min(links, 20)};
  }
  // Only the live current structure can authorize a candidate, regardless of a
  // previously observed score, CSS selector, or page mutation. CSS/generated
  // labels help shadow discovery, but alone cannot pass this static guard.
  function authorize(n) { return inspect(n).authorized === true; }
  const api = Object.freeze({inspect, authorize, marker, sensitivePage});
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.EGAdModelDOM = api;
})(globalThis);

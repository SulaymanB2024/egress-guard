/* "Copy clean link": the link's address without tracking, copied through an offscreen document so the page never
 * sees the copy. A tracker is unwrapped only where the page is that tracker's own site (core/links.js allowedFrom); a
 * mail scanner's link is never changed, not even its parameters.
 * The offscreen and clipboard permissions are optional: the first use of the menu asks for them (worker/optional.js).
 * This module owns the context-menu entry and the offscreen document's lifetime. */
(function (root) {
  "use strict";

  /** @param {object} deps chrome; hosts (core/hosts.js); links (core/links.js) and params (core/params.js), either may be null. */
  function create({chrome: C, hosts, links = null, params = null}) {
    const MENU = "eg-copy-clean";
    /** The clean form of a link on a page at `fromHost` (the rules are in the header above). */
    function cleanLink(href, fromHost = null) {
      const L = links;
      if (L && L.scannerOf(href)) return href;
      let out = href;
      if (L && L.wrapperOf(out)) { const r = L.unwrap(out, {from: fromHost}); if (r.url) out = r.url; }
      if (L && L.scannerOf(out)) return out;
      return params ? params.clean(out).url : out;
    }
    async function copyText(text) {
      if (!C.offscreen) return {ok: false};
      const has = C.runtime.getContexts ? (await C.runtime.getContexts({contextTypes: ["OFFSCREEN_DOCUMENT"]})).length > 0 : false;
      if (!has) await C.offscreen.createDocument({url: "offscreen.html", reasons: ["CLIPBOARD"], justification: "Copy a cleaned link to the clipboard."});
      try { return await C.runtime.sendMessage({type: "offscreen-copy", text}); } finally { C.offscreen.closeDocument().catch(() => {}); }
    }
    async function copyClean(linkUrl, pageUrl = null) {
      if (typeof linkUrl !== "string" || !/^https?:/i.test(linkUrl)) return {ok: false};
      const O = root.EGWorkerOptional;
      if (!await O.ask(C, O.COPY)) return {ok: false};       // before any other await: Chrome needs the click
      const text = cleanLink(linkUrl, hosts.hostOfUrl(pageUrl || ""));
      const result = await copyText(text);
      return {ok: Boolean(result && result.ok), text};
    }
    if (C.contextMenus) {
      C.runtime.onInstalled.addListener(() => {
        C.contextMenus.removeAll(() => C.contextMenus.create({id: MENU, title: "Copy clean link", contexts: ["link"]}));
      });
      C.contextMenus.onClicked.addListener((info) => { if (info.menuItemId === MENU) copyClean(info.linkUrl, info.frameUrl || info.pageUrl).catch(() => {}); });
    }

    return {cleanLink, copyClean};
  }

  root.EGWorkerCopyLink = Object.freeze({create});
})(globalThis);

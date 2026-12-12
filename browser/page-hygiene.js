/* Two identifiers a page can hand to the next site, handled at document_start.
 *   window.name  survives a script navigation from one site to another in Chrome (it is cleared only when the browsing
 *                context group changes). Firefox and Safari clear it on every cross-site navigation; so does this,
 *                when the page arrived from another site or from nowhere, including the first history entry.
 *                A same-site opener keeps its named popup; a cross-site opener cannot use the name as an ID.
 *   meta referrer  a page's own <meta name="referrer" content="unsafe-url"> sends its full address, path and query,
 *                to every third party. The Referrer-Policy header is already fixed by a DNR rule; the meta tag is
 *                rewritten here to Chrome's default, strict-origin-when-cross-origin, as the parser inserts it.
 *                Chrome's preload scanner reads the tag from the network bytes and fetches the images and scripts
 *                in the HTML before an observer can act. The referrer DNR ruleset therefore also removes cross-site
 *                Referer headers at the network boundary. This observer runs in frames too and keeps the document's
 *                declared policy safe for later loads. It remains active for dynamic tags after DOMContentLoaded.
 * No network or storage. Frame names are left alone so named form targets continue to work. */
(function (root) {
  "use strict";
  const LEAKY = new Set(["unsafe-url", "always", "no-referrer-when-downgrade", "default", "origin-when-cross-origin", "origin-when-crossorigin"]);
  const SAFE = "strict-origin-when-cross-origin";

  /** Whether the page that led here was another site (or there was none to name). */
  function arrivedCrossSite(referrer, here, siteOf) {
    if (!referrer) return true;
    try { return siteOf(new URL(referrer).hostname) !== siteOf(new URL(here).hostname); } catch { return true; }
  }

  function clearName(win, siteOf) {
    if (win.top !== win || !win.name) return false;
    if (!arrivedCrossSite(win.document.referrer, win.location.href, siteOf)) return false;
    win.name = "";
    return true;
  }

  function fixMeta(meta) {
    if (String(meta.getAttribute("name") || "").trim().toLowerCase() !== "referrer") return false;
    if (!LEAKY.has(String(meta.getAttribute("content") || "").trim().toLowerCase())) return false;
    meta.setAttribute("content", SAFE);
    return true;
  }

  function watchMeta(doc) {
    for (const meta of doc.querySelectorAll("meta[name]")) fixMeta(meta);
    const observer = new root.MutationObserver((records) => {
      // Nodes may be populated after insertion but before this delivery. Scan
      // each connected subtree once, even for a deep synchronous render.
      const pending = new Set();
      for (const r of records) {
        if (r.type === "attributes") { if (r.target.nodeName === "META") fixMeta(r.target); continue; }
        for (const node of r.addedNodes) {
          if (node.nodeName === "META") fixMeta(node);
          else if (node.firstElementChild && node.querySelectorAll && node.isConnected !== false) pending.add(node);
        }
      }
      for (const node of pending) {
        let parent = node.parentElement;
        while (parent && !pending.has(parent)) parent = parent.parentElement;
        if (!parent) for (const meta of node.querySelectorAll("meta[name]")) fixMeta(meta);
      }
    });
    observer.observe(doc, {childList: true, subtree: true, attributes: true, attributeFilter: ["content", "name"]});
    // A page can install or mutate its policy long after DOMContentLoaded.
    return observer;
  }

  root.EGPageHygiene = Object.freeze({LEAKY, SAFE, arrivedCrossSite, clearName, fixMeta, watchMeta});
  if (root.document) {
    // The earlier top-frame content entry already loaded EGHosts. Frames need only the lightweight meta observer.
    if (root.top === root && root.EGHosts) clearName(root, (host) => root.EGHosts.siteOf(host));
    watchMeta(root.document);
  }
})(globalThis);

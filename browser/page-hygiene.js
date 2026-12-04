/* An identifier a page can hand to the next site, closed at document_start in the top frame.
 *   window.name  survives a script navigation from one site to another in Chrome (it is cleared only when the browsing
 *                context group changes). Firefox and Safari clear it on every cross-site navigation; so does this,
 *                when the page arrived from another site or from nowhere. A tab's first page keeps the name its
 *                opener gave it (window.open(url, name) must still find its popup).
 * Runs before any page script; no network, no storage. */
(function (root) {
  "use strict";

  /** Whether the page that led here was another site (or there was none to name). */
  function arrivedCrossSite(referrer, here, siteOf) {
    if (!referrer) return true;
    try { return siteOf(new URL(referrer).hostname) !== siteOf(new URL(here).hostname); } catch { return true; }
  }

  function clearName(win, siteOf) {
    if (win.top !== win || !win.name || win.history.length <= 1) return false;
    if (!arrivedCrossSite(win.document.referrer, win.location.href, siteOf)) return false;
    win.name = "";
    return true;
  }

  root.EGPageHygiene = Object.freeze({arrivedCrossSite, clearName});
  if (root.document && root.EGHosts && root.top === root) clearName(root, (host) => root.EGHosts.siteOf(host));
})(globalThis);

// One audit session per site: loads each page once and inspects it just before it closes.
// Only lab/cosmetic-audit.mjs uses this module.
import {launch, sleep, stockProfile, removeProfile, DEFAULT_CHROME} from "../../tests/browser/support/cdp.mjs";
import {setUpCompanion} from "../lib/browser.mjs";
export {DEFAULT_CHROME, sleep, removeProfile};

// Request URLs are only used in memory: match failed frame/image requests to DOM boxes.
function resourceKey(url) {
  try { const u = new URL(url); return `${u.origin}${u.pathname}`; } catch { return ""; }
}

// One disposable profile/Chrome process for a site's home and detail. The
// browser uses its normal headless identity. Only layout-relevant network
// failures and the main document response are observed. A renderer can be
// ready while an unrelated advertisement delays the page load event.
export async function openAuditSession({chrome, profile, extension, level, settleMs, timeout = 60000, setup = setUpCompanion}) {
  stockProfile(profile);
  const browser = launch({bin: chrome, profile, args: ["--window-size=1440,900", "--lang=en-US"], timeout});
  let active = null, reusable = true;
  const {cdp, on, evaluate} = browser;
  const current = session => active?.page === session ? active : null;
  on("Page.domContentEventFired", (_, session) => { const a = current(session); if (a?.mainRequest) a.ready = true; });
  on("Network.requestWillBeSent", (p, session) => {
    const a = current(session);
    if (!a) return;
    if (p.type === "Document" && p.frameId === a.frameId) {
      a.mainRequest = p.requestId; a.status = null; a.error = null;
    }
    if (/^(Document|Image|Media|Other)$/.test(p.type || "") && a.pending.size < 20000)
      a.pending.set(p.requestId, resourceKey(p.request.url));
  });
  on("Network.responseReceived", (p, session) => {
    const a = current(session);
    if (a && p.type === "Document" && p.requestId === a.mainRequest) a.status = p.response.status;
  });
  on("Network.loadingFinished", (p, session) => current(session)?.pending.delete(p.requestId));
  on("Network.loadingFailed", (p, session) => {
    const a = current(session);
    if (!a) return;
    if (p.requestId === a.mainRequest && !a.status) a.error = p.errorText || "navigation failed";
    const key = a.pending.get(p.requestId);
    if (key && /BLOCKED|NAME_NOT_RESOLVED|CONNECTION_(?:REFUSED|RESET)/.test(p.errorText || "")) a.failures.add(key);
    a.pending.delete(p.requestId);
  });
  on("Runtime.executionContextCreated", (p, session) => {
    const a = current(session);
    if (a && (/egress guard/i.test(p.context.name || "") || (p.context.origin || "").startsWith("chrome-extension://")))
      a.contexts.set(p.context.id, {id: p.context.id, frameId: p.context.auxData?.frameId});
  });
  on("Runtime.executionContextDestroyed", (p, session) => current(session)?.contexts.delete(p.executionContextId));
  on("Runtime.executionContextsCleared", (_, session) => current(session)?.contexts.clear());
  try {
    await cdp("Browser.getVersion");
    if (extension) await setup(browser, extension, level, []);
  } catch (error) { await browser.close(); throw error; }

  return {close: browser.close, reusable: () => reusable && browser.child.exitCode === null && browser.child.signalCode === null, async visit(url, inspect, waitMs = settleMs) {
    if (!reusable || browser.child.exitCode !== null || browser.child.signalCode !== null) throw new Error("Audit browser is no longer reusable");
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    try {
      const {sessionId: page} = await cdp("Target.attachToTarget", {targetId, flatten: true});
      await cdp("Page.enable", {}, page);
      const {frameTree} = await cdp("Page.getFrameTree", {}, page);
      const a = active = {page, frameId: frameTree.frame.id, ready: false, status: null, error: null, pending: new Map(), failures: new Set(), contexts: new Map()};
      await cdp("Network.enable", {}, page);
      await cdp("Runtime.enable", {}, page);
      const started = Date.now();
      const nav = await cdp("Page.navigate", {url}, page);
      while (!nav.errorText && !a.ready && !a.error && !(a.status >= 400) && Date.now() - started < timeout) await sleep(200);
      const loadMs = a.ready ? Date.now() - started : null;
      if (a.status >= 400) return {status: a.status, loadMs, refused: `HTTP ${a.status}`};
      if (a.error || nav.errorText || !a.status || !a.ready) return {status: a.status, loadMs, refused: a.error || nav.errorText || "Document did not become interactive"};
      await sleep(waitMs);
      const pageInfo = await evaluate(page, "({href: location.href, title: document.title})");
      const finalURL = new URL(pageInfo.href), finalHost = finalURL.hostname;
      const requestedURL = new URL(url);
      const route = p => p.replace(/\/$/, "") || "/";
      const finalPath = route(finalURL.pathname), queryPreserved = [...requestedURL.searchParams].every(([name, value]) => finalURL.searchParams.getAll(name).includes(value));
      const sameRoute = finalPath === route(requestedURL.pathname) && queryPreserved;
      if (!/^https?:/.test(pageInfo.href) || /just a moment|access denied|attention required|are you a robot|robot check|captcha|verify you are (a )?human|request blocked|pardon our interruption|unusual traffic/i.test(pageInfo.title))
        return {status: a.status, loadMs, finalHost, refused: "Document access or verification prompt"};
      try {
        const audit = await inspect(browser, page, a.failures, [...a.contexts.values()]);
        return {status: a.status, loadMs, finalHost, finalPath, queryPreserved, sameRoute, audit};
      } catch (error) { return {status: a.status, loadMs, finalHost, auditError: String(error.message || error).slice(0, 200)}; }
    } finally {
      active = null;
      try { const closed = await cdp("Target.closeTarget", {targetId}); if (closed.success === false) reusable = false; } catch { reusable = false; }
    }
  }};
}

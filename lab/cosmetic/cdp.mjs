// Audit-only adapter for the shared real-sites loader. It preserves its launch, request
// observation and refusal logic; the extra inspection runs just before close.
// Nothing in the normal lab or extension imports this module.
import {launch as stockLaunch} from "../../tests/browser/cdp.mjs";
import {AsyncLocalStorage} from "node:async_hooks";
export * from "../../tests/browser/cdp.mjs";
const inspection = new AsyncLocalStorage();

export async function withInspection(loader, options, inspect) {
  let audit = null, auditError = null;
  const inspectPage = async (session, browser, failures, contentContexts) => {
    try { audit = await inspect(browser, session, failures, contentContexts); }
    catch (error) { auditError = String(error.message || error).slice(0, 200); }
  };
  return inspection.run(inspectPage, async () => {
    const result = await loader(options);
    return {result, audit, auditError: auditError || (!audit ? "No live page to inspect" : null)};
  });
}

// Request URLs are only used in memory: match failed frame/image requests to DOM boxes.
function resourceKey(url) {
  try { const u = new URL(url); return `${u.origin}${u.pathname}`; } catch { return ""; }
}
export function launch(options) {
  const browser = stockLaunch(options), inspect = inspection.getStore();
  if (!inspect) return browser;
  let page = null;
  const contentContexts = new Map();
  const pending = new Map(), failures = new Set();
  browser.on("Network.requestWillBeSent", (p, s) => {
    if (page && /^(Document|Image|Media|Other)$/.test(p.type || "") && pending.size < 20000) {
      pending.set(`${s}:${p.requestId}`, resourceKey(p.request.url));
    }
  });
  browser.on("Network.loadingFailed", (p, s) => {
    const key = `${s}:${p.requestId}`, url = pending.get(key);
    if (url && /BLOCKED|NAME_NOT_RESOLVED|CONNECTION_(?:REFUSED|RESET)/.test(p.errorText || "")) failures.add(url);
    pending.delete(key);
  });
  browser.on("Network.loadingFinished", (p, s) => pending.delete(`${s}:${p.requestId}`));
  browser.on("Runtime.executionContextCreated", (p, s) => {
    if (s === page && (/egress guard/i.test(p.context.name || "") || (p.context.origin || "").startsWith("chrome-extension://")))
      contentContexts.set(p.context.id, {id: p.context.id, frameId: p.context.auxData?.frameId});
  });
  browser.on("Runtime.executionContextDestroyed", (p, s) => {
    if (s === page) contentContexts.delete(p.executionContextId);
  });
  browser.on("Runtime.executionContextsCleared", (_, s) => { if (s === page) contentContexts.clear(); });
  const cdp = (method, params, session) => {
    if (method === "Page.enable" || method === "Page.navigate") page = session;
    return browser.cdp(method, params, session);
  };
  return {...browser, cdp, async close() {
    try { if (page) await inspect(page, browser, failures, [...contentContexts.values()]); }
    finally { await browser.close(); }
  }};
}

// Audit-only adapter for the shared real-sites loader. It preserves its launch, request
// observation and refusal logic; the extra read-only inspection runs just before close.
// Nothing in the normal lab or extension imports this module.
import {launch as stockLaunch} from "../../tests/browser/cdp.mjs";
export * from "../../tests/browser/cdp.mjs";
let inspection = null;

export async function withInspection(loader, options, inspect) {
  if (inspection) throw new Error("Cosmetic visits must be serial");
  let audit = null, auditError = null;
  inspection = async (session, browser, failures, contentContext) => {
    try { audit = await inspect(browser, session, failures, contentContext); }
    catch (error) { auditError = String(error.message || error).slice(0, 200); }
  };
  try {
    const result = await loader(options);
    return {result, audit, auditError: auditError || (!audit ? "No live page to inspect" : null)};
  } finally { inspection = null; }
}

// Request URLs are only used in memory: match failed frame/image requests to DOM boxes.
function resourceKey(url) {
  try { const u = new URL(url); return `${u.origin}${u.pathname}`; } catch { return ""; }
}
export function launch(options) {
  const browser = stockLaunch(options), inspect = inspection;
  if (!inspect) return browser;
  let page = null, contentContext = null;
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
    if (s === page && p.context.name.includes("Egress Guard")) contentContext = p.context.id;
  });
  browser.on("Runtime.executionContextDestroyed", (p, s) => {
    if (s === page && p.executionContextId === contentContext) contentContext = null;
  });
  const cdp = (method, params, session) => {
    if (method === "Page.navigate") page = session;
    return browser.cdp(method, params, session);
  };
  return {...browser, cdp, async close() {
    try { if (page) await inspect(page, browser, failures, contentContext); }
    finally { await browser.close(); }
  }};
}

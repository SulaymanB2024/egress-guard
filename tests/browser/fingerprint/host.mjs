import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {browserSource} from "./registry.mjs";

export const HOSTS = Object.freeze(["eg-eval-a.test", "eg-eval-b.test"]);
export async function startHost({creepjs} = {}) {
  const source = browserSource(), hits = [];
  const server = http.createServer((req, res) => {
    const host = String(req.headers.host || "").split(":")[0], url = new URL(req.url, "http://fixture");
    if (!HOSTS.includes(host)) { res.writeHead(403); res.end(); return; }
    const allowed = ["user-agent", "sec-gpc", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-arch", "sec-ch-ua-bitness", "sec-ch-ua-model", "sec-ch-ua-platform-version", "sec-ch-ua-full-version-list"];
    hits.push({host, route: url.pathname, headers: Object.fromEntries(allowed.filter(key => req.headers[key] !== undefined).map(key => [key, req.headers[key]]))});
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Accept-CH", "Sec-CH-UA-Arch, Sec-CH-UA-Bitness, Sec-CH-UA-Model, Sec-CH-UA-Platform-Version, Sec-CH-UA-Full-Version-List");
    if (url.pathname.endsWith("worker.js")) {
      res.setHeader("Content-Type", "text/javascript");
      if (url.pathname.includes("shared-worker")) res.end(source + "onconnect=e=>{const p=e.ports[0];p.onmessage=async m=>p.postMessage({token:m.data.token,rows:await __egFingerprintRun('shared-worker')});p.start();};");
      else if (url.pathname.includes("service-worker")) res.end(source + "oninstall=e=>e.waitUntil(skipWaiting());onactivate=e=>e.waitUntil(clients.claim());onmessage=e=>e.waitUntil(__egFingerprintRun('service-worker').then(rows=>e.ports[0].postMessage({token:e.data.token,rows})));");
      else res.end(source + "onmessage=async e=>postMessage({token:e.data.token,rows:await __egFingerprintRun('dedicated-worker')});");
      return;
    }
    if (creepjs && url.pathname.startsWith("/creepjs/")) {
      try {
        const root = fs.realpathSync(creepjs), local = decodeURIComponent(url.pathname.slice(9)) || "index.html", file = path.resolve(root, local);
        if (!file.startsWith(root + path.sep) || !fs.realpathSync(file).startsWith(root + path.sep) || !fs.statSync(file).isFile() || fs.statSync(file).size > 10 * 1024 * 1024) throw Error("invalid-asset");
        res.setHeader("Content-Type", {".js": "text/javascript", ".html": "text/html", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml"}[path.extname(file)] || "application/octet-stream");
        res.end(fs.readFileSync(file));
      } catch { res.writeHead(404); res.end(); }
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.end(`<!doctype html><meta charset='utf-8'><title>Egress fingerprint laboratory</title><p id='control'>owned fixture ready</p><script>${source}
      addEventListener('message',async e=>{if(e.source!==parent||!['same-frame','cross-frame'].includes(e.data?.context))return;const allowed=${JSON.stringify(HOSTS)};try{const o=new URL(e.origin);if(!allowed.includes(o.hostname)||o.port!==location.port)return;}catch{return;}e.source.postMessage({token:e.data.token,context:e.data.context,rows:await __egFingerprintRun(e.data.context)},e.origin);});</script>`);
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {port, hits, origin: index => `http://${HOSTS[index]}:${port}`,
    close: () => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); })};
}

export async function restrictRequests(browser, sessionId, port) {
  await browser.cdp("Fetch.enable", {patterns: [{urlPattern: "http*"}]}, sessionId);
  browser.on("Fetch.requestPaused", (params, sourceSession) => {
    if (sourceSession !== sessionId) return;
    let allowed = false;
    try { const u = new URL(params.request.url); allowed = u.protocol === "http:" && HOSTS.includes(u.hostname) && u.port === String(port); } catch {}
    browser.cdp(allowed ? "Fetch.continueRequest" : "Fetch.failRequest", {requestId: params.requestId, ...(allowed ? {} : {errorReason: "BlockedByClient"})}, sessionId).catch(() => {});
  });
}

// One loopback port that answers HTTPS and plain HTTP for every hostname. Chrome is pointed at it with
// --host-resolver-rules "MAP * 127.0.0.1:PORT", so pages can use real tracker hostnames (and list-based
// blocking applies to them) while nothing leaves the machine. The certificate is self-signed and trusted only by
// the disposable Chrome through --ignore-certificate-errors-spki-list, so pages are secure contexts.
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import {execFileSync} from "node:child_process";
import {createSecureContext as tlsContext} from "node:tls";

/** Self-signed EC certificate, made once with the system openssl and reused. */
function makeCertificate(dir, name) {
  const key = path.join(dir, `${name}-key.pem`), cert = path.join(dir, `${name}.pem`);
  if (!fs.existsSync(cert) || !fs.existsSync(key)) {
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key,
      "-out", cert, "-days", "3650", "-subj", `/CN=egress-guard-lab-${name}`, "-addext", "subjectAltName=DNS:*.test"], {stdio: "ignore"});
  }
  return {key: fs.readFileSync(key), cert: fs.readFileSync(cert)};
}

/**
 * The lab's certificates: `trusted` is pinned into the disposable Chrome (returned as an SPKI hash); `untrusted`
 * is served to hosts named plain.*, so Chrome's automatic HTTPS upgrade fails there and the page stays on HTTP.
 */
export function certificate(dir) {
  fs.mkdirSync(dir, {recursive: true});
  const trusted = makeCertificate(dir, "trusted"), untrusted = makeCertificate(dir, "untrusted");
  const spki = new crypto.X509Certificate(trusted.cert).publicKey.export({type: "spki", format: "der"});
  return {trusted, untrusted, spki: crypto.createHash("sha256").update(spki).digest("base64")};
}

/**
 * Start the server. `handle(req, res, url)` sees every request with `url` already parsed (scheme from the
 * connection, host from the Host header). Returns {port, spki, close()}.
 */
export async function startServer({handle, certDir}) {
  const tls = certificate(certDir);
  const wrap = (secure) => (req, res) => {
    const host = String(req.headers.host || "").replace(/:\d+$/, "").toLowerCase();
    let url;
    try { url = new URL(req.url, `${secure ? "https" : "http"}://${host || "invalid"}`); } catch { res.writeHead(400); res.end(); return; }
    Promise.resolve().then(() => handle(req, res, url)).catch((error) => {
      if (!res.headersSent) res.writeHead(500, {"content-type": "text/plain"});
      res.end(String(error && error.message || error));
    });
  };
  const plain = http.createServer(wrap(false));
  const untrusted = tlsContext(tls.untrusted);
  const secure = https.createServer({...tls.trusted, SNICallback: (name, done) => done(null, name.startsWith("plain.") ? untrusted : null)}, wrap(true));
  // Peek at the first byte: 0x16 starts a TLS handshake, anything else is plain HTTP.
  const server = net.createServer({pauseOnConnect: true}, (socket) => {
    socket.once("readable", () => {
      const first = socket.read(1);
      if (!first) { socket.destroy(); return; }
      socket.unshift(first);
      (first[0] === 0x16 ? secure : plain).emit("connection", socket);
    });
    socket.on("error", () => {});
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: server.address().port,
    spki: tls.spki,
    close: () => new Promise((resolve) => {
      for (const s of [plain, secure]) s.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
}

/** Small response helpers shared by pages and trackers. */
export function send(res, status, type, body = "", headers = {}) {
  res.writeHead(status, {"content-type": type, "cache-control": "no-store", ...headers});
  res.end(body);
}
const GIF = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");
export const gif = (res, headers = {}) => send(res, 200, "image/gif", GIF, headers);
export const html = (res, body, headers = {}) => send(res, 200, "text/html; charset=utf-8", body, headers);
export const js = (res, body, headers = {}) => send(res, 200, "text/javascript; charset=utf-8", body, headers);
export function cookie(req, name) {
  for (const part of String(req.headers.cookie || "").split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}
export function readBody(req, limit = 65536) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (chunk) => { if (body.length < limit) body += chunk; });
    req.on("end", () => resolve(body));
    req.on("error", () => resolve(body));
  });
}

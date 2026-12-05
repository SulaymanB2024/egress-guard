/* Experimental managed-Chrome policy-install mode. NOT imported by the
 * normal companion. Synthetic .test destinations only: the rest of the
 * companion's decisions, exceptions, header changes and redirects stay DNR.
 * No collection, persistence, learning, network output, or browser API calls
 * from the synchronous decision function. */
(function (root) {
  "use strict";
  const isNode = typeof module !== "undefined" && module.exports;
  const hashes = isNode ? require("./webrequest-hmac.js") : root.EGWebRequestHmac;
  const MAX_BYTES = 16384, MAX_CHUNKS = 16, MAX_VALUE = 256, MAX_PATH_DEPTH = 8;
  const MAX_ENTRIES = 100000, MAX_HOSTS = 64;
  const TYPE = new Set(["script", "image", "xmlhttprequest", "ping", "sub_frame"]);
  const METHOD = new Set(["GET", "POST"]);
  const TEST_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+test$/;
  const PATH = /^\/[a-zA-Z0-9/_.-]{0,160}$/;
  const LEAF = /^[a-zA-Z0-9_-]{1,64}$/;
  const HEX = /^[a-f0-9]{64}$/;
  const owns = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
  const decode = new TextDecoder("utf-8", {fatal: true});
  const CANCEL = Object.freeze({cancel: true});
  // Reason-only counts, never URLs, body values, request IDs or digests.
  const reasons = ["pre", "admittedLate", "body", "bodyUnknown", "bodyUnsupported", "nonMatch", "error"];
  const tuple = (path, method, type) => JSON.stringify([path, method, type]);

  function keyBytes(value) {
    if (typeof value !== "string" || !HEX.test(value)) throw new Error("invalid fixture digest key");
    return Uint8Array.from(value.match(/../g), part => Number.parseInt(part, 16));
  }
  function boundedBody(body) {
    if (!body || body.error || Boolean(body.formData) === Boolean(body.raw)) return null;
    if (body.formData) {
      // Chrome supplies only parsed fields here; never examine other keys or
      // values. A known field must have exactly one string value.
      if (typeof body.formData !== "object" || Array.isArray(body.formData)) return null;
      return {kind: "form", value: body.formData};
    }
    if (!Array.isArray(body.raw) || !body.raw.length || body.raw.length > MAX_CHUNKS) return null;
    const chunks = [];
    let total = 0;
    for (const part of body.raw) {
      // UploadData.file is not byte data. Do not open files or partial bodies.
      if (!part || owns(part, "file") || !(part.bytes instanceof ArrayBuffer) ||
          (total += part.bytes.byteLength) > MAX_BYTES) return null;
      chunks.push(new Uint8Array(part.bytes));
    }
    const bytes = new Uint8Array(total);
    try {
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
      const value = JSON.parse(decode.decode(bytes));
      return value && typeof value === "object" ? {kind: "json", value} : null;
    } catch { return null; }
    finally { bytes.fill(0); }
  }
  function readLeaf(body, path) {
    if (!body) return null;
    let value = body.value;
    if (body.kind === "form") {
      if (path.length !== 1 || !owns(value, path[0])) return null;
      value = value[path[0]];
      if (!Array.isArray(value) || value.length !== 1) return null;
      value = value[0];
    } else {
      for (const field of path) {
        if (!value || typeof value !== "object" || !owns(value, field)) return null;
        value = value[field];
      }
    }
    return typeof value === "string" && value.length > 0 && value.length <= MAX_VALUE ? value : null;
  }
  function compile({entries, fixtureKey} = {}) {
    if (!Array.isArray(entries) || entries.length > MAX_ENTRIES) throw new Error("invalid fixture policy size");
    const pre = new Map(), post = new Map(), bodyPatterns = new Set();
    const key = entries.some(e => e.kind === "body") ? keyBytes(fixtureKey) : null;
    const counts = Object.fromEntries(reasons.map(reason => [reason, 0]));
    for (const entry of entries) {
      const {kind, host, path, method, type} = entry;
      if (!["pre", "admittedLate", "body"].includes(kind) || typeof host !== "string" || !TEST_HOST.test(host) ||
          typeof path !== "string" || !PATH.test(path) || new URL(`https://${host}${path}`).pathname !== path ||
          !METHOD.has(method) || !TYPE.has(type)) throw new Error("fixture endpoints must be exact HTTPS .test subresources");
      const endpoint = `https://${host}${path}`, target = tuple(path, method, type);
      const isBody = kind === "body";
      const map = isBody ? post : pre, other = isBody ? pre : post;
      if (!map.has(host)) map.set(host, new Map());
      // Disjoint host filters make requestBody available only to the second
      // listener; global body inspection is deliberately not implemented.
      if (other.has(host) || map.get(host).has(target)) throw new Error("overlapping fixture policy");
      if (isBody) {
        if (method !== "POST" || !["xmlhttprequest", "ping"].includes(type) ||
            !Array.isArray(entry.leafPath) || entry.leafPath.length < 1 || entry.leafPath.length > MAX_PATH_DEPTH ||
            !entry.leafPath.every(field => typeof field === "string" && LEAF.test(field)) ||
            typeof entry.digest !== "string" || !HEX.test(entry.digest)) throw new Error("invalid admitted body leaf");
        // A trailing wildcard permits a query string in the browser's URL
        // filter. The callback still compares the canonical path exactly.
        bodyPatterns.add(endpoint + "*");
        if (bodyPatterns.size > MAX_HOSTS) throw new Error("fixture body-route budget exceeded");
        map.get(host).set(target, Object.freeze({kind, endpoint, path: Object.freeze([...entry.leafPath]), digest: entry.digest}));
      } else map.get(host).set(target, Object.freeze({kind}));
    }
    if (pre.size + post.size > MAX_HOSTS) throw new Error("fixture host budget exceeded");
    const match = (details, table) => {
      if (!details || typeof details.url !== "string" || !details.url.startsWith("https://")) return null;
      const url = new URL(details.url);
      if (url.protocol !== "https:" || url.port || url.username || url.password) return null;
      const candidates = table.get(url.hostname);
      return candidates?.get(tuple(url.pathname, details.method, details.type)) || null;
    };
    function preRequest(details) {
      try {
        const entry = match(details, pre);
        if (!entry) { counts.nonMatch++; return undefined; }
        counts[entry.kind]++;
        return CANCEL;
      } catch { counts.error++; return undefined; }
    }
    function bodyRequest(details) {
      try {
        const entry = match(details, post);
        if (!entry) { counts.nonMatch++; return undefined; }
        const body = boundedBody(details.requestBody);
        if (!body) { counts.bodyUnsupported++; return undefined; }
        const leaf = readLeaf(body, entry.path);
        if (leaf !== null && hashes.leafDigest(key, entry.endpoint, entry.path, leaf) === entry.digest) {
          counts.body++;
          return CANCEL;
        }
        counts.bodyUnknown++;
      } catch { counts.error++; }
      return undefined;
    }
    const filters = table => Array.from(table.keys(), host => `https://${host}/*`);
    return Object.freeze({size: entries.length, preUrls: Object.freeze(filters(pre)), bodyUrls: Object.freeze([...bodyPatterns]),
      preRequest, bodyRequest, counts: () => ({...counts})});
  }
  function install(chrome, config) {
    if (!chrome?.runtime?.getManifest?.().permissions?.includes("webRequestBlocking")) throw new Error("managed lab permission not requested");
    const engine = compile(config);
    const event = chrome.webRequest.onBeforeRequest;
    // Must register synchronously at service-worker evaluation. The native
    // policy-install permission gate is authoritative; the lab must prove
    // receiver cancellation and admin install (hasListener is insufficient).
    if (engine.preUrls.length) event.addListener(engine.preRequest, {urls: [...engine.preUrls]}, ["blocking"]);
    try {
      if (engine.bodyUrls.length) event.addListener(engine.bodyRequest, {urls: [...engine.bodyUrls]}, ["blocking", "requestBody"]);
    } catch (error) {
      if (engine.preUrls.length) event.removeListener(engine.preRequest);
      throw error;
    }
    // Debug exposure has only fixed counts. No key, endpoint or body getters.
    return Object.freeze({counts: engine.counts, size: engine.size});
  }
  const api = Object.freeze({compile, install});
  if (isNode) module.exports = api;
  else root.EGWebRequest = api;
})(globalThis);

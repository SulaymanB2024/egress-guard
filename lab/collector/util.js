// Helpers shared by every surface. Runs in the page, an iframe or a worker; no DOM assumptions here.

/** 53-bit string hash (cyrb53, public domain, by bryc). Equality checks only; never a security boundary. */
export function hash(input) {
  const text = typeof input === "string" ? input : JSON.stringify(input);
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 2654435761); h2 = Math.imul(h2 ^ c, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, "0");
}

/** Hash a typed array of numbers without building a giant string. */
export function hashArray(values) {
  let h1 = 0xdeadbeef ^ values.length, h2 = 0x41c6ce57;
  for (let i = 0; i < values.length; i++) {
    const c = Math.round(values[i] * 1e6) | 0;
    h1 = Math.imul(h1 ^ c, 2654435761); h2 = Math.imul(h2 ^ c, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, "0");
}

/** Read a value; an exception or undefined becomes null, so a missing API is an ordinary value. */
export function read(fn) {
  try { const value = fn(); return value === undefined ? null : value; } catch { return null; }
}

/** Await a promise for at most `ms`; rejection and timeout become null. */
export function within(promise, ms) {
  return Promise.race([Promise.resolve(promise).then((v) => v === undefined ? null : v, () => null), new Promise((r) => setTimeout(() => r(null), ms))]);
}

/** Run one registry probe (probes.mjs) in this realm: its {value, positive, checks}, or null when it is unsupported, fails or stalls. */
export function measure(probe) {
  const env = {unsupported(reason) { throw new Error(`unsupported: ${reason}`); }};
  return within(Promise.resolve().then(() => probe.run(env)), probe.timeout_ms);
}

/** Copy only JSON-safe data (typed arrays become arrays). */
export function plain(value) {
  if (value == null || typeof value !== "object") return value;
  if (ArrayBuffer.isView(value)) return Array.from(value);
  if (Array.isArray(value)) return value.map(plain);
  const out = {};
  for (const key of Object.keys(value)) out[key] = plain(value[key]);
  return out;
}

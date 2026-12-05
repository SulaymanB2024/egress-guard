/* Managed Chrome feasibility LAB ONLY. Synchronous HMAC-SHA-256 for an
 * explicitly admitted synthetic leaf. Web Crypto's Promise cannot be returned
 * from onBeforeRequest. This is a bounded, test-vector-checked FIPS-180-4 /
 * RFC-2104 experiment, not a production cryptographic library or key store. */
(function (root) {
  "use strict";
  const K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
  ]);
  const rotr = (v, n) => (v >>> n) | (v << (32 - n));
  const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  const encoder = new TextEncoder();
  function sha256(input) {
    // The caller bounds leaf size; this small implementation deliberately does
    // not accept unbounded input or streaming state.
    if (!(input instanceof Uint8Array) || input.length > 16384) throw new Error("invalid bounded hash input");
    const padded = new Uint8Array(Math.ceil((input.length + 9) / 64) * 64);
    padded.set(input);
    padded[input.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 4, input.length * 8);
    const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    const w = new Uint32Array(64);
    try {
      for (let offset = 0; offset < padded.length; offset += 64) {
        for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4);
        for (let i = 16; i < 64; i++) {
          const x = w[i - 15], y = w[i - 2];
          w[i] = (w[i - 16] + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + w[i - 7] +
            (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))) >>> 0;
        }
        let [a,b,c,d,e,f,g,j] = h;
        for (let i = 0; i < 64; i++) {
          const t1 = (j + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
          const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
          j = g; g = f; f = e; e = (d + t1) >>> 0;
          d = c; c = b; b = a; a = (t1 + t2) >>> 0;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += j;
      }
      const out = new Uint8Array(32), result = new DataView(out.buffer);
      for (let i = 0; i < 8; i++) result.setUint32(i * 4, h[i]);
      return out;
    } finally { padded.fill(0); w.fill(0); h.fill(0); }
  }
  function hmac(key, message) {
    if (!(key instanceof Uint8Array) || key.length !== 32 || !(message instanceof Uint8Array) ||
        message.length > 8192) throw new Error("invalid bounded HMAC input");
    const inner = new Uint8Array(64 + message.length), outer = new Uint8Array(96);
    inner.fill(0x36, 0, 64); outer.fill(0x5c, 0, 64);
    for (let i = 0; i < key.length; i++) { inner[i] ^= key[i]; outer[i] ^= key[i]; }
    inner.set(message, 64);
    let hashed;
    try {
      hashed = sha256(inner);
      outer.set(hashed, 64);
      return sha256(outer);
    } finally { inner.fill(0); outer.fill(0); hashed?.fill(0); }
  }
  // Including endpoint and the exact key path/type prevents tuple ambiguity
  // and avoids cross-endpoint correlation. Only an exact known marker is used.
  function leafMessage(endpoint, path, value) {
    return encoder.encode(JSON.stringify(["EG-WR-LAB-leaf-v1", endpoint, path, value]));
  }
  function leafDigest(key, endpoint, path, value) {
    const bytes = leafMessage(endpoint, path, value);
    let result;
    try { result = hmac(key, bytes); return hex(result); }
    finally { bytes.fill(0); result?.fill(0); }
  }
  const api = Object.freeze({sha256, hmac, leafMessage, leafDigest});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGWebRequestHmac = api;
})(globalThis);

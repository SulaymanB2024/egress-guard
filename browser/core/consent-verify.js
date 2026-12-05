/* Read back the cookie-consent choice a site actually stored, and say how to put it back to "necessary only".
 * Pure: no browser APIs.
 *
 * Clicking Reject proves nothing by itself: a consent tool can store "accepted" anyway, a site can default US visitors to
 * accepted without asking, and a choice made months ago stays in force. The worker reads the site's cookies and a few
 * localStorage keys after each consent prompt, and on page loads, and passes them here.
 *
 * verdict() decodes the records of the common consent tools and returns
 *   {state: "rejected" | "accepted" | "unknown", tools: [{tool, state, record}], fixes: [...]}
 * where each fix is one of
 *   {op: "set-cookie", name, value}    rewrite the tool's own record to necessary-only (OneTrust groups, US Privacy)
 *   {op: "remove-cookie", name}        delete a record that cannot be rewritten safely, so the prompt returns and is rejected
 *   {op: "remove-storage", key}        the same for a localStorage record
 * "accepted" wins when several tools disagree: any stored acceptance needs fixing.
 * An explicit opt-out contradiction leaves other rejection evidence unconfirmed. */
(function (root) {
  "use strict";

  const decode = (s) => { try { return decodeURIComponent(String(s).replace(/\+/g, " ")); } catch { return String(s); } };

  function base64Bytes(text) {
    const clean = String(text).replace(/-/g, "+").replace(/_/g, "/").replace(/[^A-Za-z0-9+/]/g, "");
    const padded = clean + "===".slice((clean.length + 3) % 4);
    if (typeof atob === "function") return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
    return Uint8Array.from(Buffer.from(padded, "base64"));
  }
  const base64Text = (text) => { try { return new TextDecoder().decode(base64Bytes(text)); } catch { return ""; } };
  const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

  // OneTrust: OptanonConsent=...&groups=C0001%3A1%2CC0002%3A0... C0001 (or legacy "1") is strictly necessary.
  function oneTrust(value) {
    const match = /(?:^|&)groups=([^&]*)/.exec(value);
    if (!match) return null;
    const groups = decode(match[1]).split(",").map((g) => g.split(":")).filter((g) => g.length === 2 && g[0]);
    if (!groups.length) return null;
    const necessary = (id) => id === "C0001" || id === "1";
    const accepted = groups.some(([id, on]) => !necessary(id) && on === "1");
    if (!accepted) return {state: "rejected"};
    const groupsValue = encodeURIComponent(groups.map(([id]) => `${id}:${necessary(id) ? 1 : 0}`).join(","));
    return {state: "accepted", fix: {op: "set-cookie", value: value.replace(match[0], `${match[0].startsWith("&") ? "&" : ""}groups=${groupsValue}`)}};
  }

  // OneTrust's GPP cookie: US National section 7, versions 1 and 2 only.
  // https://github.com/IABTechLab/iabgpp-es/blob/fd0546e7b28e7e186bc27aac6375e6c10a80e47e/modules/cmpapi/src/encoder/segment/UsNatCoreSegment.ts
  // A persisted "did not opt out" contradicts necessary-only confirmation. Even
  // all three opt-outs cannot establish rejection of every optional category.
  // The CMP owns this record, so this check never proposes a rewrite or removal.
  function oneTrustGpp(value) {
    const match = /^DBABLA~([BC][A-Za-z0-9_-]{9,11})(?:\.(?:QA|YA))?$/.exec(value);
    if (!match || match[0] !== value) return null;
    const core = match[1];
    const v1 = core[0] === "B";
    // Legacy v1 uses 60 data bits, padded to 66 by the current encoder.
    // v2 uses 70 data bits, padded to 72. Reject unknown versions and layouts.
    if (v1 ? core.length !== 10 && core.length !== 11 : core.length !== 12) return null;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const bits = Array.from(core, (c) => alphabet.indexOf(c).toString(2).padStart(6, "0")).join("");
    const dataBits = v1 ? 60 : 70;
    if (bits.slice(dataBits).includes("1")) return null;
    // All core fields after the version are two-bit values. 3 is reserved,
    // and MspaCoveredTransaction has no not-applicable (0) value.
    for (let offset = 6; offset < dataBits; offset += 2) {
      const field = bits.slice(offset, offset + 2);
      if (field === "11" || (offset === dataBits - 6 && field === "00")) return null;
    }
    const optOuts = bits.slice(18, 24).match(/../g);
    return optOuts.includes("10") ? {state: "unknown"} : null;
  }

  // Cookiebot: CookieConsent={stamp:'…',necessary:true,preferences:false,statistics:false,marketing:false,…}; "-2" = no prompt needed.
  function cookiebot(value) {
    const text = decode(value);
    if (text === "-2" || text === "0") return null;
    const flags = [...text.matchAll(/\b(preferences|statistics|marketing):(true|false)/g)];
    if (!flags.length) return null;
    return flags.some(([, , on]) => on === "true") ? {state: "accepted", fix: {op: "remove-cookie"}} : {state: "rejected"};
  }

  // IAB TCF v2 core string: purpose consents are bits 152-175, special feature opt-ins bits 140-151.
  function tcf(value) {
    const core = String(value).split(".")[0];
    if (!core || core.length < 30) return null;
    let bytes;
    try { bytes = base64Bytes(core); } catch { return null; }
    const bit = (i) => (bytes[i >> 3] >> (7 - (i & 7))) & 1;
    if (bytes.length < 25) return null;
    let version = 0;
    for (let i = 0; i < 6; i++) version = (version << 1) | bit(i);
    if (version !== 2) return null;
    let any = false;
    for (let i = 140; i < 176; i++) if (bit(i)) { any = true; break; }
    return any ? {state: "accepted", fix: {op: "remove"}} : {state: "rejected"};
  }

  // US Privacy (CCPA) string "1YNN": the third character is the opt-out of sale.
  function usPrivacy(value) {
    const v = decode(value);
    if (!/^1[YN-][YN-][YN-]$/.test(v)) return null;
    if (v[2] === "Y") return {state: "rejected"};
    if (v[2] === "-") return null;
    return {state: "accepted", fix: {op: "set-cookie", value: `${v.slice(0, 2)}Y${v[3]}`}};
  }

  // CookieYes: consentid:…,consent:yes,action:yes,necessary:yes,functional:no,analytics:no,performance:no,advertisement:no
  function cookieYes(value) {
    const pairs = Object.fromEntries(decode(value).split(",").map((p) => p.split(":")).filter((p) => p.length === 2));
    const optional = ["functional", "analytics", "performance", "advertisement", "other"].filter((k) => k in pairs);
    if (!optional.length) return null;
    return optional.some((k) => pairs[k] === "yes") ? {state: "accepted", fix: {op: "remove-cookie"}} : {state: "rejected"};
  }

  // Didomi: didomi_token is base64 JSON with purposes/vendors enabled and disabled lists.
  function didomi(value) {
    const data = json(base64Text(decode(value)));
    if (!data || typeof data !== "object") return null;
    const list = (o, k) => (o && Array.isArray(o[k]) ? o[k] : []);
    const enabled = list(data.purposes, "enabled").length + list(data.vendors, "enabled").length;
    const disabled = list(data.purposes, "disabled").length + list(data.vendors, "disabled").length;
    if (enabled) return {state: "accepted", fix: {op: "remove-cookie"}};
    return disabled ? {state: "rejected"} : null;
  }

  // TrustArc: notice_preferences / notice_gdpr_prefs "0:" = required only; "1:", "2:" = more.
  function trustArc(value) {
    const m = /^(\d+):/.exec(decode(value));
    if (!m) return null;
    return m[1] === "0" ? {state: "rejected"} : {state: "accepted", fix: {op: "remove-cookie"}};
  }

  // Complianz: cmplz_marketing / cmplz_statistics / cmplz_preferences = allow | deny.
  function complianz(value) {
    const v = decode(value);
    if (v === "deny") return {state: "rejected"};
    if (v === "allow") return {state: "accepted", fix: {op: "remove-cookie"}};
    return null;
  }

  // Iubenda: _iub_cs-<id> is JSON {purposes: {"1": true, "2": false, …}}; purpose 1 is strictly necessary.
  function iubenda(value) {
    const data = json(decode(value));
    if (!data || typeof data !== "object") return null;
    if (data.consent === true && !data.purposes) return {state: "accepted", fix: {op: "remove-cookie"}};
    const purposes = data.purposes && typeof data.purposes === "object" ? Object.entries(data.purposes) : [];
    if (!purposes.length) return null;
    return purposes.some(([id, on]) => id !== "1" && on === true) ? {state: "accepted", fix: {op: "remove-cookie"}} : {state: "rejected"};
  }

  const COOKIE_TOOLS = [
    {tool: "OneTrust", match: (n) => n === "OptanonConsent", read: oneTrust},
    {tool: "OneTrust GPP", match: (n) => n === "OTGPPConsent", read: oneTrustGpp},
    {tool: "Cookiebot", match: (n) => n === "CookieConsent", read: cookiebot},
    {tool: "IAB TCF", match: (n) => n === "euconsent-v2" || n === "eupubconsent-v2", read: tcf},
    {tool: "US Privacy", match: (n) => n === "usprivacy", read: usPrivacy},
    {tool: "CookieYes", match: (n) => n === "cookieyes-consent", read: cookieYes},
    {tool: "Didomi", match: (n) => n === "didomi_token", read: didomi},
    {tool: "TrustArc", match: (n) => n === "notice_preferences" || n === "notice_gdpr_prefs", read: trustArc},
    {tool: "Complianz", match: (n) => /^cmplz_(marketing|statistics|preferences)$/.test(n), read: complianz},
    {tool: "Iubenda", match: (n) => /^_iub_cs-[\w-]+$/.test(n), read: iubenda},
  ];
  const STORAGE_TOOLS = [
    {tool: "IAB TCF", match: (k) => k === "euconsent-v2", read: tcf},
    {tool: "Didomi", match: (k) => k === "didomi_token", read: didomi},
  ];
  /** localStorage keys the worker should read for verdict(). */
  const STORAGE_KEYS = Object.freeze(["euconsent-v2", "didomi_token"]);

  /** cookies: {name: value}; storage: {key: value}. */
  function verdict(cookies = {}, storage = {}) {
    const tools = [], fixes = [];
    const consider = (list, where, entries) => {
      for (const [name, value] of entries) {
        if (typeof value !== "string" || value.length > 8192) continue;
        const spec = list.find((t) => t.match(name));
        if (!spec) continue;
        const read = spec.read(value);
        if (!read) continue;
        tools.push({tool: spec.tool, state: read.state, record: name, where});
        if (read.state !== "accepted" || !read.fix) continue;
        if (where === "storage") fixes.push({op: "remove-storage", key: name});
        else if (read.fix.op === "set-cookie") fixes.push({op: "set-cookie", name, value: read.fix.value});
        else fixes.push({op: "remove-cookie", name});
      }
    };
    consider(COOKIE_TOOLS, "cookie", Object.entries(cookies || {}));
    consider(STORAGE_TOOLS, "storage", Object.entries(storage || {}));
    const state = tools.some((t) => t.state === "accepted") ? "accepted"
      : tools.length && tools.every((t) => t.state === "rejected") ? "rejected" : "unknown";
    return {state, tools, fixes};
  }

  const api = {verdict, STORAGE_KEYS, _decoders: {oneTrust, oneTrustGpp, cookiebot, tcf, usPrivacy, cookieYes, didomi, trustArc, complianz, iubenda}};
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGConsentVerify = api;
})(typeof globalThis !== "undefined" ? globalThis : this);

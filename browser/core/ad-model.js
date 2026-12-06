/* Local ad learner's small, versioned feature contract. No browser work at startup;
 * the lab imports this for offline scoring. Scores alone never authorize a hide. */
(function (root) {
  "use strict";
  const FEATURES = Object.freeze(["disclosureText", "disclosureGenerated", "disclosureAsset", "slotMarker", "adFrame", "adClick", "adResource", "externalFrame", "iabSize", "peerCard", "media", "link", "shortText", "emptyBox"]);
  const LABELS = new Set(["ad", "ads", "advertisement", "advertising", "sponsored", "sponsored by", "sponsored content", "paid advertisement", "paid partnership", "paid promotion", "promoted", "promoted content", "advertorial", "anzeige", "werbung", "gesponsert", "publicidad", "anuncio", "patrocinado", "patrocinada", "contenido patrocinado", "publicité", "sponsorisé", "sponsorisée", "contenu sponsorisé", "publicidade", "patrocinado", "conteúdo patrocinado", "annons", "annonce", "advertentie", "広告", "赞助", "廣告", "광고"]);
  function disclosure(value) {
    if (typeof value !== "string" || value.length > 100) return false;
    let s = value.normalize("NFKC").replace(/[\p{Cf}\u00ad]/gu, "").toLowerCase().replace(/\s+/gu, " ").trim();
    // Text split over DOM spans or spaced out between individual letters. Match
    // only complete disclosure words/phrases, never a substring of an article.
    s = s.replace(/^["'•·:()\[\]]+|["'•·:()\[\]]+$/gu, "").trim();
    if (LABELS.has(s)) return true;
    if (/^(?:\p{L} ){1,}\p{L}$/u.test(s)) return LABELS.has(s.replace(/ /g, ""));
    return false;
  }
  const SUPPLY = ["doubleclick.net", "googlesyndication.com", "adnxs.com", "amazon-adsystem.com", "pubmatic.com", "rubiconproject.com", "openx.net", "adform.net", "bidswitch.net", "contextweb.com", "taboola.com", "outbrain.com"];
  const SUPPLY_FRAME = SUPPLY.filter(h => h !== "taboola.com" && h !== "outbrain.com");
  const domain = (host, names) => names.some(h => host === h || host.endsWith(`.${h}`));
  function address(value, base) {
    if (typeof value !== "string" || value.length > 4096) return null;
    try { const u = new URL(value, base); return /^https?:$/.test(u.protocol) ? u : null; } catch { return null; }
  }
  function supplyResource(value, base, frame = false) {
    const u = address(value, base); return Boolean(u && domain(u.hostname, frame ? SUPPLY_FRAME : SUPPLY));
  }
  function clickThrough(value, base) {
    const u = address(value, base);
    if (!u) return false;
    const paidPath = /(?:^|\/)(?:aclk|adclick|ad-click|clkad|clickout)(?:\/|$)/i.test(u.pathname);
    if (paidPath || (domain(u.hostname, SUPPLY) && /(?:^|\/)(?:click|redirect|redir|trc|visit|aclk|adclick)(?:\/|$)/i.test(u.pathname))) return true;
    return u.searchParams.has("adurl") && (paidPath || domain(u.hostname, SUPPLY));
  }
  function values(f) { return FEATURES.map(k => f?.[k] === true || f?.[k] === 1 ? 1 : 0); }
  function hasDisclosure(f) { return Boolean(f?.disclosureText || f?.disclosureGenerated || f?.disclosureAsset); }
  function supply(f) { return Boolean(f?.adFrame || f?.adClick || f?.adResource); }
  // A score is a ranking; the independent semantic/structural gate is separate.
  // A lone disclosure, a size, or a third-party iframe never authorizes removal.
  function corroborated(f) {
    return (hasDisclosure(f) && supply(f)) || (f?.slotMarker === true && Boolean(f.adFrame || f.adClick)) ||
      (f?.slotMarker === true && hasDisclosure(f) && f.emptyBox === true && !f.link && !f.media && !f.externalFrame);
  }
  function heuristic(f) {
    return corroborated(f) ? 0.99 : hasDisclosure(f) && f?.slotMarker && f?.link && f?.media ? 0.90 : hasDisclosure(f) && f?.peerCard && f?.link ? 0.82 : f?.slotMarker && (f.iabSize || f.adResource) ? 0.8 : supply(f) && f?.iabSize ? 0.72 : 0.1;
  }
  function validModel(m) {
    return m?.schema === 1 && Array.isArray(m.features) && m.features.length === FEATURES.length && FEATURES.every((k, i) => m.features[i] === k) &&
      ((m.kind === "heuristic") || (m.kind === "logistic" && Array.isArray(m.weights) && m.weights.length === FEATURES.length && m.weights.every(v => Number.isFinite(v) && Math.abs(v) <= 100) && Number.isFinite(m.intercept) && Math.abs(m.intercept) <= 100)) &&
      Number.isFinite(m.threshold) && m.threshold >= 0.5 && m.threshold <= 1;
  }
  function score(f, m) {
    if (!validModel(m)) return null;
    if (m.kind === "heuristic") return heuristic(f);
    const x = values(f), z = m.weights.reduce((s, w, i) => s + w * x[i], m.intercept);
    return 1 / (1 + Math.exp(-Math.max(-60, Math.min(60, z))));
  }
  const api = Object.freeze({FEATURES, disclosure, supplyResource, clickThrough, values, hasDisclosure, supply, corroborated, heuristic, validModel, score});
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.EGAdModel = api;
})(globalThis);

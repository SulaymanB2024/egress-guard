/* Build-time rules for explicitly documented, marketing-only fingerprint collectors.
 * No changes to browser API behavior, security/fraud providers, or the existing
 * site's authentication/payment flow. Admit a dedicated destination and path,
 * not a generic fingerprint-looking name or a shared fraud-detection platform.
 * Integration belongs to the existing static ruleset builder (hand priority).
 */
"use strict";

const CATALOG = Object.freeze([
  Object.freeze({
    id: "zori-marketing-loader",
    source: "https://github.com/ZoriHQ/script",
    host: "cdn.zorihq.com",
    // Publicly documented latest, root and versioned marketing scripts.
    path: "/(?:(?:latest|v[0-9]+\\.[0-9]+\\.[0-9]+)/)?script\\.min\\.js",
    resourceTypes: Object.freeze(["script"]),
  }),
  Object.freeze({
    id: "zori-marketing-ingestion",
    source: "https://github.com/ZoriHQ/script",
    host: "ingestion.zorihq.com",
    path: "/ingest",
    resourceTypes: Object.freeze(["xmlhttprequest", "ping"]),
  }),
]);

function compile({firstId, priority} = {}) {
  const max = 2147483647;
  if (!Number.isSafeInteger(firstId) || firstId < 1 || firstId + CATALOG.length - 1 > max ||
      !Number.isSafeInteger(priority) || priority < 1 || priority > max) throw new Error("Invalid fingerprint collector rule allocation");
  return CATALOG.map((entry, index) => ({
    id: firstId + index,
    priority,
    action: {type: "block"},
    condition: {
      requestDomains: [entry.host],
      regexFilter: `^https?://${entry.host.replaceAll(".", "\\.")}${entry.path}(?:\\?|$)`,
      isUrlFilterCaseSensitive: true,
      resourceTypes: [...entry.resourceTypes],
    },
  }));
}

module.exports = Object.freeze({CATALOG, compile});

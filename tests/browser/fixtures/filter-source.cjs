"use strict";
const crypto = require("node:crypto");
// Synthetic downloads exercise every source-specific identity/minimum gate.
// New high-volume feeds repeat a valid, per-source row so cache tests do not
// manufacture hundreds of thousands of distinct DNR patterns.
function filterSource(spec, {marker = "fixture", count = spec.minimum + 1, extraRows = [],
  unique = !spec.kind || spec.kind === "domains"} = {}) {
  const domain = i => spec.kind === "network" ? `${marker}-${spec.id}${unique ? i : ""}.example` : `${marker}${i}.example`;
  const row = i => {
    if (spec.kind === "domains") return `${marker}${i}.click.example`;
    if (spec.kind === "parameters") return "$removeparam=" + marker + "_tracking";
    if (spec.family === "parameters") return "$removeparam=" + marker + "_tracking_ag";
    if (spec.family === "unbreak") return "@@||" + domain(i) + "/safe.js$script";
    return "||" + domain(i) + "^";
  };
  const rows = (unique ? Array.from({length: count}, (_, i) => row(i) + "\n").join("") : (row(0) + "\n").repeat(count)) +
    extraRows.map(line => line + "\n").join("");
  if (spec.kind === "domains") return rows;
  if (spec.kind === "parameters") return `! Title: ${spec.name}\n! License: ${spec.license.url}\n! Homepage: https://github.com/uBlockOrigin/uAssets\n! Last modified: %timestamp%\n` + rows;
  if (spec.header === "peter-lowe") return `[Adblock Plus 1.1]\n!Last modified: Thu, 03 Dec 2026 09:24:03 GMT\n!Homepage: https://pgl.yoyo.org/adservers/\n!Entries: ${count + extraRows.length}\n!Credits: Peter Lowe - pgl@yoyo.org\n` + rows;
  if (spec.header === "publisher") {
    const body = `! Title: ${spec.name}\n! License: ${spec.license.url}\n! Homepage: ${spec.homepage || "https://github.com/uBlockOrigin/uAssets"}\n! Version: 202611210000\n! Last modified: 21 Nov 2026 00:00 UTC\n` + rows;
    return spec.checksum ? "! Checksum: " + crypto.createHash("md5").update(body).digest("base64").replace(/=+$/, "") + "\n" + body : body;
  }
  return `[Adblock Plus 2.0]\n! Title: ${spec.name}\n! Licence: ${spec.license.url}\n` + rows;
}
module.exports = {filterSource};

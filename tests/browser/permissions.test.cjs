"use strict";
// Each manifest permission needs a documented reason: docs/permissions.md is compared with both manifests.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const root = path.join(__dirname, "../..");
const read = (file) => fs.readFileSync(path.join(root, file), "utf8");
const doc = read("docs/permissions.md");
const chrome = JSON.parse(read("browser/manifest.chrome.json")), firefox = JSON.parse(read("browser/manifest.json"));

/** The table under a heading: [{names: [...], cells: [...]}]. */
function rows(heading) {
  const at = doc.indexOf(`\n## ${heading}\n`);
  assert.ok(at >= 0, `docs/permissions.md has a "${heading}" section`);
  const section = doc.slice(at + 4).split("\n## ")[0];
  return section.split("\n").filter((line) => line.startsWith("| `")).map((line) => {
    const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
    return {names: [...cells[0].matchAll(/`([^`]+)`/g)].map((m) => m[1]), cells};
  });
}
/** What is wrong between a manifest's permissions and a documented table; empty when they agree. */
function problems(permissions, table) {
  const documented = table.flatMap((row) => row.names), out = [];
  for (const name of permissions) if (!documented.includes(name)) out.push(`${name} has no documented reason`);
  for (const name of documented) if (!permissions.includes(name)) out.push(`${name} is documented but not requested`);
  for (const row of table) if (row.cells.some((cell) => cell.length < 4)) out.push(`${row.names.join()} has an empty column`);
  return out;
}

const required = [...chrome.permissions, ...chrome.host_permissions];

test("every permission in the manifests has a current, documented reason", () => {
  assert.deepEqual(problems(required, rows("Chrome: required")), []);
  assert.deepEqual(problems([...chrome.optional_permissions, ...(chrome.optional_host_permissions || [])], rows("Chrome: optional")), []);
  assert.deepEqual(problems([...firefox.permissions, ...(firefox.host_permissions || [])].filter((name, i, all) => all.indexOf(name) === i), rows("Firefox")), []);
});

test("an undocumented permission, or a row left behind, is caught", () => {
  assert.deepEqual(problems([...required, "history"], rows("Chrome: required")), ["history has no documented reason"]);
  assert.deepEqual(problems(required.filter((name) => name !== "alarms"), rows("Chrome: required")), ["alarms is documented but not requested"]);
});

test("the calls a permission is documented for are in the extension's code", () => {
  const files = fs.readdirSync(path.join(root, "browser"), {recursive: true}).filter((file) => file.endsWith(".js"));
  const code = files.map((file) => read(path.join("browser", file))).join("\n");
  for (const row of [...rows("Chrome: required"), ...rows("Chrome: optional")]) {
    for (const [, call] of row.cells[2].matchAll(/`([\w.]+)`/g)) {
      if (call === "content_scripts") continue;
      assert.match(code, new RegExp(`\\b${call.split(".").pop()}\\b`), `${row.names.join()}: ${call}`);
    }
  }
});

test("the before/after counts in the document are the manifest's", () => {
  assert.match(doc, new RegExp(`\\| Required permissions \\| 12 \\| ${chrome.permissions.length} \\|`));
  assert.match(doc, new RegExp(`\\| Optional, asked for on first use \\| 2 \\| ${chrome.optional_permissions.length} \\|`));
});

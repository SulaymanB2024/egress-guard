"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const {parseHTML, userClick} = require(path.resolve("tests/browser/support/dom-stub.cjs"));
const html = fs.readFileSync("browser/popup.html", "utf8");

for (const [name, initial, fresh, expected, navigate] of [
  ["restore while hiding is on", false, false, ["restore-page"]],
  ["resume while hiding is off", true, true, ["resume"]],
  ["resume after hiding already resumed", true, false, []],
  ["restore after contents already restored", false, true, []],
  ["resume after same-site navigation", true, true, [], true],
  ["restore after same-site navigation", false, false, [], true],
  ["resume during an unresponsive page", true, null, []],
  ["restore during an unresponsive page", false, null, []],
]) test(name, async () => {
  const doc = parseHTML(html), button = doc.getElementById("restore");
  const label = () => doc.getElementById("restore-label").textContent;
  const site = "publisher.example", actions = [];
  let paused = initial, documentId = "first";
  const chrome = {
    runtime: {getManifest: () => ({manifest_version: 3}), sendMessage: async () => ({
      site, host: site, mode: "standard", defaultMode: "standard", feedback: "debug", lists: [],
      requestRules: [], cosmeticRules: [], exceptions: [], blocked: [], cleaning: {on: true, links: 0, cookies: 0},
    })},
    tabs: {query: async () => [{id: 1, url: "https://publisher.example/"}], sendMessage: async (id, {type}) => {
      const read = type === "status" || type === "uninvited-status";
      if (!read) actions.push(type);
      if (paused === null) throw new Error("No receiving end");
      if (!read) paused = type === "restore-page";
      return {site, paused, semantic:{documentId}, reason: "Restored.", hidden: 0, shown: 0, protectedRules: [], overbroadRules: []};
    }},
  };
  const ctx = vm.createContext({document: doc, chrome, console, close() {}});
  for (const [,file] of html.matchAll(/<script src="([^"]+)"/g)) {
    const source = path.join("browser", file);
    vm.runInContext(fs.readFileSync(source, "utf8"), ctx, {filename: file});
  }
  await ctx.__EGPopup.ready;
  assert.equal(doc.getElementById("error").textContent, "");
  assert.equal(button.disabled, false);
  assert.equal(label().startsWith("Resume"), initial);
  paused = fresh;
  if (navigate) documentId = "second";
  userClick(button);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(actions, expected);
  assert.equal(button.disabled, fresh === null);
  if (fresh !== null) assert.equal(label().startsWith("Resume"), navigate ? initial : !initial);
});

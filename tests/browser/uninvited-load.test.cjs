"use strict";
// worker/uninvited.js: the full-page-box rule is registered and added to pages only while its setting is on.
const test = require("node:test"), assert = require("node:assert/strict"), fs = require("node:fs"), path = require("node:path");
const {create, wanted, KEY, ID, FILES} = require("../../browser/worker/uninvited.js");
const Scriptlets = require("../../browser/worker/scriptlets.js");
const U = require("../../browser/core/uninvited.js");
const read = (f) => fs.readFileSync(path.join(__dirname, "../..", f), "utf8");

/** Chrome's registrations, open tabs and storage. A tab's `copies` counts how often the files were added to it. */
function chrome({stored, registered = [], tabs = []} = {}) {
  const local = stored === undefined ? {} : {[KEY]: stored}, listeners = [], calls = [], have = new Map(registered.map((r) => [r.id, r]));
  const C = {
    storage: {local: {get: async (k) => ({[k]: local[k]})}, onChanged: {addListener: (f) => listeners.push(f)}},
    tabs: {query: async () => tabs.map(({id, discarded = false}) => ({id, discarded}))},
    scripting: {
      getRegisteredContentScripts: async ({ids} = {}) => [...have.values()].filter((r) => !ids || ids.includes(r.id)),
      registerContentScripts: async (list) => { for (const r of list) { calls.push(["register", r.id]); if (have.has(r.id)) throw new Error("Duplicate script ID"); have.set(r.id, r); } },
      unregisterContentScripts: async ({ids}) => { for (const i of ids) { calls.push(["unregister", i]); have.delete(i); } },
      executeScript: async ({target, func, files}) => {
        const tab = tabs.find((t) => t.id === target.tabId);
        assert.equal(target.allFrames, undefined, "the top frame only");
        if (tab.sleeps) return new Promise(() => {});
        if (tab.refuses) throw new Error("Cannot access contents of the page");
        if (func) return [{result: Boolean(tab.copies)}];
        assert.deepEqual(files, FILES); tab.copies = (tab.copies || 0) + 1; return [{}];
      },
    },
  };
  const save = (value) => { local[KEY] = value; for (const f of listeners) f({[KEY]: {newValue: value}}, "local"); };
  return {C, have, calls, tabs, save, listeners};
}
const other = {id: "eg-youtube", js: ["page-youtube.js"], matches: ["https://www.youtube.com/*"]};

test("no page loads the rule from the manifest, and the build still packs it", () => {
  for (const f of ["browser/manifest.chrome.json", "browser/manifest.firefox.json"]) if (fs.existsSync(path.join(__dirname, "../..", f))) assert.doesNotMatch(read(f), /uninvited/, f);
  const build = read("scripts/build-browser.mjs");
  for (const f of [...FILES, "worker/uninvited.js"]) assert.ok(build.includes(`"${f}"`), f);
});

test("the worker reads the setting as the page does", () => {
  assert.equal(KEY, U.KEY);
  for (const raw of [undefined, null, {}, {on: true}, {on: false}, {on: 1}, {on: "true"}, {on: true, sites: ["a.example"]}, {sites: []}, "on", true]) assert.equal(wanted(raw), U.settings(raw).on, JSON.stringify(raw));
});

test("off, or never set: nothing is registered and no tab is touched", async () => {
  for (const stored of [undefined, {on: false, sites: []}]) {
    const x = chrome({stored, registered: [other], tabs: [{id: 1}]});
    assert.deepEqual(await create({chrome: x.C}).sync(), {state: "off"});
    assert.deepEqual([x.calls, [...x.have.keys()], x.tabs[0].copies], [[], ["eg-youtube"], undefined]);
  }
});

test("on: registered for the top frame in its own world, and open tabs get it once", async () => {
  const x = chrome({stored: {on: true}, registered: [other], tabs: [{id: 1}, {id: 2, copies: 1}, {id: 3, discarded: true}, {id: 4, refuses: true}, {id: 5}]});
  const u = create({chrome: x.C});
  assert.deepEqual(await u.sync(), {state: "on"}); await u.opened();
  assert.deepEqual(x.have.get(ID), {id: ID, js: ["core/uninvited.js", "page-uninvited.js"], matches: ["http://*/*", "https://*/*"], runAt: "document_start", world: "ISOLATED", allFrames: false, persistAcrossSessions: true});
  assert.deepEqual(x.tabs.map((t) => t.copies), [1, 1, undefined, undefined, 1]);
  assert.ok(x.have.has("eg-youtube"));
});

test("a sleeping tab does not hold up switching off", async () => {
  const x = chrome({stored: {on: true}, tabs: [{id: 1, sleeps: true}]}), u = create({chrome: x.C});
  await u.sync(); x.save({on: false}); await u.sync();
  assert.equal(x.have.has(ID), false);
});

test("the switch only writes storage; quick changes end where the person left it", async () => {
  const x = chrome({tabs: [{id: 1}]}), u = create({chrome: x.C});
  assert.equal(x.listeners.length, 1, "listening before anything is awaited");
  for (const on of [true, false, true]) x.save({on}); await u.sync(); await u.opened();
  assert.ok(x.have.has(ID)); assert.equal(x.tabs[0].copies, 1);
  for (const on of [false, true, false]) x.save({on}); await u.sync(); await u.opened();
  assert.equal(x.have.has(ID), false); assert.equal(x.tabs[0].copies, 1);
});

test("a worker waking, a browser restart and an undo change nothing; an update puts it back", async () => {
  const x = chrome({stored: {on: true}, tabs: [{id: 1}]});
  let u = create({chrome: x.C}); await u.sync(); await u.opened();
  const before = x.calls.length;
  u = create({chrome: x.C}); await u.sync(); x.save({on: true, sites: ["a.example"]}); await u.sync();
  assert.equal(x.calls.length, before);
  x.have.clear(); x.tabs[0].copies = 0;                    // Chrome clears registrations on an update
  u = create({chrome: x.C}); await u.sync(); await u.opened();
  assert.ok(x.have.has(ID)); assert.equal(x.tabs[0].copies, 1);
});

test("a registration from another version is replaced, not duplicated", async () => {
  const x = chrome({stored: {on: true}, registered: [{id: ID, js: ["page-uninvited.js"], matches: ["https://*/*"], runAt: "document_idle"}]});
  assert.deepEqual(await create({chrome: x.C}).sync(), {state: "on"});
  assert.deepEqual(x.have.get(ID).js, [...FILES]);
});

test("this registration and YouTube's leave each other alone", async () => {
  const x = chrome({stored: {on: true}});
  const u = create({chrome: x.C}), y = Scriptlets.create({chrome: x.C, standsDown: async () => false});
  await Promise.all([u.sync(), y.sync()]); assert.deepEqual([...x.have.keys()].sort(), [ID, "eg-youtube"].sort());
  x.save({on: false}); await u.sync(); await y.sync(); assert.deepEqual([...x.have.keys()], ["eg-youtube"]);
});

test("a storage failure is reported, not thrown, and the next change still works", async () => {
  const x = chrome({stored: {on: true}}), get = x.C.storage.local.get, u = create({chrome: x.C});
  x.C.storage.local.get = async () => { throw new Error("busy"); };
  assert.deepEqual(await u.sync(), {error: "busy"});
  x.C.storage.local.get = get; assert.deepEqual(await u.sync(), {state: "on"});
});

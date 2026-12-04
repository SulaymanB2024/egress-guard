import test from "node:test";
import assert from "node:assert/strict";
import {mainThreadWork} from "../lib/browser.mjs";

const X = (name, ts, dur, args = {}, tid = 1) => ({name, ph: "X", ts, dur, pid: 7, tid, args});

test("main-thread work is self time by kind, with extension script split by file and inherited by nested events", () => {
  const url = "https://site-a.test/lab/load-clean";
  const events = [
    X("ParseHTML", 0, 10000, {beginData: {url}}),
    X("EvaluateScript", 1000, 4000, {data: {url: "chrome-extension://abc/core/cosmetic-data.js"}}),
    X("v8.compile", 1500, 3000),
    X("EvaluateScript", 6000, 1000, {data: {url: `${url}#inline`}}),
    X("MinorGC", 12000, 2000),
    X("UpdateLayoutTree", 15000, 500),
    X("Layout", 16000, 700, {}, 2),            // another thread: ignored
    {name: "ParseHTML", ph: "B", ts: 0, pid: 7, tid: 1, args: {}},
  ];
  assert.deepEqual(mainThreadWork(events, url), {
    "HTML parse": 5, "script (extension core/cosmetic-data.js)": 4, "garbage collection": 2, "script (page)": 1, "style recalc": 0.5});
  assert.equal(mainThreadWork(events, "https://elsewhere.test/"), null, "no parse of the page: no answer");
});

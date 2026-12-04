import test from "node:test";
import assert from "node:assert/strict";
import {createSuite, JOURNEYS} from "../suite/engine.mjs";
import {TESTS} from "../suite/tests.mjs";

const fakeTest = (over = {}) => ({id: "t", title: "T", category: "C", mechanism: "m", page: () => "", routes: {}, cases: [{name: "x", host: "tr.test", journey: "cross-site"}], ...over});
const response = () => { const r = {status: 0, body: "", headers: {}}; return Object.assign(r, {writeHead(s, h) { r.status = s; Object.assign(r.headers, h); }, end(b = "") { r.body = String(b); }, setHeader() {}}); };

test("the catalogue is well formed", () => {
  const suite = createSuite(TESTS);
  const ids = suite.cases.map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length, "case ids are unique");
  for (const c of suite.cases) {
    assert.ok(JOURNEYS[c.journey], `${c.id}: journey ${c.journey}`);
    assert.ok(c.test.mechanism && c.test.category && c.test.title, `${c.id}: described`);
    assert.ok(suite.journey(c).some((s) => s.visit), `${c.id}: visits something`);
  }
});

test("linked: an identifier from the first visit seen on a later one", () => {
  const suite = createSuite([fakeTest()]);
  const [c] = suite.cases;
  suite.begin(c); suite.step(0, "site-a.test");
  let id;
  suite.handle({}, response(), new URL("https://site-a.test/lab/t"));
  const routes = {"/p": (req, res, url, t) => { id = t.step === 0 ? t.assign() : t.saw(id, "cookie"); res.end(); }};
  c.test.routes = routes;
  suite.handle({}, response(), new URL("https://tr.test/p"));
  suite.step(1, "site-b.test");
  suite.handle({}, response(), new URL("https://tr.test/p"));
  const verdict = suite.finish();
  assert.equal(verdict.tracked, true);
  assert.match(verdict.evidence, /visit 2 via cookie/);
});

test("an identifier the browser already held on the first visit still counts as linking", () => {
  const routes = {"/p": (req, res, url, t) => { t.saw("old", "cache"); res.end(); }};
  const suite = createSuite([fakeTest({routes})]);
  suite.begin(suite.cases[0]);
  suite.step(0, "a"); suite.handle({}, response(), new URL("https://tr.test/p"));
  suite.step(1, "b"); suite.handle({}, response(), new URL("https://tr.test/p"));
  assert.equal(suite.finish().tracked, true);
});

test("a blocked journey with nothing at the tracker is protected, and notes reach the evidence", () => {
  const suite = createSuite([fakeTest({routes: {"/p": (req, res, url, t) => { t.note("saw nothing useful"); res.end(); }}})]);
  suite.begin(suite.cases[0]); suite.step(0, "a");
  assert.equal(suite.finish({blocked: true, href: "chrome-error://x"}).tracked, false);
  suite.begin(suite.cases[0]); suite.step(0, "a");
  suite.handle({}, response(), new URL("https://tr.test/p"));
  assert.match(suite.finish().evidence, /saw nothing useful/);
});

test("only the running case answers, and a host outside the case does not reach its wildcard route", () => {
  const seen = [];
  const suite = createSuite([fakeTest({routes: {"*": (req, res, url) => { seen.push(url.hostname); res.end(); }}})]);
  assert.equal(suite.handle({}, response(), new URL("https://tr.test/x")), false, "nothing runs before begin");
  suite.begin(suite.cases[0]); suite.step(0, "site-a.test");
  assert.equal(suite.handle({}, response(), new URL("https://elsewhere.test/x")), false);
  assert.equal(suite.handle({}, response(), new URL("https://tr.test/x")), true);
  const page = response();
  suite.handle({}, page, new URL("https://site-a.test/lab/t"));
  assert.match(page.body, /window.__labDone/);
  assert.deepEqual(seen, ["tr.test"]);
});

test("reached and carried verdicts", () => {
  const reached = createSuite([fakeTest({cases: [{name: "x", host: "tr.test", journey: "single"}], routes: {"/p": (req, res, url, t) => { t.saw("visit", "a beacon"); res.end(); }}})]);
  reached.begin(reached.cases[0]); reached.step(0, "a"); reached.handle({}, response(), new URL("https://tr.test/p"));
  assert.equal(reached.finish().tracked, true);
  const carried = createSuite([fakeTest({verdict: "carried", cases: [{name: "x", host: "tr.test", journey: "single"}],
    routes: {"/a": (req, res, url, t) => { t.state.id = t.assign(); res.end(); }, "/b": (req, res, url, t) => { t.saw("not-the-id", "url"); res.end(); }}})]);
  carried.begin(carried.cases[0]); carried.step(0, "a");
  carried.handle({}, response(), new URL("https://tr.test/a")); carried.handle({}, response(), new URL("https://tr.test/b"));
  assert.equal(carried.finish().tracked, false, "an unrelated value is not the identifier");
});

test("cookie sync is tracked only when the partner gets the same ID from both sites", () => {
  const sync = TESTS.find((t) => t.id === "cookie-sync");
  const run = (keepsCookie) => {
    const suite = createSuite([sync]);
    const c = suite.cases.find((x) => x.name === "unlisted");
    suite.begin(c);
    let jar = "";
    for (const [step, site] of [[0, "site-a.test"], [1, "site-b.test"]]) {
      suite.step(step, site);
      const redirect = response();
      suite.handle({headers: {cookie: jar}}, redirect, new URL(`https://${c.host}/getuid?sync=1`));
      if (keepsCookie) jar = redirect.headers["set-cookie"].split(";")[0];
      suite.handle({headers: {}}, response(), new URL(redirect.headers.location));
    }
    return suite.finish();
  };
  assert.equal(run(true).tracked, true, "a stored ID reaches the partner from both sites");
  const fresh = run(false);
  assert.equal(fresh.tracked, false, "a fresh ID on every visit links nothing, though each one reaches the partner");
  assert.equal(fresh.journey, "cross-site");
});

// Verify that local transport does not change the card's browser-visible site boundaries.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {createRequire} from "node:module";
import {createSuite} from "../suite/engine.mjs";
import {TESTS} from "../suite/tests.mjs";
import {PUBLISHERS} from "../lib/site.mjs";
import {startServer, html, gif, cookie, send} from "../lib/server.mjs";
import {openBrowser} from "../lib/browser.mjs";
import {DEFAULT_CHROME, removeProfile} from "../../tests/browser/support/cdp.mjs";

const {siteOf} = createRequire(import.meta.url)("../../browser/core/hosts.js");
const [A, B] = PUBLISHERS;
const tracker = "cdn.widgetly.test", alias = "metrics.site-a.test";

test("the card uses registrable sites and all cross-site journeys have distinct publishers and third parties", () => {
  const suite = createSuite(TESTS);
  assert.deepEqual([A, B, tracker].map(siteOf), ["site-a.test", "site-b.test", "widgetly.test"]);
  for (const c of suite.cases) {
    const visits = suite.journey(c).filter((step) => step.visit).map((step) => new URL(step.visit).hostname);
    const parties = [...(c.hosts || [c.host]), c.partner].filter(Boolean);
    const publishers = [c.site || A, c.siteB || B];
    for (const host of [...visits, ...publishers, ...parties]) {
      assert.ok(siteOf(host) && !/(^|\.)localhost$/.test(host), `${c.id}: ${host} has a real site boundary`);
    }
    const [first, second] = publishers.map(siteOf);
    if (["cross-site", "navigate", "bounce"].includes(c.journey)) assert.notEqual(first, second, c.id);
    if (["cross-site", "bounce"].includes(c.journey)) {
      assert.deepEqual(visits.map(siteOf), [first, second], c.id);
      for (const party of parties.map(siteOf)) {
        assert.notEqual(party, first, c.id);
        assert.notEqual(party, second, c.id);
      }
    }
  }
  // CNAME and first-party proxy controls deliberately stay same-site.
  for (const c of suite.cases.filter(({test}) => ["cname-cloaking", "first-party-proxy"].includes(test.id))) {
    assert.equal(siteOf(c.site || A), siteOf(c.host), c.id);
  }
});

test("Chrome classifies the card hosts as same-site/cross-site and partitions the HTTP cache", {
  skip: !fs.existsSync(DEFAULT_CHROME) && "Chrome is not installed",
}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lab-sites-"));
  const cacheVisits = [], cookieVisits = [], aliases = [];
  let visit = "", firstParty;
  const ready = `<script>window.__labDone = new Promise(r => addEventListener('load', () => r({loaded: true})));</script>`;
  const received = (req) => ({lax: cookie(req, "lab_lax") === "seed", none: cookie(req, "lab_none") === "seed"});
  const server = await startServer({certDir: path.join(dir, "cert"), handle: (req, res, url) => {
    if (url.hostname === tracker && url.pathname === "/seed") {
      html(res, ready, {"set-cookie": ["lab_lax=seed; Path=/; Secure; SameSite=Lax", "lab_none=seed; Path=/; Secure; SameSite=None"]});
    } else if (url.hostname === tracker && url.pathname === "/control") {
      firstParty = received(req); html(res, ready);
    } else if ([A, B].includes(url.hostname) && url.pathname === "/boundary") {
      html(res, `${ready}<img src="https://${tracker}/cache.gif"><img src="https://${tracker}/cookie.gif?visit=${visit}">`
        + (url.hostname === A ? `<img src="https://${alias}/alias.gif?visit=${visit}">` : ""));
    } else if (url.hostname === tracker && url.pathname === "/cache.gif") {
      cacheVisits.push(visit); gif(res, {"cache-control": "public, max-age=3600"});
    } else if (url.hostname === tracker && url.pathname === "/cookie.gif") {
      cookieVisits.push({visit, site: req.headers["sec-fetch-site"], ...received(req)}); gif(res);
    } else if (url.hostname === alias && url.pathname === "/alias.gif") {
      aliases.push(req.headers["sec-fetch-site"]); gif(res);
    } else send(res, 404, "text/plain");
  }});
  let browser;
  const profile = path.join(dir, "profile");
  try {
    browser = await openBrowser({chrome: DEFAULT_CHROME, profile, port: server.port, spki: server.spki});
    const navigate = async (url) => assert.equal((await browser.visit(url, {timeout: 60000})).loaded, true, url);
    await navigate(`https://${tracker}/seed`);
    await navigate(`https://${tracker}/control`);
    for (const [id, host] of [["a1", A], ["a2", A], ["b1", B]]) {
      visit = id; await navigate(`https://${host}/boundary?visit=${id}`);
    }
    assert.deepEqual(firstParty, {lax: true, none: true});
    assert.deepEqual(cookieVisits, ["a1", "a2", "b1"].map((visit) => ({visit, site: "cross-site", lax: false, none: true})));
    assert.deepEqual(aliases, ["same-site", "same-site"]);
    assert.deepEqual(cacheVisits, ["a1", "b1"], "cache is reused on A, but partitioned for B");
  } finally {
    await browser?.close(); await server.close(); await removeProfile(profile);
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

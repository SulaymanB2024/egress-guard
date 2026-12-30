// Real headless Chrome (skipped when it is not installed): a visit ends only once the page's requests have reached the
// tracker, so a hit delivered after the page is done still counts. The unlisted pixel cases with every tracker hit
// held back 800 ms: the old 300 ms window after load scored the beacon and the keepalive fetch as protected.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {startServer} from "../lib/server.mjs";
import {openBrowser} from "../lib/browser.mjs";
import {createSuite} from "../suite/engine.mjs";
import {TESTS} from "../suite/tests.mjs";
import {DEFAULT_CHROME} from "../../tests/browser/support/cdp.mjs";

test("a tracker hit that arrives after the page is done still counts", {skip: !fs.existsSync(DEFAULT_CHROME) && "Chrome is not installed"}, async () => {
  const pixel = TESTS.find((t) => t.id === "pixel");
  const late = {...pixel, cases: pixel.cases.filter((c) => !c.listed),
    routes: {"*": (req, res, url, t) => setTimeout(() => pixel.routes["*"](req, res, url, t), 800)}};
  const suite = createSuite([late]);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lab-browser-"));
  const server = await startServer({certDir: path.join(dir, "cert"), handle: (req, res, url) => suite.handle(req, res, url) || (res.writeHead(404), res.end(), true)});
  const browser = await openBrowser({chrome: DEFAULT_CHROME, profile: path.join(dir, "profile"), port: server.port, spki: server.spki});
  try {
    const results = [];
    for (const c of suite.cases) {
      suite.begin(c);
      let outcome = {}, index = 0;
      for (const step of suite.journey(c)) { suite.step(index++, step.site); outcome = await browser.visit(step.visit, {until: step.until}); }
      results.push(suite.finish(outcome));
    }
    assert.deepEqual(results.map((r) => [r.case, r.tracked]), [["image (unlisted)", true], ["sendBeacon (unlisted)", true], ["keepalive fetch (unlisted)", true]]);
  } finally {
    await browser.close();
    await server.close();
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

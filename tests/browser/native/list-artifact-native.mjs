#!/usr/bin/env node
// Verify the actual expanded build, not just small synthetic list fixtures.
// Usage: node tests/browser/native/list-artifact-native.mjs <chrome-build-dir>
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitForBackground, stockProfile, removeProfile, DEFAULT_CHROME} from "../support/cdp.mjs";
import {readArtifactRegexInventory, attestNativeRegexes, artifactRegexesUnchanged} from "../support/native-regex-attestation.mjs";

const folder = path.resolve(process.argv[2] || "dist-browser/chrome");
const chrome = path.resolve(process.argv[3] || DEFAULT_CHROME);
const cache = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../.cache");
fs.mkdirSync(cache, {recursive: true});
const disk = fs.statfsSync(cache);
assert.ok(disk.bavail * disk.bsize >= 5 * 1024 ** 3, "need 5 GiB free for throwaway Chrome");
const profile = fs.mkdtempSync(path.join(cache, "list-artifact-"));
let browser;
try {
  const manifest = JSON.parse(fs.readFileSync(path.join(folder, "manifest.json"), "utf8"));
  const coverage = JSON.parse(fs.readFileSync(path.join(folder, "rules/list-coverage.json"), "utf8"));
  const inventory = readArtifactRegexInventory(folder);
  assert.equal(inventory.regexes, coverage.regexRules);
  assert.ok(coverage.guaranteedStaticRules <= 30000);
  const optional = coverage.optionalIds || [];
  if (optional.length) {
    assert.deepEqual(manifest.declarative_net_request.rule_resources.slice(-optional.length).map(r => r.id), optional,
      "the guaranteed bank must precede optional shared-pool rulesets");
    let count = 0;
    for (const id of optional) {
      const rules = JSON.parse(fs.readFileSync(path.join(folder, "rules", id + ".json"), "utf8"));
      assert.ok(rules.every(r => !r.condition.regexFilter && !r.action.type.startsWith("allow")));
      count += rules.length;
    }
    assert.equal(count, coverage.optionalStaticRules);
  }
  const expectedSets = manifest.declarative_net_request.rule_resources.filter(r => r.enabled).map(r => r.id).sort();
  stockProfile(profile);
  // This test does not visit the internet or use the owner's profile.
  browser = launch({bin: chrome, profile, args: ["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]});
  const product = (await browser.cdp("Browser.getVersion")).product;
  const {id} = await browser.cdp("Extensions.loadUnpacked", {path: folder});
  const worker = await attachWorker(browser.cdp, id);
  assert.ok(worker, "full artifact service worker loaded");
  await waitForBackground(browser, worker.sessionId);
  const evaluate = source => browser.evaluate(worker.sessionId, source);
  assert.deepEqual((await evaluate("chrome.declarativeNetRequest.getEnabledRulesets()")).sort(), expectedSets);
  const disabled = await evaluate(`Promise.all(${JSON.stringify(expectedSets)}.map(rulesetId => chrome.declarativeNetRequest.getDisabledRuleIds({rulesetId})))`);
  assert.equal(disabled.flat().length, 0, "fresh profile must have no individually disabled imported static rules");
  const available = await evaluate("chrome.declarativeNetRequest.getAvailableStaticRuleCount()");
  assert.ok(Number.isInteger(available) && available >= 0);
  const attested = await attestNativeRegexes({inventory, evaluate, browserProduct: product,
    recheck: () => artifactRegexesUnchanged(folder, inventory)});
  console.log(JSON.stringify({chrome: product, enabledRulesets: expectedSets.length, staticRules: coverage.staticRules,
    guaranteedStaticRules: coverage.guaranteedStaticRules, optionalStaticRules: coverage.optionalStaticRules,
    additionalStaticCapacityInThrowawayProfile: available, regex: {expected: attested.expected, passed: attested.passed,
      rejected: attested.rejected, status: attested.status, errors: attested.errors}}, null, 2));
  assert.equal(attested.status, "PASS");
  assert.equal(attested.passed, coverage.regexRules);
} finally {
  if (browser) await browser.close().catch(() => {});
  await removeProfile(profile);
}

"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const ROOT = path.resolve(__dirname, "../..");
const KEY = crypto.generateKeyPairSync("rsa", {modulusLength: 2048}).publicKey;
const DER = KEY.export({type: "spki", format: "der"}).toString("base64"), PEM = KEY.export({type: "spki", format: "pem"});
const ID = [...crypto.createHash("sha256").update(Buffer.from(DER, "base64")).digest("hex").slice(0, 32)].map(c => String.fromCharCode(97 + parseInt(c, 16))).join("");
const source = JSON.parse(fs.readFileSync(path.join(ROOT, "browser/manifest.chrome.json"), "utf8"));

test("the store's public key is accepted as the dashboard shows it, and nothing else is", async () => {
  const {checkedExtensionKey} = await import(path.join(ROOT, "scripts/build-browser.mjs"));
  assert.equal(checkedExtensionKey(PEM), DER);
  assert.equal(checkedExtensionKey(DER), DER);
  for (const bad of ["", "hello", DER.slice(0, 60)]) assert.throws(() => checkedExtensionKey(bad));
});

test("the store manifest has no key, offers no Mac app connection, and adds no permission", async () => {
  const {storeManifest, STORE_DESCRIPTION} = await import(path.join(ROOT, "scripts/package-store.mjs"));
  const {manifest, key} = storeManifest({...source, key: DER});
  assert.equal(key, DER);
  assert.equal("key" in manifest, false);
  assert.equal(manifest.optional_permissions.includes("nativeMessaging"), false);
  assert.deepEqual(manifest.permissions, source.permissions);
  assert.ok(manifest.optional_permissions.every(name => source.optional_permissions.includes(name)));
  assert.ok(STORE_DESCRIPTION.length <= 132);
  assert.throws(() => storeManifest({...source, key: undefined}), /no key/);
});

test("the audit refuses a package that would break, or that says something untrue about itself", async t => {
  const {auditStoreFolder, storeManifest} = await import(path.join(ROOT, "scripts/package-store.mjs"));
  const make = change => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "store-audit-"));
    t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
    const {manifest} = storeManifest({...source, key: DER, declarative_net_request: {rule_resources: [{id: "threats", enabled: true, path: "rules/threats.json"}]}});
    const files = {"manifest.json": manifest, "rules/build.json": {build: "b", built_at: 1, coverage: {localOnlySources: []}},
      "rules/threats.json": [{url: `chrome-extension://${ID}/warning.html`}], "core/learned-urls.js": 'globalThis.EGLearnedUrls = {"entries":[]};', "background.js": "1;"};
    for (const size of [16, 32, 48, 128]) files[`icons/${size}.png`] = "";
    change?.(files);
    for (const [name, value] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), {recursive: true});
      fs.writeFileSync(path.join(dir, name), typeof value === "string" ? value : JSON.stringify(value));
    }
    return () => auditStoreFolder(dir, ID);
  };
  assert.equal(make()().version, source.version);
  assert.throws(make(f => { f["manifest.json"].key = DER; }), /carries a key/);
  assert.throws(make(f => { f["rules/build.json"].coverage.localOnlySources = ["peter-lowe"]; }), /may not be passed on/);
  assert.throws(make(f => { f["core/learned-urls.js"] = 'globalThis.EGLearnedUrls = {"entries":[["x.example",1]]};'; }), /learned on the building computer/);
  assert.throws(make(f => { f["rules/threats.json"] = [{url: `chrome-extension://${"a".repeat(32)}/warning.html`}]; }), /instead of/);
  assert.throws(make(f => { f["background.js"] = "new Function('return 1')()"; }), /run code from a string/);
  assert.throws(make(f => { f["popup.html"] = '<script src="https://cdn.example/x.js"></script>'; }), /from a website/);
  assert.throws(make(f => { delete f["icons/128.png"]; }), /icons\/128\.png is missing/);
});

test("the listing gives the shipped summary and one reason for every permission, and no other", async () => {
  const {storeManifest, STORE_DESCRIPTION} = await import(path.join(ROOT, "scripts/package-store.mjs"));
  const {manifest} = storeManifest({...source, key: DER});
  const listing = fs.readFileSync(path.join(ROOT, "docs/store/listing.md"), "utf8");
  assert.ok(listing.includes(`> ${STORE_DESCRIPTION}\n`));
  const reasons = listing.split("**Permission reasons:**")[1].split("**Remote code:**")[0];
  const listed = [...reasons.matchAll(/^\| `(\w+)`( \(optional\))? \|/gm)];
  assert.deepEqual(listed.filter(row => !row[2]).map(row => row[1]).sort(), [...manifest.permissions].sort());
  assert.deepEqual(listed.filter(row => row[2]).map(row => row[1]).sort(), [...manifest.optional_permissions].sort());
  for (const host of manifest.host_permissions) assert.ok(reasons.includes(`\`${host}\``), host);
});

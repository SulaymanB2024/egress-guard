// The release zip: built from the Chrome folder, refused for a reduced or fixture build unless asked for.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {execFileSync} = require("node:child_process");

const root = path.resolve(__dirname, "../..");

test("package-companion zips one versioned folder and refuses a reduced build", async () => {
  const {build, loadLists} = await import(path.join(root, "scripts/build-browser.mjs"));
  const {packageCompanion} = await import(path.join(root, "scripts/package-companion.mjs"));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "eg-package-test-"));
  try {
    const lists = loadLists(path.join(root, "tests/browser/fixtures/feeds"), {allowSmall: true, allowMissing: true});
    build({out: path.join(tmp, "dist"), lists, filters: null, learned: null});
    const from = path.join(tmp, "dist", "chrome");
    assert.throws(() => packageCompanion({from, out: tmp}), /reduced or development build/);
    const result = packageCompanion({from, out: tmp, allowReduced: true});
    const version = JSON.parse(fs.readFileSync(path.join(root, "browser/manifest.chrome.json"), "utf8")).version;
    assert.equal(path.basename(result.zip), `egress-guard-chrome-${version}.zip`);
    assert.match(result.sha256, /^[0-9a-f]{64}$/);
    const names = execFileSync("unzip", ["-Z1", result.zip], {encoding: "utf8"}).trim().split("\n");
    assert.ok(names.every((n) => n.startsWith(`egress-guard-chrome-${version}/`)), "one top-level folder to choose in Load unpacked");
    for (const f of ["manifest.json", "background.js", "welcome.html", "rules/build.json"]) assert.ok(names.includes(`egress-guard-chrome-${version}/${f}`), f);
  } finally {
    fs.rmSync(tmp, {recursive: true, force: true});
  }
});

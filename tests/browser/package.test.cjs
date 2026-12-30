// The release zip: complete builds or exact reviewed parameter quarantines, with an explicit test-only fixture bypass.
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

test("packaging acknowledges only reviewed parameter quarantines and preserves every other release gate", async (t) => {
  const {build, feedSpecs, FILTER_LISTS} = await import(path.join(root, "scripts/build-browser.mjs"));
  const {packageCompanion} = await import(path.join(root, "scripts/package-companion.mjs"));
  const cache = path.join(root, ".cache");
  fs.mkdirSync(cache, {recursive: true, mode: 0o700});
  const tmp = fs.mkdtempSync(path.join(cache, "package-quarantine-test-"));
  t.after(() => fs.rmSync(tmp, {recursive: true, force: true}));
  const name = "analytics_trace_id";
  const listsFrom = (options) => Object.fromEntries(Object.entries(feedSpecs("pro.plus", "full", options)).map(([kind, specs]) => [kind, {
    names: ["fixture.example"], required: specs.map(spec => spec.id), sources: specs.map(spec => ({...spec,
      updated_at: Date.now() / 1000, sha256: "b".repeat(64)})),
  }]));
  const lists = listsFrom({}), publicLists = listsFrom({redistributable: true});
  const source = {sha256: "a".repeat(64), fetched_at: Date.now() / 1000, stale: false};
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {source: {...source, ...spec},
    text: spec.kind === "parameters" ? `$removeparam=${name}\n@@/unrepresentable*path$removeparam=${name}\n$removeparam=other_tracking\n`
      : spec.kind === "domains" ? "link.fixture.example\n" : "||tracker.example^\n"}]));
  build({out: path.join(tmp, "dist"), lists, filters, requireComplete: true, allowParameterQuarantine: [name]});
  const from = path.join(tmp, "dist", "chrome"), out = path.join(tmp, "release");
  assert.throws(() => packageCompanion({from, out, allowReduced: true}), /local-only filter data/);
  const publicFilters = Object.fromEntries(Object.entries(filters).filter(([id]) => !FILTER_LISTS.find(s => s.id === id)?.localOnly));
  assert.throws(() => build({out: path.join(tmp, "dist"), lists, filters: publicFilters, requireComplete: true,
    allowParameterQuarantine: [name], redistributable: true}), /omit local-only/, "Phishing Army cannot be passed on");
  build({out: path.join(tmp, "dist"), lists: publicLists, filters: publicFilters, requireComplete: true,
    allowParameterQuarantine: [name], redistributable: true});
  const receiptPath = path.join(from, "rules", "build.json");
  const original = fs.readFileSync(receiptPath, "utf8");
  const receipt = JSON.parse(original);
  assert.equal(receipt.coverage.complete, false);
  assert.deepEqual(receipt.coverage.parameters.reviewedQuarantined, [name]);
  assert.throws(() => packageCompanion({from, out}), /reduced or development build/);

  const result = packageCompanion({from, out, allowParameterQuarantine: [name]});
  const archivedReceipt = execFileSync("unzip", ["-p", result.zip,
    `egress-guard-chrome-${result.version}/rules/build.json`], {encoding: "utf8"});
  assert.equal(archivedReceipt, original, "the reviewed reduction must remain visible in the downloaded receipt");
  const originalZip = fs.readFileSync(result.zip);

  await t.test("a stale source blocks strict packaging even when this quarantine was reviewed", () => {
    const older = structuredClone(receipt);
    const source = older.coverage.sourceDates.find(row => row.id === "easyprivacy");
    source.retrievedAt -= 86401;
    assert.deepEqual(older.coverage.stale, [], "the cached build verdict is now out of date");
    fs.writeFileSync(receiptPath, JSON.stringify(older));
    try {
      assert.throws(() => packageCompanion({from, out, requireFresh: true, allowParameterQuarantine: [name]}), /fresh.*easyprivacy/i);
      assert.deepEqual(fs.readFileSync(result.zip), originalZip);
    } finally { fs.writeFileSync(receiptPath, original); }
  });

  await t.test("failed compression retains the previous archive and removes staging files", () => {
    const script = path.join(root, "scripts/package-companion.mjs");
    const before = fs.readdirSync(out);
    assert.throws(() => execFileSync(process.execPath, [script, "--from", from, "--out", out, "--require-fresh",
      "--allow-parameter-quarantine", name], {env: {...process.env, PATH: tmp}, stdio: "pipe"}),
    error => error.status === 1 && /zip.*ENOENT/.test(error.stderr));
    assert.deepEqual(fs.readdirSync(out), before);
    assert.deepEqual(fs.readFileSync(result.zip), originalZip);
  });
  const failures = [
    ["an unacknowledged new quarantine", c => { c.parameters.quarantined.push("new_tracking"); c.parameters.reviewedQuarantined.push("new_tracking"); }],
    ["a new unreviewed name even when acknowledged", c => c.parameters.quarantined.push("new_tracking"), [name, "new_tracking"]],
    ["a name absent from the reviewed receipt", c => { c.parameters.reviewedQuarantined = []; }],
    ["a missing required source", c => c.missing.push("easyprivacy")],
    ["ineffective compilation", c => c.ineffective.push("url-tracking")],
    ["a development build", c => { c.development = true; }],
    ["reduced cosmetics", c => { c.cosmetics.reduced = true; }],
    ["a disabled parameter policy", c => { c.parameters.disabled = true; }],
    ["an unsafe parameter policy", c => c.parameters.unsafe.push("unrepresentable global exception")],
    ["an unexplained reduction", c => { c.parameters.reduced = false; }],
    ["an incomplete coverage receipt", c => { delete c.ineffective; }],
    ["a differently cased acknowledgment", () => {}, [name.toUpperCase()]],
    ["an extra unknown acknowledgment", () => {}, [name, "unknown_name"]],
  ];
  for (const [label, change, acknowledged = [name]] of failures) await t.test(`refuses ${label}`, () => {
    const changed = structuredClone(receipt);
    change(changed.coverage);
    fs.writeFileSync(receiptPath, JSON.stringify(changed));
    assert.throws(() => packageCompanion({from, out, allowParameterQuarantine: acknowledged}), /acknowledged reviewed parameter quarantines/);
    assert.deepEqual(fs.readFileSync(result.zip), originalZip, "rejection preserves the previously packaged release");
  });
  fs.writeFileSync(receiptPath, original);

  await t.test("the CLI requires the exact acknowledgment and leaves the receipt unchanged", () => {
    const script = path.join(root, "scripts/package-companion.mjs"), cliOut = path.join(tmp, "cli-release");
    const invoke = args => execFileSync(process.execPath, [script, "--from", from, "--out", cliOut, ...args], {encoding: "utf8", stdio: "pipe"});
    assert.throws(() => invoke([]), error => error.status === 1 && /reduced or development build/.test(error.stderr));
    assert.throws(() => invoke(["--allow-parameter-quarantine", "unknown_name"]), error => error.status === 1);
    assert.throws(() => invoke(["--allow-parameter-quarantine"]), error => error.status === 1 && /bounded literal/.test(error.stderr));
    assert.match(invoke(["--allow-parameter-quarantine", name]), /Wrote .*\.zip/);
    assert.equal(fs.readFileSync(receiptPath, "utf8"), original);
  });
  await t.test("malformed and unbounded acknowledgment options are refused", () => {
    for (const option of [name, [null], ["with space"], ["x".repeat(129)], Array(129).fill(name)]) {
      assert.throws(() => packageCompanion({from, out, allowParameterQuarantine: option}), /bounded literal parameter names/);
    }
  });
});

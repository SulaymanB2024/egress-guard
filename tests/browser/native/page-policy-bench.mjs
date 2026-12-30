// Opt-in local microbenchmark. No Chrome profile, browsing URLs or network.
// node tests/browser/native/page-policy-bench.mjs BASE_REF /path/to/built/chrome/core/param-data.js
import fs from "node:fs";
import vm from "node:vm";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import path from "node:path";
import assert from "node:assert/strict";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const [ref, file] = process.argv.slice(2);
if (!ref || !file) throw Error("usage: page-policy-bench.mjs BASE_REF PARAM_DATA_FILE");
const sampleCount = 60;
const src = (name, before) => before ?
  execFileSync("git", ["show", `${ref}:browser/core/${name}.js`], {cwd: ROOT, encoding: "utf8"}) :
  fs.readFileSync(path.join(ROOT, "browser/core", `${name}.js`), "utf8");
const dataContext = vm.createContext({});
vm.runInContext(fs.readFileSync(file, "utf8"), dataContext);
const data = dataContext.EGParamData;
assert.equal(data.generated, true);
const scripts = name => [true, false].map(before => new vm.Script(src(name, before)));
const policies = scripts("param-policy");
const links = scripts("links");
const loadPolicy = script => {
  const ctx = vm.createContext({});
  script.runInContext(ctx);
  return ctx.EGParamPolicy;
};
const loaded = policies.map(loadPolicy);
const selected = [...new Set(data.groups.flatMap(g => [...g.include, ...g.exclude]))].sort();
const labels = [...new Set(data.groups.flatMap(g => g.excludeLabels || []))];
const prefixes = [...new Set(data.groups.flatMap(g => g.excludeLabelPrefixes || []))];
const hosts = [...new Set(["publisher.example", "www.amazon.com", "example.com",
  ...selected.filter((_, i) => i % Math.max(1, Math.ceil(selected.length / 100)) === 0).flatMap(h => [h, "sub." + h, "not" + h]),
  ...labels.map(label => label + ".example"), ...prefixes.map(prefix => prefix + "name.example")])];
for (const host of hosts) {
  assert.deepEqual([...loaded[0].namesFor(host, data)], [...loaded[1].namesFor(host, data)], host);
  assert.equal(loaded[0].pathAllowed(host, data), loaded[1].pathAllowed(host, data), host);
}
console.log(`${hosts.length} exact host-policy comparisons passed (names/order and path permission).`);

const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
function cpu(run) {
  const start = process.cpuUsage();
  run();
  const time = process.cpuUsage(start);
  return (time.user + time.system) / 1000;
}
let seed = 1204;
function random() { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 0x100000000; }
function study(label, prepare) {
  const pairs = [];
  for (let round = 0; round < sampleCount; round++) {
    const out = [];
    for (const arm of round % 2 ? [1, 0] : [0, 1]) {
      const run = prepare(arm);
      out[arm] = cpu(run);
    }
    pairs.push(out);
  }
  const diff = pairs.map(([a, b]) => b - a);
  const boot = Array.from({length: 4000}, () => median(Array.from({length: diff.length}, () =>
    diff[Math.floor(random() * diff.length)]))).sort((a, b) => a - b);
  console.log(`${label} (paired process CPU ms): ${median(pairs.map(p => p[0])).toFixed(3)} → ${median(pairs.map(p => p[1])).toFixed(3)}; ` +
    `delta ${median(diff).toFixed(3)} [${boot[100].toFixed(3)}, ${boot[3899].toFixed(3)}] 95% CI.`);
}
study("First policy lookup", arm => {
  const p = loadPolicy(policies[arm]);
  return () => p.namesFor("publisher.example", data);
});
study("Subsequent policy lookup", arm => () => loaded[arm].namesFor("another-publisher.example", data));
study("Link-module initialization", arm => {
  const ctx = vm.createContext({URL});
  return () => links[arm].runInContext(ctx);
});
study("Link module plus first activation", arm => {
  const ctx = vm.createContext({URL});
  return () => {
    links[arm].runInContext(ctx);
    const api = ctx.EGLinks;
    const href = "https://www.google.com/url?q=https%3A%2F%2Fdestination.example%2F";
    api.scannerOf(href);
    api.wrapperOf(href);
    api.unwrap(href, {from: "www.google.com"});
  };
});

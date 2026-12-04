// The public-suffix lookup answers from the rule text for a page's first few hosts and from sets after that; both
// must give the answers a plain set lookup gives.
const test = require("node:test");
const assert = require("node:assert");
const psl = require("../../browser/core/psl-data.js");

function reference() {
  const exact = new Set(), wildcard = new Set(), exceptions = new Set();
  for (const rule of psl.rules.split("\n")) {
    if (rule.startsWith("!")) exceptions.add(rule.slice(1));
    else if (rule.startsWith("*.")) wildcard.add(rule.slice(2));
    else exact.add(rule);
  }
  return (labels) => {
    let length = 1;
    for (let i = 0; i < labels.length; i++) {
      const tail = labels.slice(i).join(".");
      if (exceptions.has(tail)) return labels.length - i - 1;
      if (exact.has(tail)) length = Math.max(length, labels.length - i);
      if (i > 0 && wildcard.has(tail)) length = Math.max(length, labels.length - i + 1);
    }
    return length;
  };
}

test("text and set lookups give the same suffixes as a set lookup", () => {
  delete require.cache[require.resolve("../../browser/core/hosts.js")];
  const hosts = require("../../browser/core/hosts.js");
  const suffixLength = reference();
  const rules = psl.rules.split("\n").map((r) => r.replace(/^[!*]\.?/, "")).filter((r) => /^[a-z0-9.-]+$/.test(r));
  // Exceptions and wildcards first, so the text path (the first 256 lookups) sees the unusual rules.
  rules.sort((a, b) => Number(!/\*|!/.test(a)) - Number(!/\*|!/.test(b)));
  const special = psl.rules.split("\n").filter((r) => /^[!*]/.test(r)).map((r) => r.replace(/^(\*\.|!)/, ""));
  const sample = [...special, ...rules.filter((_, i) => i % 7 === 0)];
  let checked = 0;
  for (const rule of sample) for (const host of [rule, `a.${rule}`, `b.a.${rule}`]) {
    const normal = hosts.normalizeHost(host);
    if (!normal) continue;
    const labels = normal.split(".");
    assert.strictEqual(hosts.publicSuffix(host), labels.slice(-suffixLength(labels)).join("."), host);
    checked++;
  }
  assert.ok(checked > 3000, `checked ${checked}`);
});

test("a page's first lookups do not split the rule text", () => {
  delete require.cache[require.resolve("../../browser/core/hosts.js")];
  const split = String.prototype.split;
  let splits = 0;
  String.prototype.split = function (...args) { if (this.length > 100000) splits++; return split.apply(this, args); };
  try {
    const hosts = require("../../browser/core/hosts.js");
    for (const host of ["www.example.co.uk", "news.bbc.co.uk", "a.b.github.io", "cdn.example.com", "x.compute.amazonaws.com"]) hosts.siteOf(host);
    assert.strictEqual(hosts.canScopeSite("example.com"), true);
    assert.strictEqual(splits, 0);
  } finally { String.prototype.split = split; }
});

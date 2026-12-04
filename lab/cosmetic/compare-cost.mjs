// Supplemental same-session Standard-before/Standard-after cost comparison.
// Uses the exact lab load pages, Chrome setup and interleaved study engine.
// node lab/cosmetic/compare-cost.mjs BEFORE/chrome AFTER/chrome OUT [rounds]
import fs from "node:fs";
import path from "node:path";
import {DEFAULT_CHROME, removeProfile} from "../../tests/browser/cdp.mjs";
import {startServer} from "../lib/server.mjs";
import {openBrowser} from "../lib/browser.mjs";
import {handleSite, handleFallback, PUBLISHERS} from "../lib/site.mjs";
import {costStudy} from "../lib/cost.mjs";
import {medianInterval} from "../lib/stats.mjs";
import {freeGB} from "../lib/realsites.mjs";

const [before, after, output, rounds = "120"] = process.argv.slice(2);
if (!before || !after || !output || !Number.isInteger(Number(rounds)) || Number(rounds) < 30) throw new Error("Need before and after unpacked Chrome builds, output directory, and at least 30 rounds");
const out = path.resolve(output);
fs.mkdirSync(out, {recursive: true, mode: 0o700});
if (freeGB(out) < 5) throw new Error("Under 5 GB free; cost comparison stopped");
const server = await startServer({certDir: path.join(out, "cert"), handle: (req, res, url) => handleSite(req, res, url) || handleFallback(req, res, url)});
const arms = {}, profiles = [];
try {
  for (const [name, extension] of Object.entries({before, after})) {
    const profile = fs.mkdtempSync(path.join(out, "profile-")); profiles.push(profile);
    arms[name] = await openBrowser({chrome: DEFAULT_CHROME, profile, port: server.port, spki: server.spki, extension: path.resolve(extension), level: "standard", sites: PUBLISHERS});
  }
  const pages = {trackers: `https://${PUBLISHERS[0]}/lab/load`, clean: `https://${PUBLISHERS[0]}/lab/load-clean`};
  const result = await costStudy(arms, pages, {base: "before", target: 0.1, max: Number(rounds), onRound(n) {
    if (freeGB(out) < 5) throw new Error("Under 5 GB free; cost comparison stopped");
    if (n % 20 === 0) console.log(`paired cosmetic cost: ${n} rounds`);
  }});
  // Adjacent paired rounds control for changing contention on the Mac, while
  // retaining the lab's own median difference and bootstrap interval.
  result.paired = Object.fromEntries(Object.keys(pages).map(p => [p, medianInterval(result.samples.before[p].map((v, i) =>
    v == null || result.samples.after[p][i] == null ? null : result.samples.after[p][i] - v))]));
  fs.writeFileSync(path.join(out, "comparison.json"), JSON.stringify({before: path.resolve(before), after: path.resolve(after), result}, null, 2) + "\n", {mode: 0o600});
  for (const p of Object.keys(pages)) {
    const a = result.arms.before[p], b = result.arms.after[p], d = result.overhead.after[p], paired = result.paired[p];
    console.log(`${p}: before ${a.median} [${a.low}, ${a.high}] ms; after ${b.median} [${b.low}, ${b.high}] ms; difference ${d.difference} [${d.low}, ${d.high}] ms; paired ${paired.median} [${paired.low}, ${paired.high}] ms`);
  }
  console.log(`${result.converged ? "converged" : "did not converge"} after ${result.rounds} rounds`);
} finally {
  for (const arm of Object.values(arms)) await arm.close().catch(() => {});
  for (const p of profiles) await removeProfile(p);
  await server.close();
}

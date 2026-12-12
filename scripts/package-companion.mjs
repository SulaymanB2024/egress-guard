// Package a built Chrome companion as the zip a release attaches, so installing needs no Node, Python or feed cache:
//   node scripts/package-companion.mjs [--from dist-browser/chrome] [--out dist-browser] [--require-fresh] [--allow-parameter-quarantine NAME]
// Writes egress-guard-chrome-<version>.zip (the folder `egress-guard-chrome-<version>/` inside, which is what people
// unzip and choose in Load unpacked) and prints its SHA-256 for SHA256SUMS. Refuses reduced or fixture builds unless
// every reduction is an explicitly acknowledged parameter quarantine already reviewed in the build receipt.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {requireFreshSources} from "./lib/source-freshness.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2);
const opt = (name, fallback) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? path.resolve(argv[i + 1]) : fallback; };
const from = opt("--from", path.join(ROOT, "dist-browser", "chrome"));
const out = opt("--out", path.join(ROOT, "dist-browser"));
const allowReduced = argv.includes("--allow-reduced");
const requireFresh = argv.includes("--require-fresh");
const allowParameterQuarantine = argv.flatMap((arg, i) => arg === "--allow-parameter-quarantine" ? [argv[i + 1]] : []);
const PARAMETER_NAME = /^[A-Za-z0-9_.~!$'()*+\[\]:@-]{1,128}$/;

export function packageCompanion({from, out, allowReduced = false, requireFresh = false, allowParameterQuarantine = []}) {
  if (!Array.isArray(allowParameterQuarantine) || allowParameterQuarantine.length > 128 ||
      allowParameterQuarantine.some(name => typeof name !== "string" || !PARAMETER_NAME.test(name))) {
    throw new Error("Parameter-quarantine acknowledgments must be bounded literal parameter names");
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(from, "manifest.json"), "utf8"));
  const build = JSON.parse(fs.readFileSync(path.join(from, "rules", "build.json"), "utf8"));
  if (!manifest.declarative_net_request || !manifest.declarative_net_request.rule_resources.length) throw new Error(`${from} has no block lists: build it with node scripts/build-browser.mjs first`);
  const coverage = build.coverage, parameters = coverage && coverage.parameters;
  if (coverage?.localOnlySources?.length) throw Error("Build contains local-only filter data; rebuild with --redistributable before packaging");
  if (requireFresh) requireFreshSources(coverage);
  const approvedNames = new Set(allowParameterQuarantine);
  const reviewedParameterReduction = allowParameterQuarantine.length > 0 && coverage && coverage.schema === 1 &&
    coverage.complete === false && coverage.development === false &&
    Array.isArray(coverage.missing) && coverage.missing.length === 0 &&
    Array.isArray(coverage.ineffective) && coverage.ineffective.length === 0 &&
    coverage.cosmetics && coverage.cosmetics.reduced === false &&
    parameters && parameters.reduced === true && parameters.disabled === false &&
    Array.isArray(parameters.unsafe) && parameters.unsafe.length === 0 &&
    Array.isArray(parameters.quarantined) && parameters.quarantined.length > 0 &&
    Array.isArray(parameters.reviewedQuarantined) &&
    allowParameterQuarantine.every(name => parameters.quarantined.includes(name) && parameters.reviewedQuarantined.includes(name)) &&
    parameters.quarantined.every(name => approvedNames.has(name) && parameters.reviewedQuarantined.includes(name));
  if (allowParameterQuarantine.length && !reviewedParameterReduction) {
    throw new Error(`${from} is not reduced solely by exactly the acknowledged reviewed parameter quarantines (rules/build.json coverage)`);
  }
  if (!allowReduced && (!coverage || coverage.complete !== true || coverage.development) && !reviewedParameterReduction) {
    throw new Error(`${from} is a reduced or development build (rules/build.json coverage); release only a complete build, acknowledge each reviewed quarantine with --allow-parameter-quarantine NAME, or pass --allow-reduced for a test package`);
  }
  const name = `egress-guard-chrome-${manifest.version}`;
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), "eg-package-"));
  try {
    fs.cpSync(from, path.join(stage, name), {recursive: true, filter: (src) => !/(^|\/)(\.DS_Store|_metadata)$/.test(src)});
    fs.mkdirSync(out, {recursive: true});
    const zip = path.join(out, `${name}.zip`);
    // Stage on the destination volume. A failed compression, read or rename must leave the last good ZIP intact.
    const pending = fs.mkdtempSync(path.join(path.resolve(out), ".eg-zip-"));
    try {
      const candidate = path.join(pending, "candidate.zip");
      // Exclude extra attributes and directory entries. Test the archive before publishing it.
      execFileSync("zip", ["-r", "-X", "-D", "-q", candidate, name], {cwd: stage});
      execFileSync("unzip", ["-tqq", candidate]);
      const sha256 = crypto.createHash("sha256").update(fs.readFileSync(candidate)).digest("hex");
      if (requireFresh) requireFreshSources(coverage);
      fs.renameSync(candidate, zip);
      return {zip, sha256, version: manifest.version, build: build.build || null};
    } finally {
      fs.rmSync(pending, {recursive: true, force: true});
    }
  } finally {
    fs.rmSync(stage, {recursive: true, force: true});
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = packageCompanion({from, out, allowReduced, requireFresh, allowParameterQuarantine});
    console.log(`${result.sha256}  ${path.basename(result.zip)}`);
    console.log(`Wrote ${result.zip}`);
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exit(1);
  }
}

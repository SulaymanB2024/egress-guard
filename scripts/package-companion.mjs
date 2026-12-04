// Package a built Chrome companion as the zip a release attaches, so installing needs no Node, Python or feed cache:
//   node scripts/package-companion.mjs [--from dist-browser/chrome] [--out dist-browser]
// Writes egress-guard-chrome-<version>.zip (the folder `egress-guard-chrome-<version>/` inside, which is what people
// unzip and choose in Load unpacked) and prints its SHA-256 for SHA256SUMS. Refuses a reduced or fixture build.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2);
const opt = (name, fallback) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? path.resolve(argv[i + 1]) : fallback; };
const from = opt("--from", path.join(ROOT, "dist-browser", "chrome"));
const out = opt("--out", path.join(ROOT, "dist-browser"));
const allowReduced = argv.includes("--allow-reduced");

export function packageCompanion({from, out, allowReduced = false}) {
  const manifest = JSON.parse(fs.readFileSync(path.join(from, "manifest.json"), "utf8"));
  const build = JSON.parse(fs.readFileSync(path.join(from, "rules", "build.json"), "utf8"));
  if (!manifest.declarative_net_request || !manifest.declarative_net_request.rule_resources.length) throw new Error(`${from} has no block lists: build it with node scripts/build-browser.mjs first`);
  if (!allowReduced && (!build.coverage || build.coverage.complete !== true || build.coverage.development)) {
    throw new Error(`${from} is a reduced or development build (rules/build.json coverage); release only a complete build, or pass --allow-reduced for a test package`);
  }
  const name = `egress-guard-chrome-${manifest.version}`;
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), "eg-package-"));
  try {
    fs.cpSync(from, path.join(stage, name), {recursive: true, filter: (src) => !/(^|\/)(\.DS_Store|_metadata)$/.test(src)});
    fs.mkdirSync(out, {recursive: true});
    const zip = path.join(out, `${name}.zip`);
    fs.rmSync(zip, {force: true});
    // -X drops extra file attributes so the archive depends only on the files; -D leaves out directory entries.
    execFileSync("zip", ["-r", "-X", "-D", "-q", zip, name], {cwd: stage});
    const sha256 = crypto.createHash("sha256").update(fs.readFileSync(zip)).digest("hex");
    return {zip, sha256, version: manifest.version, build: build.build || null};
  } finally {
    fs.rmSync(stage, {recursive: true, force: true});
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = packageCompanion({from, out, allowReduced});
    console.log(`${result.sha256}  ${path.basename(result.zip)}`);
    console.log(`Wrote ${result.zip}`);
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exit(1);
  }
}

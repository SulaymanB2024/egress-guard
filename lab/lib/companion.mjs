// Build the Egress Guard companion for Chrome from a git commit (or the working tree), with the same real
// block lists, cached filters and learned feeds the owner's build uses. One build is cached per source state;
// older builds are deleted, because a full build is about 120 MB.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {execFileSync, spawnSync} from "node:child_process";

const git = (repo, args) => execFileSync("git", ["-C", repo, ...args], {encoding: "utf8", maxBuffer: 64 << 20}).trim();
const SOURCES = ["browser", "scripts"];
// The production build command (docs/releasing.md) acknowledges this one reviewed, preserved parameter name.
const PRODUCTION_FLAGS = ["--offline", "--allow-parameter-quarantine", "analytics_trace_id"];

/** Returns {chrome: path to the unpacked extension, source: {commit, dirty}}. */
/**
 * A lab-only copy of a built companion with Chrome's "privacy" permission required instead of optional: headless Chrome
 * has no prompt to grant an optional permission, and the blend posture's controls (browser/core/browser-privacy.js) need
 * it. Kept next to the build and reused; nothing else in the copy changes.
 */
export function privacyBuild(chromeDir) {
  const out = `${chromeDir}-privacy`, file = path.join(out, "manifest.json");
  const ready = () => fs.existsSync(file) && JSON.parse(fs.readFileSync(file, "utf8")).permissions?.includes("privacy");
  if (ready()) return out;
  fs.rmSync(out, {recursive: true, force: true});
  fs.cpSync(chromeDir, out, {recursive: true});
  const manifest = JSON.parse(fs.readFileSync(file, "utf8"));
  manifest.permissions = [...new Set([...(manifest.permissions || []), "privacy"])];
  manifest.optional_permissions = (manifest.optional_permissions || []).filter((p) => p !== "privacy");
  fs.writeFileSync(file, JSON.stringify(manifest, null, 2));
  return out;
}

export function buildCompanion({repo, ref = "HEAD", worktree = false, cacheDir, log = () => {}}) {
  const commit = git(repo, ["rev-parse", ref]);
  let dirty = null;
  if (worktree) {
    const diff = git(repo, ["diff", commit, "--", ...SOURCES]);
    const untracked = git(repo, ["ls-files", "--others", "--exclude-standard", "--", ...SOURCES]);
    // An untracked file's content counts, not only its name: editing a new file must not reuse the old build.
    const contents = untracked ? untracked.split("\n").map((f) => fs.readFileSync(path.join(repo, f), "utf8")).join("\0") : "";
    if (diff || untracked) dirty = crypto.createHash("sha256").update(diff + untracked + contents).digest("hex").slice(0, 10);
  }
  const name = `companion-${commit.slice(0, 12)}${dirty ? `-dirty-${dirty}` : ""}`;
  const out = path.join(cacheDir, name);
  const chrome = path.join(out, "chrome");
  fs.mkdirSync(cacheDir, {recursive: true});
  for (const old of fs.readdirSync(cacheDir)) if (old.startsWith("companion-") && old !== name) fs.rmSync(path.join(cacheDir, old), {recursive: true, force: true});
  if (fs.existsSync(path.join(chrome, "manifest.json"))) { log(`companion ${name} (cached)`); return {chrome, source: {commit, dirty}}; }

  const src = fs.mkdtempSync(path.join(cacheDir, "source-"));
  try {
    if (worktree) for (const dir of SOURCES) fs.cpSync(path.join(repo, dir), path.join(src, dir), {recursive: true});
    else execFileSync("sh", ["-c", `git -C "$0" archive "$1" ${SOURCES.join(" ")} | tar -x -C "$2"`, repo, commit, src]);
    log(`building companion from ${worktree ? "the working tree" : commit.slice(0, 12)} with the real lists`);
    const run = spawnSync(process.execPath, [path.join(src, "scripts/build-browser.mjs"), "--out", out, ...PRODUCTION_FLAGS], {cwd: src, encoding: "utf8", maxBuffer: 64 << 20});
    if (run.status !== 0) throw new Error(`companion build failed:\n${(run.stderr || run.stdout).split("\n").slice(-12).join("\n")}`);
    const coverage = (run.stdout.match(/^Coverage: .*$/m) || ["Coverage: unknown"])[0];
    log(coverage);
    fs.rmSync(path.join(out, "firefox"), {recursive: true, force: true});
  } finally {
    fs.rmSync(src, {recursive: true, force: true});
  }
  return {chrome, source: {commit, dirty}};
}

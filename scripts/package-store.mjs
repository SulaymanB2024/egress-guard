// Build and package the Chrome Web Store copy of Flypaper:
//   node scripts/package-store.mjs --key FILE --feeds DIR [--filters DIR] [--offline] [--out dist-store]
//   node scripts/package-store.mjs --draft --feeds DIR ...      the first upload only, before the store has given an id
//
// The store gives the item its own extension id. The warning page and the link-cleaning page are reached through rules
// that name that id, so the build needs the item's public key (Developer Dashboard > Package > View public key). A
// draft build carries a throwaway id: it exists to make the store issue the key, and must never be submitted.
//
// What differs from a local build, and why, is listed in docs/store/README.md. This file is the only place that makes
// those differences; everything else is the ordinary build.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {fileURLToPath, pathToFileURL} from "node:url";
import {LEARNING_FILES, build, checkedExtensionKey, loadFilters, loadLists} from "./build-browser.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const STORE = path.join(ROOT, "docs", "store");
export const REVIEWED_PARAMETERS = Object.freeze(["analytics_trace_id"]);   // the same reviewed exception as every production build
export const STORE_DESCRIPTION = "Blocks ads, trackers and dangerous sites. One click turns it off for a site that breaks. Nothing you do is sent to us.";
/** Optional permissions the store copy does not offer. */
export const LEFT_OUT = Object.freeze({
  nativeMessaging: "connects to the separate Mac app, which the store cannot install or review",
});
const ICONS = [16, 32, 48, 128];
/** Build receipts for people who read the repository; the extension never opens them. */
const NOT_SHIPPED = ["rules/list-coverage.md", "rules/list-coverage.json"];
const TEXT = /\.(js|json|html|css|txt|md)$/;

export function storeManifest(manifest) {
  const {key, ...rest} = structuredClone(manifest);
  if (!key) throw new Error("The build has no key, so its warning rules name no extension id");
  if (!/^\d+(\.\d+){0,3}$/.test(rest.version)) throw new Error("The store needs a numeric version");
  if (STORE_DESCRIPTION.length > 132) throw new Error("The store shows at most 132 characters of description");
  rest.description = STORE_DESCRIPTION;
  rest.optional_permissions = rest.optional_permissions.filter(name => !Object.hasOwn(LEFT_OUT, name));
  rest.icons = Object.fromEntries(ICONS.map(size => [size, `icons/${size}.png`]));
  rest.action = {...rest.action, default_icon: rest.icons};
  return {manifest: rest, key};
}

const extensionId = key => crypto.createHash("sha256").update(Buffer.from(key, "base64")).digest("hex").slice(0, 32)
  .replace(/./g, digit => String.fromCharCode(97 + parseInt(digit, 16)));

function* walk(dir, base = dir) {
  for (const entry of fs.readdirSync(dir, {withFileTypes: true}).sort((a, b) => a.name < b.name ? -1 : 1)) {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(file, base); else yield path.relative(base, file);
  }
}

/** Refuses a folder the store would reject or that says something untrue about itself. */
export function auditStoreFolder(dir, id) {
  const problems = [];
  const read = file => fs.readFileSync(path.join(dir, file), "utf8");
  const manifest = JSON.parse(read("manifest.json")), receipt = JSON.parse(read("rules/build.json"));
  const files = [...walk(dir)];
  if (manifest.key) problems.push("manifest.json carries a key");
  if (receipt.coverage.localOnlySources.length) problems.push("a list that may not be passed on is included");
  // Learning keeps a list of visited sites, which the listing and the policy say this copy never does.
  for (const file of LEARNING_FILES) if (files.includes(file) || read("background.js").includes(`// ---- ${file}\n`)) problems.push(`${file} is included, and this copy must not learn from browsing`);
  for (const rule of manifest.declarative_net_request.rule_resources) if (!files.includes(rule.path)) problems.push(`${rule.path} is missing`);
  for (const icon of Object.values(manifest.icons)) if (!files.includes(icon)) problems.push(`${icon} is missing`);
  const named = new Set();
  for (const file of files.filter(name => TEXT.test(name))) {
    const text = read(file);
    for (const [, found] of text.matchAll(/chrome-extension:\/\/([a-p]{32})\//g)) named.add(found);
    if (/\/Users\/|\/home\/[a-z]/.test(text) && !file.startsWith("rules/") && !file.startsWith("core/cosmetic")) problems.push(`${file} names a folder on the building computer`);
    if (!/\.(js|html)$/.test(file)) continue;
    if (/\beval\s*\(|\bnew Function\s*\(|\bimportScripts\s*\(/.test(text)) problems.push(`${file} may run code from a string`);
    if (/<script[^>]+src=["'](?:https?:)?\/\//i.test(text)) problems.push(`${file} loads a script from a website`);
  }
  if (named.size !== 1 || !named.has(id)) problems.push(`rules name ${[...named].join(", ") || "no extension id"} instead of ${id}`);
  if (problems.length) throw new Error("Store package refused:\n  " + problems.join("\n  "));
  return {files: files.length, version: manifest.version, build: receipt.build, builtAt: receipt.built_at};
}

export async function packageStore({key, draft = false, feeds, filtersDir, offline = false, out, requireFresh = true, log = () => {}}) {
  if (Boolean(key) === draft) throw new Error("Give the store's public key with --key FILE, or --draft for the first upload");
  if (!feeds) throw new Error("--feeds DIR is required: a refreshed feed folder, never a guess");
  const extensionKey = checkedExtensionKey(draft
    ? crypto.generateKeyPairSync("rsa", {modulusLength: 2048}).publicKey.export({type: "spki", format: "pem"}) : key);
  fs.mkdirSync(out, {recursive: true});
  const work = fs.mkdtempSync(path.join(out, ".store-"));
  try {
    const lists = loadLists(feeds, {redistributable: true, log});
    const filters = await loadFilters(filtersDir || path.join(feeds, "browser-filters"), {offline, redistributable: true, log});
    build({out: path.join(work, "dist"), lists, filters, learning: false, requireComplete: true, requireFresh,
      allowParameterQuarantine: [...REVIEWED_PARAMETERS], redistributable: true, extensionKey});
    const dir = path.join(work, "dist", "chrome");
    const {manifest} = storeManifest(JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8")));
    fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
    for (const file of NOT_SHIPPED) fs.rmSync(path.join(dir, file));
    fs.mkdirSync(path.join(dir, "icons"), {recursive: true});
    for (const size of ICONS) fs.copyFileSync(path.join(STORE, "icons", `${size}.png`), path.join(dir, "icons", `${size}.png`));
    fs.mkdirSync(path.join(dir, "licenses"));
    fs.copyFileSync(path.join(ROOT, "LICENSE"), path.join(dir, "licenses", "LICENSE.txt"));
    fs.copyFileSync(path.join(STORE, "GPL-3.0.txt"), path.join(dir, "licenses", "GPL-3.0.txt"));
    fs.copyFileSync(path.join(ROOT, "THIRD_PARTY_NOTICES.md"), path.join(dir, "licenses", "THIRD_PARTY_NOTICES.md"));
    const id = extensionId(extensionKey), audit = auditStoreFolder(dir, id);
    const name = `flypaper-store-${manifest.version}${draft ? "-DRAFT-do-not-submit" : ""}.zip`;
    const candidate = path.join(work, name);
    // Sorted names and one fixed time, so the same input gives the same archive.
    const files = [...walk(dir)], stamp = new Date(audit.builtAt * 1000);
    for (const file of files) fs.utimesSync(path.join(dir, file), stamp, stamp);
    execFileSync("zip", ["-X", "-D", "-q", "-9", candidate, "-@"], {cwd: dir, input: files.join("\n") + "\n"});
    execFileSync("unzip", ["-tqq", candidate]);
    const zip = path.join(out, name);
    fs.renameSync(candidate, zip);
    const receipt = {file: name, sha256: crypto.createHash("sha256").update(fs.readFileSync(zip)).digest("hex"), bytes: fs.statSync(zip).size,
      extensionId: id, draft, ...audit, key: extensionKey};
    fs.writeFileSync(zip.replace(/\.zip$/, ".json"), JSON.stringify(receipt, null, 2) + "\n");
    return {...receipt, zip};
  } finally {
    fs.rmSync(work, {recursive: true, force: true});
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  const argv = process.argv.slice(2);
  const opt = name => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? path.resolve(argv[i + 1]) : undefined; };
  try {
    const keyFile = opt("--key");
    const result = await packageStore({key: keyFile && fs.readFileSync(keyFile, "utf8"), draft: argv.includes("--draft"), feeds: opt("--feeds"),
      filtersDir: opt("--filters"), offline: argv.includes("--offline"), out: opt("--out") || path.join(ROOT, "dist-store"),
      log: message => console.warn(`note: ${message}`)});
    console.log(`${result.sha256}  ${result.file}`);
    console.log(`${(result.bytes / 1048576).toFixed(1)} MB, ${result.files} files, version ${result.version}, extension id ${result.extensionId}${result.draft ? " (throwaway: draft only)" : ""}`);
  } catch (error) {
    console.error(`package-store: ${error.message}`);
    process.exit(1);
  }
}

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// Content identity includes injected scripts and rules, not just manifest version.
export function artifactIdentity(directory) {
  const root = fs.realpathSync(directory), files = [];
  const walk = relative => {
    for (const entry of fs.readdirSync(path.join(root, relative), {withFileTypes: true}).sort((a,b) => a.name.localeCompare(b.name))) {
      const name = path.join(relative, entry.name);
      if (entry.isSymbolicLink()) throw Error("Companion fixture must not contain symlinks");
      if (entry.isDirectory()) walk(name);
      else if (entry.isFile()) files.push(name);
      if (files.length > 2048) throw Error("Companion fixture file budget exceeded");
    }
  };
  walk("");
  const digest = crypto.createHash("sha256"), buffer = Buffer.alloc(65536); let bytes = 0;
  for (const name of files.sort()) {
    digest.update(name.split(path.sep).join("/") + "\0");
    const fd = fs.openSync(path.join(root, name), "r");
    try { let size; while ((size = fs.readSync(fd, buffer, 0, buffer.length, null))) { bytes += size; if (bytes > 256 * 1024 * 1024) throw Error("Companion fixture byte budget exceeded"); digest.update(buffer.subarray(0, size)); } }
    finally { fs.closeSync(fd); }
    digest.update("\0");
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
  return {sha256: digest.digest("hex"), file_count: files.length, total_bytes: bytes, manifest_version: String(manifest.version).slice(0, 40)};
}

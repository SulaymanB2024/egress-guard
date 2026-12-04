// The lab-only companion copy for the blend posture (lab/lib/companion.mjs privacyBuild). No browser.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {privacyBuild} from "../lib/companion.mjs";

test("privacy becomes a required permission in a copy; the build itself is untouched", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "eg-companion-"));
  try {
    const chrome = path.join(dir, "chrome");
    fs.mkdirSync(path.join(chrome, "core"), {recursive: true});
    const manifest = {name: "x", permissions: ["storage"], optional_permissions: ["nativeMessaging", "privacy"]};
    fs.writeFileSync(path.join(chrome, "manifest.json"), JSON.stringify(manifest));
    fs.writeFileSync(path.join(chrome, "core", "a.js"), "1");
    const out = privacyBuild(chrome);
    const copy = JSON.parse(fs.readFileSync(path.join(out, "manifest.json"), "utf8"));
    assert.deepEqual(copy.permissions, ["storage", "privacy"]);
    assert.deepEqual(copy.optional_permissions, ["nativeMessaging"]);
    assert.equal(fs.readFileSync(path.join(out, "core", "a.js"), "utf8"), "1");
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(chrome, "manifest.json"), "utf8")), manifest);
    assert.equal(privacyBuild(chrome), out, "reused once made");
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

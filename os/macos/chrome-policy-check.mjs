#!/usr/bin/env node
// Reads chrome://policy and chrome://prefs-internals from a throwaway headless Chrome and reports how Chrome
// treats each named policy and what the prefs they drive end up as. The headless Chrome has its own temporary
// profile (none of yours is opened) and reads the same platform policies as your Chrome, so it shows what a
// profile with no setting of its own gets. Exits 1 when a check fails.
//
//   node chrome-policy-check.mjs NAME... [--pref=PATH=JSON]...
//   node chrome-policy-check.mjs --all            every policy Chrome sees
//   node chrome-policy-check.mjs --profiles [--pref=PATH=JSON]...
//
// --profiles opens no Chrome. It reads your real profiles' Preferences and Local State, read-only, and lists
// each profile whose own setting overrides a Recommended policy: on macOS a profile's own choice wins over a
// Recommended value, so this is where a policy can be shown in chrome://policy yet not be in effect for you.
// It prints only the named pref paths and the profile names. Exits 1 when a profile overrides one.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const CHROME = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const args = process.argv.slice(2);
const showAll = args.includes("--all");
const names = [...new Set(args.filter((a) => !a.startsWith("--")))];
const prefChecks = args.filter((a) => a.startsWith("--pref=")).map((a) => {
  const [path, ...rest] = a.slice(7).split("=");
  return { path, expect: JSON.parse(rest.join("=")) };
});
const LEVEL = { 0: "recommended", 1: "mandatory" };

function prefAt(prefs, path) {
  let cur = prefs;
  for (const key of path.split(".")) {
    if (!cur || typeof cur !== "object" || !(key in cur)) return undefined;
    cur = cur[key];
  }
  return cur;
}

if (args.includes("--profiles")) {
  const root = process.env.CHROME_USER_DATA || join(homedir(), "Library/Application Support/Google/Chrome");
  const readJson = (file) => { try { return JSON.parse(readFileSync(file, "utf8")); } catch { return null; } };
  const local = readJson(join(root, "Local State"));
  if (!local) { console.error(`no Chrome Local State under ${root}`); process.exit(2); }
  let overrides = 0;
  const metrics = prefAt(local, "user_experience_metrics.reporting_enabled");
  console.log(`${metrics === true ? "ON      " : "off     "} usage and crash reports (Local State user_experience_metrics.reporting_enabled = ${metrics ?? "unset"})`);
  if (metrics === true) overrides++;
  const names = prefAt(local, "profile.info_cache") || {};
  const dirs = readdirSync(root).filter((d) => d === "Default" || /^Profile \d+$/.test(d)).sort();
  for (const dir of dirs) {
    const prefs = readJson(join(root, dir, "Preferences"));
    if (!prefs) continue;
    const own = prefChecks.map(({ path, expect }) => ({ path, expect, got: prefAt(prefs, path) }))
      .filter(({ got, expect }) => got !== undefined && JSON.stringify(got) !== JSON.stringify(expect));
    overrides += own.length;
    const label = `${dir} "${names[dir]?.name ?? "?"}"`;
    console.log(own.length
      ? `OVERRIDE ${label}: ${own.map(({ path, got, expect }) => `${path} = ${JSON.stringify(got)} (policy ${JSON.stringify(expect)})`).join("; ")}`
      : `ok       ${label}`);
  }
  process.exit(overrides ? 1 : 0);
}
const SCOPE = { 0: "user", 1: "machine" };

const dir = mkdtempSync(join(tmpdir(), "eg-policy-"));
const chrome = spawn(CHROME, [
  "--headless=new", `--user-data-dir=${dir}`, "--remote-debugging-port=0", "--no-first-run",
  "--no-default-browser-check", "--use-mock-keychain", "--disable-background-networking", "--disable-sync",
  "--disable-component-update", "about:blank",
], { stdio: "ignore" });

async function connect() {
  const portFile = join(dir, "DevToolsActivePort");
  for (let i = 0; i < 150 && !existsSync(portFile); i++) await sleep(100);
  const [port, path] = readFileSync(portFile, "utf8").trim().split("\n");
  const ws = new WebSocket(`ws://127.0.0.1:${port}${path}`);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  let next = 0;
  const pending = new Map();
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    const waiter = msg.id && pending.get(msg.id);
    if (!waiter) return;
    pending.delete(msg.id);
    msg.error ? waiter.reject(new Error(msg.error.message)) : waiter.resolve(msg.result);
  };
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++next;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
  return { ws, send };
}

async function evaluateOn({ send }, url, expression) {
  const { targetId } = await send("Target.createTarget", { url });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await sleep(1000);
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || `evaluate failed on ${url}`);
  return r.result.value;
}

// chrome://policy's own WebUI channel: ask for a fresh push of every policy with Chrome's verdict on it.
const POLICY_EXPR = `(async () => {
  const cr = await import("chrome://resources/js/cr.js");
  return await new Promise((resolve) => {
    const listener = cr.addWebUiListener("policies-updated", (names, values) => {
      cr.removeWebUiListener(listener);
      resolve(JSON.stringify(values));
    });
    chrome.send("listenPoliciesUpdates");
  });
})()`;

function verdict(p) {
  const problems = [p.error, p.ignored ? "ignored" : "", p.conflicts?.length ? "conflict" : ""]
    .filter(Boolean).map((s) => String(s).replace(/\s+/g, " ").trim());
  return problems.length ? problems.join("; ") : "OK";
}

let bad = 0;
const { ws, send } = await connect().catch((err) => {
  console.error(`could not start headless Chrome: ${err.message}`);
  process.exit(2);
});
try {
  const values = JSON.parse(await evaluateOn({ send }, "chrome://policy", POLICY_EXPR));
  const policies = (values.policyGroups || values).chrome?.policies || {};
  for (const name of showAll ? Object.keys(policies).sort() : names) {
    const p = policies[name];
    if (!p) { console.log(`MISSING  ${name}`); bad++; continue; }
    const v = verdict(p);
    if (v !== "OK") bad++;
    let value = JSON.stringify(p.value);
    if (value.length > 60) value = value.slice(0, 57) + "...";
    const flags = [LEVEL[p.level] ?? p.level, SCOPE[p.scope] ?? p.scope, p.source, p.deprecated ? "deprecated" : ""]
      .filter(Boolean).join(", ");
    console.log(`${v === "OK" ? "OK      " : "PROBLEM "} policy ${name} = ${value}  [${flags}]${v === "OK" ? "" : `  ${v}`}`);
  }
  if (prefChecks.length) {
    const prefs = JSON.parse(await evaluateOn({ send }, "chrome://prefs-internals", "document.body.innerText"));
    for (const { path, expect } of prefChecks) {
      const entry = prefAt(prefs, path);
      const got = entry && typeof entry === "object" && "value" in entry ? entry.value : entry;
      const source = entry?.metadata?.[0] ?? "absent";
      const ok = JSON.stringify(got) === JSON.stringify(expect) && source !== "default";
      if (!ok) bad++;
      console.log(`${ok ? "OK      " : "PROBLEM "} pref   ${path} = ${JSON.stringify(got)}  [from ${source}]`
        + (ok ? "" : `  expected ${JSON.stringify(expect)} from policy`));
    }
  }
} catch (err) {
  console.error(`could not read Chrome's policy state: ${err.message}`);
  bad = -1;
} finally {
  ws.close();
  chrome.kill();
  await sleep(300);
  rmSync(dir, { recursive: true, force: true });
}
process.exitCode = bad < 0 ? 2 : bad ? 1 : 0;

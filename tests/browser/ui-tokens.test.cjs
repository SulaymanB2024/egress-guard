"use strict";
// The extension's UI against the design system (docs/design/DESIGN.md, docs/design/tokens.css): one token source,
// no off-token colours, sizes or spacing, contrast per section 4, no inline scripts or styles, and the popup's
// keyboard and truncation rules. No browser; the real-browser audit is docs/design/review/capture.mjs --extension.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {parseHTML, event, userClick, allText} = require("./dom-stub.cjs");

const root = path.resolve(__dirname, "../..");
const read = (f) => fs.readFileSync(path.join(root, f), "utf8");
const TOKENS = read("docs/design/tokens.css");
const TOKEN_BODY = TOKENS.slice(TOKENS.indexOf(":root {"));
const CSS_FILES = fs.readdirSync(path.join(root, "browser")).filter((f) => f.endsWith(".css")).map((f) => `browser/${f}`);

/** The extension's own CSS: every stylesheet with the verbatim token block removed, plus the placeholder's rules. */
function ownCss() {
  const out = CSS_FILES.map((f) => [f, read(f).replace(TOKEN_BODY, "")]);
  const guard = read("browser/page-guard.js");
  const css = guard.slice(guard.indexOf("const PLACEHOLDER_CSS = `"), guard.indexOf("`;", guard.indexOf("const PLACEHOLDER_CSS = `")));
  out.push(["browser/page-guard.js (placeholder)", css]);
  return out;
}

/** Custom properties of one block of tokens.css: light (:root) or dark (the prefers-color-scheme block). */
function tokenValues(scheme) {
  const light = TOKENS.slice(TOKENS.indexOf(":root {"), TOKENS.indexOf("@media (prefers-color-scheme: dark)"));
  const dark = TOKENS.slice(TOKENS.indexOf("@media (prefers-color-scheme: dark)"), TOKENS.indexOf("/* macOS mapping"));
  const map = {};
  const parse = (text) => { for (const m of text.matchAll(/(--[a-z0-9-]+):\s*([^;]+);/g)) map[m[1]] = m[2].trim(); };
  parse(light);
  if (scheme === "dark") parse(dark);
  return map;
}

test("ui.css carries docs/design/tokens.css byte for byte, so every surface shares one token source", () => {
  const ui = read("browser/ui.css");
  assert.ok(ui.includes(TOKEN_BODY), "ui.css must contain tokens.css from ':root {' to its end, unchanged");
  assert.equal(ui.indexOf(":root {"), ui.indexOf(TOKEN_BODY), "the copied block is the first token definition in ui.css");
  assert.equal(ui.split(":root {").length, TOKEN_BODY.split(":root {").length, "no extra :root block redefines a token");
  for (const f of CSS_FILES.filter((x) => x !== "browser/ui.css")) {
    assert.doesNotMatch(read(f), /--(paper|raised|sunken|ink|muted|faint|line|edge|fill-primary|focus|protected|reduced|unprotected|s[1-8]|t-[a-z]+)\s*:/, `${f} redefines a design token`);
  }
  for (const f of ["browser/popup.html", "browser/welcome.html", "browser/warning.html", "browser/unwrap.html", "browser/privacy.html"]) {
    assert.match(read(f), /<link rel="stylesheet" href="ui\.css">/, `${f} loads ui.css`);
  }
});

test("extension CSS uses only token colours, type sizes and spacing", () => {
  const problems = [];
  const sizes = new Set();
  for (const [file, css] of ownCss()) {
    const body = css.replace(/\/\*[\s\S]*?\*\//g, "");
    for (const m of body.matchAll(/#[0-9a-f]{3,8}\b|\b(rgba?|hsla?)\(/gi)) problems.push(`${file}: literal colour ${m[0]}`);
    for (const m of body.matchAll(/(?:^|[;{\s])(font-size|font)\s*:\s*([^;}]+)/g)) {
      const value = m[2];
      for (const t of value.matchAll(/var\(--t-([a-z]+)\)/g)) sizes.add(t[1]);
      if (/\d+(\.\d+)?px/.test(value)) problems.push(`${file}: raw font size "${m[1]}: ${value.trim()}"`);
    }
    for (const m of body.matchAll(/(?:^|[;{\s])((?:padding|margin)(?:-[a-z]+)?|gap|row-gap|column-gap)\s*:\s*([^;}]+)/g)) {
      for (const px of m[2].matchAll(/(-?\d*\.?\d+)px/g)) {
        if (![1, 2, 4, 8, 12, 16, 24, 32, 48, 64].includes(Math.abs(Number(px[1])))) problems.push(`${file}: off-scale ${m[1]}: ${m[2].trim()}`);
      }
    }
  }
  // The token file's own rules count too: the whole extension may use at most the five type roles.
  for (const t of TOKEN_BODY.matchAll(/var\(--t-([a-z]+)\)/g)) sizes.add(t[1]);
  assert.deepEqual(problems, []);
  assert.ok(sizes.size <= 5, `more than five font sizes: ${[...sizes].join(", ")}`);
});

test("the Mac dashboard carries the same tokens, insect, logos and company names", () => {
  const D = "macos/control-center/dashboard/", hint = "run node scripts/copy-design-tokens.mjs";
  assert.ok(read(D + "app.css").startsWith(TOKENS), `${D}app.css must open with tokens.css; ${hint}`);
  for (const file of ["bugs.js", "core/marks.js", "core/companies.js"])
    assert.ok(read(D + file.split("/").pop()) === read(`browser/${file}`), `${D}${file.split("/").pop()} differs from browser/${file}; ${hint}`);
});

test("the embed placeholder's inlined tokens equal tokens.css in light and dark", () => {
  const guard = read("browser/page-guard.js");
  const start = guard.indexOf("const PLACEHOLDER_TOKENS = ") + "const PLACEHOLDER_TOKENS = ".length;
  const literal = guard.slice(start, guard.indexOf("};", start) + 1);
  const inlined = vm.runInNewContext(`(${literal})`);
  for (const scheme of ["light", "dark"]) {
    const want = tokenValues(scheme);
    for (const [k, v] of Object.entries({...inlined.common, ...inlined[scheme]})) assert.equal(v, want[k], `${scheme} ${k}`);
  }
});

// WCAG 2.x relative luminance contrast.
const lum = (hex) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

test("contrast per DESIGN.md section 4, light and dark", () => {
  for (const scheme of ["light", "dark"]) {
    const t = tokenValues(scheme);
    const text = [["ink", "paper"], ["ink", "raised"], ["ink", "sunken"], ["muted", "paper"], ["muted", "raised"], ["muted", "sunken"],
      ["protected", "paper"], ["reduced", "paper"], ["unprotected", "paper"], ["protected", "raised"], ["reduced", "raised"], ["unprotected", "raised"],
      ["unprotected", "sunken"], ["protected", "protected-tint"], ["reduced", "reduced-tint"], ["unprotected", "threat-tint"], ["ink", "reduced-tint"],
      ["ink", "threat-tint"], ["on-primary", "fill-primary"]];
    for (const [fg, bg] of text) assert.ok(ratio(t[`--${fg}`], t[`--${bg}`]) >= 4.5, `${scheme}: ${fg} on ${bg} ${ratio(t[`--${fg}`], t[`--${bg}`]).toFixed(2)}`);
    for (const [fg, bg] of [["edge", "paper"], ["edge", "raised"], ["focus", "paper"], ["focus", "raised"], ["fill-primary", "paper"]]) {
      assert.ok(ratio(t[`--${fg}`], t[`--${bg}`]) >= 3, `${scheme}: ${fg} against ${bg} ${ratio(t[`--${fg}`], t[`--${bg}`]).toFixed(2)}`);
    }
  }
  // Dark mode: the filled button is the brightest control (the owner's decision on open question 4).
  const dark = tokenValues("dark");
  for (const k of ["--raised", "--ink", "--edge", "--protected"]) assert.ok(lum(dark["--fill-primary"]) >= lum(dark[k]) || k === "--ink", k);
});

test("extension pages: no inline scripts or styles, no remote resources, at most one filled button per view", () => {
  for (const f of fs.readdirSync(path.join(root, "browser")).filter((x) => x.endsWith(".html"))) {
    const html = read(`browser/${f}`);
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/, `${f}: inline script`);
    assert.doesNotMatch(html, /<style\b|\sstyle="/, `${f}: inline style`);
    assert.doesNotMatch(html, /(src|href)="(https?:)?\/\//, `${f}: remote resource`);
    // The popup shows "Turn back on" (#paused) instead of "Pause" (#protection), never both.
    const shown = f === "popup.html" ? html.replace(/<button[^>]*\bid="resume"[^>]*>/, "") : html;
    for (const view of shown.split(/<main\b|<section id="panel-/).slice(1)) {
      assert.ok((view.match(/class="btn primary/g) || []).length <= 1, `${f}: more than one filled button in a view`);
    }
  }
});

// ---- popup behaviour ---------------------------------------------------------------------------------------------
async function popupWith(state, page = {site: "publisher.example", paused: false, hidden: 0, shown: 0, protectedRules: [], overbroadRules: []}, options = {}) {
  const doc = parseHTML(read("browser/popup.html"));
  const sent = [];
  const browser = {
    runtime: {sendMessage: async (msg) => { sent.push(msg); return msg.type === "popup-state" ? JSON.parse(JSON.stringify(state)) : {ok: true}; }},
    tabs: {query: async () => [{id: 1, url: "https://publisher.example/a"}], sendMessage: async () => page},
  };
  if (options.chrome) browser.runtime.getManifest = () => ({manifest_version: 3, optional_permissions: options.store ? [] : ["nativeMessaging"]});
  if (options.native) {
    browser.permissions = {request: async value => { sent.push({type: "permission", value}); return options.permission !== false; }};
    browser.runtime.sendNativeMessage = async (host, value) => {
      sent.push({type: "native", host, value});
      if (options.native instanceof Error) throw options.native;
      return options.native;
    };
  }
  const ctx = vm.createContext({document: doc, browser, ...(options.chrome ? {chrome: browser} : {}), console, close: () => {}});
  for (const file of [...read("browser/popup.html").matchAll(/<script src="([^"]+)"/g)].map(m => m[1])) vm.runInContext(read(`browser/${file}`), ctx, {filename: file});
  await ctx.__EGPopup.ready;
  return {doc, sent, api: ctx.__EGPopup, $: (id) => doc.getElementById(id), text: (id) => allText(doc.getElementById(id))};
}
const STATE = {host: "publisher.example", site: "publisher.example", lists: [], requestRules: [], cosmeticRules: [], exceptions: [],
  mode: "standard", defaultMode: "standard", feedback: "debug", types: ["script", "image", "beacon"], cleaning: {on: true, links: 3, cookies: 1},
  blocked: [{host: "cdn.bad.example", path: "/x.js", type: "script", list: "threats", count: 1}, {host: "t.example", path: "/p.gif", type: "image", list: "trackers", count: 2}]};

test("popup explains Strict preparation without auto-reload or endpoint bypass suggestions", async () => {
  const p = await popupWith({...STATE, mode: "strict", preparation: {state: "held", site: "publisher.example", revision: "fixture"},
    categories: {preparation: "Strict preparation"}, blocked: [{host: "publisher.example", path: "/boot.js", type: "script", list: "preparation", count: 1}]}, undefined, {chrome: true});
  assert.equal(p.$("strict-preparation").hidden, false); assert.equal(p.$("prepare-site").hidden, false);
  assert.equal(p.text("status-word"), "Preparing"); assert.match(p.text("preparation-note"), /Chrome's Reload button/);
  assert.doesNotMatch(p.text("blocked"), /Allow for 15|Allow under Strict/);
  assert.equal(p.sent.some(message => message.type === "prepare-strict-site"), false);
  userClick(p.$("prepare-site")); await new Promise(resolve => setImmediate(resolve));
  const request = p.sent.find(message => message.type === "prepare-strict-site");
  assert.equal(request.tabId, 1); assert.equal(request.tabUrl, "https://publisher.example/a");
  const prepared = await popupWith({...STATE, mode: "strict", preparation: {state: "prepared", site: "publisher.example", revision: "fixture"}}, undefined, {chrome: true});
  assert.equal(prepared.$("prepare-site").hidden, true); assert.match(prepared.text("preparation-note"), /site rules are installed/);
});

test("unscopable Strict-held addresses retain a truthful receipt and default-mode recovery", async () => {
  const p = await popupWith({site: null, lists: [], defaultMode: "strict", preparation: {state: "held", canPrepare: false,
    reason: "This address cannot be safely represented by domain conditions."}}, undefined, {chrome: true});
  assert.equal(p.$("page-view").hidden, true); assert.equal(p.$("strict-preparation").hidden, false);
  assert.equal(p.text("status-word"), "Held"); assert.equal(p.$("prepare-site").hidden, true);
  assert.equal(p.$("defaults-group").hidden, false); assert.equal(p.$("default-modes").children.length, 2);
  assert.match(p.text("preparation-note"), /default to Standard/);
  assert.doesNotMatch(p.text("unsupported-title"), /can't be filtered/);
});

test("isolation shows its confirmed boundary and suppresses ordinary repair and Pause", async () => {
  const p = await popupWith({...STATE, mode: "isolated", requestedMode: "isolated", isolation: {
    state: "applied", active: true, revision: "fixture", existingConnections: "not-revoked", reloadNeeded: true},
    cleaning: {...STATE.cleaning, on: false}, blocked: [...STATE.blocked,
      {host: "external.example", path: "/pixel", type: "image", list: "isolated", count: 1},
      {host: "external.example", path: "/library.js", type: "script", list: "strict", count: 1}]}, undefined, {chrome: true});
  assert.equal(p.$("modes").children.length, 4, "isolation is a page tool, not a fifth level");
  assert.equal(p.$("modes").children.some(button => button.getAttribute("aria-pressed") === "true"), false);
  assert.equal(p.$("isolate-item").hidden, false);
  assert.equal(p.$("isolate").getAttribute("aria-pressed"), "true");
  assert.equal(p.text("isolate-label"), "Stop isolating this site");
  assert.equal(p.$("default-modes").children.length, 2, "isolation is a named-site choice");
  assert.equal(p.$("pause-quick").disabled, true);
  assert.equal(p.$("isolation-note").hidden, false);
  assert.match(p.text("isolation-note"), /rules are installed/);
  assert.match(p.text("isolation-note"), /existing connections are not forcibly closed/i);
  assert.match(p.text("isolation-note"), /Site storage and your public IP/);
  assert.doesNotMatch(p.text("blocked"), /Allow 15|Allow host/);
  assert.match(p.text("clean-note"), /Isolation still removes/);
  assert.equal(p.sent.some(message => ["pause-site", "set-mode", "add-exception"].includes(message.type)), false);
  userClick(p.$("modes").children.find(button => button.textContent === "Strict"));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.sent.find(message => message.type === "set-mode").mode, "strict");
});

test("a requested isolation mode is never displayed as installed before readback", async () => {
  for (const receipt of [undefined, {state: "pending", active: false}, {state: "unsupported", active: false}, {state: "degraded", active: false}]) {
    const p = await popupWith({...STATE, requestedMode: "isolated", isolation: receipt}, undefined, {chrome: true});
    assert.equal(p.$("pause-quick").disabled, true);
    assert.equal(p.$("isolation-note").hidden, false);
    assert.doesNotMatch(p.text("isolation-note"), /^Isolation rules are installed/);
    assert.match(p.text("isolation-note"), /not confirmed/);
    assert.notEqual(p.text("status-word"), "Protected");
  }
  const retained = await popupWith({...STATE, requestedMode: "standard", mode: "isolated",
    isolation: {state: "degraded", active: true}}, undefined, {chrome: true});
  assert.match(retained.text("isolation-note"), /last verified isolation rules remain/);
  assert.equal(retained.$("pause-quick").disabled, true);
});

test("runtime cosmetic failures and hard work caps reduce the page receipt, source exemptions do not", async () => {
  const page = {paused: false, hidden: 3, shown: 0, protectedRules: [], overbroadRules: [],
    imported: {degradedFamilies: ["generic"], limits: ["subtree-nodes"], sourceExemptions: []}};
  const reduced = await popupWith(STATE, page, {chrome: true});
  assert.equal(reduced.text("status-word"), "Reduced"); assert.match(reduced.text("hidden"), /some cosmetic matches may remain/);
  assert.match(reduced.text("hidden"), /generic hiding is unavailable/);
  const intended = await popupWith(STATE, {...page, imported: {degradedFamilies: [], limits: [], sourceExemptions: ["generic"]}}, {chrome: true});
  assert.equal(intended.text("status-word"), "Protected");
});

test("popup: Blocked and Options are one step from home, and Back and Escape return", async () => {
  const p = await popupWith(STATE);
  assert.equal(p.$("panel-blocked").hidden, true);
  userClick(p.$("row-blocked"));
  assert.equal(p.$("view-blocked").hidden, false);
  assert.equal(p.$("panel-blocked").hidden, false);
  assert.equal(p.$("panel-page").hidden, true);
  userClick(p.$("view-back"));
  assert.equal(p.doc.activeElement.id, "row-blocked", "focus returns to the row");
  userClick(p.$("row-settings"));
  userClick(p.$("row-hood"));
  assert.equal(p.$("panel-settings").hidden, false);
  userClick(p.$("view-back"));
  assert.equal(p.$("view-settings").hidden, false, "Under the hood goes back to Options");
  const escape = event("keydown", {key: "Escape"});
  p.doc.dispatchEvent(escape);
  assert.ok(escape.defaultPrevented);
  assert.equal(p.$("panel-page").hidden, false);
  assert.equal(p.sent.filter(message => message.type !== "popup-state").length, 0, "looking changes no preference");
});

test("popup: a stopped threat is counted in the threat colour and never offered a timed exception", async () => {
  const p = await popupWith(STATE);
  assert.equal(p.text("blocked-count"), "3");
  const first = p.$("stopped").childNodes[0];
  assert.equal(first.getAttribute("data-state"), "threat", "a threat leads what was stopped, in the threat state");
  assert.match(allText(first), /Malware and phishing/);
  assert.equal(allText(first.querySelector(".trail")), "1");
  const groups = p.$("blocked").childNodes;
  assert.equal(groups[0].getAttribute("data-state"), "threat", "the threat group heading uses the threat state");
  assert.equal(groups[1].getAttribute("data-state"), null, "nothing else uses it");
  assert.equal(groups[0].querySelectorAll(".btn").length, 0, "no Allow on a threat-listed host");
  const allow = groups[1].querySelectorAll(".btn");
  assert.equal(allow.length, 1);
  assert.equal(allow[0].className, "btn act", "Allow 15 min is a trailing action, hidden at rest by .row .act");
  const li = groups[1].querySelector(".row");
  assert.equal(li.getAttribute("tabindex"), "0", "its row is focusable, so the action is keyboard reachable");
  assert.equal(li.getAttribute("title"), "t.example/p.gif", "the full address stays available");
});

test("popup: the endpoint form opens from Add…, closes with Escape and returns focus", async () => {
  const p = await popupWith(STATE);
  assert.equal(p.$("rules-group").hidden, false, "your rules sit under what was blocked, with Add…");
  userClick(p.$("rule-add"));
  assert.equal(p.$("add-rule").hidden, false);
  assert.equal(p.doc.activeElement, p.$("rule-path"));
  const esc = event("keydown", {key: "Escape"});
  p.doc.dispatchEvent(esc);
  assert.equal(p.$("add-rule").hidden, true);
  assert.equal(p.$("rule-add").getAttribute("aria-expanded"), "false");
  assert.equal(p.doc.activeElement, p.$("rule-add"));
});

test("popup: every second-level view has its empty state; unsupported pages say so", async () => {
  const p = await popupWith({...STATE, blocked: []});
  assert.equal(p.$("blocked-empty").hidden, false);
  assert.match(p.text("blocked-empty"), /Nothing blocked on this page/);
  assert.equal(p.text("blocked-count"), "0", "zero is shown as 0");
  assert.equal(p.$("who").hidden, true);
  const none = await popupWith({site: null});
  assert.equal(none.$("unsupported").hidden, false);
  assert.equal(none.$("row-blocked").hidden, true);
  assert.equal(none.$("status").getAttribute("data-state"), "neutral");
});

test("popup: protection levels are a segmented control; Pause and the default stay separate controls", async () => {
  const p = await popupWith(STATE);
  const modes = p.$("modes").childNodes;
  assert.deepEqual(modes.map((b) => b.textContent), ["Relaxed", "Standard", "Strict", "No scripts"]);
  assert.equal(modes[1].getAttribute("aria-pressed"), "true");
  userClick(modes[2]);
  await new Promise((r) => setImmediate(r));
  assert.ok(p.sent.some((m) => m.type === "set-mode" && m.mode === "strict"));
  assert.equal(p.$("pause").parentNode.id, "site-control", "Pause is the site action, separate from advanced levels");
  assert.deepEqual(p.$("default-modes").childNodes.map((b) => b.textContent), ["Standard", "Strict"]);
  const ff = await popupWith({...STATE, mode: undefined, cleaning: undefined});
  assert.equal(ff.$("protection").hidden, true, "a build without levels (Firefox) shows none");
  assert.equal(ff.$("clean-item").hidden, true);
  assert.equal(ff.$("isolate-item").hidden, true);
  assert.equal(ff.text("status-word"), "Manual rules");
});

test("popup: one button turns the site off, a quiet link pauses it, and Options turns sites back on", async () => {
  const p = await popupWith(STATE);
  assert.equal(p.text("mode-summary"), "", "the level is not restated");
  userClick(p.$("pause"));
  await new Promise((r) => setImmediate(r));
  assert.ok(p.sent.some((m) => m.type === "pause-site" && m.forever === true && m.reload === true));
  const q = await popupWith(STATE);
  userClick(q.$("pause-quick"));
  await new Promise((r) => setImmediate(r));
  assert.ok(q.sent.some((m) => m.type === "pause-site" && !m.forever && m.reload === true));
  const off = await popupWith({...STATE, paused: Number.MAX_SAFE_INTEGER, off: true, offSites: ["publisher.example"]});
  assert.equal(off.$("site-control").hidden, true);
  assert.equal(off.text("status-word"), "Off");
  assert.match(off.text("summary"), /Turned off on this site/);
  assert.match(off.text("off-sites"), /publisher\.example/);
  userClick(off.$("resume"));
  await new Promise((r) => setImmediate(r));
  assert.ok(off.sent.some((m) => m.type === "resume-site" && m.reload === true));
  const broke = await popupWith({...STATE, suspect: {hosts: ["tracker-fixture.test"]}});
  assert.equal(broke.$("broke").hidden, false);
  assert.equal(broke.$("broke-pause").hidden, true, "the repair hint uses the one site button");
  assert.equal(broke.$("pause").hidden, false);
});

test("truncation: hostnames in the middle by whole labels; URLs keep the host and the last segment", async () => {
  const {api} = await popupWith(STATE);
  const long = "accounts.internal-billing-portal.eu-west1.cdn.example-enterprise.co.uk";
  assert.equal(long.length, 70);
  assert.equal(api.fitHost(long, 80), long);
  assert.equal(api.fitHost(long, 40), "accounts.….example-enterprise.co.uk");
  assert.equal(api.fitHost(long, 28), "….example-enterprise.co.uk");
  for (const max of [20, 30, 45, 60]) {
    const out = api.fitHost(long, max);
    assert.ok(out.length <= max, `${out} fits ${max}`);
    const kept = out.split(".").filter((l) => l !== "…" && !l.includes("…"));
    for (const label of kept) assert.ok(long.split(".").includes(label), `"${label}" is a whole label`);
  }
  assert.equal(api.fitHost("xn--pypal-4ve.com", 30), "xn--pypal-4ve.com", "punycode is shown as is");
  assert.deepEqual([...api.fitUrl("publisher.example", "/sgtm/gtm.js", 40)], ["publisher.example", "/sgtm/gtm.js"]);
  assert.deepEqual([...api.fitUrl("publisher.example", "/a/very/long/path/to/gtm.js", 28)], ["publisher.example", "/…/gtm.js"]);
  assert.deepEqual([...api.fitUrl("securepubads.g.doubleclick.net", "/pagead/managed/js/gpt/m202611180101/pubads_impl.js", 40)], ["securepubads.g.doubleclick.net", "/…"]);
  const [h, rest] = api.fitUrl(long, "/p.gif", 40);
  assert.ok((h + rest).length <= 40 && rest === "/p.gif" && h.endsWith("example-enterprise.co.uk"));
  assert.equal(api.fmt(9999), "9,999");
  assert.equal(api.fmt(12480), "12.5k");
  assert.equal(api.fmt(1870000), "1.9M");
});

test("popup: a paused site says Paused until HH:MM, offers a filled Resume, and shows the level that comes back, disabled", async () => {
  const until = new Date(2026, 10, 20, 15, 42).getTime();
  const p = await popupWith({...STATE, mode: "relaxed", resumeMode: "strict", paused: until});
  assert.equal(p.text("status-word"), "Paused");
  assert.equal(p.$("status").getAttribute("data-state"), "reduced");
  assert.equal(p.$("paused").hidden, false);
  assert.equal(p.text("paused-text"), "Paused on this site until 15:42");
  assert.deepEqual(p.$("resume").classList.filter((c) => c !== "go"), ["btn", "primary"], "Resume is the one filled button");
  assert.equal(p.$("paused-note").hidden, false);
  assert.equal(p.text("paused-note"), "Turns back on by itself.");
  assert.match(p.text("summary"), /Dangerous sites are still blocked\./);
  assert.equal(p.$("pause").hidden, true);
  const modes = p.$("modes").childNodes;
  assert.ok(modes.every((b) => b.disabled), "levels cannot change while paused");
  assert.equal(modes.find((b) => b.getAttribute("aria-pressed") === "true").textContent, "Strict", "the level that will be restored");
  userClick(p.$("resume"));
  await new Promise((r) => setImmediate(r));
  assert.ok(p.sent.some((m) => m.type === "resume-site"));
  const live = await popupWith(STATE);
  assert.equal(live.$("paused").hidden, true);
  userClick(live.$("pause"));
  await new Promise((r) => setImmediate(r));
  assert.ok(live.sent.some((m) => m.type === "pause-site"), "Pause asks the worker, not the page");
});

test("popup does not present saved-but-unapplied policy or incomplete lists as protected", async () => {
  const p = await popupWith({...STATE, requestedMode: "strict", policy: {state: "degraded", error: "DNR update failed"}});
  assert.equal(p.text("status-word"), "Degraded");
  assert.equal(p.$("policy-issue").hidden, false);
  assert.equal(p.$("modes").childNodes.find(node => node.getAttribute("aria-pressed") === "true").textContent, "Standard");
  userClick(p.$("policy-retry"));
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(p.sent.some(message => message.type === "retry-policy"));
  const reduced = await popupWith({...STATE, policy: {state: "applied"}, coverage: {complete: false, missing: ["easyprivacy"], stale: []}});
  assert.equal(reduced.text("status-word"), "Reduced");
  assert.match(reduced.text("coverage-note"), /easyprivacy/);
  assert.equal(reduced.$("cause").hidden, false, "the reason for Reduced is on the main view");
  assert.equal(reduced.text("cause-text"), "Built without some block lists.");
});

test("popup: what was stopped is grouped into plain reasons with why, who it came from, and cleaning that happened", async () => {
  const p = await popupWith({...STATE, cleaning: {on: true, links: 2, cookies: 0}, blocked: [
    {host: "stats.g.doubleclick.net", path: "/a", type: "image", list: "trackers", count: 4},
    {host: "ads.criteo.com", path: "/b", type: "script", list: "easylist", count: 2},
    {host: "cdn.segment.com", path: "/c", type: "script", list: "easyprivacy", count: 1},
    {host: "rec.hotjar.com", path: "/d", type: "script", list: "replay", count: 1},
    {host: "t.publisher.example", path: "/e", type: "script", list: "cname", count: 1},
    {host: "x.example", path: "/f", type: "script", list: "user", count: 1},
    {host: "y.example", path: "/g", type: "image", list: "learned", count: 1}]},
    {site: STATE.site, paused: false, hidden: 3, shown: 0, protectedRules: [], overbroadRules: []});
  const rows = p.$("stopped").childNodes.map((li) => [".line1", ".line2", ".trail"].map((c) => (li.querySelector(c) ? allText(li.querySelector(c)) : "")));
  assert.deepEqual(rows[0], ["Ads and trackers", "Follow you from site to site", "7"], "three lists, one reason");
  assert.equal(rows.length, 5, "four reasons and one cleaning row");
  assert.deepEqual(rows[4], ["Cleaned up", "2 links cleaned · 3 page elements hidden", ""]);
  assert.equal(p.text("stopped-all"), "1 more in Blocked");
  userClick(p.$("stopped-all"));
  assert.equal(p.$("panel-blocked").open, true);
  assert.equal(p.text("who"), "From doubleclick.net, criteo.com and 4 more", "not the site itself");
  assert.doesNotMatch(p.text("page-view"), /request|ruleset|endpoint/i, "no internal words on the main view");
  const stale = await popupWith({...STATE, policy: {state: "applied"}, coverage: {complete: true, missing: [], stale: ["easyprivacy", "easylist"]}});
  assert.equal(stale.text("status-word"), "Reduced");
  assert.equal(stale.text("cause-text"), "Built with 2 out-of-date block lists.");
  userClick(stale.$("cause-more"));
  assert.equal(stale.$("panel-settings").hidden, false, "Details opens the lists");
  const kept = await popupWith({...STATE, policy: {state: "applied"}, coverage: {complete: false, missing: [], stale: [], parameters: {reduced: true, disabled: false, quarantined: ["analytics_trace_id"]}}});
  assert.equal(kept.text("cause-text"), "1 link parameter is kept to avoid breaking sites.", "the specific reason, not a generic one");
  const fine = await popupWith({...STATE, policy: {state: "applied"}, coverage: {complete: true, missing: [], stale: []}});
  assert.equal(fine.text("status-word"), "Protected");
  assert.equal(fine.$("cause").hidden, true);
});

test("popup: Learning shows decisions on trial and in effect, and this week's prompts and email links", async () => {
  const learning = {on: true, counts: {shadow: 1, active: 2, demoted: 0, undone: 0},
    learned: [{party: "tracker.example", why: ["shared-id"], sites: 3, tier: "T2", state: "active"}], decorations: [], cookies: [], urls: []};
  const week = {consent_rejected: 5, consent_confirmed: 4, consent_corrected: 1, email_direct: 2, email_stopped: 1};
  const p = await popupWith({...STATE, learning, week, consent: {on: true, tab: null}}, undefined, {chrome: true});
  assert.match(p.text("learning-tiers"), /Learning.*2 in effect · 1 on trial/);
  const rows = p.$("week").childNodes.map((li) => [allText(li.querySelector(".line1")), allText(li.querySelector(".trail"))]);
  assert.deepEqual(rows, [["Cookie prompts rejected", "5"], ["Old acceptance changed", "1"], ["Email link trackers skipped", "3"]]);
  assert.match(p.text("week"), /4 checked: the site saved your answer/);
  assert.match(p.text("week"), /2 opened the real link · 1 stopped first/);
  assert.match(p.text("learned"), /tracker\.example/);
  const empty = await popupWith({...STATE, learning: {...learning, counts: {shadow: 0, active: 0}, learned: []},
    week: {consent_rejected: 0, consent_confirmed: 0, consent_corrected: 0, email_direct: 0, email_stopped: 0}, consent: {on: false, tab: null}}, undefined, {chrome: true});
  assert.match(empty.text("week"), /will show up here/);
  assert.match(empty.text("learning-tiers"), /on trial for a week/);
});

test("popup labels mixed-use vetoes and site-local repairs accurately", async () => {
  const base = {kind:"collector", subject:"https://report.example/collect get image ?vid @site.example", host:"report.example", path:"/collect", site:"site.example", state:"acting", tier:"T1", off:0};
  const p = await popupWith({...STATE, learning:{on:true, counts:{shadow:0,active:1,demoted:1,undone:0}, collectors:[
    {...base, state:"stopped", tier:"T0", mixed:true},
    {...base, host:"other.example", off:1},
  ]}},undefined,{chrome:true});
  assert.match(p.text("learned"), /Stopped after mixed use · site\.example/);
  assert.match(p.text("learned"), /Lifted after site repair · site\.example/);
  assert.doesNotMatch(p.text("learned"), /after a page broke/);
});

test("popup reports failed or pending built-in CSS instead of calling the page protected", async () => {
  for (const generic of [{available: true, on: false, error: "scripting unavailable"}, {available: true, on: false, pending: true}]) {
    const p = await popupWith({...STATE, generic: true}, {site: STATE.site, paused: false, hidden: 0, shown: 0, protectedRules: [], overbroadRules: [], generic});
    assert.equal(p.text("status-word"), "Reduced");
    assert.match(p.text("generic-note"), /could not be applied|waiting for the browser/);
  }
});

test("local learning connects only after a gesture and accepts only the native learning capabilities", async () => {
  const capabilities = {schema: 1, ok: true, product: "egress-guard", transport: "native", learning: true};
  const p = await popupWith(STATE, undefined, {chrome: true, native: capabilities});
  assert.equal(p.$("learning-native-group").hidden, false);
  assert.equal(p.$("panel-settings").hidden, true);
  assert.equal(p.sent.some(message => message.type === "native" || message.type === "permission"), false);
  userClick(p.$("learning-native-connect"));
  await new Promise(resolve => setImmediate(resolve));
  const messages = p.sent.filter(message => ["permission", "native"].includes(message.type));
  assert.deepEqual(messages.map(message => message.type), ["permission", "native"]);
  assert.equal(messages[1].host, "org.egress_guard.learning");
  assert.equal(messages[1].value.schema, 1);
  assert.equal(messages[1].value.command, "capabilities");
  assert.equal(p.text("learning-native-note"), "Connected. Browser learning stays on this Mac.");
  assert.equal(p.$("learning-native-connect").disabled, false);
  for (const native of [{...capabilities, schema: 2}, {...capabilities, product: "other"},
    {...capabilities, transport: "http"}, {...capabilities, learning: false}, {schema: 1, ok: true, status: {}},
    new Error("private-user-path /secret/session")]) {
    const invalid = await popupWith(STATE, undefined, {chrome: true, native});
    userClick(invalid.$("learning-native-connect"));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(invalid.text("learning-native-note"), "Local learning is not connected. Browser protection continues.");
    assert.doesNotMatch(invalid.text("learning-native-note"), /private|secret|Proxy ready|receipt/);
    assert.equal(invalid.$("learning-native-connect").disabled, false);
  }
  const denied = await popupWith(STATE, undefined, {chrome: true, native: capabilities, permission: false});
  userClick(denied.$("learning-native-connect"));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(denied.sent.some(message => message.type === "native"), false);
  assert.equal(denied.text("learning-native-note"), "Local learning is not connected. Browser protection continues.");
  const ff = await popupWith(STATE);
  assert.equal(ff.$("learning-native-group").hidden, true);
});

test("Chrome browser alias keeps review visible and native receipts are read only after a permission gesture", async () => {
  const receipt = {schema: 1, ok: true, product: "egress-guard", capabilities: {read_only: true, mutations: false},
    status: {proxy_ready: true, policy: {applied: true, complete: true, pending: false, degraded: false, saved_revision: "a".repeat(64), applied_revision: "a".repeat(64)},
      logging: {saved: {history: "none", retention_days: 7, max_queue: 1000}, runtime: {history: "none", retention_days: 7, max_queue: 1000, applied: true}},
      transport: {saved: {profile: "hardened", connect_ports: [443], address_guard: true}, runtime: {
        profile: "hardened", connect_ports: [443], address_guard: {selected: true, state: "active", reason: null}, scope: "proxy-tcp", tunnel_policy: "per-forward", applied: true}}}};
  const p = await popupWith(STATE, undefined, {chrome: true, native: receipt});
  assert.equal(p.$("semantic-item").hidden, false);
  assert.equal(p.$("native-group").hidden, false);
  assert.equal(p.sent.some(message => message.type === "native"), false);
  userClick(p.$("native-check"));
  await new Promise(resolve => setImmediate(resolve));
  const messages = p.sent.filter(message => ["permission", "native"].includes(message.type));
  assert.deepEqual(messages.map(message => message.type), ["permission", "native"]);
  assert.equal(messages[1].host, "org.egress_guard.receipts");
  assert.equal(messages[1].value.command, "status");
  assert.match(p.text("native-note"), /Runtime history: none \(acknowledged\)/);
  assert.match(p.text("native-note"), /Runtime transport: hardened \(acknowledged\)/);
  assert.match(p.text("native-note"), /Tunnel permissions are checked before each forwarding operation/);
  assert.match(p.text("native-note"), /Experimental address guard: active/);
  assert.match(p.text("native-note"), /Browser routing and device-wide coverage are not verified/);
  const bad = await popupWith(STATE, undefined, {chrome: true, native: {...receipt, capabilities: {read_only: true, mutations: true}}});
  userClick(bad.$("native-check"));
  await new Promise(resolve => setImmediate(resolve));
  assert.match(bad.text("native-note"), /invalid receipt/);
  const mismatch = JSON.parse(JSON.stringify(receipt));
  mismatch.status.logging.runtime.history = "full";
  const old = await popupWith(STATE, undefined, {chrome: true, native: mismatch});
  userClick(old.$("native-check")); await new Promise(resolve => setImmediate(resolve));
  assert.match(old.text("native-note"), /Proxy not fully ready/);
  assert.match(old.text("native-note"), /does not acknowledge saved settings/);
  mismatch.status.logging.runtime.applied = "false";
  const malformed = await popupWith(STATE, undefined, {chrome: true, native: mismatch});
  userClick(malformed.$("native-check")); await new Promise(resolve => setImmediate(resolve));
  assert.match(malformed.text("native-note"), /incomplete receipt/);
  for (const runtime of [null, {...receipt.status.transport.runtime, applied: false},
    {...receipt.status.transport.runtime, profile: "compatible"},
    {...receipt.status.transport.runtime, connect_ports: [443, 8443]}]) {
    const altered = JSON.parse(JSON.stringify(receipt)); altered.status.transport.runtime = runtime;
    const waiting = await popupWith(STATE, undefined, {chrome: true, native: altered});
    userClick(waiting.$("native-check")); await new Promise(resolve => setImmediate(resolve));
    assert.match(waiting.text("native-note"), /Proxy not fully ready/);
    assert.doesNotMatch(waiting.text("native-note"), /^Proxy ready/);
  }
  const oldTransport = {...receipt.status.transport.runtime};
  delete oldTransport.tunnel_policy;
  for (const runtime of [oldTransport, {...receipt.status.transport.runtime, tunnel_policy: "initial-only"},
    {...receipt.status.transport.runtime, tunnel_policy: true},
    {...receipt.status.transport.runtime, connect_ports: [443, 443]},
    {...receipt.status.transport.runtime, address_guard: {selected: true, state: "unavailable", reason: "self-test-failed"}},
    {...receipt.status.transport.runtime, peer: "private.example"}]) {
    const altered = JSON.parse(JSON.stringify(receipt)); altered.status.transport.runtime = runtime;
    const invalid = await popupWith(STATE, undefined, {chrome: true, native: altered});
    userClick(invalid.$("native-check")); await new Promise(resolve => setImmediate(resolve));
    assert.match(invalid.text("native-note"), /incomplete receipt/);
    assert.doesNotMatch(invalid.text("native-note"), /Tunnel permissions are checked|^Proxy ready/);
    assert.doesNotMatch(invalid.text("native-note"), /private\.example/);
  }
});


test("site overview separates known ad, tracker and threat matches without guessing at mixed lists", async () => {
  const p = await popupWith({...STATE, feedback: "counts", blocked: [],
    counts: {easylist: 5, easyprivacy: 7, trackers: 9, replay: 2, threats: 1, strict: 3},
    exceptions: [{id:"a", host:"t.example", path:"/p", type:"image", msLeft:60000}]}, undefined, {chrome:true});
  assert.equal(p.text("blocked-count"), "27");
  assert.match(p.text("summary"), /We stopped a dangerous address/, "a stopped threat always leads, however small");
  const rows = p.$("view-blocked-list").childNodes;
  assert.match(allText(rows[0]), /1$/);
  assert.match(allText(rows[0]), /Malware/);
  assert.deepEqual(rows.slice(1, 6).map(li => allText(li).replace(/^\D+/, "")), ["9", "7", "5", "3", "2"], "then the largest lists");
  assert.match(p.text("summary"), /1 address is allowed/);
  assert.equal(p.$("view-blocked").hidden, true, "primary counts live on home");
  const unknown = await popupWith({...STATE, feedback:"badge", blocked:[]}, undefined, {chrome:true});
  assert.equal(unknown.text("blocked-count"), "–");
  assert.match(unknown.text("summary"), /toolbar button/);
});

test("the store copy, without nativeMessaging, says nothing about a Mac app", async () => {
  const p = await popupWith(STATE, undefined, {chrome: true, store: true, native: {}});
  for (const id of ["native-group", "learning-native-group", "repair-mac"]) assert.equal(p.$(id).hidden, true, id);
  const local = await popupWith(STATE, undefined, {chrome: true, native: {}});
  for (const id of ["native-group", "learning-native-group", "repair-mac"]) assert.equal(local.$(id).hidden, false, id);
});

test("with learning off the popup never says it is on or counts learned results", async () => {
  const learning = {on: false, learned: [], decorations: [], cookies: [], urls: [], collectors: [], counts: {shadow: 2, active: 3, demoted: 0}};
  const p = await popupWith({...STATE, learning, week: {}}, undefined, {chrome: true});
  assert.equal(p.$("learning-on").checked, false);
  assert.match(p.text("learning-tiers"), /^Off.*paused/);
  assert.doesNotMatch(p.text("learning-tiers"), /in effect|on trial|Watching/);
  assert.doesNotMatch(p.text("glance"), /learned/i);
});

test("with learning off, kept finds are listed as paused and an empty list shows no zero", async () => {
  const off = {on: false, learned: [], decorations: [{name: "xid", sites: 3, state: "active"}], cookies: [], urls: [], collectors: [], counts: {shadow: 0, active: 1, demoted: 0}};
  const p = await popupWith({...STATE, learning: off}, undefined, {chrome: true});
  assert.match(p.text("learned"), /Paused while learning is off/);
  assert.doesNotMatch(p.text("learned"), /Removed from links/);
  const empty = await popupWith({...STATE, learning: {...off, decorations: []}}, undefined, {chrome: true});
  assert.equal(empty.text("learning-count"), "");
});

test("a reviewed hold-back stays under the hood; anything unreviewed, missing or stale still shows Reduced", async () => {
  const parameters = {reduced: true, disabled: false, unsafe: [], quarantined: ["analytics_trace_id"], reviewedQuarantined: ["analytics_trace_id"]};
  const coverage = {complete: false, missing: [], ineffective: [], stale: [], development: false, parameters};
  const ok = await popupWith({...STATE, coverage}, undefined, {chrome: true});
  assert.equal(ok.text("status-word"), "Protected");
  assert.equal(ok.$("cause").hidden, true);
  assert.equal(ok.$("coverage-note").hidden, false);
  assert.match(ok.text("coverage-note"), /1 parameter name.*Reviewed for this build/);
  for (const change of [{parameters: {...parameters, quarantined: ["analytics_trace_id", "other"]}}, {missing: ["x"]}, {stale: ["x"]}, {ineffective: ["x"]}]) {
    const bad = await popupWith({...STATE, coverage: {...coverage, ...change}}, undefined, {chrome: true});
    assert.equal(bad.text("status-word"), "Reduced", JSON.stringify(change));
    assert.equal(bad.$("cause").hidden, false, JSON.stringify(change));
  }
});

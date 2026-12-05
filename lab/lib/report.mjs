// The readable report: one self-contained HTML page built from a run summary (sealed values only, never raw ones).
// Pure: summary + changes + ranked findings in, HTML out.
import {realSummary, loadReviews} from "./realsites.mjs";
import {TIME_BUDGET} from "./cost.mjs";
import {entropyOf, entropySources, UNIQUE_BITS} from "./score.mjs";

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"})[c]);
const SHORT = {"chrome": "Chrome", "dns": "DNS", "relaxed": "Relaxed", "standard": "Standard", "standard+dns": "Std + DNS", "strict": "Strict", "noscript": "No JS", "isolated": "Isolated"};
const short = (name, c) => SHORT[name] || c.label;
const state = (tracked) => tracked === null || tracked === undefined ? "na" : tracked ? "hit" : "safe";
const WORD = {hit: "tracked", safe: "protected", na: "inconclusive"};
const mark = (s, title = "") => `<i class="m ${s}" title="${esc(title || WORD[s])}"><span>${WORD[s]}</span></i>`;
const yesNo = (v) => v === null || v === undefined ? "–" : v ? "yes" : "no";
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const ms = (v) => v === null || v === undefined ? "–" : String(Math.round(v * 10) / 10);
const signed = (v) => `${v > 0 ? "+" : ""}${ms(v)}`;

function headline(C, base, main) {
  if (base === main) return {title: `${C[main].label}: ${C[main].card.tracking.tracked} of ${C[main].card.tracking.testable} tracking techniques work`, lede: ""};
  const was = new Map(C[base].tests.map((t) => [t.id, t.tracked]));
  const baseTracked = C[base].tests.filter((t) => t.tracked).length;
  const stopped = C[main].tests.filter((t) => was.get(t.id) && t.tracked === false).length;
  const fp = C[main].card.fingerprint;
  const where = fp.linksSites && fp.linksProfiles ? "across sites and fresh profiles" : fp.linksSites ? "across sites" : fp.linksProfiles ? "across profiles" : null;
  return {
    title: `${short(main, C[main])} stops ${stopped} of the ${baseTracked} tracking techniques that work in ${short(base, C[base])}${where ? `, but the fingerprint still links visits ${where}` : ", and the fingerprint no longer links visits"}`,
    lede: `${plural(fp.lies, "lie")} in the browser's own APIs give the extension away to a fingerprinter. Every website and tracker below ran on this machine under its real hostname, so the real block lists applied and nothing left the computer.`,
  };
}

function figures(C, base, main) {
  const m = C[main].card, b = C[base].card, vs = base !== main;
  const fig = (label, value, was, key = false) => `<div class="fig-n${key ? " key" : ""}"><b>${esc(value)}</b><span>${esc(label)}</span>${vs ? `<small>${esc(short(base, C[base]))}: ${esc(was)}</small>` : ""}</div>`;
  return fig("tracking techniques still work", `${m.tracking.tracked} of ${m.tracking.testable}`, `${b.tracking.tracked} of ${b.tracking.testable}`, true)
    + fig("fingerprint bits exposed", m.fingerprint.bits, b.fingerprint.bits)
    + fig("lies a fingerprinter can see", m.fingerprint.lies, b.fingerprint.lies)
    + fig("median page load, ms", ms(m.cost.loadMs), ms(b.cost.loadMs));
}

function linkHeading(C, names) {
  const linking = names.filter((n) => C[n].card.fingerprint.linksSites);
  if (!linking.length) return "No configuration leaves a fingerprint that links sites";
  if (linking.length === names.length) return "Every configuration leaves a fingerprint that links sites";
  const safe = names.filter((n) => !linking.includes(n)).map((n) => short(n, C[n]));
  return `Only ${safe.join(" and ")} ${safe.length === 1 ? "stops" : "stop"} the fingerprint from linking sites`;
}

// Pairs of visits the fingerprint links, out of those compared (the linkability grid), or yes/no from older runs.
function links(fp, kind, flag) {
  const l = fp.linkability?.[kind];
  return l ? `<span title="median ${esc(l.medianBits)} matching bits">${l.linked} of ${l.pairs}</span>` : yesNo(fp[flag]);
}

function scoreRows(C, names, main) {
  const max = (f) => Math.max(1, ...names.map((n) => f(C[n].card) ?? 0));
  const bitsMax = Math.max(max((c) => c.fingerprint.bits), UNIQUE_BITS), loadMax = max((c) => c.cost.loadMs);
  // The fill leaves room for its value, which sits just past its end.
  const bar = (v, of, text) => `<div class="bar"><i style="width:calc(${v == null ? 0 : Math.max(0.015, v / of).toFixed(3)} * (100% - 6.5em))"></i><em>${esc(text)}</em></div>`;
  const rows = names.map((n) => {
    const c = C[n].card;
    return `<div class="sr${n === main ? " main" : ""}"><span class="lab">${esc(C[n].label)}</span>${bar(c.fingerprint.bits, bitsMax, `${c.fingerprint.bits} bits`)}`
      + `${bar(c.tracking.tracked, c.tracking.testable, `${c.tracking.tracked} of ${c.tracking.testable}`)}${bar(c.cost.loadMs, loadMax, `${ms(c.cost.loadMs)} ms`)}`
      + `<span class="yn">${links(c.fingerprint, "sites", "linksSites")}</span><span class="yn">${links(c.fingerprint, "profiles", "linksProfiles")}</span></div>`;
  }).join("");
  return `<div class="sr head"><span class="lab">Configuration</span><span>Fingerprint bits exposed <small>(${UNIQUE_BITS} single out one browser in 4.1 million)</small></span><span>Tracking techniques that work</span><span>Median page load</span><span class="yn">Site pairs linked</span><span class="yn">Profile pairs linked</span></div>${rows}`;
}

function matrix(C, names, main) {
  const cases = C[names[0]].tests;
  const at = Object.fromEntries(names.map((n) => [n, new Map(C[n].tests.map((t) => [t.id, t]))]));
  let category = null;
  const body = cases.map((t) => {
    const group = t.category !== category ? `<tr class="cat"><th colspan="${names.length + 1}">${esc((category = t.category))}</th></tr>` : "";
    const cells = names.map((n) => { const r = at[n].get(t.id); return `<td>${r ? mark(state(r.tracked), `${short(n, C[n])}: ${WORD[state(r.tracked)]}. ${r.evidence || ""}`) : "–"}</td>`; }).join("");
    return `${group}<tr><th><b>${esc(t.title)}</b> <span>${esc(t.id.split(":").slice(1).join(":"))}</span>${t.listed ? ' <em class="tag">on block lists</em>' : ""}</th>${cells}</tr>`;
  }).join("");
  const head = names.map((n) => `<th class="${n === main ? "main" : ""}">${esc(short(n, C[n]))}</th>`).join("");
  return `<div class="scroll"><table class="mx"><thead><tr><th>Technique and case</th>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

function evidence(C, main) {
  const tests = [...new Map(C[main].tests.map((t) => [t.id.split(":")[0], t])).values()];
  const rows = C[main].tests.map((t) => `<tr><td>${mark(state(t.tracked))}</td><td><b>${esc(t.title)}</b> · ${esc(t.id.split(":").slice(1).join(":"))}</td><td>${esc(t.evidence)}</td></tr>`).join("");
  const how = tests.map((t) => `<dt>${esc(t.title)}</dt><dd>${esc(t.mechanism)}</dd>`).join("");
  return `<details><summary>What each technique does, and the evidence in ${esc(C[main].label)}</summary><dl class="how">${how}</dl><div class="scroll"><table class="ev"><tbody>${rows}</tbody></table></div></details>`;
}

export function findingRows(findings, C, main, cost = null) {
  if (!findings.length) return "";
  const at = new Map(C[main].tests.map((t) => [t.id, t]));
  const where = short(main, C[main]);
  // A finding is shown open or fixed from this run's own data: the suite cases it names, or one score-card fact.
  const status = (f) => {
    // Page-load cost comes from the cost study. Only elapsed time from a quiet, converged and narrow enough study can
    // call a finding fixed or open; anything else leaves it unsettled.
    if (f.study) {
      const study = cost?.study, d = study?.overhead?.[main]?.[f.study];
      if (!d || d.low == null) return {open: true, text: "No cost study yet: run node lab/run.mjs --cost-study"};
      const why = !study.confidence ? "an old study" : study.mode !== "wall-clock" ? "not an elapsed-time study"
        : !(study.hostLoad?.max <= study.hostLoad?.limit) ? "the machine was busy" : !study.converged || !(Number.isFinite(d.high) && d.high - d.low <= TIME_BUDGET.width) ? "the interval is too wide" : null;
      const above = f.above ?? 0, verdict = why ? null : d.high <= above ? "Fixed" : d.low > above ? "Open" : null;
      const figure = `${f.cardLabel} ${signed(d.difference)} ms (${study.confidence ? "at least " : ""}95% interval ${ms(d.low)} to ${ms(d.high)})`;
      return {open: verdict !== "Fixed", text: `${verdict || "Not settled"} in ${where}: ${figure}${verdict ? "" : `; ${why || "the interval straddles the line"}`}`};
    }
    if (f.card) {
      const value = f.card.split(".").reduce((o, k) => o?.[k], C[main].card);
      const open = typeof value === "number" ? value > (f.above ?? 0) : Boolean(value);
      const total = f.of ? f.of.split(".").reduce((o, k) => o?.[k], C[main].card) : null;
      return {open, text: `${open ? "Open" : "Fixed"} in ${where}: ${f.cardLabel} ${typeof value === "boolean" ? (value ? "yes" : "no") : value}${total != null ? ` of ${total}` : ""}`};
    }
    const cases = (f.tests || []).map((id) => at.get(id)).filter(Boolean);
    const open = cases.filter((t) => t.tracked).length;
    return {open: open > 0, text: `${open ? "Open" : "Fixed"} in ${where}: ${open} of ${cases.length} cases tracked`};
  };
  return `<ol class="gaps">${findings.map((f) => {
    const s = status(f);
    return `<li><h3>${esc(f.title)}</h3><p class="st ${s.open ? "open" : "done"}">${esc(s.text)}</p><p>${esc(f.why)}</p><p><b>Fix.</b> ${esc(f.fix)}</p><p class="own">Owner: ${esc(f.owner)}</p></li>`;
  }).join("")}</ol>`;
}

// The yardstick for anti-fingerprinting work: how many pairs of visits the fingerprint links, and what it costs in lies.
function linkTable(C, names) {
  const rows = names.map((n) => {
    const fp = C[n].card.fingerprint, l = fp.linkability;
    const cell = (k) => l?.[k] ? `${l[k].linked} of ${l[k].pairs}` : "–";
    const bits = (k) => l?.[k] ? `${ms(l[k].medianBits)}` : "–";
    return `<tr><th>${esc(short(n, C[n]))}</th><td>${cell("sites")}</td><td>${cell("profiles")}</td><td>${bits("profiles")}</td><td>${esc(fp.lies)}</td></tr>`;
  }).join("");
  return `<div class="scroll"><table class="lies link"><thead><tr><th></th><th>Site pairs</th><th>Profile pairs</th><th>Bits</th><th>Lies</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

// Plain names for the entropy groups (lab/data/entropy.json); any other group shows its own name.
const SURFACE = {storageQuota: "Storage quota", canvas: "Canvas pixels", "user-agent": "User agent", window: "Window size",
  fonts: "Installed fonts", layout: "Element boxes", language: "Language", screen: "Screen size", gpu: "GPU name (WebGL)",
  speech: "Speech voices", fontFallback: "Font fallback sizes", audio: "Audio rendering", timezone: "Time zone", codecs: "Media codecs",
  devicePixelRatio: "Pixel ratio", touch: "Touch points", systemColors: "System colors", mediaConstraints: "Media constraints",
  gamepads: "Gamepads", math: "Math results", hardwareConcurrency: "CPU cores", dnt: "Do Not Track", mediaFeatures: "Media features",
  heapLimit: "JavaScript heap limit", headers: "Header order", deviceMemory: "Device memory", audioContext: "Audio context",
  platform: "Platform", plugins: "Plugins", permissions: "Permissions", mediaDevices: "Media devices"};
// What gap #1's plan adds noise to: canvas and audio readbacks.
const READBACKS = ["canvas", "audio", "audioContext"];
function surfaceTable(C, names) {
  const of = (n) => C[n]?.card.fingerprint.linkability?.profiles?.surfaces;
  const pick = ["standard", ...names].find((n) => names.includes(n) && of(n)?.rows.length);
  if (!pick) return "";
  const s = of(pick), groups = (n) => JSON.stringify(of(n)?.rows.map((r) => r.group));
  const alike = names.filter((n) => n !== pick && C[n].card.fingerprint.linkability?.profiles?.linked).every((n) => groups(n) === groups(pick));
  const shown = Math.min(s.rows.length, Math.max(s.cover || 0, 8));
  const row = (r, i) => `<tr${i + 1 === s.cover ? ' class="line"' : ""}><th>${esc(SURFACE[r.group] || r.group)}<small class="ci">${esc(r.attribute || "")}</small></th>`
    + `<td class="n">${ms(r.bits)}</td><td class="n">${Math.round(r.share * 100)}%</td><td class="n">${ms(r.left)}</td></tr>`;
  const rest = s.rows.slice(shown), sum = (list, k) => list.reduce((a, r) => a + r[k], 0);
  const more = rest.length ? `<tr><th>${rest.length} more</th><td class="n">${ms(sum(rest, "bits"))}</td><td class="n">${Math.round(sum(rest, "share") * 100)}%</td><td class="n">0</td></tr>` : "";
  const readback = sum(s.rows.filter((r) => READBACKS.includes(r.group)), "bits");
  const verdict = s.cover === 0 ? "Profile pairs already stay under the line." : `A pair stops linking under ${UNIQUE_BITS} bits, so the top ${s.cover} surfaces must all stop matching. Noise on canvas and audio readbacks alone, gap #1's plan, removes ${ms(readback)} of ${ms(s.total)} bits.`;
  return `<h3>What the profile links rest on</h3><p>${esc(short(pick, C[pick]))}'s fresh-profile pairs${alike ? ", the same at every level that runs scripts" : ""}: the median published bits each surface adds, largest first. Left is what still matches once that surface and every one above it stop matching, by noise or by one common value. ${verdict}</p>`
    + `<div class="scroll"><table class="lies surf"><thead><tr><th>Surface</th><th>Bits</th><th>Share</th><th>Left</th></tr></thead><tbody>${s.rows.slice(0, shown).map(row).join("")}${more}</tbody></table></div>`;
}

const siteName = (url) => { try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return url; } };
const list = (items) => items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items.at(-1)}` : items.join("");
const num = (n) => Number(n || 0).toLocaleString("en-US");
const VERDICT = {block: "blocked from now", strip: "stripped from now", leave: "left on purpose", cannot: "cannot be stopped without breaking the page"};

export function realSection(record, reviews = {}) {
  if (!record) return `<h2>On real sites</h2><p class="quiet">No real-site run yet: run <code>node lab/run.mjs --real-sites</code>.</p>`;
  const r = realSummary(record, {reviews}), c = r.totals.chrome, s = r.totals.standard;
  const row = (label, k, note = "", head = false) => `<tr${head ? ' class="lead"' : ""}><th>${esc(label)}${note ? `<small class="ci">${esc(note)}</small>` : ""}</th><td class="n">${num(c[k])}</td><td class="n">${num(s[k])}</td></tr>`;
  const group = (label) => `<tr class="cat"><th colspan="3">${esc(label)}</th></tr>`;
  const pages = r.journey ? "visits" : "home pages";
  const summary = `<div class="scroll"><table class="real"><thead><tr><th>Across ${r.sites} ${pages}</th><th class="n">Chrome</th><th class="n">Standard</th></tr></thead><tbody>`
    + group("Third parties that received an identifier")
    + row("Trackers", "idTrackers", "registrable domains, each counted once", true)
    + row("Functional services", "idFunctional", "named below with what each does")
    + (r.compared ? group(`Proven by a second browser, ${r.compared} ${pages}`)
      + row("Trackers that received a value that follows this browser", "provenTrackers", "repeated across pages, different in a second browser", true)
      + row("Functional services that received one", "provenFunctional")
      + row("Parties with repeated values the second browser never sent", "unjudged", "neither proven nor cleared") : "")
    + group("Third-party requests")
    + row("Attempted by the browser", "attempted")
    + row("Prevented: blocked by the extension before sending", "extension")
    + row("Neutralised only: sent, then blocked at the response", "late", "the server already had it; not prevention")
    + row("Stopped by this Mac's DNS or proxy filter", "network", "not the extension")
    + row("Reached a server", "reached", "", true)
    + group("Requests carrying an identifier")
    + row("Attempted by the browser", "id", "an ID-like value in the address or body, or an identifying cookie")
    + row("Prevented: blocked by the extension before sending", "idExtension")
    + row("Neutralised only: sent, then blocked at the response", "idLate", "counted as reached")
    + row("Stopped only by this Mac's DNS or proxy filter", "idNetwork", "the extension let these go")
    + row("Reached a server", "idReached", "", true)
    + row("Hosts that received one, summed over sites", "idHosts")
    + group("Ad and tracker hosts on the reference list, summed over sites")
    + row("Contacted", "listedHosts")
    + row("Blocked by the extension", "listedExt")
    + row("Stopped only by this Mac's filter", "listedNet", "this Mac's filter enforces this same list")
    + row("Reached", "listedReached", "", true)
    + group("Hosts")
    + row("Third-party hosts contacted", "hosts")
    + row("Blocked by the extension", "extHosts", "at least one request blocked")
    + row("Reached", "hostsReached")
    + row("Reference malware hosts reached", "malwareReached")
    + `</tbody></table></div>`;
  const pair = (x, k) => `<td class="n pair"><span>${num(x.chrome[k])} →</span> <b>${num(x.standard[k])}</b></td>`;
  const sites = r.rows.map((x) => `<tr><th>${esc(siteName(x.url))}<small class="ci">${esc(x.category)}</small></th>${pair(x, "idTrackers")}${pair(x, "idReached")}${pair(x, "reached")}${pair(x, "listedReached")}</tr>`).join("");
  const requests = (p) => (p.requests.length ? p.requests : p.names).map((q) => `<code>${esc(q)}</code>`).join("<br>") || "not recorded";
  const who = (p) => `<th>${esc(p.party)}<small class="ci">${p.listed ? "on the reference list" : esc(p.sites.slice(0, 3).map(siteName).join(", "))}</small></th>`;
  const review = (p) => p.verdict ? `<b>${esc(VERDICT[p.verdict] || p.verdict)}</b> ${esc(p.reason || "")}` : '<span class="quiet">not reviewed</span>';
  const table = (list, heads, cells) => `<div class="scroll"><table class="real who"><thead><tr>${heads}</tr></thead><tbody>${list.map((p) => `<tr>${cells(p)}</tr>`).join("")}</tbody></table></div>`;
  const trackers = r.receivers.filter((p) => p.tracker && p.verdict !== "cannot"), stuck = r.receivers.filter((p) => p.tracker && p.verdict === "cannot"), useful = r.receivers.filter((p) => !p.tracker);
  const heads = (last) => `<th>Party</th><th class="n">Sites</th><th class="n">Requests</th><th>Request and identifier</th><th>${last}</th>`;
  const counts = (p) => `<td class="n">${p.sites.length}</td><td class="n">${num(p.idSent)}${p.idLate ? `<small class="ci">${num(p.idLate)} delivered, then blocked</small>` : ""}</td><td class="req">${requests(p)}</td>`;
  const tracking = trackers.length ? table(trackers, heads("Review"), (p) => `${who(p)}${counts(p)}<td class="why">${review(p)}</td>`) : `<p><b>None.</b></p>`;
  const cannot = stuck.length ? `<h3>Trackers that cannot be stopped without breaking a page</h3>${table(stuck, heads("Why"), (p) => `${who(p)}${counts(p)}<td class="why">${esc(p.reason || "")}</td>`)}` : "";
  const functional = useful.length ? table(useful, heads("What it does, and why it stays"), (p) => `${who(p)}${counts(p)}<td class="why"><b>${esc(p.serves)}</b> ${esc(p.reason || "")}</td>`) : `<p class="quiet">None.</p>`;
  const unlisted = r.unlisted.length ? `<div class="scroll"><table class="real"><thead><tr><th>Party</th><th class="n">Sites</th><th class="n">Requests</th><th>Identifier in</th><th>Reference list</th></tr></thead><tbody>${r.unlisted.map((p) =>
    `<tr><th>${esc(p.party)}</th><td class="n">${p.sites}</td><td class="n">${p.idReached}</td><td>${esc(p.names?.length ? p.names.join(", ") : "not recorded")}</td><td>${p.reference ? "listed" : "not listed"}</td></tr>`).join("")}</tbody></table></div>` : `<p class="quiet">None on two or more sites.</p>`;
  const listed = r.listedReached.length ? `<p>${esc(list(r.listedReached.map((h) => `${h.host} (${h.sites} ${h.sites === 1 ? "site" : "sites"})`)))}${r.listedReachedHosts > r.listedReached.length ? `, and ${r.listedReachedHosts - r.listedReached.length} more` : ""}.</p>` : `<p class="quiet">None.</p>`;
  const stopper = (l) => l.blockedBy === "companion" ? "the extension" : l.blockedBy ? "this Mac's network filter" : null;
  const loopGroups = new Map();
  for (const l of r.loops) { const k = `${l.url} ${l.host}`; if (!loopGroups.has(k)) loopGroups.set(k, []); loopGroups.get(k).push(l); }
  const loops = loopGroups.size ? `<h3>Retry loops</h3><p>${esc(list([...loopGroups.values()].map((g) => `${siteName(g[0].url)} asked for ${g[0].host} ${list(g.map((l) =>
    `${l.attempts.toLocaleString("en-US")} times in ${l.config === "standard" ? "Standard" : "Chrome"}${stopper(l) ? ` (each stopped by ${stopper(l)})` : ""}`))}`)))}. A blocked address a page keeps asking for costs CPU and battery even when nothing gets through; it also raises the attempted count.</p>` : "";
  const causes = new Map();
  for (const x of r.refused) { const k = x.cause || ""; causes.set(k, [...(causes.get(k) || []), x]); }
  const refused = r.refused.length ? `<h3>Not measured: ${plural(r.refused.length, "site")} that did not load in every configuration</h3>${[...causes].map(([cause, xs]) =>
    `<p class="quiet">${cause ? `${esc(cause[0].toUpperCase() + cause.slice(1))}: ${esc(list(xs.map((x) => siteName(x.url))))}.` : `${esc(list(xs.map((x) => `${siteName(x.url)} (${x.why})`)))}.`}</p>`).join("")}` : "";
  const lists = Object.values(r.lists).map((l) => `${l.file} (${l.date})`).join(" and ");
  const loaded = r.journey
    ? `${r.of < r.sample ? `The first ${r.of} of ${r.sample} sites` : `Each of ${r.of} sites`} from a sample dated ${esc(r.date)} ${r.of < r.sample ? "were" : "was"} visited on ${esc(r.started.slice(0, 10))} once in plain Chrome and once in Standard, each in a fresh headless profile${r.stopped ? ` (the run stopped there: ${esc(r.stopped)})` : ""}: the home page scrolled to the bottom, two inner pages scrolled the same way, then the home page again. ${r.sites} loaded in both.`
    : `${r.of < r.sample ? `The first ${r.of} of ${r.sample} home pages` : `Each of ${r.of} home pages`} from a fixed sample dated ${esc(r.date)} ${r.of < r.sample ? "were" : "was"} loaded on ${esc(r.started.slice(0, 10))} once in plain Chrome and once in Standard, each in a fresh headless profile${r.stopped ? ` (the run stopped there: ${esc(r.stopped)})` : ""}; ${r.sites} loaded in both.`;
  const waited = r.journey ? "each page waited until the network went quiet, at most 12 s" : `from navigation until ${Math.round(r.settleMs / 1000)} s after the load event, with no scrolls`;
  const proven = r.compared ? `<h3>Trackers a second browser proves</h3>${r.proven.length ? `<div class="scroll"><table class="real who"><thead><tr><th>Party</th><th class="n">Sites</th><th>Request and the values that followed this browser</th></tr></thead><tbody>${r.proven.map((p) => `<tr>${who({...p, listed: false})}<td class="n">${p.sites.length}</td><td class="req">${p.requests.map((q) => `<code>${esc(q)}</code>`).join("<br>")}</td></tr>`).join("")}</tbody></table></div>` : `<p><b>None.</b></p>`}<p class="quiet">Each site is visited a second time in another fresh profile. A value counts only if the first profile repeats it on two pages of its visit and the second sends something else under the same key. A value computed from the machine itself, such as a fingerprint, looks the same in both and is not caught this way, and a value sent on only one page cannot be repeated.</p>` : "";
  const layered = `<p class="quiet">Network layers during the loads: ${esc(r.layers.map((l) => `${l.state} (${num(l.loads)})`).join("; ") || "not recorded")}.</p>`;
  return `<h2>On real sites: what reaches third parties, Chrome against Standard</h2>
${layered}<p>${loaded} Whatever network layers this Mac has stay in front of Chrome in both, so what they stop is counted on its own lines, never as the extension's work: a party only they stopped still counts as receiving what the extension let go.</p>${summary}
${proven}<h3>Trackers that still receive an identifier with Standard on</h3><p class="quiet">Every third party the extension let an identifier go to that is not one of the functional services below. The request type, its path (variable parts starred) and the names of the query parameters, cookies and body keys that carried the identifier; never their values.</p>${tracking}${cannot}
<h3>Functional services that still receive an identifier</h3><p class="quiet">Without these a visitor loses something: the check that they are not a bot, signing in, paying, the consent choice, the paywall, the site's own company, a signed video, a map. Review: <code>lab/data/real-sites-id-hosts.json</code>.</p>${functional}
<h3>Per site, most trackers first</h3><p class="quiet">Chrome → Standard. Trackers that received an identifier, requests carrying one that reached a server, third-party requests that reached a server, and reference ad and tracker hosts reached.</p>
<div class="scroll"><table class="real sites"><thead><tr><th>Site</th><th class="n">Trackers</th><th class="n">With an ID</th><th class="n">Requests</th><th class="n">Ad hosts</th></tr></thead><tbody>${sites}</tbody></table></div>
<h3>Learner candidates</h3><p class="quiet">Parties the extension blocked nothing from on any site that received identifiers on two or more. Bot checks, payments, sign-in and consent services, which the learner never learns, are left out.</p>${unlisted}
<h3>Reference ad and tracker hosts Standard still let through</h3>${listed}${loops}${refused}
<p class="quiet">Recorded: every request the page, its frames and its workers attempted; ${waited}; no clicks or consent choices (Standard answers consent banners by itself; Chrome does not). Chrome ran headless as itself, so a site that refuses headless browsers is left out rather than worked around. Identifiers are judged by the extension's own tests on the address, the Cookie header and JSON or form request bodies up to 64 KB, leaving out values every visitor sends alike (font and feature lists, file hashes, page titles, callback names, image sizes, browser names); compressed or encoded bodies are not read. A request the extension blocked only once the response arrived had already reached its server and counts as received. Third parties are other registrable domains; a tracker served from the site's own domain is not counted here. Reference lists: ${esc(lists || "not found on this machine")}, independent of the extension's own lists.</p>`;
}

/** The report's lead when there is a real-site run: trackers that received an identifier, Chrome against Standard. */
export function realLead(record, reviews = {}) {
  if (!record) return null;
  const r = realSummary(record, {reviews}), c = r.totals.chrome, s = r.totals.standard;
  if (!r.sites) return null;
  const fig = (label, k, key = false) => `<div class="fig-n${key ? " key" : ""}"><b>${num(s[k])}</b><span>${esc(label)}</span><small>Chrome: ${num(c[k])}</small></div>`;
  // With a second browser to compare against, the headline is what it proves; the detector's count stands beside it.
  if (r.compared) return {title: `On ${r.compared} real sites, Standard lets ${plural(s.provenTrackers, "tracker")} receive a value that follows this browser; plain Chrome, ${num(c.provenTrackers)}`,
    figures: fig("trackers proven to receive an identifier", "provenTrackers", true) + fig("flagged by the detector alone", "idTrackers")
      + fig("requests with an identifier prevented before sending", "idExtension") + fig("sent, then only neutralised at the response", "idLate")};
  return {title: `On ${r.sites} real sites, Standard lets ${plural(s.idTrackers, "tracker")} receive an identifier; plain Chrome, ${num(c.idTrackers)}`,
    figures: fig("trackers that received an identifier", "idTrackers", true) + fig("functional services that received one (sign-in, bot checks, payment and the like)", "idFunctional")
      + fig("third-party requests that reached a server", "reached") + fig("listed ad and tracker hosts reached", "listedReached")};
}

const PAGES = {trackers: "Ten trackers", clean: "No third parties"};
const plainLabel = (label) => String(label).replace(/^Egress Guard · /, "");
// Trace items in plain words; the file stays, since it is what the fix touches.
const workLabel = (key) => key.replace(/^script \(extension (.+)\)$/, "extension script $1").replace(/^script \(page\)$/, "the page's own script")
  .replace(/^other \((.+)\)$/, "$1");
export function costSection(cost) {
  const s = cost?.study;
  if (!s) return `<p class="quiet">No cost study yet: run <code>node lab/run.mjs --cost-study</code>.</p>`;
  const label = (arm) => plainLabel(s.labels?.[arm] || arm);
  const arms = Object.keys(s.arms), others = arms.filter((a) => a !== s.base), pages = Object.keys(PAGES).filter((p) => s.arms[arms[0]]?.[p]);
  const ci = (low, high) => `<small class="ci">${ms(low)} to ${ms(high)}</small>`;
  const rows = pages.map((page) => `<tr><th>${esc(PAGES[page])}</th>${arms.map((arm) => { const i = s.arms[arm][page]; return `<td>${ms(i.median)} ms${ci(i.low, i.high)}</td>`; }).join("")}`
    + `${others.map((arm) => { const d = s.overhead[arm][page]; return `<td><b>${signed(d.difference)} ms</b>${ci(d.low, d.high)}</td>`; }).join("")}</tr>`).join("");
  const head = `<tr><th>Page</th>${arms.map((a) => `<th>${esc(label(a))}</th>`).join("")}${others.map((a) => `<th>${esc(label(a))} adds</th>`).join("")}</tr>`;
  // Shares, not milliseconds: tracing slows a load, so its times run above the untraced medians.
  const work = s.work ? others.map((arm) => {
    const items = Object.entries(s.work[arm]?.clean || {}), total = items.reduce((sum, [, v]) => sum + v, 0) || 1;
    const top = items.slice(0, 5).map(([k, v]) => `<tr><th>${esc(workLabel(k))}</th><td>${Math.round(v / total * 100)}%</td></tr>`).join("");
    return `<h3>Where ${esc(label(arm))}'s time goes on the page with no third parties</h3><p class="quiet">Share of the page's main-thread time in five traced loads.</p><div class="scroll"><table class="lies work"><tbody>${top}</tbody></table></div>`;
  }).join("") : "";
  const stamp = cost.started ? cost.started.slice(0, 16).replace("T", " ") : "";
  const how = s.confidence
    ? `Added time is the paired Hodges–Lehmann difference with a signed-rank interval of at least 95%; the speed gate asks for an upper end of at most +${TIME_BUDGET.upper} ms and an interval at most ${TIME_BUDGET.width} ms wide on both pages, and this study ${s.gate?.passed ? "passed it" : "did not pass it"}. The 1-minute load reached ${ms(s.hostLoad?.max)} against a quiet limit of ${ms(s.hostLoad?.limit)}${s.hostLoad?.max <= s.hostLoad?.limit ? "" : ", so its elapsed times settle nothing"}.`
    : `Sampling stopped once every median's 95% interval was within ${Math.round(s.target * 100)}% of it${s.converged ? "" : " (it reached the round limit first)"}.`;
  return `<p>${s.rounds} rounds of interleaved loads: the configurations alternate order every round, so drift on the machine falls on all of them alike. ${how} Every load is uncached; small figures are intervals.</p>`
    + `<div class="scroll"><table class="lies cost"><thead>${head}</thead><tbody>${rows}</tbody></table></div>${work}`
    + `<p class="quiet">Study of ${esc(stamp)} UTC, companion ${esc(cost.source?.commit?.slice(0, 7) || "")}, ${esc(s.chrome || "Chrome")} headless.</p>`;
}

function changeList(changes, C) {
  if (!changes.length) return `<p class="quiet">No earlier run to compare with, or nothing changed.</p>`;
  const word = (b) => b === true ? "better" : b === false ? "worse" : "changed";
  return `<ul class="chg">${changes.map((c) => `<li class="${word(c.better)}"><span>${word(c.better)}</span> <b>${esc(C[c.config] ? short(c.config, C[c.config]) : c.config)}</b> ${esc(c.change)}</li>`).join("")}</ul>`;
}

function attributes(C, names, base) {
  const rows = Object.entries(C[base].rows);
  const tick = (v) => v === null || v === undefined ? "<td>–</td>" : `<td class="${v ? "ok" : "no"}">${v ? "same" : "changes"}</td>`;
  const changedBy = (attr) => names.filter((n) => n !== base && C[n].rows[attr] && C[n].rows[attr].value !== C[base].rows[attr].value).map((n) => short(n, C[n])).join(", ");
  const line = ([attr, r]) => { const e = entropyOf(attr);
    return `<tr><th>${esc(attr)}</th><td class="n">${e ? e.bits.toFixed(2) : "–"}</td><td>${e ? esc(e.source) : "unknown"}</td>${tick(r.reload)}${tick(r.sites)}${tick(r.restart)}${tick(r.profiles)}<td>${esc(changedBy(attr))}</td></tr>`; };
  const known = rows.filter(([a]) => entropyOf(a)).sort((x, y) => entropyOf(y[0]).bits - entropyOf(x[0]).bits), unknown = rows.filter(([a]) => !entropyOf(a));
  const table = (list) => `<div class="scroll"><table class="at"><thead><tr><th>Attribute</th><th class="n">Bits</th><th>Source</th><th>Reload</th><th>Other site</th><th>Restart</th><th>New profile</th><th>Value differs from ${esc(short(base, C[base]))} in</th></tr></thead><tbody>${list.map(line).join("")}</tbody></table></div>`;
  return `${table(known)}<details><summary>${unknown.length} more attributes collected, with no published population entropy</summary>${table(unknown)}</details>`;
}

function lieTable(C, names) {
  const all = new Map();
  for (const n of names) for (const l of C[n].lies || []) { const k = l.api; if (!all.has(k)) all.set(k, {checks: new Set(), in: []}); l.checks.forEach((c) => all.get(k).checks.add(c)); all.get(k).in.push(short(n, C[n])); }
  if (!all.size) return `<p class="quiet">No configuration showed a lie.</p>`;
  return `<div class="scroll"><table class="lies"><thead><tr><th>API</th><th>Failed checks</th><th>Seen in</th></tr></thead><tbody>${[...all].map(([api, v]) => `<tr><th>${esc(api)}</th><td>${esc([...v.checks].join("; "))}</td><td>${esc(v.in.join(", "))}</td></tr>`).join("")}</tbody></table></div>`;
}

const STYLE = `/* VOICE work: an audit of how trackable one browser is, read by the people who will fix it
   IDEA an audit report: finding first, figures, then the evidence table
   PICTURE the matrix of tracking techniques against configurations, one square per verdict
   COLOUR white, ink #101418, slate, one slab of warm yellow behind the key figure; night #101418
   TYPE Manrope 700 + Manrope
   LAYOUT title and figures across the top, score bars, then the matrix full width; phone stacks */
:root{color-scheme:light dark;--bg:light-dark(#fff,#101418);--ink:light-dark(#101418,#eef1f4);--sl:light-dark(#5b6670,#9aa5af);--rule:light-dark(#e3e6ea,#2a3139);--soft:light-dark(#f3f5f7,#182028);--y:#ffd84a;--bad:light-dark(#c2361f,#ff8a73);--good:light-dark(#127a4a,#6fd39f)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Manrope,system-ui,sans-serif;overflow-x:clip}
.band{padding:clamp(28px,4vw,56px) max(5vw,16px)}.wrap{max-width:1240px;margin:0 auto}
h1{font-size:clamp(30px,3.6vw,46px);line-height:1.08;letter-spacing:-.02em;margin:0 0 14px;text-wrap:balance;max-width:24em}
h2{font-size:26px;line-height:1.15;letter-spacing:-.01em;margin:0 0 8px;text-wrap:balance}h3{font-size:17px;margin:0 0 4px}
p{max-width:70ch;margin:0 0 12px}.lede{color:var(--sl);font-size:17px}.quiet,small{color:var(--sl)}
.figs{display:grid;grid-template-columns:repeat(auto-fit,minmax(11em,1fr));border-top:2px solid var(--ink);margin-top:24px}
.fig-n{padding:14px 16px 12px 0;border-bottom:1px solid var(--rule)}.fig-n b{display:block;font-size:clamp(30px,4vw,44px);line-height:1.05;white-space:nowrap}
.fig-n span{display:block;font-weight:600}.fig-n small{display:block;font-size:14px}
.fig-n.key b{background:var(--y);color:#101418;display:inline-block;padding:2px 10px;margin-left:-10px}
.sr{display:grid;grid-template-columns:minmax(10em,1.3fr) repeat(3,minmax(0,1fr)) 4.5em 4.5em;gap:6px 18px;align-items:center;padding:7px 0;border-bottom:1px solid var(--rule)}
.sr.head{font-size:13px;color:var(--sl);align-items:end;border-bottom:1px solid var(--ink)}.sr .lab{font-weight:600}.yn{text-align:right;white-space:nowrap}
.bar{display:flex;align-items:center;gap:6px;height:22px}.bar i{display:block;height:100%;flex:none;background:color-mix(in srgb,var(--sl) 45%,transparent)}.sr.main .bar i{background:var(--ink)}
.bar em{font-style:normal;font-size:13px;font-weight:700;white-space:nowrap}
.sr.main{background:var(--soft)}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--rule);vertical-align:top}thead th{font-size:13px;color:var(--sl);border-bottom:1px solid var(--ink);white-space:nowrap}
.mx td{text-align:center;width:4.4em}.mx thead th:not(:first-child){text-align:center}.mx thead th.main{color:var(--ink)}.mx th b{font-weight:600}.mx th span{color:var(--sl)}
.mx tr.cat th{padding-top:18px;font-size:13px;color:var(--sl);border-bottom:1px solid var(--ink);font-weight:700}
.m{display:inline-block;width:18px;height:18px;vertical-align:middle;border:2px solid var(--ink);border-radius:3px}.m span{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.m.hit{background:var(--bad);border-color:var(--bad)}.m.safe{background:transparent;border-color:var(--sl)}.m.na{border-style:dashed;border-color:var(--sl)}
.tag{font-style:normal;font-size:12px;border:1px solid var(--rule);padding:0 6px;border-radius:9px;color:var(--sl);white-space:nowrap}
.key-l{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:14px;color:var(--sl);margin:10px 0 4px}
details{margin-top:14px}summary{cursor:pointer;font-weight:600;padding:8px 0}
.how{display:grid;grid-template-columns:minmax(9em,14em) minmax(0,1fr);gap:4px 16px;font-size:14px}.how dt{font-weight:700}.how dd{margin:0;color:var(--sl)}
.ev td:last-child{color:var(--sl);font-size:13px;overflow-wrap:anywhere}
.gaps{padding-left:1.4em;display:grid;gap:18px;max-width:70em}.gaps li::marker{font-weight:700}.gaps p{margin:0 0 4px}.st{font-weight:700;font-size:14px}.st.open{color:var(--bad)}.st.done{color:var(--good)}.own{color:var(--sl);font-size:14px}
.chg{list-style:none;padding:0;font-size:15px}.chg li{padding:4px 0;border-bottom:1px solid var(--rule)}.chg span{font-weight:700;display:inline-block;min-width:5em}.chg .better span{color:var(--good)}.chg .worse span{color:var(--bad)}
.at td.n,.at th.n{text-align:right;font-variant-numeric:tabular-nums}.at td.no{color:var(--bad)}.at td.ok{color:var(--sl)}.at tbody th{font-weight:600;white-space:nowrap}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,30em),1fr));gap:24px 48px}
.src{font-size:14px;color:var(--sl)}.src li{margin-bottom:6px}a{color:inherit}
nav.scroll{display:flex;gap:18px;white-space:nowrap;font-size:14px;padding:10px max(5vw,16px);border-bottom:1px solid var(--rule)}nav a{flex:none}
.ci{display:block;font-size:12px;color:var(--sl);font-weight:400}table.real td.n,table.real th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}table.real tr.lead td,table.real tr.lead th{font-weight:700;background:var(--soft)}table.real tr.lead small{font-weight:400}table.real tr.cat th{padding-top:18px;font-size:13px;color:var(--sl);border-bottom:1px solid var(--ink);font-weight:700}table.real tbody th{font-weight:600}table.sites td.pair span{color:var(--sl)}table.who td.req{font-size:12px;overflow-wrap:anywhere;min-width:12em}table.who td.why{font-size:13px;min-width:14em}table.work th{font-weight:400}table.work td{text-align:right;width:4em}
section h3{margin-top:32px}table.link td{white-space:nowrap}table.surf tr.line th,table.surf tr.line td{border-bottom:2px solid currentColor}
@media(max-width:720px){.sr{grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:4px 12px}.sr.head{display:none}.sr .lab{grid-column:1/-1}.sr .yn{text-align:left;font-size:13px}.sr .yn::before{color:var(--sl)}.sr .yn:nth-last-child(2)::before{content:"links sites: "}.sr .yn:last-child::before{content:"links profiles: "}}
@media(max-width:600px){table{font-size:13px}th,td{padding:6px 4px}.how{grid-template-columns:1fr}}`;

export function renderReport(summary, changes = [], findings = [], since = null, cost = null, real = null, reviews = loadReviews()) {
  const C = summary.configs;
  const names = Object.keys(C).filter((n) => C[n].card && C[n].tests);
  const failed = Object.keys(C).filter((n) => !names.includes(n));
  if (!names.length) return `<!DOCTYPE html><meta charset="utf-8"><title>Tracking lab report</title><p>No configuration completed: ${esc(failed.map((n) => `${n}: ${C[n].error}`).join("; "))}</p>`;
  const base = names.includes("chrome") ? "chrome" : names[0];
  const main = names.includes("standard") ? "standard" : names.find((n) => n !== base) || base;
  const suite = headline(C, base, main), lead = realLead(real, reviews);
  const title = lead ? lead.title : suite.title;
  const lede = lead ? `${real.journey ? `${real.sites.length} real sites, each visited (home page, two inner pages, then the home page again)` : `${real.sites.length} home pages from a fixed sample, loaded`} once in plain Chrome and once in Standard on ${real.started.slice(0, 10)}. A third party counts as a tracker unless a visitor would lose something without it. The number covers other companies' servers only: it does not include analytics a site sends to its own domain, what a server passes on afterwards, fingerprinting, or ads shown on screen. The lab's own tracking suite and fingerprint cards follow.` : suite.lede;
  const sources = Object.entries(entropySources()).map(([k, s]) => `<li><b>${esc(k)}</b>: ${esc(s.cite)}. ${esc(s.population)}; ${esc(s.table)}. <a href="${esc(s.url)}">${esc(s.url)}</a></li>`).join("");
  const when = summary.started.slice(0, 16).replace("T", " ");
  const commit = `${summary.source.commit.slice(0, 7)}${summary.source.dirty ? " with uncommitted changes" : ""}`;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tracking lab report</title><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;600;700&display=swap" rel="stylesheet">
<style>${STYLE}</style></head><body>
<header class="band"><div class="wrap"><h1>${esc(title)}</h1><p class="lede">${esc(lede)}</p>
<p class="quiet">Egress Guard ${esc(commit)} · ${esc(summary.chrome || "Chrome")} headless · run ${esc(when)} UTC${failed.length ? ` · failed: ${esc(failed.join(", "))}` : ""}</p>
<div class="figs">${lead ? lead.figures : figures(C, base, main)}</div></div></header>
<nav class="scroll" aria-label="Sections"><a href="#real">Real sites</a><a href="#scores">Score cards</a><a href="#tracking">Tracking tests</a><a href="#gaps">Gaps to fix</a><a href="#changes">Changes</a><a href="#fingerprint">Fingerprint</a><a href="#lies">Linkability and lies</a><a href="#cost">Page-load cost</a><a href="#method">Method</a></nav>
<section class="band" id="real"><div class="wrap">${realSection(real, reviews)}</div></section>
<section class="band" id="scores"><div class="wrap">${lead ? `<h2>In the lab: ${esc(suite.title)}</h2><p>${esc(suite.lede)}</p><div class="figs">${figures(C, base, main)}</div>` : ""}<h2>${esc(linkHeading(C, names))}</h2><p class="quiet">One row per configuration. Lower is better in every column.</p>${scoreRows(C, names, main)}</div></section>
<section class="band" id="tracking"><div class="wrap"><h2>Which tracking techniques work, per configuration</h2>
<p>Each row is one technique, played by a local tracker that reports what it could recover. A filled square means the tracker linked the visits or received the data.</p>
<div class="key-l">${mark("hit")} tracked ${mark("safe")} protected ${mark("na")} inconclusive</div>${matrix(C, names, main)}${evidence(C, main)}</div></section>
<section class="band" id="gaps"><div class="wrap"><h2>Gaps to fix, most trackable first</h2>${findingRows(findings, C, main, cost) || '<p class="quiet">No ranked findings recorded for this run.</p>'}</div></section>
<section class="band" id="changes"><div class="wrap"><h2>What changed since the previous run</h2>${since ? `<p class="quiet">Compared with the run of ${esc(since.started.slice(0, 16).replace("T", " "))} UTC, companion ${esc(since.source.commit.slice(0, 7))}.</p>` : ""}${changeList(changes, C)}</div></section>
<section class="band" id="fingerprint"><div class="wrap"><h2>Fingerprint attributes, ranked by published entropy</h2>
<p>Stability is measured in ${esc(C[base].label)}: the same value on reload, on another site, after a restart and in a new profile. An attribute counts toward the exposed bits only if it stays the same on reload, across sites and across profiles; within a group of near-duplicate attributes only the largest published value counts. Values are never shown; the last column names the configurations where it differs.</p>${attributes(C, names, base)}</div></section>
<section class="band" id="lies"><div class="wrap"><h2>Linkability and lies: the measure for anti-fingerprinting work</h2><p>Every profile visits both sites, and each pair of visits is put to the same linker as the score cards. Site pairs are one profile on two sites, which per-site noise must break; profile pairs are two fresh profiles on this machine, which per-profile noise must break. A defense succeeds when both reach zero with no new lies. Bits: the median published entropy still matching between two profiles, which shows progress before a pair stops linking (${UNIQUE_BITS} or more links).</p>${linkTable(C, names)}${surfaceTable(C, names)}
<h3>Lies a fingerprinter can detect</h3><p>A patched API that no longer looks native is itself a rare, identifying signal. Checks follow CreepJS's lie detection, plus value checks (a canvas or audio read that changes on every read), noise traps whose native answer is exact (a silent oscillator renders zeros, random opaque pixels read back unchanged, a moved box returns to the same place) and cross-realm checks (page, iframe and worker disagree).</p>${lieTable(C, names)}</div></section>
<section class="band" id="cost"><div class="wrap"><h2>What protection costs a page load</h2>${costSection(cost)}</div></section>
<section class="band" id="method"><div class="wrap cols"><div><h2>How this was measured</h2>
<p>One loopback server plays every website and tracker under real hostnames, so block lists, DNS lists and CNAME lists apply exactly as they would online, and nothing leaves the computer. Each configuration gets three fresh headless Chrome profiles: the fingerprint is read on site A, again on A, on site B and after a restart in the first, and on both sites in the others. The companion is built from the commit above with the production build command and the real lists.</p>
<p>Two visits link when the matching attributes that stay the same on reload carry at least ${UNIQUE_BITS} bits of published entropy, log2 of the largest population studied, in the spirit of FP-Stalker's tolerant matching. Entropy is never guessed: attributes no study measured are listed as unknown. The total adds the largest value of each group as though the groups were independent, so it is an upper bound, and headless Chrome reports a few values a desktop browser would not: compare configurations with each other rather than reading the total as absolute. The IP address is not counted, because every request here stays on this machine.</p>
<p class="quiet">Lie detection adapts CreepJS by abrahamjuliot (MIT). Run it again with <code>node lab/run.mjs</code>.</p></div>
<div><h2>Entropy sources</h2><ul class="src">${sources}</ul></div></div></section>
</body></html>`;
}

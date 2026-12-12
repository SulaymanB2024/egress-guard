(function (root) {
  "use strict";
  const C = root.chrome, catalog = root.EGBrowserPrivacy.CATALOG, $ = id => document.getElementById(id);
  const boxes = new Map(), receipts = new Map();
  // A dated, included benchmark, not an estimate of this profile's traffic.
  // lab/lib/report.mjs realLead(latestReal(DEFAULT_DIR)): 2026-12-04T20:00:46.286Z-609ee90.
  // Only the aggregate from the paired real-site run is included; no hosts, paths or identifiers.
  const LAB_SNAPSHOT = Object.freeze({date: "Dec 4", loaded: 34, attempted: 60, standard: 25, chrome: 28,
    previousStandard: 29, source: "609ee90"});
  // Read existing, bounded worker stores. No report-side measurement, new browsing records or worker messages.
  const REPORT_KEYS = ["egressGuardWeek", "egressGuardLearner", "egressGuardLearning"];
  const CONTEXT_KEY = "egressGuardReportContext";
  const record = value => value && typeof value === "object" && !Array.isArray(value);
  const recent = (value, start, end) => Number.isFinite(value) && value >= start && value <= end;
  const fmt = value => value.toLocaleString("en-US");
  const compact = value => value < 10000 ? fmt(value) : Intl.NumberFormat("en-US", {notation:"compact", maximumFractionDigits:1}).format(value);
  const dateLabel = date => date.toLocaleDateString("en-US", {month:"short", day:"numeric"});
  const plural = (n, one, many) => n === 1 ? one : many;

  const TIER_STATE = {T2: "blocked", T1: "stripped", T0: "watching"};

  function summarizeReport(local, context, now = Date.now(), reportsMatches = false) {
    local = local || {};
    const today = new Date(now);
    const dates = Array.from({length: 7}, (_, i) => new Date(today.getFullYear(), today.getMonth(), today.getDate() - 6 + i));
    const start = dates[0].getTime();
    const raw = local.egressGuardWeek;
    const W = root.EGWeekly;
    const week = W && record(raw) && raw.schema === 1 && record(raw.days) ? W.clean(raw, now) : null;
    const hasDays = week && Object.keys(week.days).length > 0;
    const totals = hasDays ? W.totals(week, now) : null;
    const daily = dates.map(date => {
      const day = W && hasDays && week.days[W.dayOf(date.getTime())];
      return {date, stops: reportsMatches && day ? day.blocked || 0 : null};
    });
    const tiers = local.egressGuardLearning && local.egressGuardLearning.tiers;
    const knownTiers = record(tiers) && tiers.schema === 1 && record(tiers.decisions);
    const live = knownTiers ? Object.entries(tiers.decisions).filter(([, d]) => record(d) &&
      ["T0", "T1", "T2"].includes(d.tier) && Number.isFinite(d.since) && !d.undone && !d.demoted) : null;
    const tierOf = new Map((live || []).filter(([key]) => key.startsWith("party:")).map(([key, d]) => [key.slice(6), d.tier]));
    const learning = live ? {watching: live.filter(([, d]) => d.tier === "T0").length, stripped: live.filter(([, d]) => d.tier === "T1").length,
      blocked: live.filter(([, d]) => d.tier === "T2").length, entered: live.filter(([, d]) => d.tier !== "T0" && recent(d.since, start, now)).length} : null;
    if (learning) learning.active = learning.stripped + learning.blocked;
    const learner = local.egressGuardLearner;
    const knownLearner = record(learner) && learner.schema === 1 && record(learner.parties);
    // Parties seen receiving a cookie or a shared identifier this week, from outgoing requests, with the sites they were on.
    const parties = knownLearner ? Object.entries(learner.parties).filter(([, p]) => record(p) && record(p.sites)).map(([domain, p]) => {
      const sites = Object.values(p.sites).filter(e => record(e) && recent(e.at, start, now) && Array.isArray(e.why) &&
        e.why.some(why => why === "cookie" || why === "shared-id")).length;
      // A party may be downgraded to stripping even while its tier is T2 (see learner.compile).
      const tier = tierOf.get(domain);
      const state = tier === "T2" && p.action === "strip" ? "stripped" : TIER_STATE[tier] || "seen";
      return {domain, sites, total: Number.isInteger(p.total) ? p.total : sites, state};
    }).filter(p => p.sites > 0).sort((a, b) => b.total - a.total || b.sites - a.sites || a.domain.localeCompare(b.domain)) : null;
    // Context comes only from the toolbar's existing list metadata.
    const sources = record(context) && recent(context.at, now - 86400000, now) && Array.isArray(context.sources) ?
      context.sources.filter(s => record(s) && Number.isFinite(s.at) && s.at > 0 && s.at <= now) : [];
    const listsAt = sources.length ? Math.max(...sources.map(s => s.at)) : null;
    return {dates, daily, totals, reportsMatches, recordedStops: reportsMatches && totals ? totals.blocked : null,
      recordedThreats: reportsMatches && totals ? totals.threats : null, receivers: parties ? parties.length : null, parties,
      learningOff: knownLearner && learner.off === true, learning, listsAt};
  }

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  const weekday = date => date.toLocaleDateString("en-US", {weekday: "long"});
  const ICON_FOR = {threats: "threat", links: "link", cookies: "cookie", consent: "consent", email: "mail"};
  const icon = name => root.EGIcons ? root.EGIcons.icon(ICON_FOR[name] || name) : el("span", "icon");

  function renderWeek(daily, total) {
    const known = daily.filter(d => d.stops !== null);
    const max = Math.max(1, ...known.map(d => d.stops));
    const peak = known.slice(0, 6).reduce((best, d) => !best || d.stops > best.stops ? d : best, null);
    $("week-days").replaceChildren(...daily.map(({date, stops}, i) => {
      const li = el("li"), has = stops !== null;
      const name = i === 6 ? "Today" : date.toLocaleDateString("en-US", {weekday: "short"});
      li.setAttribute("aria-label", `${name}: ${has ? fmt(stops) : "no count"}`);
      if (i === 6) li.dataset.today = "true";
      if (peak && date === peak.date) li.dataset.peak = "true";
      const bar = el("span", "bar");
      bar.style.setProperty("--h", has ? `${Math.max(2, 100 * stops / max)}%` : "0%");
      li.append(el("span", "value num", has ? compact(stops) : ""), el("span", "col"), el("span", "day", name));
      li.querySelector(".col").append(bar);
      return li;
    }));
    $("week-peak").textContent = peak && peak.stops > 0 ? `Busiest day: ${weekday(peak.date)}, with ${fmt(peak.stops)}.` : "";
    $("week-chart").hidden = total === null;
  }

  function renderCleanup(totals) {
    const t = totals || {};
    const facts = [
      ["threats", t.threats, "dangerous site stopped", "dangerous sites stopped"],
      ["links", t.links, "tracking link cleaned", "tracking links cleaned"],
      ["cookies", t.cookies, "tracking cookie removed", "tracking cookies removed"],
      ["consent", t.consent_rejected, "cookie pop-up refused for you", "cookie pop-ups refused for you"],
      ["email", (t.email_direct || 0) + (t.email_stopped || 0), "email click tracker skipped", "email click trackers skipped"],
    ].filter(([, n]) => n > 0);
    $("cleanup").replaceChildren(...facts.map(([kind, n, one, many]) => {
      const li = el("li", "fact");
      li.dataset.kind = kind;
      if (kind === "threats") li.dataset.state = "threat";
      li.append(icon(kind), el("span", "n num", fmt(n)), el("span", "what", plural(n, one, many)));
      return li;
    }));
    $("cleanup-section").hidden = !facts.length;
  }

  const STATE_WORD = {blocked: "Block requests", stripped: "Strip cookies", watching: "Watching", seen: "Seen"};
  function renderParties(parties, learningOff) {
    const shown = (parties || []).slice(0, 6);
    $("following-section").hidden = !shown.length;
    if (!shown.length) return;
    const blocked = parties.filter(p => p.state === "blocked").length, stripped = parties.filter(p => p.state === "stripped").length;
    // One entry per domain. Stored rules are not a receipt for a blocked request.
    $("following-h").textContent = `${fmt(parties.length)} ${plural(parties.length, "domain", "domains")} linked to tracking IDs`;
    const rules = [];
    if (blocked) rules.push(`${fmt(blocked)} with request blocking`);
    if (stripped) rules.push(`${fmt(stripped)} with cookie stripping`);
    if (learningOff) rules.push("Learning is off");
    if (shown.length < parties.length) rules.push(`Showing ${shown.length} of ${fmt(parties.length)}`);
    $("following-lede").textContent = rules.join(" · ") || "No learned rules yet.";
    const companies = shown.map(p => {
      const hit = root.EGCompanies && root.EGCompanies.lookup(p.domain);
      return {...p, name: hit ? hit.name : p.domain};
    });
    $("parties").replaceChildren(...companies.map(p => {
      const li = el("li", "party");
      li.dataset.state = p.state;
      const who = el("span", "who");
      who.append(el("span", "name", p.name), el("span", "where", `On ${fmt(p.sites)} ${plural(p.sites, "site", "sites")}`));
      li.append(mark(p), who, el("span", "verdict", STATE_WORD[p.state]));
      return li;
    }));
    renderReach(companies);
  }
  const mark = c => root.EGCompanies && root.EGCompanies.markNode ? root.EGCompanies.markNode(c) : el("span", "mark-tile", c.name[0]);
  const HAS_RULE = new Set(["blocked", "stripped"]);
  // A bar marks a learned request or cookie rule. The list names which one.
  function renderReach(companies) {
    const fig = $("reach-figure");
    if (!fig || typeof document.createElementNS !== "function") return;
    const NS = "http://www.w3.org/2000/svg", R = 96, RING = 54, C = 120;
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 240 240");
    svg.setAttribute("class", "reach-lines");
    const ring = document.createElementNS(NS, "circle");
    ring.setAttribute("cx", C); ring.setAttribute("cy", C); ring.setAttribute("r", RING); ring.setAttribute("class", "reach-ring");
    svg.append(ring);
    const nodes = [];
    const step = 360 / Math.max(companies.length, 1);
    companies.forEach((c, i) => {
      const deg = -90 + i * step, rad = deg * Math.PI / 180, cut = HAS_RULE.has(c.state);
      const line = document.createElementNS(NS, "line");
      const from = R - 18, to = cut ? RING + 12 : 22;
      const at = r => [(C + r * Math.cos(rad)).toFixed(1), (C + r * Math.sin(rad)).toFixed(1)];
      const [x1, y1] = at(from), [x2, y2] = at(to);
      line.setAttribute("x1", x1); line.setAttribute("y1", y1); line.setAttribute("x2", x2); line.setAttribute("y2", y2);
      line.setAttribute("class", cut ? "cut" : "open");
      svg.append(line);
      if (cut) {
        const stop = document.createElementNS(NS, "line"), r = RING + 8, dx = 6 * -Math.sin(rad), dy = 6 * Math.cos(rad);
        const [sx, sy] = at(r);
        stop.setAttribute("x1", (+sx - dx).toFixed(1)); stop.setAttribute("y1", (+sy - dy).toFixed(1));
        stop.setAttribute("x2", (+sx + dx).toFixed(1)); stop.setAttribute("y2", (+sy + dy).toFixed(1));
        stop.setAttribute("class", "stop");
        svg.append(stop);
      }
      const m = mark(c);
      m.className += " reach-mark";
      m.dataset.state = cut ? "cut" : "open";
      m.style.setProperty("--a", `${deg}deg`);
      nodes.push(m);
    });
    const you = el("span", "reach-you", "You");
    fig.replaceChildren(svg, you, ...nodes);
    fig.setAttribute("aria-hidden", "true");
    // The key names only the kinds of line the picture shows.
    if ($("reach-key-open")) $("reach-key-open").hidden = !companies.some((c) => !HAS_RULE.has(c.state));
    if ($("reach-key-cut")) $("reach-key-cut").hidden = !companies.some((c) => HAS_RULE.has(c.state));
  }

  function renderLearning(learning) {
    const any = learning && (learning.watching + learning.active) > 0;
    $("learning").hidden = !any;
    if (!any) return;
    $("learning-lede").textContent = learning.entered ? `${fmt(learning.entered)} learned ${plural(learning.entered, "protection", "protections")} started working this week.`
      : `${fmt(learning.active)} learned ${plural(learning.active, "protection is", "protections are")} working.`;
    const steps = [["watching", learning.watching, "Watching", "Seen on several sites"], ["stripped", learning.stripped, "Cookies removed", "After a quiet week"],
      ["blocked", learning.blocked, "Blocked", "After a second week"]];
    const total = Math.max(1, learning.watching + learning.active);
    $("learning-flow").replaceChildren(...steps.map(([key, n, word, when]) => {
      const li = el("li", "step");
      li.dataset.step = key;
      li.style.setProperty("--share", String(n / total));
      li.append(el("span", "n num", fmt(n)), el("span", "word", word), el("span", "when", when));
      return li;
    }));
  }

  function renderLab() {
    const lab = LAB_SNAPSHOT, max = Math.max(lab.chrome, lab.standard);
    $("lab-caption").replaceChildren(el("strong", "", `${fmt(lab.chrome - lab.standard)} fewer trackers got an ID`),
      document.createTextNode(` on ${fmt(lab.loaded)} popular sites we test, compared with Chrome on its own. `), el("span", "nowrap", `Tested ${lab.date}.`));
    $("lab-bars").replaceChildren(...[["Chrome on its own", lab.chrome, "chrome"], ["With Egress Guard", lab.standard, "guard"]].map(([label, n, key]) => {
      const li = el("li");
      li.dataset.bar = key;
      const track = el("span", "track"), fill = el("i");
      fill.style.setProperty("--w", `${100 * n / max}%`);
      track.append(fill);
      li.append(el("span", "label", label), track, el("span", "n num", fmt(n)));
      return li;
    }));
  }

  function renderReport(data) {
    const {dates, daily, totals, recordedStops, parties, learningOff, learning, listsAt} = data;
    $("report-period").textContent = `${dateLabel(dates[0])} – ${dateLabel(dates[6])}`;
    $("week-blocked").textContent = recordedStops === null ? "–" : fmt(recordedStops);
    $("week-blocked").dataset.state = recordedStops === null ? "unknown" : "normal";
    $("hero-words").textContent = recordedStops === null ? "Blocking is on. Your week fills in as you browse." :
      `${plural(recordedStops, "ad or tracker", "ads and trackers")} blocked this week`;
    $("hero-title").dataset.empty = String(recordedStops === null);
    renderWeek(daily, recordedStops);
    renderCleanup(totals);
    renderParties(parties, learningOff);
    renderLearning(learning);
    renderLab();
    $("better-section").hidden = false;
    $("lists-note").hidden = !listsAt;
    $("lists-note").textContent = listsAt ? `Block lists updated ${dateLabel(new Date(listsAt))}.` : "";
  }

  async function refreshReport() {
    const [local, context] = await Promise.allSettled([
      C.storage && C.storage.local ? C.storage.local.get(REPORT_KEYS) : {},
      C.storage && C.storage.session ? C.storage.session.get(CONTEXT_KEY) : {},
    ]);
    renderReport(summarizeReport(local.status === "fulfilled" ? local.value : {},
      context.status === "fulfilled" && context.value && context.value[CONTEXT_KEY], Date.now(),
      Boolean(C.declarativeNetRequest && C.declarativeNetRequest.onRuleMatchedDebug)));
  }

  let current = null, hardeningCurrent = null, busy = false, dirty = false, hardeningDirty = false;
  const bad = error => { $("error").textContent = String(error && error.message || error).slice(0, 500); $("error").hidden = false; };
  const clearError = () => { $("error").textContent = ""; $("error").hidden = true; };
  const hardeningBad = error => { $("hardening-error").textContent = String(error && error.message || error).slice(0, 500); $("hardening-error").hidden = false; };
  const clearHardeningError = () => { $("hardening-error").textContent = ""; $("hardening-error").hidden = true; };
  function controls() {
    $("apply").disabled = busy || !current;
    $("retry").disabled = busy || !current || !current.saved;
    $("release").disabled = busy || !current || !(current.saved || current.rows.some(row => row.owned));
    $("refresh").disabled = busy;
    for (const box of boxes.values()) box.disabled = busy;
    $("hardening-apply").disabled = busy || !hardeningCurrent;
    $("hardening-retry").disabled = busy || !hardeningCurrent || !hardeningCurrent.saved;
    $("hardening-release").disabled = busy || !hardeningCurrent || !(hardeningCurrent.saved || hardeningCurrent.observedRuleCount);
    $("hardening-refresh").disabled = busy;
    $("hardening-enabled").disabled = busy;
  }
  async function send(type, extra = {}) {
    const reply = await C.runtime.sendMessage({type, ...extra});
    if (!reply || reply.error && !reply.rows) throw new Error(reply && reply.error || "No browser privacy receipt was returned.");
    if (reply.schema !== 1 || !Array.isArray(reply.rows) || !Array.isArray(reply.selected) || typeof reply.permission !== "boolean") throw new Error("The browser privacy receipt is invalid.");
    return reply;
  }
  function render(receipt, resetChoices = false) {
    current = receipt;
    const selected = new Set(receipt.selected);
    if (resetChoices || !dirty) {
      for (const spec of catalog) boxes.get(spec.id).checked = receipt.saved ? selected.has(spec.id) : spec.recommended;
      dirty = false;
    }
    for (const row of receipt.rows) {
      const out = receipts.get(row.id); if (!out) continue;
      let text;
      if (!receipt.permission) text = "Permission required. No value has been verified.";
      else if (!row.supported) text = "This Chrome control is unavailable.";
      else if (row.state === "unknown") text = "Current value could not be verified.";
      else {
        const owner = row.levelOfControl === "controlled_by_this_extension" ? "Egress Guard" : row.levelOfControl === "controlled_by_other_extensions" ? "another extension" : row.levelOfControl === "not_controllable" ? "browser or organization policy" : "Chrome preferences";
        const value = typeof row.value === "boolean" ? (row.value ? "enabled" : "disabled") : row.value;
        text = `Current: ${value}. Controlled by ${owner}.`;
        if (row.selected) text += row.effective ? " Requested setting value is confirmed." : " Requested setting value is not confirmed.";
        if (catalog.find(spec => spec.id === row.id).lifecycle === "legacy") text += " This legacy preference does not attest that the retired advertising API still operates.";
        if (row.state === "release-pending") text += " Release has not been verified; retry.";
      }
      if (row.error) text += " " + row.error;
      out.textContent = text;
      out.dataset.state = row.selected && !row.effective || row.state === "release-pending" || row.state === "unknown" ? "degraded" : "normal";
    }
    const active = new Set(catalog.filter(spec => spec.lifecycle === "active").map(spec => spec.id));
    const activeSelected = receipt.selected.filter(id => active.has(id)).length;
    const count = receipt.rows.filter(row => row.selected && row.effective && active.has(row.id)).length;
    const legacySelected = receipt.selected.length - activeSelected;
    const legacyCount = receipt.rows.filter(row => row.selected && row.effective && !active.has(row.id)).length;
    $("status").textContent = receipt.state === "inactive" ? "No privacy controls are selected. Select protections to apply." :
      `${count} of ${activeSelected} current settings confirmed.${legacySelected ? ` ${legacyCount} of ${legacySelected} legacy preferences confirmed; these are not counted as current protections.` : ""}${receipt.state === "applied" ? "" : " Some controls need attention."}`;
    if (!receipt.permission) $("status").textContent += " Apply asks Chrome for the optional privacy permission.";
    if (receipt.error) bad(receipt.error);
    controls();
  }
  async function perform(work, resetChoices = false) {
    if (busy) return;
    busy = true; clearError(); controls();
    try { render(await work(), resetChoices); }
    catch (error) { bad(error); }
    finally { busy = false; controls(); }
  }
  async function apply() {
    const selected = [...boxes].filter(([, box]) => box.checked).map(([id]) => id);
    return perform(async () => {
      const allowed = await C.permissions.request({permissions: ["privacy"]});
      if (allowed !== true) throw new Error("Chrome did not grant privacy control. Your choices have not been applied.");
      return send("browser-privacy-apply", {selected});
    }, true);
  }
  const refresh = () => perform(() => send("browser-privacy-status"));
  const retry = () => perform(() => send("browser-privacy-retry"));
  const release = () => perform(() => send("browser-privacy-release"), true);

  async function hardeningSend(type, extra = {}) {
    const reply = await C.runtime.sendMessage({type: `browser-privacy-hardening-${type}`, ...extra});
    if (!reply || reply.error && reply.schema !== 1) throw new Error(reply && reply.error || "No Client Hints rule receipt was returned.");
    if (reply.schema !== 1 || reply.control !== "high-entropy-client-hints" || typeof reply.enabled !== "boolean" ||
        typeof reply.rulesConfirmed !== "boolean" || reply.experimental !== true || reply.behaviorVerified !== false ||
        ![true, false, null].includes(reply.installed)) throw new Error("The Client Hints rule receipt is invalid.");
    return reply;
  }
  function renderHardening(receipt, resetChoice = false) {
    hardeningCurrent = receipt;
    if (resetChoice || !hardeningDirty) { $("hardening-enabled").checked = receipt.enabled; hardeningDirty = false; }
    let text = receipt.state === "inactive" ? "Off. No Client Hints rules are installed." : receipt.state === "installed"
      ? "Both fixed rules are confirmed in Chrome’s rule store. Native browser behavior has not been qualified. Reload pages to use the document policy."
      : receipt.state === "release-pending" ? "Release is saved, but removal of the Client Hints rules has not been confirmed. Retry the saved choice."
      : "The saved Client Hints choice has not been confirmed in Chrome’s rule store.";
    if (receipt.installed === null) text = "Chrome’s current Client Hints rules could not be read. No installed-rule claim is available.";
    else if (receipt.installed && receipt.state === "degraded") text = "Both fixed Client Hints rules remain installed, but their saved choice could not be validated. Apply a new choice or release this control.";
    $("hardening-status").textContent = text;
    if (receipt.error) hardeningBad(receipt.error);
    controls();
  }
  async function hardeningPerform(work, resetChoice = false) {
    if (busy) return;
    busy = true; clearHardeningError(); controls();
    try { renderHardening(await work(), resetChoice); }
    catch (error) { hardeningBad(error); }
    finally { busy = false; controls(); }
  }
  const hardeningRefresh = () => hardeningPerform(() => hardeningSend("status"));
  const hardeningApply = () => hardeningPerform(() => hardeningSend("apply", {enabled: $("hardening-enabled").checked}), true);
  const hardeningRetry = () => hardeningPerform(() => hardeningSend("retry"));
  const hardeningRelease = () => hardeningPerform(() => hardeningSend("release"), true);
  async function init() {
    $("show-controls").addEventListener("click", () => {
      $("profile-controls").open = true;
      $("profile-summary").focus();
      if (typeof $("profile-controls").scrollIntoView === "function") $("profile-controls").scrollIntoView({block:"start"});
    });
    let group = "", fieldset;
    for (const spec of catalog) {
      if (spec.group !== group) {
        group = spec.group; fieldset = document.createElement("fieldset");
        const legend = document.createElement("legend"); legend.textContent = group; fieldset.append(legend); $("settings").append(fieldset);
      }
      const container = document.createElement("div"); container.className = "control";
      const label = document.createElement("label"), box = document.createElement("input"), name = document.createElement("span");
      box.type = "checkbox"; box.id = `control-${spec.id}`; box.setAttribute("aria-describedby", `detail-${spec.id} receipt-${spec.id}`);
      name.textContent = spec.label; label.append(box, name);
      const detail = document.createElement("p"); detail.className = "detail"; detail.id = `detail-${spec.id}`; detail.textContent = spec.detail;
      const receipt = document.createElement("p"); receipt.className = "receipt"; receipt.id = `receipt-${spec.id}`;
      box.addEventListener("change", () => { dirty = true; });
      boxes.set(spec.id, box); receipts.set(spec.id, receipt); container.append(label, detail, receipt); fieldset.append(container);
    }
    $("choices").addEventListener("submit", event => { event.preventDefault(); apply(); });
    $("retry").addEventListener("click", retry); $("refresh").addEventListener("click", refresh); $("release").addEventListener("click", release);
    $("hardening-choices").addEventListener("submit", event => { event.preventDefault(); hardeningApply(); });
    $("hardening-enabled").addEventListener("change", () => { hardeningDirty = true; });
    $("hardening-retry").addEventListener("click", hardeningRetry); $("hardening-refresh").addEventListener("click", hardeningRefresh);
    $("hardening-release").addEventListener("click", hardeningRelease);
    if (typeof root.addEventListener === "function") root.addEventListener("focus", async () => {
      await refreshReport();
      if (!busy) { await refresh(); await hardeningRefresh(); }
    });
    await refreshReport();
    await refresh();
    await hardeningRefresh();
  }
  root.__EGPrivacyUI = Object.freeze({ready: init().catch(bad), apply, refresh, retry, release,
    hardeningApply, hardeningRefresh, hardeningRetry, hardeningRelease,
    refreshReport, summarizeReport,
    get state() { return current; }, get hardeningState() { return hardeningCurrent; }});
})(globalThis);

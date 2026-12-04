(function (root) {
  "use strict";
  const C = root.chrome, catalog = root.EGBrowserPrivacy.CATALOG, $ = id => document.getElementById(id);
  const boxes = new Map(), receipts = new Map();
  // A dated, included benchmark, not an estimate of this profile's traffic.
  // lab/lib/report.mjs realLead(latestReal(DEFAULT_DIR)): 2026-12-04T20:00:46.286Z-609ee90.
  // Only the aggregate from the paired real-site run is included; no hosts, paths or identifiers.
  const LAB_SNAPSHOT = Object.freeze({date: "Dec 4, 2026", loaded: 34, attempted: 60, standard: 25, chrome: 28,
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
    const learner = local.egressGuardLearner;
    const knownLearner = record(learner) && learner.schema === 1 && record(learner.parties);
    // These are retained party-level evidence timestamps, from outgoing requests, not receipt or complete traffic counts.
    const receivers = knownLearner ? Object.values(learner.parties).filter(p => record(p) && record(p.sites) &&
      Object.values(p.sites).some(e => record(e) && recent(e.at, start, now) &&
        Array.isArray(e.why) && e.why.some(why => why === "cookie" || why === "shared-id"))).length : null;
    const tiers = local.egressGuardLearning && local.egressGuardLearning.tiers;
    const knownTiers = record(tiers) && tiers.schema === 1 && record(tiers.decisions);
    const decisions = knownTiers ? Object.values(tiers.decisions).filter(d => record(d) &&
      ["T0", "T1", "T2"].includes(d.tier) && Number.isFinite(d.since)) : null;
    const active = decisions && decisions.filter(d => !d.undone && !d.demoted && (d.tier === "T1" || d.tier === "T2"));
    const learning = decisions ? {active: active.length, entered: active.filter(d => recent(d.since, start, now)).length,
      trial: decisions.filter(d => !d.undone && !d.demoted && d.tier === "T0").length,
      newCandidates: decisions.filter(d => !d.undone && recent(d.created, start, now)).length} : null;
    // Context comes only from the toolbar's existing list metadata; a date is a source snapshot, not a new install.
    const sources = record(context) && recent(context.at, now - 86400000, now) && Array.isArray(context.sources) ?
      [...new Map(context.sources.filter(s => record(s) && typeof s.name === "string").map(s => [s.name, s])).values()] : null;
    const lists = sources && sources.length ? {dated: sources.filter(s => Number.isFinite(s.at) && s.at > 0 && s.at <= now).length,
      fresh: sources.filter(s => recent(s.at, start, now)).length, total: sources.length, at: context.at} : null;
    return {dates, daily, totals, reportsMatches, recordedStops: reportsMatches && totals ? totals.blocked : null,
      recordedThreats: reportsMatches && totals ? totals.threats : null, receivers, learningOff: knownLearner && learner.off === true,
      learning, lists};
  }

  function putCount(id, value, missing = "Not recorded yet") {
    const node = $(id), known = value !== null && value !== undefined;
    node.textContent = known ? fmt(value) : missing;
    node.dataset.state = known ? "normal" : "unknown";
    node.title = known ? fmt(value) : missing;
  }

  function renderReport(data) {
    const {dates, daily, totals, reportsMatches, recordedStops, recordedThreats, receivers, learningOff, learning, lists} = data;
    $("report-period").textContent = `${dateLabel(dates[0])} – ${dateLabel(dates[6])} · Last 7 days, this profile`;
    putCount("week-blocked", recordedStops, "–");
    $("week-note").textContent = recordedStops === null ? (reportsMatches ? "Weekly network stops are not recorded in this profile yet." :
      "This Chrome build does not report all matches over time. Individual sites may still show counts.") :
      "Includes ads, trackers, known threats and other stops. Today is partial.";
    $("week-ad-trackers").dataset.state = "unknown";
    putCount("week-threats", recordedThreats);
    putCount("week-links", totals ? totals.links : null);
    putCount("week-cookies", totals ? totals.cookies : null);
    $("week-chart").hidden = recordedStops === null;
    if (recordedStops !== null) {
      const max = Math.max(1, ...daily.map(d => d.stops || 0));
      $("week-days").replaceChildren(...daily.map(({date, stops}, i) => {
        const li = document.createElement("li"), v = document.createElement("span"), track = document.createElement("span"),
          bar = document.createElement("span"), name = document.createElement("span");
        const known = stops !== null;
        li.title = `${dateLabel(date)}: ${known ? fmt(stops) + " recorded stops" : "No stored count"}${i === 6 ? " (partial day)" : ""}`;
        v.className = "day-value"; v.textContent = known ? compact(stops) : "–";
        track.className = "day-track"; track.dataset.missing = String(!known); track.setAttribute("aria-hidden", "true");
        if (known && stops > 0) { bar.className = "day-bar"; bar.style.setProperty("height", `${100 * stops / max}%`); track.append(bar); }
        name.className = "day-name"; name.textContent = i === 6 ? "Today" : date.toLocaleDateString("en-US", {weekday:"short"});
        li.setAttribute("aria-label", li.title); li.append(v, track, name);
        return li;
      }));
    }
    putCount("local-receivers", receivers);
    if (receivers !== null) $("local-receivers").textContent = `${fmt(receivers)} third ${plural(receivers, "party", "parties")}`;
    $("local-receivers-note").textContent = receivers === null ?
      "A local identifier count isn't available yet." :
      "With recent outgoing cookie or shared-identifier evidence. Server receipt is not confirmed; other trackers may go undetected." +
        (learningOff ? " Learning is off; earlier evidence is retained." : "");
    const lab = LAB_SNAPSHOT;
    $("lab-scope").textContent = `Real-site lab test · ${lab.date}`;
    $("lab-receivers").textContent = `${fmt(lab.standard)} vs ${fmt(lab.chrome)} third parties`;
    $("lab-note").textContent = `Received an identifier in Standard vs plain Chrome. ${lab.loaded} of ${lab.attempted} test sites loaded in both modes. Includes allowed functional services.`;
    $("lab-change").hidden = false;
    $("lab-change").textContent = `Previous Standard build: ${fmt(lab.previousStandard)} → ${fmt(lab.standard)} on those same sites.`;
    $("lab-source").hidden = false;
    $("lab-source").textContent = `Included lab run · ${lab.source} · not this profile`;
    putCount("learned-active", learning && learning.active);
    if (learning) $("learned-active").textContent = `${fmt(learning.active)} learned ${plural(learning.active, "protection", "protections")} acting`;
    $("learned-note").textContent = learning ? `${fmt(learning.trial)} on trial, not blocking or removing anything yet.` : "Learned decisions will appear here when recorded.";
    $("learned-change").hidden = !learning;
    $("learned-change").textContent = learning ?
      `This week: ${fmt(learning.entered)} acting ${plural(learning.entered, "decision entered its", "decisions entered their")} current level; ${fmt(learning.newCandidates)} new ${plural(learning.newCandidates, "candidate", "candidates")} recorded.` : "";
    putCount("lists-fresh", lists && lists.dated ? lists.fresh : null, "Dates not available");
    if (lists && lists.dated) $("lists-fresh").textContent = `${fmt(lists.fresh)} list ${plural(lists.fresh, "source", "sources")} dated this week`;
    $("lists-note").textContent = lists ? `${fmt(lists.dated)} of ${fmt(lists.total)} source dates known. Read from the toolbar ${dateLabel(new Date(lists.at))}.` :
      "Open this report from the toolbar to read the current list source dates.";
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

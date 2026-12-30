/* Popup: the everyday view shows site protection, recorded stops, known gaps and a scoped recovery action.
 * Details & settings reveals the protection levels, reasons, address list, local learning and defaults.
 * Tabs follow the ARIA tabs pattern. Layout and wording follow docs/design/DESIGN.md section 12 and
 * docs/design/principles.md.
 * Works in Firefox (browser.*) and Chrome (chrome.*). All page-derived strings are set with textContent. */
(function (root) {
  "use strict";
  const B = root.browser || root.chrome;
  // Chrome also exposes browser.*; a namespace is not a reliable platform test.
  const IS_FIREFOX = B.runtime.getManifest
    ? Boolean((B.runtime.getManifest().browser_specific_settings || {}).gecko)
    : Boolean(root.browser && !root.chrome);
  const $ = (id) => document.getElementById(id);
  const FORM_TYPES = ["beacon", "ping", "xmlhttprequest", "image", "script", "sub_frame"];
  const EXCEPTION_MINUTES = 15;
  const LIST_LABELS = {threats: "Malware and phishing", trackers: "Ads and trackers", cname: "Disguised trackers", user: "Your rules", learned: "Learned by Flypaper", "learned-browser-T2": "Learned by Flypaper (addresses)", "learned-collector": "Learned reporting endpoints"};
  // This site's "what was stopped": block-list categories folded into reasons a person recognises, each with why it
  // was stopped. Order is severity, then the lists; anything unknown keeps its own label.
  const GROUPS = [
    ["threat", ["threats"], "Malware and phishing", "Known to attack visitors"],
    ["ads", ["trackers", "easyprivacy", "fp-trackers", "ad-recovery", "beacons", "surrogates", "easylist"], "Ads and trackers", "Follow you from site to site"],
    ["disguised", ["cname"], "Disguised trackers", "Trackers using this site’s own name"],
    ["recording", ["replay"], "Recording and fingerprinting", "Record what you do, or identify your device"],
    ["learned", ["learned", "learned-browser-T2", "learned-collector"], "Learned by Flypaper", "Found on this computer, not from a list"],
    ["links", ["links"], "Link trackers skipped", "Went straight to the real address"],
    ["strict", ["strict", "preparation"], "Held by Strict", "Other companies’ scripts, frames and fonts"],
    ["noscript", ["noscript"], "Scripts off", "Scripts are off on this site"],
    ["embeds", ["embeds"], "Embeds held", "Videos and posts load when you click"],
    ["isolated", ["isolated"], "Held by isolation", "Everything from other sites"],
    ["user", ["user"], "Your rules", "Blocked because you asked"],
  ];
  const GROUP_OF = new Map(GROUPS.flatMap(([key, ids]) => ids.map((id) => [id, key])));
  // Match counts are not the number of distinct ads, companies or visible ad units. The mixed host list has
  // no ad/tracker attribution; do not guess which kind a match on it was or count it in both columns.
  const TRACKER_LISTS = new Set(["cname", "fp-trackers", "easyprivacy", "replay", "ad-recovery", "beacons",
    "surrogates", "learned", "learned-browser-T2", "learned-collector"]);
  const STOPPED_REASONS = 4;
  const LIST_ORDER = ["threats", "trackers", "cname", "fp-trackers", "easyprivacy", "replay", "ad-recovery", "beacons", "easylist", "links", "surrogates", "preparation", "isolated", "strict", "noscript", "embeds", "user"];
  // Categories whose entries are a request you could let through for a while. Unwrapped links are navigations.
  const NO_EXCEPTION = new Set(["threats", "links", "preparation", "isolated"]);
  const MODES = [
    ["relaxed", "Relaxed", "Host lists, malware protection and your rules only. URL filters, beacon blocking and link unwrapping are off here."],
    ["standard", "Standard", "Host lists plus URL filters for first-party trackers, fingerprinting and session replay, beacons and link trackers."],
    ["strict", "Strict", "Standard, plus third-party scripts, frames and fonts blocked (payment, sign-in and captcha providers excepted), third-party cookies stripped and video or social embeds held until you click."],
    ["noscript", "No scripts", "Strict, plus blocked script requests and a script-restricting policy on network responses. Existing pages and cached content may need a fresh load."],
    ["isolated", "Isolated", "Block every cross-site subresource, including images, fetches and socket handshakes. Remove Cookie, Authorization, Referer and Set-Cookie on this site's HTTP requests. Sign-in and embedded services may stop working. Change modes to relax isolation."],
  ];
  const TYPE_NAMES = {beacon: "Beacon", ping: "Ping", xmlhttprequest: "Fetch", image: "Image", imageset: "Image", script: "Script", stylesheet: "Stylesheet",
    font: "Font", media: "Media", sub_frame: "Frame", main_frame: "Page", object: "Plug-in", csp_report: "CSP report", websocket: "Socket",
    webtransport: "Transport", webbundle: "Web bundle", other: "Other"};
  const TABS = ["page", "blocked", "learning", "settings"];
  const VIEWS = ["blocked", "settings"];
  const UNINVITED = "egressGuardUninvited";
  // What the closed box was asking for, in words.
  const BOXES = {newsletter: "a newsletter pop-up", "sign-up": "a sign-up box", app: "an app pop-up", "ad blocker": "an ad-blocker notice",
    offer: "an offer pop-up", donation: "a donation request", survey: "a survey", notifications: "a notifications request", terms: "a terms box"};
  // Real layout (Chrome, Firefox) truncates by measurement; the test DOM has none and shows strings whole.
  const LAYOUT = typeof root.getComputedStyle === "function";
  let tab = null;
  let genericOn = true;
  let categories = {};
  let lastState = null;
  let advanced = false;
  let repairing = false, repairVisible = false, changingRepair = false, repairTimer;
  let renderId = 0;
  let view = "home", noticesOpen = false;

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = text;
    if (className) node.className = className;
    return node;
  }
  const typeName = (t) => TYPE_NAMES[t] || t;
  const plural = (n, one, many) => (n === 1 ? one : many);

  /** Counts: grouped below 10,000; compact with one decimal from there (DESIGN.md section 7). */
  function fmt(n) {
    const v = Number(n) || 0;
    if (v < 10000) return v.toLocaleString("en-US");
    if (v < 1e6) return `${(v / 1000).toFixed(1).replace(/\.0$/, "")}k`;
    return `${(v / 1e6).toFixed(1).replace(/\.0$/, "")}M`;
  }
  const clock = (ms) => new Date(ms).toLocaleTimeString("en-GB", {hour: "2-digit", minute: "2-digit"});
  const shortDate = (seconds) => new Date(seconds * 1000).toLocaleDateString("en-US", {month: "short", day: "numeric"});

  // ---- truncation (DESIGN.md section 8) -------------------------------------------------------------------------
  /** Hostnames truncate in the middle by whole labels, keeping the registrable domain; never inside a label unless
   *  the registrable domain alone does not fit. Same algorithm as fitHost() in docs/design/mockups/mac-activity.html. */
  function fitHost(host, max) {
    if (host.length <= max) return host;
    const L = host.split(".");
    const k = L.length > 2 && L[L.length - 1].length === 2 && /^(co|com|org|net|ac|gov|edu)$/.test(L[L.length - 2]) ? 3 : 2;
    const tail = L.slice(-k).join(".");
    const head = [];
    for (const label of L.slice(0, -k)) {
      if (`${[...head, label].join(".")}.….${tail}`.length > max) break;
      head.push(label);
    }
    if (head.length) return `${head.join(".")}.….${tail}`;
    if (`….${tail}`.length <= max) return `….${tail}`;
    const keep = Math.max(2, max - 1), a = Math.ceil(keep / 2);
    return `${tail.slice(0, a)}…${tail.slice(tail.length - (keep - a))}`;
  }
  /** URLs keep the host whole and truncate the path in the middle by segment: host/…/last, then host/…. */
  function fitUrl(host, path, max) {
    const p = String(path || "").split(/[?#]/)[0] || "/";
    if ((host + p).length <= max) return [host, p];
    const segs = p.split("/").filter(Boolean);
    const last = segs.length > 1 ? segs[segs.length - 1] : "";
    if (last && (`${host}/…/${last}`).length <= max) return [host, `/…/${last}`];
    if ((`${host}/…`).length <= max) return [host, "/…"];
    const tail = p.length <= 12 ? p : "/…";
    return [fitHost(host, Math.max(8, max - tail.length)), tail];
  }

  let measurer = null;
  /** Width of one mono character inside `context` (the advance is the same for every glyph). */
  function monoWidth(context) {
    if (!measurer) measurer = el("span", "0".repeat(20), "host measure");
    context.append(measurer);
    const w = measurer.getBoundingClientRect().width / 20;
    measurer.remove();
    return w || 8;
  }
  function widthOf(node) {
    const probe = node.cloneNode(true);
    probe.className = `${node.className} measure`;
    document.body.append(probe);
    const w = probe.getBoundingClientRect().width;
    probe.remove();
    return w;
  }

  /** Fit a row's first line for the space it has at rest and with its actions showing (rule 8.5). */
  function fitRow(row) {
    const fit = row.__fit;
    if (!fit) return;
    const line = row.querySelector(".line1");
    const cw = monoWidth(row.querySelector(".main"));
    const acts = row.querySelector(".acts");
    // With an action, the row is one column at rest (the action takes no space); 16 is the row's own padding.
    const rest = acts ? row.getBoundingClientRect().width - 16 : row.querySelector(".main").getBoundingClientRect().width;
    const actsWidth = acts ? widthOf(acts) + 12 : 0;                   // column gap 12
    const variants = acts ? [["fit-rest", rest], ["fit-act", rest - actsWidth]] : [["fit-rest", rest]];
    line.replaceChildren(...variants.map(([cls, px]) => {
      const max = Math.max(6, Math.floor(px / cw));
      const span = el("span", null, cls);
      if (fit.path !== undefined) {
        const [h, p] = fitUrl(fit.host, fit.path, max);
        span.append(document.createTextNode(h), el("span", p, "path"));
      } else span.textContent = fitHost(fit.host, max);
      return span;
    }));
  }
  function fitVisible() {
    if (!LAYOUT) return;
    fitHeader();
    if (currentTab === "page" && root.EGSummary && root.EGSummary.fit) root.EGSummary.fit($("summary"), document.querySelector("main"));
    const panel = $(`panel-${currentTab}`);
    if (!panel || panel.hidden) return;
    for (const row of panel.querySelectorAll(".row")) fitRow(row);
    // Details may scroll; the everyday view never grows to fit an advanced list.
  }
  function fitHeader() {
    const site = $("site");
    const full = site.getAttribute("title");
    if (!LAYOUT || !full || !/^[a-z0-9.-]+$/i.test(full)) return;
    site.textContent = full;
    // The header is proportional. Find the longest whole-label fit in the rendered font.
    const available = site.clientWidth;
    if (!available || site.scrollWidth <= available) return;
    let lo = 6, hi = full.length - 1;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      site.textContent = fitHost(full, mid);
      if (site.scrollWidth <= available) lo = mid;
      else hi = mid - 1;
    }
    site.textContent = fitHost(full, lo);
  }

  // ---- rows -----------------------------------------------------------------------------------------------------
  /**
   * One list row: line 1 (an address, a host or free text), line 2 (caption), and trailing actions that show only
   * on hover or focus. `buttons` are [label, onClick, ariaLabel].
   */
  function row({host, path, text, line2, trail, state}, buttons = []) {
    const li = el("li", null, "row");
    const main = el("div", null, "main");
    const line1 = el("div", null, "line1");
    if (host !== undefined) {
      line1.className = `line1 host${path !== undefined ? " url" : ""}`;
      const full = path !== undefined ? `${host}${path}` : host;
      if (path !== undefined) line1.append(document.createTextNode(host), el("span", path, "path"));
      else line1.textContent = host;
      li.setAttribute("title", full);
      li.__fit = {host, path};
    } else {
      line1.className = `line1 ellipsis${text && text.mono ? " host" : ""}`;
      line1.textContent = text && text.mono ? text.mono : text;
      line1.setAttribute("title", text && text.mono ? text.mono : text);
    }
    main.append(line1);
    if (line2) main.append(el("div", line2, "line2"));
    li.append(main);
    if (state) li.setAttribute("data-state", state);
    if (trail !== undefined) li.append(el("span", trail, "trail"));
    if (buttons.length) {
      const acts = el("span", null, "acts");
      for (const [label, onClick, aria, quiet] of buttons) {
        const button = el("button", label, `btn act${quiet ? " quiet" : ""}`);
        button.type = "button";
        if (aria) button.setAttribute("aria-label", aria);
        button.addEventListener("click", onClick);
        acts.append(button);
      }
      li.append(acts);
      li.className = "row has-act";
      li.setAttribute("tabindex", "0");
    }
    return li;
  }

  function group(title, count, items, state) {
    const section = el("section", null, "group");
    if (state) section.setAttribute("data-state", state);
    const h = el("h2");
    h.append(el("span", title), el("span", count, "num"));
    const list = el("ul", null, "list");
    list.append(...items);
    section.append(h, list);
    return section;
  }

  function showError(message) { $("error").textContent = message || ""; $("error").hidden = !message; }

  function minutesLeft(ms) {
    const minutes = Math.ceil(ms / 60000);
    return minutes <= 1 ? "under a minute left" : `${minutes} min left`;
  }

  async function send(message) {
    const reply = await B.runtime.sendMessage({...message, tabId: tab.id, tabUrl: tab.url});
    if (reply && reply.error) showError(reply.error); else showError("");
    return reply;
  }

  async function tabMessage(message) {
    try { return await B.tabs.sendMessage(tab.id, message); } catch { return null; }
  }

  const listLabel = (id, lists) => {
    const meta = lists.find((l) => l.id === id && l.domains > 0);
    return (meta && meta.label) || categories[id] || LIST_LABELS[id] || id;
  };

  // ---- tabs (ARIA tabs pattern: arrows, Home and End move and select; one tab stop) -----------------------------
  let currentTab = "page";
  let displayedPage = null;
  /** The two everyday sub-views. "home" is the answer for this page. */
  function setView(name, focus = false) {
    const from = view;
    view = name;
    for (const id of VIEWS) $(`view-${id}`).hidden = id !== name;
    document.body.setAttribute("data-view", view);
    $("view-back").hidden = view === "home";
    $("panel-page").hidden = view !== "home" || currentTab !== "page";
    if (focus) (view === "home" ? $(`row-${from}`) : $(`view-${view}-title`)).focus();
    fitVisible();
  }
  function setAdvanced(open, focus = false) {
    if (repairing) setRepairPanel(false);
    if (view !== "home") setView("home");
    advanced = Boolean(open);
    document.body.setAttribute("data-advanced", String(advanced));
    $("tabs").hidden = !advanced;
    $("page-details").hidden = !advanced;
    $("mode-options").hidden = !advanced;
    $("advanced-toggle").setAttribute("aria-expanded", String(advanced));
    $("advanced-label").textContent = advanced ? "‹ Back to simple view" : "Advanced";
    if (!advanced) selectTab("page");
    if (focus) $(advanced ? `tab-${currentTab}` : "row-settings").focus();
    fitVisible();
  }
  function selectTab(name, focus = false) {
    if (name !== "page" && !advanced) setAdvanced(true);
    currentTab = name;
    for (const id of TABS) {
      const t = $(`tab-${id}`), on = id === name;
      t.setAttribute("aria-selected", String(on));
      t.setAttribute("tabindex", on ? "0" : "-1");
      $(`panel-${id}`).hidden = !on;
    }
    if (focus) $(`tab-${name}`).focus();
    fitVisible();
  }
  function onTabKey(event) {
    const visible = TABS.filter((id) => !$(`tab-${id}`).hidden);
    const at = visible.indexOf(currentTab);
    const to = {ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: visible.length - 1}[event.key];
    if (to === undefined) return;
    event.preventDefault();
    selectTab(visible[(to + visible.length) % visible.length], true);
  }

  // ---- This page -------------------------------------------------------------------------------------------------
  function setStatus(state, word, hollow = false) {
    $("status").setAttribute("data-state", state);
    $("status-dot").className = hollow ? "dot hollow" : "dot";
    $("status-word").textContent = word;
    $("status").setAttribute("aria-label", `Protection: ${word}`);
  }

  function renderModes(state) {
    const supported = Boolean(state.site) && typeof state.mode === "string";
    const defaultsSupported = typeof state.defaultMode === "string";
    $("protection").hidden = !supported;
    $("defaults-group").hidden = !defaultsSupported;
    // While the site is paused the control shows the level that comes back, and cannot be changed.
    const paused = typeof state.paused === "number";
    const current = (paused ? state.resumeMode : state.mode) || "standard";
    const label = MODES.find(([id]) => id === current);
    $("mode-summary").textContent = paused ? `${label ? label[1] : "Standard"} resumes automatically`
      : "";
    // Isolation is a separate, deliberate step (Blocked › On this page), so the levels stay four segments.
    $("modes").replaceChildren(...(supported ? MODES : []).filter(([id]) => id !== "isolated").map(([id, label, about]) => {
      const button = el("button", label);
      button.type = "button";
      button.disabled = paused;
      button.setAttribute("aria-pressed", String(id === current));
      button.setAttribute("data-mode", id);
      button.setAttribute("title", `${about}${id === state.defaultMode ? " (the default for every site)" : ""}`);
      button.addEventListener("click", () => act({type: "set-mode", mode: id === state.defaultMode ? "default" : id}));
      return button;
    }));
    const def = ["standard", "strict"].includes(state.defaultMode) ? state.defaultMode : null;
    $("default-modes").replaceChildren(...(defaultsSupported ? MODES : []).filter(([id]) => id === "standard" || id === "strict").map(([id, label, about]) => {
      const button = el("button", label);
      button.type = "button";
      button.setAttribute("aria-pressed", String(id === def));
      button.setAttribute("title", about);
      button.addEventListener("click", () => act({type: "set-default-mode", mode: id}));
      return button;
    }));
    $("scanned-direct").checked = state.scannedDirect === true;
  }

  function renderPreparation(state) {
    const preparation = state && state.preparation;
    $("strict-preparation").hidden = IS_FIREFOX || !preparation || preparation.state === "not-applicable";
    $("prepare-site").hidden = !preparation || preparation.state !== "held" || preparation.canPrepare === false;
    if (!preparation) return preparation;
    $("preparation-note").textContent = preparation.state === "held"
      ? preparation.canPrepare === false
        ? String(preparation.reason || "This address cannot be scoped safely. Strict continues to hold active resources here.") + " Change the default to Standard in Settings if you need to use this address."
        : "Strict is holding scripts and embeds. Prepare this site, then use Chrome's Reload button if the page is incomplete."
      : preparation.state === "prepared"
      ? "Strict site rules are installed. If initial resources were held and the page is incomplete, use Chrome's Reload button."
      : "Strict preparation could not be verified. Retry the policy update before relying on it.";
    $("strict-preparation").setAttribute("data-state", preparation.state === "prepared" ? "neutral" : "reduced");
    return preparation;
  }

  function isolationSelected(state) {
    return Boolean(state && (state.mode === "isolated" || state.requestedMode === "isolated" ||
      state.isolation && state.isolation.active === true));
  }

  function renderIsolation(state) {
    const receipt = state && state.isolation;
    const selected = !IS_FIREFOX && (isolationSelected(state) || Boolean(receipt));
    $("isolation-note").hidden = !selected;
    if (!selected) return null;
    const verified = receipt && receipt.state === "applied" && receipt.active === true;
    $("isolation-note").setAttribute("data-state", verified ? "neutral" : "reduced");
    $("isolation-note").textContent = verified
      ? "Isolation rules are installed. New cross-site resource requests are blocked; HTTP cookies, authorization, referrers and known PostHog identity headers are removed. Existing connections are not forcibly closed. Reload for a fresh page. Sign-in may stop working. Site storage and your public IP remain visible to the site. Change modes to relax isolation."
      : receipt && receipt.state === "unsupported"
      ? "Isolation cannot be applied safely to this address. This page is not confirmed isolated."
      : receipt && receipt.active === true
      ? "The last verified isolation rules remain installed, but the requested change is not confirmed. Retry the policy update."
      : "Isolation was requested but its rules are not confirmed. Retry the policy update before relying on it.";
    return receipt || {state: "pending", active: false};
  }

  /** Link and cookie cleaning: counted in "what was stopped"; the per-site brake is a page tool. */
  function renderCleaning(state) {
    const c = state.cleaning;
    $("clean-item").hidden = !c;
    if (!c) return;
    $("clean-label").textContent = c.on ? "Stop cleaning on this site" : "Clean links and cookies on this site";
    $("clean-note").textContent = c.on ? "Tracking parameters and cookies are removed here" : "Off: links keep their parameters, tracking cookies stay";
    if (isolationSelected(state)) $("clean-note").textContent = c.on
      ? "Tracking links are cleaned. Isolation also removes HTTP identity headers."
      : "Optional link and tracker-cookie cleaning is off. Isolation still removes HTTP identity headers.";
    $("clean-toggle").setAttribute("aria-pressed", String(!c.on));
    $("clean-toggle").__on = c.on;
  }

  /** Isolation: a page tool with its consequence in the caption; choosing a level ends it. */
  function renderIsolate(state) {
    const shown = !IS_FIREFOX && Boolean(state.site) && typeof state.mode === "string";
    $("isolate-item").hidden = !shown;
    if (!shown) return;
    const on = state.requestedMode === "isolated" || state.mode === "isolated";
    $("isolate-label").textContent = on ? "Stop isolating this site" : "Isolate this site";
    $("isolate-note").textContent = on ? "Goes back to the default level for this site." : "Blocks everything from other sites. Sign-in may stop working.";
    $("isolate").setAttribute("aria-pressed", String(on));
    $("isolate").__on = on;
    $("isolate").disabled = typeof state.paused === "number";
  }

  function totals(blocked, counts) {
    const out = {};
    if (counts) for (const [id, n] of Object.entries(counts)) out[id] = n;
    else for (const b of blocked) { const id = b.list || "user"; out[id] = (out[id] || 0) + b.count; }
    return out;
  }

  function renderFocal(sum, feedback) {
    $("blocked-tab-count").textContent = feedback === "badge" ? "" : fmt(sum);
  }

  /** The answer for this page: companies and what they wanted (popup-summary.js). */
  function renderSiteOutcome(state, sums, page) {
    const labelOf = (id) => listLabel(id, state.lists || []);
    root.EGSummary.render($("summary"), {state, page, sums, labelOf, open: () => selectTab("blocked", true)});
    const total = root.EGSummary.list($("view-blocked-title"), $("view-blocked-list"), {state, page, sums, labelOf});
    $("row-blocked-count").textContent = total === null ? "" : fmt(total);
  }

  /** Who it came from: the registrable domains that were blocked most, as people recognise companies by them. */
  function renderWho(items, own) {
    const bySite = new Map();
    for (const b of items) {
      if (b.list === "threats") continue;
      const labels = String(b.host || "").split(".");
      const site = labels.length > 2 && labels[labels.length - 1].length === 2 && /^(co|com|org|net|ac|gov|edu)$/.test(labels[labels.length - 2])
        ? labels.slice(-3).join(".") : labels.slice(-2).join(".");
      if (site && site !== own) bySite.set(site, (bySite.get(site) || 0) + b.count);
    }
    const top = [...bySite].sort((a, b) => b[1] - a[1]).map(([site]) => site);
    $("who").hidden = !top.length;
    $("who").textContent = !top.length ? "" : top.length <= 2 ? `From ${top.join(" and ")}` : `From ${top.slice(0, 2).join(", ")} and ${fmt(top.length - 2)} more`;
  }

  /**
   * What was stopped and why: one row per reason, its count on the right, threats first, then by count; then one row
   * for the cleaning this page got (links, cookies, hidden ad spaces). Four reasons at most; the rest is a link to
   * Blocked, which lists every one.
   */
  function renderStopped(state, sums, page) {
    const byGroup = new Map();
    for (const [id, n] of Object.entries(sums)) {
      if (!n) continue;
      const key = GROUP_OF.get(id) || `list:${id}`;
      byGroup.set(key, (byGroup.get(key) || 0) + n);
    }
    const reasons = [...byGroup].map(([key, n]) => {
      const g = GROUPS.find(([k]) => k === key);
      return {rank: g ? GROUPS.indexOf(g) : GROUPS.length, n, name: g ? g[2] : listLabel(key.slice(5), state.lists || []), why: g ? g[3] : null, state: key === "threat" ? "threat" : null};
    }).sort((a, b) => Number(Boolean(b.state)) - Number(Boolean(a.state)) || b.n - a.n || a.rank - b.rank);
    const shown = reasons.slice(0, STOPPED_REASONS);
    const items = shown.map((r) => row({text: r.name, line2: r.why, trail: fmt(r.n), state: r.state}));
    for (const item of items) item.setAttribute("data-reason", "");
    const c = state.cleaning, hidden = page && !page.paused ? page.hidden : 0;
    const cleaned = [
      c && c.links > 0 ? `${fmt(c.links)} ${plural(c.links, "link", "links")} cleaned` : null,
      c && c.cookies > 0 ? `${fmt(c.cookies)} tracking ${plural(c.cookies, "cookie", "cookies")} removed` : null,
      hidden > 0 ? `${fmt(hidden)} page ${plural(hidden, "element", "elements")} hidden` : null,
    ].filter(Boolean);
    if (cleaned.length) items.push(row({text: "Cleaned up", line2: cleaned.join(" · ")}));
    $("stopped").replaceChildren(...items);
    setMore(($("stopped").__rest = reasons.length - shown.length));
  }
  function setMore(rest) {
    $("stopped-more").hidden = !rest;
    $("stopped-all").textContent = rest ? `${fmt(rest)} more in Blocked` : "";
  }

  /** Why the status is not Protected, on the main view, in one line, with the details one click away. */
  function renderCause(state, policyState, contentIssue) {
    const coverage = state && state.coverage;
    let text = null, details = true;
    if (!policyState.issue && state && state.site && typeof state.paused !== "number") {
      const stale = (coverage && coverage.stale || []).length, missing = (coverage && coverage.missing || []).length;
      const params = coverage && coverage.parameters && coverage.parameters.reduced ? coverage.parameters : null;
      const kept = params ? (params.quarantined || []).length : 0;
      // The most specific reason wins; "not fully checked" is only for a build that names no reason.
      if (missing) text = "Built without some block lists.";
      else if (stale) text = `Built with ${fmt(stale)} out-of-date block ${plural(stale, "list", "lists")}.`;
      else if (params && params.disabled) text = "Link cleaning is off in this copy.";
      else if (kept) text = `${fmt(kept)} link ${plural(kept, "parameter is", "parameters are")} kept to avoid breaking sites.`;
      else if (coverage && coverage.cosmetics && coverage.cosmetics.reduced) text = "Some hiding rules are held back to avoid breaking sites.";
      else if (coverage && (!coverage.complete || coverage.development)) text = "This copy was built without the usual checks.";
      else if (contentIssue) { text = "Some ad hiding could not run on this page."; details = false; }
    }
    $("cause").hidden = !text;
    $("cause-text").textContent = text || "";
    $("cause-more").hidden = !text || !details;
  }

  /** One notice at a time: the most pressing one shows, the rest wait behind "more". */
  const NOTICES = ["mac-protection", "policy-issue", "strict-preparation", "broke", "uninvited", "cause", "rebuilt", "eased"];
  function oneNotice() {
    const waiting = NOTICES.map($).filter((n) => !n.hidden);
    waiting.forEach((n, i) => n.setAttribute("data-queued", String(i > 0 && !noticesOpen && !advanced)));
    const more = $("notice-more");
    more.hidden = advanced || noticesOpen || waiting.length < 2;
    more.textContent = more.hidden ? "" : `${waiting.length - 1} more`;
  }

  /** Boxes the page opened by itself that Flypaper closed: say which, and offer to put the latest one back. */
  async function renderUninvited(request) {
    let reply = null;
    try { reply = await B.tabs.sendMessage(tab.id, {type: "uninvited-status"}, {frameId: 0}); } catch { /* no script here: off, nothing closed */ }
    if (request !== renderId) return;
    const closed = reply && Array.isArray(reply.closed) ? reply.closed.filter((c) => c && !c.undone) : [];
    const last = closed[closed.length - 1];
    $("uninvited").hidden = !last;
    if (last) {
      $("uninvited-text").textContent = `Closed ${BOXES[last.ask] || "a pop-up"}.`;
      $("uninvited-undo").hidden = false;
      $("uninvited-undo").__id = last.id;
    }
    oneNotice();
    fitVisible();
  }
  async function undoUninvited() {
    const id = $("uninvited-undo").__id;
    const reply = await tabMessage({type: "uninvited-undo", id});
    $("uninvited-undo").hidden = Boolean(reply && reply.ok);
    $("uninvited-text").textContent = !reply || !reply.ok ? "That could not be undone. Reload the page to see the box."
      : reply.restored ? "It’s back. This site’s pop-ups are left alone now." : "Reload the page to see it. This site is left alone now.";
  }
  async function readUninvited() {
    const local = B.storage && B.storage.local;
    $("uninvited-item").hidden = !local;
    if (!local) return;
    const saved = ((await local.get(UNINVITED).catch(() => ({}))) || {})[UNINVITED];
    $("uninvited-on").checked = Boolean(saved && saved.on === true);
  }
  async function setUninvited(on) {
    try {
      const saved = (await B.storage.local.get(UNINVITED))[UNINVITED] || {};
      await B.storage.local.set({[UNINVITED]: {on, sites: Array.isArray(saved.sites) ? saved.sites : []}});
    } catch (e) { $("uninvited-on").checked = !on; showError(String(e && e.message || e)); }
  }

  // ---- Blocked ---------------------------------------------------------------------------------------------------
  function renderBlocked(state, lists) {
    const items = [...(state.blocked || [])].sort((a, b) => LIST_ORDER.indexOf(a.list || "user") - LIST_ORDER.indexOf(b.list || "user") || b.count - a.count);
    const counted = state.feedback === "counts" ? state.counts || {} : null;
    const sums = totals(items, counted);
    const ids = Object.keys(sums).sort((a, b) => LIST_ORDER.indexOf(a) - LIST_ORDER.indexOf(b));
    const sum = ids.reduce((n, id) => n + sums[id], 0);
    renderFocal(sum, state.feedback);
    renderWho(items, state.site);

    // Packed build: counts by reason only.
    $("breakdown-group").hidden = !(counted && ids.length);
    $("breakdown").replaceChildren(...(counted ? ids.map((id) => row({text: listLabel(id, lists), trail: fmt(sums[id]), state: id === "threats" ? "threat" : null})) : []));
    $("hero-note").hidden = !(counted && ids.length);
    $("hero-note").textContent = "Counts by reason from Chrome. This copy cannot see which addresses were blocked.";

    const byList = new Map();
    for (const b of items) { const id = b.list || "user"; if (!byList.has(id)) byList.set(id, []); byList.get(id).push(b); }
    $("blocked").replaceChildren(...[...byList].map(([list, rows]) => group(listLabel(list, lists), fmt(sums[list]), rows.map((b) => {
      // No one-click exception for malware and phishing hosts, navigations, or types an exception cannot name exactly.
      const allowable = !isolationSelected(state) && !NO_EXCEPTION.has(list) && b.type !== "main_frame" && (state.types || []).includes(b.type);
      const buttons = !allowable ? [] : [[`Allow ${EXCEPTION_MINUTES} min`,
        () => act({type: "add-exception", host: b.host, path: b.path, resourceType: b.type, minutes: EXCEPTION_MINUTES}),
        `Allow ${b.host}${b.path} (${b.type}) on this site for ${EXCEPTION_MINUTES} minutes`]];
      // Under Strict the repair is the whole host, for this site, until you remove it.
      if (list === "strict" && !isolationSelected(state)) buttons.unshift(["Allow host", () => act({type: "strict-allow", host: b.host}), `Allow ${b.host} on this site under Strict`]);
      if (list === "learned") buttons.unshift(["Allow", () => act({type: "learner-undo", host: b.host}), `Stop blocking ${b.host} everywhere and never learn it again`]);
      if (list === "learned-browser-T2") buttons.unshift(["Allow", () => act({type: "learned-undo", kind: "url", subject: `${b.host}${b.path}`}), `Stop blocking ${b.host}${b.path} everywhere`]);
      return row({host: b.host, path: b.path, line2: `${typeName(b.type)}${b.count > 1 ? ` ×${fmt(b.count)}` : ""}`}, buttons);
    }), list === "threats" ? "threat" : null)));

    const none = !items.length && !(counted && ids.length);
    $("blocked-empty").hidden = !none;
    if (state.feedback === "badge") {
      $("blocked-empty-title").textContent = "Counts are on the toolbar badge";
      $("blocked-empty-text").textContent = "This copy cannot list what was blocked; the toolbar badge shows Chrome's count.";
    } else if (state.feedback === "counts") {
      $("blocked-empty-title").textContent = "Nothing blocked on this page";
      $("blocked-empty-text").textContent = "Addresses are listed only when Flypaper is loaded unpacked.";
    } else {
      $("blocked-empty-title").textContent = "Nothing blocked on this page";
      $("blocked-empty-text").textContent = "Trackers and ads appear here as the page loads them.";
    }
    return sums;
  }

  // ---- Rules -----------------------------------------------------------------------------------------------------
  function renderRules(state) {
    const rules = [
      ...state.requestRules.map((r) => row({host: r.host, path: r.path, line2: `Always block · ${r.types.join(", ")}`},
        [["Remove", () => act({type: "remove-rule", id: r.id}), `Remove rule ${r.host}${r.path}`, true]])),
      ...state.cosmeticRules.map((r) => row({text: {mono: r.selector}, line2: "Hidden on this site"},
        [["Remove", () => act({type: "remove-rule", id: r.id}), `Remove rule ${r.selector}`, true]])),
      ...(state.strictAllowed || []).map((h) => row({host: h, line2: "Allowed under Strict"},
        [["Remove", () => act({type: "strict-unallow", host: h}), `Stop allowing ${h} on this site`, true]])),
    ];
    $("rules").replaceChildren(...rules);
    $("exceptions").replaceChildren(...state.exceptions.map((e) => row({host: e.host, path: e.path, line2: `${typeName(e.type)} · ${minutesLeft(e.msLeft)}`},
      [["End now", async () => {
        await act({type: "remove-exception", id: e.id});
        if (currentTab === "blocked" && document.activeElement === document.body) $("tab-blocked").focus();
      }, `Remove exception for ${e.host}${e.path}`, true]])));
    // Timed exceptions sit at the top of Blocked: they are what you loosened, and they run out.
    $("exceptions-group").hidden = !state.exceptions.length;
  }
  function openForm(open, focus = true) {
    $("add-rule").hidden = !open;
    $("rule-add").setAttribute("aria-expanded", String(open));
    if (open && focus) $("rule-path").focus();
    if (!open && focus) $("rule-add").focus();
  }

  // ---- Settings ----------------------------------------------------------------------------------------------------
  function renderLists(lists) {
    const active = lists.filter((l) => l.domains > 0 || l.rules > 0 && l.id === "filters");
    const sources = active.flatMap((l) => (l.sources || []).filter(Boolean).map((s) => ({...s, at: s.last_modified ? Date.parse(s.last_modified) / 1000 : l.published_at || l.updated_at})));
    if (!active.length) {
      $("lists").replaceChildren(el("li", "No built-in lists in this build: only your own rules apply.", "muted"));
      $("sources").hidden = true;
      return;
    }
    $("lists").replaceChildren(...sources.map((s) => row({text: s.name, trail: typeof s.at === "number" && s.at > 0 ? shortDate(s.at) : "Unknown"})));
    // Every source with its SHA-256 and last-modified date, so a build can be matched to the exact list files.
    const hashed = sources.filter((s) => s.sha256);
    $("sources").hidden = !hashed.length;
    $("hashes").replaceChildren(...hashed.map((s) => {
      const li = el("li");
      li.append(el("span", `${s.name} · ${s.last_modified || s.version || "date unknown"}`, "name"), el("code", s.sha256, "host"));
      return li;
    }));
  }

  // The report is a separate, privileged extension page. Pass only list-source dates (no site or request data).
  // This receipt lives for the browser session and is produced only when the user opens the report.
  async function openReport() {
    const lists = lastState && lastState.lists;
    if (Array.isArray(lists) && B.storage && B.storage.session && typeof B.storage.session.set === "function") {
      const sources = new Map();
      for (const list of lists) for (const source of list.sources || []) {
        if (typeof source.name !== "string" || !source.name) continue;
        const parsed = Date.parse(source.last_modified || "");
        const published = (list.sources || []).length === 1 && Number.isFinite(list.published_at) ? list.published_at * 1000 : null;
        const at = Number.isFinite(parsed) ? parsed : published;
        sources.set(source.name, {name: source.name, at: at > 0 ? at : null});
      }
      // Losing this optional receipt must not prevent the report from opening.
      await B.storage.session.set({egressGuardReportContext: {at: Date.now(), sources: [...sources.values()]}}).catch(() => {});
    }
    try { await B.tabs.create({url: B.runtime.getURL("privacy.html")}); root.close(); }
    catch (e) { showError(String(e && e.message || e)); }
  }

  // ---- render ------------------------------------------------------------------------------------------------------
  function renderPolicy(state) {
    const policy = state && state.policy;
    const issue = Boolean(policy && policy.state !== "applied");
    $("policy-issue").hidden = !issue;
    if (issue) {
      $("policy-note").textContent = policy.state === "pending"
        ? "Saved changes are waiting to be applied. The controls show the last applied policy."
        : "Chrome could not confirm the requested policy. Retry the update; protection may be incomplete.";
      if (policy.error) $("policy-note").textContent += " " + String(policy.error).slice(0, 300);
    }
    const coverage = state && state.coverage;
    const reduced = Boolean(coverage && (!coverage.complete || (coverage.stale || []).length ||
      coverage.cosmetics && coverage.cosmetics.reduced || coverage.parameters && coverage.parameters.reduced));
    $("coverage-note").hidden = !reduced;
    if (reduced) {
      const parts = [];
      if ((coverage.missing || []).length) parts.push("Incomplete build: " + coverage.missing.join(", "));
      if ((coverage.ineffective || []).length) parts.push("No effective compiled rules for: " + coverage.ineffective.join(", "));
      if (coverage.development) parts.push("Development build: production feed-size checks were skipped");
      if (coverage.cosmetics && coverage.cosmetics.reduced) {
        if (coverage.cosmetics.disabledFamilies.length) parts.push("Imported hiding disabled by unsupported source exemptions: " + coverage.cosmetics.disabledFamilies.join(", "));
        if (coverage.cosmetics.quarantinedSelectors) parts.push(coverage.cosmetics.quarantinedSelectors + " imported selector(s) withheld because an exemption could not be represented");
      }
      if (coverage.parameters && coverage.parameters.reduced) {
        if (coverage.parameters.disabled) parts.push("Parameter cleaning was disabled because a source exception could not be represented safely");
        if ((coverage.parameters.quarantined || []).length) parts.push(coverage.parameters.quarantined.length + " parameter name(s) were preserved because a source exception could not be represented");
      }
      if (!coverage.complete && !parts.length) parts.push("Build completeness could not be verified");
      if ((coverage.stale || []).length) parts.push("Old list snapshots: " + coverage.stale.join(", "));
      const refreshNeeded = (coverage.missing || []).length || (coverage.stale || []).length || (coverage.ineffective || []).length;
      $("coverage-note").textContent = parts.join(". ") + (refreshNeeded
        ? ". Refresh the lists and rebuild."
        : ". Review the build coverage receipt before relying on the reduced policy.");
    }
    return {issue, reduced};
  }

  async function connectLocalLearning() {
    const button = $("learning-native-connect"), note = $("learning-native-note");
    button.disabled = true;
    try {
      if (!B.permissions || typeof B.runtime.sendNativeMessage !== "function") throw new Error();
      const granted = await B.permissions.request({permissions: ["nativeMessaging"]});
      if (!granted) throw new Error();
      const value = await B.runtime.sendNativeMessage("org.egress_guard.learning", {schema: 1, command: "capabilities"});
      if (!value || value.schema !== 1 || value.ok !== true || value.product !== "egress-guard" ||
          value.transport !== "native" || value.learning !== true) throw new Error();
      note.textContent = "Connected. Browser learning stays on this Mac.";
    } catch {
      note.textContent = "Local learning is not connected. Browser protection continues.";
    } finally { button.disabled = false; }
  }

  async function checkNative() {
    const button = $("native-check"), note = $("native-note");
    button.disabled = true;
    try {
      if (!B.permissions || !B.runtime.sendNativeMessage) throw new Error("Native messaging is unavailable in this browser.");
      const granted = await B.permissions.request({permissions: ["nativeMessaging"]});
      if (!granted) throw new Error("Permission was not granted. Proxy status was not read.");
      const value = await B.runtime.sendNativeMessage("org.egress_guard.receipts", {schema: 1, command: "status"});
      if (!value || value.schema !== 1 || value.ok !== true || value.product !== "egress-guard" ||
          !value.capabilities || value.capabilities.read_only !== true || value.capabilities.mutations !== false ||
          !value.status || typeof value.status.proxy_ready !== "boolean") throw new Error("The local host returned an invalid receipt.");
      const status = value.status, policy = status.policy, logging = status.logging, transport = status.transport;
      if (!policy || typeof policy.applied !== "boolean" || typeof policy.complete !== "boolean" ||
          typeof policy.pending !== "boolean" || typeof policy.degraded !== "boolean" ||
          !/^[a-f0-9]{64}$/.test(policy.saved_revision) ||
          !(policy.applied_revision === null || /^[a-f0-9]{64}$/.test(policy.applied_revision)) ||
          !logging || !validLogging(logging.saved) ||
          !(logging.runtime === null || validLogging(logging.runtime) && typeof logging.runtime.applied === "boolean") ||
          !transport || !validTransportSettings(transport.saved) ||
          !(transport.runtime === null || validTransportRuntime(transport.runtime))) throw new Error("The local host returned an incomplete receipt.");
      const loggingApplied = Boolean(logging.runtime && logging.runtime.applied === true &&
        ["history", "retention_days", "max_queue"].every(key => logging.runtime[key] === logging.saved[key]));
      const transportApplied = Boolean(transport.runtime && transport.runtime.applied === true &&
        transport.runtime.profile === transport.saved.profile &&
        JSON.stringify(transport.runtime.connect_ports) === JSON.stringify(transport.saved.connect_ports) &&
        transport.runtime.address_guard.selected === transport.saved.address_guard &&
        transport.runtime.address_guard.state === (transport.saved.address_guard ? "active" : "disabled"));
      const ready = status.proxy_ready && policy.applied && policy.complete && policy.pending === false &&
        policy.degraded === false && policy.applied_revision === policy.saved_revision && loggingApplied && transportApplied;
      let text = ready ? "Proxy ready; its saved policy is applied." : "Proxy not fully ready; its policy, feeds or process need attention.";
      text += " Saved history: " + logging.saved.history + ".";
      if (logging.runtime) text += " Runtime history: " + logging.runtime.history + (loggingApplied ? " (acknowledged)." : " (does not acknowledge saved settings).");
      else text += " No runtime logging acknowledgment.";
      text += " Saved transport: " + transport.saved.profile + ".";
      if (transport.runtime) {
        text += " Runtime transport: " + transport.runtime.profile + (transportApplied ? " (acknowledged)." : " (does not acknowledge saved settings).");
        if (transportApplied) text += " Tunnel permissions are checked before each forwarding operation.";
        text += " Experimental address guard: " + transport.runtime.address_guard.state + ".";
        if (transport.runtime.address_guard.reason) text += " Guard status: " + transport.runtime.address_guard.reason + ".";
      } else text += " No runtime transport acknowledgment.";
      note.textContent = text + " Browser routing and device-wide coverage are not verified by this receipt.";
    } catch (e) {
      note.textContent = "Could not verify the local proxy. " + String(e && e.message || e).slice(0, 300) + " Register the read-only native host using the setup instructions.";
    } finally { button.disabled = false; }
  }
  function validLogging(value) {
    return value && ["none", "aggregate", "full"].includes(value.history) &&
      Number.isInteger(value.retention_days) && value.retention_days >= 1 && value.retention_days <= 30 &&
      Number.isInteger(value.max_queue) && value.max_queue >= 100 && value.max_queue <= 10000;
  }
  function exactKeys(value, keys) {
    return value && typeof value === "object" && !Array.isArray(value) &&
      Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
  }
  function validTransportSettings(value) {
    return exactKeys(value, ["profile", "connect_ports", "address_guard"]) &&
      ["compatible", "hardened"].includes(value.profile) && typeof value.address_guard === "boolean" &&
      Array.isArray(value.connect_ports) && value.connect_ports.length >= 1 && value.connect_ports.length <= 32 &&
      value.connect_ports.every((port, index) => Number.isInteger(port) && port >= 1 && port <= 65535 &&
        (index === 0 || value.connect_ports[index - 1] < port));
  }
  function validTransportRuntime(value) {
    if (!exactKeys(value, ["profile", "connect_ports", "address_guard", "scope", "tunnel_policy", "applied"]) ||
        !exactKeys(value.address_guard, ["selected", "state", "reason"]) ||
        value.scope !== "proxy-tcp" || value.tunnel_policy !== "per-forward" || typeof value.applied !== "boolean") return false;
    const guard = value.address_guard;
    if (!validTransportSettings({profile: value.profile, connect_ports: value.connect_ports, address_guard: guard.selected})) return false;
    return guard.state === "disabled" && guard.selected === false && guard.reason === null ||
      guard.state === "active" && guard.selected === true && guard.reason === null ||
      guard.state === "unavailable" && value.applied === false &&
      ["unsupported-runtime", "ownership-conflict", "registration-failed", "self-test-failed", "ownership-lost", "stopped"].includes(guard.reason);
  }

  // The worker publishes a minimal receipt to extension-only session storage.
  function bindMacProtection() {
    if (IS_FIREFOX || !B.storage?.session || !$('mac-protection')) return;
    const key = "egressGuardProtection", ack = "egressGuardProtectionAck";
    const line = $("mac-protection"), button = $("mac-protection-continue");
    let incident = null;
    async function refresh() {
      const values = await B.storage.session.get([key, ack]).catch(() => ({}));
      const value = values[key];
      const fresh = value && Number.isFinite(value.expiresAt) && value.observedAt <= Date.now() && value.expiresAt > Date.now();
      const state = fresh ? value.state : "UNKNOWN";
      line.hidden = state === "FULL" && value.emergency === false;
      if (line.hidden) return;
      const messages = {DEGRADED_PROXY: "Mac proxy protection reduced.", DEGRADED_DNS: "Mac DNS protection reduced.",
        FAIL_OPEN: "Mac protection is off.", PAUSED: "Mac protection paused.", UNKNOWN: "Mac protection status unknown.",
        FULL: "Mac protection restored."};
      const fallback = value?.emergency === true ? " Browser fallback on." : value?.emergency === null ? " Browser fallback unconfirmed." : " Browser rules continue.";
      $("mac-protection-text").textContent = (messages[state] || messages.UNKNOWN) + fallback;
      incident = value?.incident || null;
      button.hidden = state === "FULL" || incident !== null && values[ack] === incident;
      button.disabled = !incident;
      fitVisible();
    }
    button.addEventListener("click", async () => {
      if (incident) await B.storage.session.set({[ack]: incident}).catch(() => {});
      await refresh();
    });
    B.storage.onChanged?.addListener((changes, area) => { if (area === "session" && (changes[key] || changes[ack])) refresh().catch(() => {}); });
    refresh().catch(() => {});
  }

  function setRepairPanel(open, focus = false) {
    if (open && !repairVisible) return;
    if (open && advanced) setAdvanced(false);
    repairing = Boolean(open);
    $("panel-page").setAttribute("data-repair", String(repairing));
    $("repair-back").hidden = !repairing;
    $("repair-panel").hidden = !repairing;
    $("repair-toggle").setAttribute("aria-expanded", String(repairing));
    $("repair-toggle").hidden = !repairVisible || repairing;
    $("advanced-toggle").hidden = repairing;
    $("home-rows").hidden = repairing;
    if (LAYOUT) document.querySelector("main").scrollTop = 0;
    if (focus) $(repairing ? "repair-back" : "repair-toggle").focus();
    fitVisible();
  }

  function renderRepair(state, page) {
    const until = state?.compatibilityUntil || 0;
    const active = until > Date.now();
    repairVisible = Boolean(state?.site && state.compatibilityAvailable && !IS_FIREFOX && !tab.incognito &&
      (active || (typeof state.paused !== "number" && ["standard", "strict"].includes(state.mode) && !isolationSelected(state))));
    $("panel-page").setAttribute("data-repair-available", String(repairVisible));
    $("repair-toggle").hidden = !repairVisible || repairing;
    $("repair-notice").hidden = !repairVisible || !active;
    if (repairTimer) { clearTimeout(repairTimer); repairTimer = null; }
    if (!repairVisible) {
      if (repairing) setRepairPanel(false);
      return;
    }
    const confirmed = Boolean(page && page.compatibilityUntil === until);
    const clockText = active ? clock(until) : "";
    $("repair-origin").textContent = state.compatibilityOrigin;
    $("repair-label").textContent = active ? "Site repair" : "Fix this site";
    $("repair-until").textContent = confirmed ? "Site repair until " + clockText : "Site repair unconfirmed";
    $("repair-heading").textContent = active
      ? confirmed ? "Active until " + clockText : "Site repair not confirmed"
      : page ? "This tab only · 10 minutes" : "No response from this page";
    $("repair-description").textContent = !page
      ? "Check the address and the browser’s error message first. Flypaper can’t change a page it can’t reach."
      : "Show possible ads. Keep extra link details. Ad lists, tracker and fingerprint rules stay on.";
    $("repair-scope").textContent = active
      ? "This tab only. Leaving this site ends repair."
      : "This won’t reload your page.";
    $("repair-scope").hidden = !page && !active;
    $("repair-start").hidden = active || !page;
    $("repair-stop").hidden = !active;
    const matches = Array.isArray(state.blocked) && state.blocked.length > 0;
    const appTypes = new Set(["main_frame", "script", "sub_frame", "stylesheet", "xmlhttprequest", "websocket"]);
    const appRows = matches ? state.blocked.filter(b => appTypes.has(b.type)).length : 0;
    const countsOnly = state.feedback === "counts" && Object.values(state.counts || {}).some(n => n > 0);
    $("repair-evidence").textContent = appRows
      ? fmt(appRows) + " " + plural(appRows, "page resource matched a rule.", "page resources matched rules.") + " The cause is unconfirmed."
      : matches || countsOnly ? "A rule matched. The cause is unconfirmed."
      : "There’s no detailed browser block to inspect.";
    $("repair-blocks").hidden = !matches && !countsOnly;
    if (active && typeof setTimeout === "function") {
      repairTimer = setTimeout(() => {
        if (lastState === state) renderRepair(state, page);
      }, Math.max(1, Math.min(600000, until - Date.now() + 1)));
    }
  }

  async function changeRepair(on) {
    if (changingRepair || !repairing || !repairVisible) return;
    changingRepair = true;
    $("repair-start").disabled = $("repair-stop").disabled = true;
    try {
      // A worker can save a change and then disappear before it replies.
      // Bound the wait and allow only a fresh read, never a second write.
      // Avoid send() here so a late reply cannot overwrite the new status.
      const result = await readWithin(B.runtime.sendMessage({
        type: "set-compatibility", on, tabId: tab.id, tabUrl: tab.url
      }), 4000);
      if (!result) return showReadDelay(true);
      if (!result?.ok) {
        showError(result?.error || "The browser didn’t confirm the change.");
        return;
      }
      await render();
    } catch { showReadDelay(true); }
    finally {
      changingRepair = false;
      $("repair-start").disabled = $("repair-stop").disabled = false;
      // Chrome ignores focus() on disabled buttons. Follow the page's
      // confirmed state, including the case where the change was refused.
      if (repairing) {
        const action = $("repair-stop").hidden ? $("repair-start") : $("repair-stop");
        (action.hidden ? $("repair-back") : action).focus();
      }
    }
  }

  // Start the two independent reads together. Never retry a change when
  // Chrome is busy, and never let an old reply overwrite a newer view.
  async function readWithin(read, ms) {
    let timer;
    try {
      if (typeof setTimeout !== "function") return await read;
      return await Promise.race([read, new Promise(resolve => { timer = setTimeout(() => resolve(null), ms); })]);
    } catch { return null; } finally { if (timer) clearTimeout(timer); }
  }
  function showReadDelay(uncertainChange = false) {
    ++renderId;
    lastState = null;
    renderRepair(null, null);
    if (advanced) setAdvanced(false);
    showError("");
    $("delay-text").textContent = uncertainChange
      ? "The browser didn’t confirm the change. Check the current state before trying again."
      : "The extension hasn’t answered yet. Check its status before trying again.";
    $("read-delay").hidden = false;
    $("panel-page").hidden = true;
    $("advanced-toggle").hidden = true;
    if (view !== "home") { setView("home"); $("panel-page").hidden = true; }
    $("read-retry").focus();
  }
  async function render() {
    const request = ++renderId;
    $("read-delay").hidden = true;
    const pageRead = readWithin(tabMessage({type: "status"}), 1400);
    const state = await readWithin(B.runtime.sendMessage({type: "popup-state", tabId: tab.id, tabUrl: tab.url}), 2600);
    if (request !== renderId) return;
    if (!state || state.error) return showReadDelay();
    $("panel-page").hidden = view !== "home" || currentTab !== "page";
    $("advanced-toggle").hidden = repairing;
    showError("");
    lastState = state;
    const lists = (state && state.lists) || [];
    categories = (state && state.categories) || {};
    const policyState = renderPolicy(state);
    renderModes(state || {});
    const preparation = renderPreparation(state);
    const isolation = renderIsolation(state);
    renderLists(lists);
    renderLearning(state);
    renderConsent(state);
    $("rebuilt").hidden = !(state && state.rebuilt === true);
    if (!state || !state.site) {
      renderRepair(null, null);
      const where = String(tab && tab.url || "").replace(/^([a-z-]+:\/\/[^/?#]*).*$/i, "$1");
      $("site").textContent = where || "Not a web page";
      $("site").removeAttribute("title");
      const held = preparation && preparation.state === "held";
      setStatus(held ? "reduced" : "neutral", held ? "Held" : "Not filtered", !held);
      for (const id of ["row-blocked", "row-strength", "row-pick"]) $(id).hidden = true;
      $("page-view").hidden = true;
      $("unsupported").hidden = false;
      $("unsupported-title").textContent = held ? "This address cannot use site-scoped rules" : IS_FIREFOX ? "Browser pages can't be filtered" : "Chrome pages can't be filtered";
      $("unsupported-note").textContent = held ? "The default protection level is available in Settings. Browser privacy controls are also available there." : "Open a website to see what Flypaper blocks on it.";
      $("tab-blocked").hidden = true;
      for (const id of ["pick", "restore"]) $(id).disabled = true;
      $("protection").hidden = true;
      $("cause").hidden = true;
      renderFocal(0, "debug");
      oneNotice();
      fitVisible();
      return;
    }
    $("page-view").hidden = false;
    $("unsupported").hidden = true;
    $("tab-blocked").hidden = false;
    $("row-blocked").hidden = false;
    $("site").textContent = state.host;
    $("site").setAttribute("title", state.host);
    if (!$("rule-host").value) $("rule-host").value = state.host;
    renderCleaning(state);
    renderIsolate(state);
    const sums = renderBlocked(state, lists);
    renderRules(state);

    const page = await pageRead;
    if (request !== renderId) return;
    if (!page) $("hidden").textContent = "The companion has not loaded on this page yet. Reload it after installing.";
    else if (page.paused) $("hidden").textContent = `${page.reason} Hiding is off until you resume.`;
    else {
      const notes = [];
      if (page.protectedRules?.length) notes.push(`${page.protectedRules.length} rule(s) skipped protected content`);
      if (page.overbroadRules?.length) notes.push(`${page.overbroadRules.length} rule(s) matched too much and were skipped`);
      if (page.imported && (page.imported.degradedFamilies || []).length) notes.push("Imported " + page.imported.degradedFamilies.join(" and ") + " hiding is unavailable on this page");
      if (page.imported && (page.imported.limits || []).length) notes.push("Page-work limits were reached; some cosmetic matches may remain");
      $("hidden").textContent = `${page.hidden} element${page.hidden === 1 ? "" : "s"} hidden, ${page.shown} shown by you.${notes.length ? ` ${notes.join("; ")}.` : ""}`;
    }
    renderStopped(state, sums, page);
    renderSiteOutcome(state, sums, page);
    const paused = Boolean(page && page.paused);   // element hiding restored on this page (Blocked › Restore)
    // Timed pause of the whole site: one callout with the filled Resume; the stale-lists callout waits.
    const sitePaused = typeof state.paused === "number";
    renderRepair(state, page);
    renderBroke(state, sitePaused);
    renderEased(state, sitePaused);
    $("paused").hidden = !sitePaused;
    $("paused-note").hidden = !sitePaused;
    $("site-control").hidden = sitePaused;
    if (sitePaused) $("paused-text").replaceChildren(document.createTextNode("Paused on this site until "), el("strong", clock(state.paused), "num"));
    $("rebuilt").hidden = sitePaused || policyState.issue || state.rebuilt !== true;
    $("pause").hidden = sitePaused;
    $("pause").disabled = isolationSelected(state);
    $("mode-summary").textContent = isolationSelected(state) ? "Isolated · Change level in details" : $("mode-summary").textContent;
    $("pause").setAttribute("aria-describedby", isolationSelected(state) ? "isolation-note" : "pause-desc");
    for (const id of ["clean-toggle", "generic"]) $(id).disabled = sitePaused;
    const contentIssue = Boolean(page && (page.generic && (page.generic.error || page.generic.pending) ||
      page.imported && ((page.imported.degradedFamilies || []).length || (page.imported.limits || []).length)));
    if (policyState.issue) setStatus("reduced", state.policy.state === "pending" ? "Pending" : "Degraded");
    else if (isolation && (isolation.state !== "applied" || isolation.active !== true)) setStatus("reduced", isolation.state === "pending" ? "Pending" : "Degraded");
    else if (sitePaused) setStatus("reduced", "Paused");
    else if (preparation && preparation.state === "held") setStatus("reduced", "Preparing");
    else if (preparation && preparation.state === "unknown") setStatus("reduced", "Degraded");
    else if (IS_FIREFOX && typeof state.mode !== "string") setStatus("reduced", "Manual rules");
    else if (state.compatibilityAvailable && !page) setStatus("neutral", "No page reply", true);
    else setStatus(state.rebuilt === true || policyState.reduced || contentIssue ? "reduced" : "protected", state.rebuilt === true || policyState.reduced || contentIssue ? "Reduced" : "Protected");
    renderCause(state, policyState, contentIssue);
    const level = MODES.find(([id]) => id === (sitePaused ? state.resumeMode : state.mode));
    $("row-strength").hidden = typeof state.mode !== "string";
    $("row-strength-word").textContent = level ? level[1] : "";
    $("row-pick").hidden = !page;

    // Built-in ad-slot hiding (Chrome): on by default, switchable per site, takes effect at once on open tabs.
    const genericShown = Boolean(page && page.generic && page.generic.available && typeof state.generic === "boolean");
    $("generic-item").hidden = !genericShown;
    if (genericShown) {
      const slots = page.generic.slots;
      $("generic-note").textContent = page.generic.error ? "Built-in ad-slot hiding could not be applied. " + String(page.generic.error).slice(0, 240)
        : page.generic.pending ? "Built-in ad-slot hiding is waiting for the browser."
        : state.generic
        ? (page.generic.on ? `${slots} ad slot${slots === 1 ? "" : "s"} hidden by built-in rules.` : "Built-in ad-slot hiding is paused for this page load.")
        : "Built-in ad-slot hiding is off for this site.";
      $("generic-label").textContent = state.generic ? "Show hidden ad slots" : "Hide ad slots on this site";
      $("generic").setAttribute("aria-pressed", String(!state.generic));
      genericOn = state.generic;
    }
    $("pick").disabled = !page;
    $("semantic-item").hidden = IS_FIREFOX || !page;
    $("semantic-review").disabled = !page || sitePaused;
    $("restore").disabled = !page;
    displayedPage = page ? {paused, site: page.site, id: page.semantic?.documentId} : null;
    $("restore-label").textContent = paused ? "Resume hiding" : "Restore everything hidden here";
    oneNotice();
    fitVisible();
    renderUninvited(request);
  }

  /** Cookie consent: one line on the page view (what this site stored), one switch in Settings. */
  const CONSENT_TEXT = {
    rejected: "Cookie prompt rejected", hidden: "Cookie notice hidden; nothing was accepted", failed: "Cookie prompt could not be rejected automatically",
    prompt: "Cookie prompt found; rejecting", watching: null, off: null,
  };
  function renderConsent(state) {
    const consent = state && state.consent;
    $("consent-quick-item").hidden = !consent;
    $("consent-quick").checked = Boolean(consent && consent.on === true);
    $("consent-group").hidden = !consent;
    const line = $("consent-line");
    if (!consent) { line.hidden = true; return; }
    $("consent-on").checked = consent.on === true;
    const tab = consent.tab;
    let text = null;
    // A state word first, as on every other surface: Confirmed when reading back the site's saved choice matched,
    // Corrected when an acceptance was changed, Not confirmed when it could not be.
    let word = null, kind = "neutral";
    if (tab && consent.on) {
      text = CONSENT_TEXT[tab.state] || null;
      if (tab.verified === "rejected") { word = "Confirmed"; kind = "protected"; text = `${text || "Cookie consent"}: the site saved necessary-only`; }
      else if (tab.verified === "accepted" && tab.fixed) { word = "Corrected"; kind = "protected"; text = `The site had saved an acceptance; changed it (${tab.fixed})`; }
      else if (tab.verified === "accepted") { word = "Not confirmed"; kind = "reduced"; text = "The site saved an acceptance that could not be changed"; }
      else if (tab.state === "failed") { word = "Not confirmed"; kind = "reduced"; }
      if (text && tab.cmp) text += ` · ${tab.cmp}`;
      if (tab.vetoes) text += ` · stopped ${tab.vetoes} accept click${tab.vetoes === 1 ? "" : "s"}`;
    }
    line.dataset.state = kind;
    const parts = [];
    if (word) {
      const dot = document.createElement("span");
      dot.className = "dot";
      dot.setAttribute("aria-hidden", "true");
      const w = document.createElement("span");
      w.className = "word";
      w.textContent = word;
      parts.push(dot, w);
    }
    if (text) {
      const f = document.createElement("span");
      f.className = "fact";
      f.textContent = text;
      parts.push(f);
    }
    line.replaceChildren(...parts);
    line.hidden = !text;
  }

  /**
   * Learning tab: what Flypaper worked out by itself (each with its evidence, its state and an undo) and what it
   * did for you this week. The shared words (docs/design/DESIGN.md, "One grammar on every surface"): on trial (not
   * acting yet), in effect, rolled back after a page broke, allowed by you.
   */
  function renderLearning(state) {
    const learning = state && state.learning;
    const week = state && state.week;
    $("tab-learning").hidden = !learning && !week;
    renderWeek(week, state && state.consent, state && state.feedback);
    renderGlance(state);
    $("learning-group").hidden = !learning;
    $("learning-tiers").hidden = !learning;
    if (!learning) return;
    $("learning-on").checked = learning.on === true;
    const parties = learning.learned || [], decorations = learning.decorations || [], cookies = learning.cookies || [], urls = learning.urls || [], collectors = learning.collectors || [];
    $("learning-count").textContent = fmt(parties.length + decorations.length + cookies.length + urls.length + collectors.length);
    const c = learning.counts || {shadow: 0, active: 0, demoted: 0};
    const parts = [c.active ? `${fmt(c.active)} in effect` : null, c.shadow ? `${fmt(c.shadow)} on trial` : null,
      c.demoted ? `${fmt(c.demoted)} rolled back` : null, c.undone ? `${fmt(c.undone)} allowed by you` : null].filter(Boolean);
    const tiers = $("learning-tiers");
    const [word, kind] = learning.on !== true ? ["Off", "neutral"] : c.active ? ["Learning", "protected"] : ["Watching", "neutral"];
    tiers.dataset.state = kind;
    const dot = el("span", null, kind === "neutral" ? "dot hollow" : "dot");
    dot.setAttribute("aria-hidden", "true");
    tiers.replaceChildren(dot, el("span", word, "word"),
      el("span", learning.on !== true ? "Learned protections are paused."
        : parts.length ? parts.join(" · ") : "Nothing learned yet. A new find is on trial for a week or longer before it acts.", "fact"));
    const status = (x, acting) => x.state === "allowed" ? "Allowed by you" : x.state === "stopped" ? "Rolled back after a page broke" : x.state === "watching" ? "On trial, not acting yet" :
      `${acting}${x.off ? ` (not on ${fmt(x.off)} site${x.off === 1 ? "" : "s"} where it broke)` : ""}`;
    const why = (w) => w.includes("shared-id") && w.includes("cookie") ? "a cookie and a shared identifier" : w.includes("shared-id") ? "a shared identifier" : "an identifying cookie";
    const rows = [
      ...parties.map((x) => row({host: x.party,
        line2: `${status(x, x.tier === "T2" ? "Blocked" : "Cookies removed")} · ${why(x.why)} on ${fmt(x.sites)} sites`},
        [["Allow", () => act({type: "learner-undo", host: x.party}), `Stop acting on ${x.party} and never learn it again`]])),
      ...decorations.map((x) => row({host: `?${x.name}=`,
        line2: `${status(x, "Removed from links")} · link parameter carrying an id to ${fmt(x.sites)} sites`},
        [["Allow", () => act({type: "learned-undo", kind: "param", subject: x.name}), `Keep the ${x.name} parameter in addresses and never learn it again`]])),
      ...cookies.map((x) => row({host: x.name,
        line2: `${status(x, "Deleted when set")} · site cookie sent to ${x.party} from ${fmt(x.sites)} sites`},
        [["Allow", () => act({type: "learned-undo", kind: "cookie", subject: x.name}), `Keep the ${x.name} cookie and never learn it again`]])),
      ...urls.map((x) => row({host: x.subject, line2: `${status(x, x.tier === "T2" ? "Blocked" : "Cookies removed")} · address flagged by the offline classifier`},
        [["Allow", () => act({type: "learned-undo", kind: "url", subject: x.subject}), `Stop acting on ${x.subject}`]])),
      ...collectors.map((x) => {
        const label = x.state === "allowed" ? "Allowed by you" : x.mixed ? "Stopped after mixed use" : x.off ? "Lifted after site repair" :
          status(x, x.kind === "collector-body" ? "Report blocked" : "Identifier removed");
        return row({host: x.host, path: x.path, line2: `${label} · ${x.site}`},
          [["Allow", () => act({type: "learned-undo", kind: x.kind, subject: x.subject}), `Allow reporting at ${x.host}${x.path} on ${x.site}`]]);
      }),
    ];
    $("learned").replaceChildren(...rows);
  }

  /**
   * The page was reloaded within seconds of a block here, so it may have broken: say what was blocked and offer the
   * offer controls. Timing alone cannot attribute a site failure to a block.
   */
  function renderBroke(state, sitePaused) {
    const suspect = state && state.suspect, box = $("broke");
    const hosts = suspect && Array.isArray(suspect.hosts) ? suspect.hosts.filter((h) => typeof h === "string" && h) : [];
    box.hidden = sitePaused || !hosts.length;
    $("broke-pause").hidden = typeof state.mode === "string";
    if (box.hidden) return;
    $("who").hidden = true;   // the callout names what was blocked; the "From …" line would say it twice
    const rest = hosts.length - 1;
    $("broke-text").replaceChildren("Flypaper blocked ", el("span", hosts[0], "host"), rest ? ` and ${fmt(rest)} more` : "", " just before you reloaded.");
  }

  /**
   * Blocks Flypaper lifted on this site by itself, after the same blocked host kept coming before reloads or before
   * the owner paused or relaxed the site (worker/easing.js). The host still gets no cookies. Block again restores it
   * for good on this site.
   */
  function renderEased(state, sitePaused) {
    const eased = state && Array.isArray(state.eased) ? state.eased.filter((e) => e && typeof e.host === "string" && e.host) : [];
    const box = $("eased");
    box.hidden = sitePaused || !eased.length;
    if (box.hidden) return;
    const first = eased[0], rest = eased.length - 1;
    const again = el("button", "Block again", "link");
    again.type = "button";
    again.title = `Block ${rest ? "them" : first.host} on this site again, and never ease ${rest ? "them" : "it"} here`;
    again.addEventListener("click", () => act({type: "ease-block-again", hosts: eased.map((e) => e.host)}));
    $("eased-text").replaceChildren(el("span", first.host, "host"), rest ? ` and ${fmt(rest)} more` : "",
      ` ${rest ? "are" : "is"} let through here without cookies, because blocking broke this page. `, again);
  }


  /**
   * This site's last line: the week at a glance, opening the Learning tab. What was blocked on every site (only where
   * the worker hears each match, so the number is real) and the most telling of: threats among them, learned
   * trackers at work, cookie prompts rejected, links cleaned. Hidden when there is nothing to say.
   */
  function renderGlance(state) {
    const line = $("glance-line"), week = state && state.week, learning = state && state.learning;
    if (!state || !state.site || (!week && !learning)) { line.hidden = true; line.dataset.want = ""; return; }
    const w = week || {}, c = (learning && learning.on === true && learning.counts) || {};
    const counted = state.feedback === "debug" && w.blocked > 0;
    const facts = [
      w.threats > 0 ? `${fmt(w.threats)} ${plural(w.threats, "threat", "threats")}` : null,
      c.active > 0 ? `${fmt(c.active)} learned ${plural(c.active, "tracker", "trackers")} in effect`
        : c.shadow > 0 ? `${fmt(c.shadow)} learned ${plural(c.shadow, "tracker", "trackers")} on trial` : null,
      w.consent_rejected > 0 ? `${fmt(w.consent_rejected)} cookie ${plural(w.consent_rejected, "prompt", "prompts")} rejected` : null,
      w.links > 0 ? `${fmt(w.links)} ${plural(w.links, "link", "links")} cleaned` : null,
    ].filter(Boolean);
    const text = counted ? `This week: ${fmt(w.blocked)} blocked${w.threats > 0 ? `, including ${facts[0]}` : facts.length ? ` · ${facts[0]}` : ""}`
      : facts.length ? `This week: ${facts.slice(0, 2).join(" · ")}` : "";
    $("glance").textContent = text;
    line.dataset.want = text ? "1" : "";
    line.hidden = !text;
  }

  /**
   * This week: requests blocked on every site (with the threats among them), links cleaned, tracking cookies removed,
   * cookie prompts answered (and how many sites were read back as keeping the answer) and email links.
   */
  function renderWeek(week, consent, feedback) {
    $("week-group").hidden = !week;
    if (!week) return;
    const rows = [];
    const blocked = week.blocked || 0, threats = week.threats || 0, links = week.links || 0, cookies = week.cookies || 0;
    // Packed builds hear per-list counts only while the popup asks, so a weekly total there would undercount: no row.
    if (feedback === "debug" && blocked) rows.push(row({text: "Requests blocked", trail: fmt(blocked),
      line2: threats ? `Including ${fmt(threats)} ${plural(threats, "threat", "threats")}` : undefined}));
    if (links) rows.push(row({text: plural(links, "Link cleaned", "Links cleaned"), trail: fmt(links)}));
    if (cookies) rows.push(row({text: plural(cookies, "Tracking cookie removed", "Tracking cookies removed"), trail: fmt(cookies)}));
    const rejected = week.consent_rejected || 0, confirmed = week.consent_confirmed || 0, corrected = week.consent_corrected || 0;
    const direct = week.email_direct || 0, stopped = week.email_stopped || 0;
    if (rejected || consent && consent.on) rows.push(row({text: "Cookie prompts rejected", trail: fmt(rejected),
      line2: confirmed ? `${fmt(confirmed)} checked: the site saved your answer` : consent && consent.on === false ? "Off in Settings" : "Each answer is checked against what the site saved"}));
    if (corrected) rows.push(row({text: plural(corrected, "Old acceptance changed", "Old acceptances changed"), trail: fmt(corrected), line2: "A saved “accept” turned into necessary-only"}));
    if (direct + stopped) rows.push(row({text: "Email link trackers skipped", trail: fmt(direct + stopped),
      line2: [direct ? `${fmt(direct)} opened the real link` : null, stopped ? `${fmt(stopped)} stopped first` : null].filter(Boolean).join(" · ")}));
    if (!rows.length) rows.push(el("li", "Cookie prompts and email links you open will show up here.", "muted t-caption"));
    $("week").replaceChildren(...rows);
  }

  async function act(message) {
    const reply = await send(message);
    if (reply) await render();
    if (reply && reply.error) showError(reply.error);
    // Switching a site to No scripts or Strict clears its service workers and Cache Storage, for the origins the
    // extension can name; say which, and what it could not reach.
    if (reply && reply.cleared) {
      const note = $("worker-note");
      note.hidden = false;
      note.className = reply.cleared.ok ? "note t-caption muted" : "note inline-error";
      note.textContent = reply.cleared.ok
        ? `Service workers and cached files cleared for ${reply.cleared.origins.length} origins of this site. Other subdomains keep theirs until you clear site data in Chrome.`
        : "Could not clear this site's service workers. Clear site data in Chrome to be sure.";
    }
    return reply;
  }

  function buildTypeBoxes() {
    const set = $("rule-types");
    for (const type of FORM_TYPES) {
      const label = el("label", null, "host");
      const box = document.createElement("input");
      box.type = "checkbox"; box.name = "types"; box.value = type;
      box.checked = type === "beacon" || type === "ping";
      label.append(box, document.createTextNode(type));
      set.append(label);
    }
  }

  /** The active tab, or (for development captures) the tab named by ?tab=<id>. */
  async function currentTabOf() {
    const search = root.location && typeof root.location.search === "string" ? root.location.search : "";
    const named = /^\?tab=([0-9]{1,12})$/.exec(search);
    if (named && B.tabs.get) return B.tabs.get(Number(named[1]));
    const [active] = await B.tabs.query({active: true, currentWindow: true});
    return active;
  }

  async function restoreOrResume() {
    // If the page changed while the popup was open, refresh the label instead of reversing the user's choice.
    const shown = displayedPage;
    const page = await tabMessage({type: "status"});
    if (shown && page && shown === displayedPage && page.paused === shown.paused &&
        page.site === shown.site && page.semantic?.documentId === shown.id) {
      await tabMessage({type: shown.paused ? "resume" : "restore-page"});
    }
    await render();
  }

  async function init() {
    buildTypeBoxes();
    tab = await currentTabOf();
    $("site-reset-item").hidden = IS_FIREFOX || !tab || !Number.isInteger(tab.id) || tab.id < 0 || tab.incognito || !/^https?:\/\//.test(tab.url || "");
    $("site-reset").addEventListener("click", async () => {
      await B.tabs.create({url: B.runtime.getURL(`site-reset.html?tab=${tab.id}`)});
      root.close();
    });
    bindMacProtection();
    $("read-retry").addEventListener("click", async () => {
      $("read-retry").disabled = true;
      try {
        tab = await currentTabOf();
        await render();
        if (lastState) $(repairVisible ? "repair-toggle" : "row-settings").focus();
      } finally {
        $("read-retry").disabled = false;
        if (!lastState && !$("read-delay").hidden) $("read-retry").focus();
      }
    });
    for (const id of TABS) $(`tab-${id}`).addEventListener("click", () => selectTab(id));
    $("advanced-toggle").addEventListener("click", () => setAdvanced(!advanced, true));
    $("view-back").addEventListener("click", () => setView("home", true));
    for (const id of VIEWS) $(`row-${id}`).addEventListener("click", () => setView(id, true));
    $("row-addresses").addEventListener("click", () => selectTab("blocked", true));
    $("row-advanced").addEventListener("click", () => setAdvanced(true, true));
    $("row-strength").addEventListener("click", () => { setAdvanced(true); selectTab("page", true); });
    $("row-pick").addEventListener("click", async () => { await tabMessage({type: "start-picker"}); root.close(); });
    $("notice-more").addEventListener("click", () => { noticesOpen = true; oneNotice(); });
    $("uninvited-undo").addEventListener("click", undoUninvited);
    $("uninvited-on").addEventListener("change", (event) => setUninvited(event.target.checked));
    $("consent-quick").addEventListener("change", (event) => act({type: "consent-set", on: event.target.checked}));
    await readUninvited();
    for (const id of ["repair-toggle", "repair-manage"]) $(id).addEventListener("click", () => setRepairPanel(true, true));
    $("repair-back").addEventListener("click", () => setRepairPanel(false, true));
    $("repair-blocks").addEventListener("click", () => selectTab("blocked", true));
    $("repair-start").addEventListener("click", () => changeRepair(true));
    $("repair-stop").addEventListener("click", () => changeRepair(false));
    $("glance").addEventListener("click", () => selectTab("learning", true));
    $("tabs").addEventListener("keydown", onTabKey);
    document.addEventListener("keydown", (event) => {
      // Escape closes the open sheet (the endpoint form), and focus returns to what opened it.
      if (event.key === "Escape" && !$("add-rule").hidden) { event.preventDefault(); openForm(false); }
      else if (event.key === "Escape" && repairing) { event.preventDefault(); setRepairPanel(false, true); }
      else if (event.key === "Escape" && advanced) { event.preventDefault(); setAdvanced(false, true); }
      else if (event.key === "Escape" && view !== "home") { event.preventDefault(); setView("home", true); }
    });
    $("pick").addEventListener("click", async () => { await tabMessage({type: "start-picker"}); root.close(); });
    $("semantic-review").addEventListener("click", async () => {
      try { await B.tabs.create({url: B.runtime.getURL("semantic.html") + "?tab=" + tab.id}); root.close(); }
      catch (e) { showError(String(e && e.message || e)); }
    });
    $("policy-retry").addEventListener("click", () => act({type: "retry-policy"}));
    $("prepare-site").addEventListener("click", () => act({type: "prepare-strict-site"}));
    $("native-group").hidden = IS_FIREFOX || typeof B.runtime.sendNativeMessage !== "function";
    $("native-check").addEventListener("click", checkNative);
    $("learning-native-group").hidden = IS_FIREFOX || typeof B.runtime.sendNativeMessage !== "function";
    $("learning-native-connect").addEventListener("click", connectLocalLearning);
    $("privacy-group").hidden = IS_FIREFOX;
    $("report-open").hidden = IS_FIREFOX;
    $("report-open").addEventListener("click", openReport);
    $("privacy-open").addEventListener("click", openReport);
    $("restore").addEventListener("click", restoreOrResume);
    // Pause reloads the page, so one click both lifts the blocking and shows whether that was the cause.
    const pauseAndReload = async () => { const r = await act({type: "pause-site", reload: true}); if (r && !r.error) $("resume").focus(); };
    $("pause").addEventListener("click", pauseAndReload);
    $("broke-pause").addEventListener("click", pauseAndReload);
    $("resume").addEventListener("click", async () => { const r = await act({type: "resume-site"}); if (r && !r.error) $("pause").focus(); });
    $("generic").addEventListener("click", () => act({type: "set-generic", on: !genericOn}));
    $("clean-toggle").addEventListener("click", () => act({type: "set-clean", on: !$("clean-toggle").__on}));
    $("scanned-direct").addEventListener("change", (event) => act({type: "set-scanned-direct", on: event.target.checked}));
    $("learning-on").addEventListener("change", (event) => act({type: "learner-set", on: event.target.checked}));
    $("consent-on").addEventListener("change", (event) => act({type: "consent-set", on: event.target.checked}));
    $("rule-add").addEventListener("click", () => openForm($("add-rule").hidden));
    $("isolate").addEventListener("click", () => act({type: "set-mode", mode: $("isolate").__on ? "default" : "isolated"}));
    $("cause-more").addEventListener("click", () => selectTab("settings", true));
    $("stopped-all").addEventListener("click", () => selectTab("blocked", true));
    $("rule-cancel").addEventListener("click", () => openForm(false));
    $("add-rule").addEventListener("submit", async (event) => {
      event.preventDefault();
      const types = [...$("rule-types").querySelectorAll("input")].filter((b) => b.checked).map((b) => b.value);
      const reply = await act({type: "add-request-rule", host: $("rule-host").value, path: $("rule-path").value, types});
      if (reply && !reply.error) { $("rule-path").value = ""; openForm(false); }
    });
    if (typeof root.addEventListener === "function") root.addEventListener("resize", fitVisible);
    await render();
  }

  root.__EGPopup = {ready: init().catch((error) => showError(String(error && error.message || error))), render, fitHost, fitUrl, fmt, get state() { return lastState; }};
})(globalThis);

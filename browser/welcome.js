/* First-run page: confirms the block lists read back from Chrome, then shows pinning and browsing.
 * Three immediate settings stay available behind a disclosure. It also checks
 * whether the toolbar button is pinned. Chrome only; the worker accepts these messages only from this page. */
(function (root) {
  "use strict";
  const C = root.chrome;
  const $ = (id) => document.getElementById(id);
  const LEVEL_NOTES = {
    standard: "Blocks ads and trackers and keeps sites working.",
    strict: "Also blocks other companies’ scripts, frames and fonts until a site is ready. A few sites may need a fix from the toolbar menu.",
  };
  const fmt = (n) => Number(n || 0).toLocaleString();
  const million = (n) => n >= 1e6 ? `${(Math.floor(n / 1e5) / 10).toLocaleString("en-US")} million` : fmt(n);

  async function send(message) {
    const reply = await C.runtime.sendMessage(message);
    if (!reply || reply.error) throw new Error(reply && reply.error ? reply.error : "Flypaper did not answer.");
    return reply;
  }
  function showError(message) { $("error").textContent = message || ""; $("error").hidden = !message; }

  function renderCheck(check) {
    const waiting = !check || check.state === "checking";
    const unavailable = check && check.state === "unavailable";
    const state = waiting ? "neutral" : check.state === "on" ? "protected" : "reduced";
    $("check").setAttribute("data-state", state);
    $("check-dot").className = state === "neutral" ? "dot hollow" : "dot";
    $("check-word").textContent = waiting ? "Checking with Chrome…" : unavailable ? "Not confirmed" : state === "protected" ? "Confirmed by Chrome" : "Needs attention";
    $("title").textContent = waiting ? "Checking protection" : unavailable ? "Couldn’t check protection" : state === "protected" ? "You’re protected." : "Some protection is not on yet";
    $("check-fact").textContent = waiting
      ? "Asking Chrome which block lists are on."
      : unavailable
      ? "Flypaper could not read Chrome’s current protection state. Reload this page to try again."
      : check.state === "on"
      ? (check.entries > 0 ? `Flypaper now blocks ${million(check.entries)} known ad, tracker and malware addresses in Chrome. There is nothing to set up.` : "Flypaper now blocks ads, trackers and malware in Chrome. There is nothing to set up.")
      : `Chrome reports ${fmt(check.enabled)} of ${fmt(check.expected)} block lists on.${check.missing && check.missing.length ? ` Missing: ${check.missing.join(", ")}.` : ""} Reload Flypaper in chrome://extensions.`;
  }

  function renderChoices(state) {
    const level = state.requestedDefaultMode === "strict" ? "strict" : "standard";
    for (const button of $("level").querySelectorAll("button")) button.setAttribute("aria-pressed", String(button.dataset.mode === level));
    $("level-note").textContent = LEVEL_NOTES[level];
    $("consent").checked = state.consent === true;
    $("learning").checked = state.learning === true;
    $("learning-choice").hidden = state.learning === null;   // a build without learning has nothing to switch
    $("choices-summary").textContent = level === "strict" ? "Strict" : "Standard";
  }

  async function refresh() {
    const state = await send({type: "welcome-state"});
    renderCheck(state.check);
    renderChoices(state);
    return state;
  }

  // The worker applies a change before answering; the page then shows what was read back, not what was clicked.
  async function change(message) {
    showError("");
    try { await send(message); } catch (error) { showError(error.message); }
    await refresh().catch((error) => showError(error.message));
  }

  let pinTimer = null;
  async function checkPinned() {
    if (!C.action || typeof C.action.getUserSettings !== "function") { $("pin").hidden = true; return; }
    const settings = await C.action.getUserSettings().catch(() => null);
    const pinned = Boolean(settings && settings.isOnToolbar);
    $("pin-status").setAttribute("data-state", pinned ? "protected" : "neutral");
    $("pin-status").querySelector(".dot").className = pinned ? "dot" : "dot hollow";
    $("pin-status").querySelector(".word").textContent = pinned ? "Pinned" : "Not pinned yet";
    $("pin").dataset.done = String(pinned);
    $("pin-how").textContent = pinned
      ? "It’s in your toolbar. Click it on any site."
      : "Click the puzzle piece in Chrome’s toolbar, then the pin next to Flypaper.";
    // Chrome sends no event when the user pins an extension; look again while this page is in view.
    clearTimeout(pinTimer);
    if (!pinned && document.visibilityState === "visible") pinTimer = setTimeout(checkPinned, 1500);
  }

  // The pictures use each company's own mark where one is bundled; the letter stays as the fallback.
  function drawMarks() {
    const marks = root.EGMarks, co = root.EGCompanies;
    if (!marks) return;
    const NS = "http://www.w3.org/2000/svg";
    for (const g of document.querySelectorAll(".art .tracker[data-company]")) {
      const src = marks.get(g.dataset.company), plate = g.querySelector(".plate");
      if (!src || !plate) continue;
      const img = document.createElementNS(NS, "image");
      for (const k of ["x", "y", "width", "height"]) img.setAttribute(k, plate.getAttribute(k));
      img.setAttribute("href", src);
      img.setAttribute("clip-path", `url(#${g.dataset.clip})`);
      img.setAttribute("preserveAspectRatio", "xMidYMid slice");
      g.querySelector("text").remove();
      plate.before(img);
      g.dataset.logo = "true";
    }
    const faces = $("mini-faces");
    if (faces && co && co.markNode) faces.replaceChildren(...["Google", "Amazon", "Meta"].map((name) => co.markNode({name})));
  }
  drawMarks();
  // Chrome says which rule blocked a request only to a copy loaded from a folder. Any other copy has no week to show.
  $("report-step").hidden = !C.declarativeNetRequest?.testMatchOutcome;

  async function init() {
    for (const button of $("level").querySelectorAll("button")) {
      button.addEventListener("click", () => change({type: "set-default-mode", mode: button.dataset.mode}));
    }
    $("consent").addEventListener("change", (event) => change({type: "consent-set", on: event.target.checked}));
    $("learning").addEventListener("change", (event) => change({type: "learner-set", on: event.target.checked}));
    $("done").addEventListener("click", async () => {
      const tab = C.tabs && C.tabs.getCurrent ? await C.tabs.getCurrent().catch(() => null) : null;
      if (tab && Number.isInteger(tab.id)) C.tabs.remove(tab.id).catch(() => root.close()); else root.close();
    });
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") checkPinned(); });
    checkPinned();
    // A fresh install may still be installing rules when this page opens: ask again until Chrome has an answer.
    for (let attempt = 0; attempt < 20; attempt++) {
      try {
        const state = await refresh();
        if (!state.check || state.check.state !== "checking") return;
      } catch (error) {
        renderCheck({state: "unavailable"});
        showError(error.message);
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }

  root.__EGWelcome = {ready: init()};
})(globalThis);

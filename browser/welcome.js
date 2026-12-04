/* First-run page: shows that Chrome has the block lists switched on (read back from Chrome, not assumed), offers the
 * three choices people make, each already set to the safe answer and applied the moment it changes, and checks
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

  async function send(message) {
    const reply = await C.runtime.sendMessage(message);
    if (!reply || reply.error) throw new Error(reply && reply.error ? reply.error : "Egress Guard did not answer.");
    return reply;
  }
  function showError(message) { $("error").textContent = message || ""; $("error").hidden = !message; }

  function renderCheck(check) {
    const state = !check ? "neutral" : check.state === "on" ? "protected" : check.state === "checking" ? "neutral" : "reduced";
    $("check").setAttribute("data-state", state);
    $("check-dot").className = state === "neutral" ? "dot hollow" : "dot";
    $("check-word").textContent = state === "protected" ? "Protection is on" : state === "reduced" ? "Protection is partly on" : "Checking with Chrome…";
    $("title").textContent = state === "reduced" ? "Some block lists are not on yet" : "Ads and trackers are blocked in Chrome";
    $("check-fact").textContent = !check || check.state === "checking"
      ? "Asking Chrome which block lists are on."
      : check.state === "on"
      ? `Chrome confirms all ${fmt(check.enabled)} block lists are on${check.entries ? `, covering ${fmt(check.entries)} ad, tracker and threat addresses` : ""}.`
      : `Chrome reports ${fmt(check.enabled)} of ${fmt(check.expected)} block lists on.${check.missing && check.missing.length ? ` Missing: ${check.missing.join(", ")}.` : ""} Reload Egress Guard in chrome://extensions.`;
  }

  function renderChoices(state) {
    const level = state.requestedDefaultMode === "strict" ? "strict" : "standard";
    for (const button of $("level").querySelectorAll("button")) button.setAttribute("aria-pressed", String(button.dataset.mode === level));
    $("level-note").textContent = LEVEL_NOTES[level];
    $("consent").checked = state.consent === true;
    $("learning").checked = state.learning === true;
    $("learning").disabled = state.learning === null;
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
    $("pin-how").textContent = pinned
      ? "Click the shield in the toolbar to see what was blocked on each site."
      : "Click the puzzle-piece button in Chrome’s toolbar, then the pin next to Egress Guard. Its menu shows what was blocked on each site.";
    // Chrome sends no event when the user pins an extension; look again while this page is in view.
    clearTimeout(pinTimer);
    if (!pinned && document.visibilityState === "visible") pinTimer = setTimeout(checkPinned, 1500);
  }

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
        showError(error.message);
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }

  root.__EGWelcome = {ready: init()};
})(globalThis);

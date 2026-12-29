/* Extension-owned UI. Page text is rendered as text; model labels require a separate user action. */
(function (root) {
  "use strict";
  const B = root.chrome;
  const M = root.EGLocalModel;
  const $ = id => document.getElementById(id);
  const match = /^\?tab=([0-9]{1,12})$/.exec(root.location.search);
  const tabId = match ? Number(match[1]) : null;
  const LABELS = {"paid-placement": "Looks like an ad", organic: "Not an ad", "essential-commerce": "Part of the shop, kept", uncertain: "Not sure"};
  let batch = null, labels = new Map(), boxes = new Map(), controller = null, busy = false, sourceUrl = "", modelState = "unavailable", epoch = 0;
  const element = (tag, value, className) => {
    const node = document.createElement(tag);
    if (value !== undefined) node.textContent = value;
    if (className) node.className = className;
    return node;
  };
  function error(message) { $("error").textContent = message || ""; $("error").hidden = !message; }
  function controls() {
    $("scan").disabled = busy || !sourceUrl || !$("public-page").checked;
    $("analyze").disabled = busy || !batch || !batch.candidates.length || modelState === "unavailable";
    $("apply").disabled = busy || !batch || ![...boxes.values()].some(box => box.checked && !box.disabled);
    $("restore").disabled = busy || tabId === null || !sourceUrl;
    $("cancel").hidden = !controller;
    $("public-page").disabled = busy;
  }
  async function message(value) {
    if (tabId === null) throw new Error("Open this page from the toolbar popup on a web page.");
    const reply = await B.tabs.sendMessage(tabId, value, {frameId: 0});
    if (!reply || reply.ok === false || reply.error) throw new Error(reply && (reply.error || reply.disabledReason) || "The page did not answer. Reload it and look again.");
    return reply;
  }
  function draw() {
    boxes = new Map();
    const rows = (batch ? batch.candidates : []).map((card, index) => {
      const row = element("li", undefined, "candidate");
      const choice = element("label");
      const box = element("input"); box.type = "checkbox";
      const category = labels.get(card.id) || card.classification;
      box.disabled = category !== "paid-placement" || card.classification === "essential-commerce";
      box.checked = false; // Recommendations are never silently applied or preselected.
      box.addEventListener("change", controls);
      boxes.set(card.id, box);
      choice.append(box, element("span", card.accessibleLabel || card.disclosures.join(" · ") || "Card " + (index + 1)));
      row.append(choice, element("p", LABELS[category] || LABELS.uncertain, "classification"));
      if (card.text) row.append(element("p", card.text, "excerpt"));
      return row;
    });
    $("candidates").replaceChildren(...rows);
    $("empty").hidden = Boolean(rows.length);
    $("empty").textContent = batch ? "No possible ads were found." : "Nothing has been read from the page.";
    controls();
  }
  function forget(reason) {
    epoch++;
    if (controller) controller.abort();
    batch = null; labels.clear(); boxes.clear();
    $("notice").textContent = reason;
    draw();
  }
  async function scan() {
    if (busy || !$("public-page").checked) return;
    forget("Looking at the page…");
    const current = epoch;
    busy = true; error(""); controls();
    try {
      const tab = await B.tabs.get(tabId);
      if (!tab || !/^https?:\/\//.test(tab.url || "") || tab.url !== sourceUrl) throw new Error("The page changed. Open this again from the toolbar popup.");
      const reply = await message({type: "semantic-candidates"});
      if (current !== epoch) return;
      batch = M.snapshot(reply);
      $("notice").textContent = batch.candidates.length ? `Found ${batch.candidates.length} ${batch.candidates.length === 1 ? "card" : "cards"} to check. Tick the ads you want hidden.` : "No possible ads were found.";
      draw();
    } catch (e) { if (current === epoch) error(String(e.message || e)); }
    finally { busy = false; controls(); }
  }
  async function analyze() {
    if (busy || !batch) return;
    const current = epoch, input = batch;
    controller = new AbortController(); busy = true; error(""); controls();
    $("notice").textContent = "Sorting on this computer…";
    try {
      const result = await M.analyze(input, {signal: controller.signal, onProgress: value => {
        if (current === epoch) $("notice").textContent = "Getting Chrome’s AI ready: " + Math.round(value * 100) + "%";
      }});
      if (current !== epoch) return;
      labels = new Map(result.labels.map(label => [label.id, label.category]));
      draw();
      $("notice").textContent = "Sorted. Tick the ones to hide. Nothing on the page has changed yet.";
    } catch (e) { if (current === epoch) { error(String(e.message || e)); $("notice").textContent = "Sorting stopped. Nothing on the page changed."; } }
    finally { controller = null; busy = false; controls(); }
  }
  async function apply() {
    if (busy || !batch) return;
    const selected = [...boxes].filter(([, box]) => box.checked && !box.disabled).map(([id]) => ({id, category: "paid-placement"}));
    if (!selected.length) return;
    busy = true; error(""); controls();
    try {
      const reply = await message({type: "semantic-apply", documentId: batch.documentId, domGeneration: batch.domGeneration, labels: selected});
      const rejected = Array.isArray(reply.rejected) ? reply.rejected.length : Number(reply.rejected) || 0;
      forget(`${reply.applied || 0} hidden${rejected ? `, ${rejected} could not be hidden because the page changed` : ""}. Look again for more.`);
    } catch (e) { error(String(e.message || e)); forget("The page may have changed. Look again before hiding anything."); }
    finally { busy = false; controls(); }
  }
  async function restore() {
    if (busy || !sourceUrl) return;
    busy = true; error(""); controls();
    try { await message({type: "semantic-restore"}); forget("Hidden cards are back. Everything else is still blocked."); }
    catch (e) { error(String(e.message || e)); }
    finally { busy = false; controls(); }
  }
  async function init() {
    $("public-page").addEventListener("change", () => { if (!$("public-page").checked) forget("What was read from the page is gone."); controls(); });
    $("scan").addEventListener("click", scan);
    $("analyze").addEventListener("click", analyze);
    $("apply").addEventListener("click", apply);
    $("restore").addEventListener("click", restore);
    $("cancel").addEventListener("click", () => { if (controller) controller.abort(); });
    root.addEventListener("pagehide", () => forget("Closed."));
    if (B.tabs.onUpdated) B.tabs.onUpdated.addListener((id, change) => {
      if (id === tabId && (change.url || change.status === "loading")) {
        sourceUrl = "";
        $("public-page").checked = false;
        forget("The page changed. Open this again from the toolbar popup.");
      }
    });
    if (B.tabs.onRemoved) B.tabs.onRemoved.addListener(id => { if (id === tabId) { sourceUrl = ""; forget("That tab was closed."); } });
    if (tabId === null) throw new Error("Open this page from the toolbar popup on a web page.");
    const tab = await B.tabs.get(tabId);
    if (!tab || !/^https?:\/\//.test(tab.url || "")) throw new Error("This only works on a web page.");
    sourceUrl = tab.url;
    $("site").textContent = new URL(sourceUrl).hostname;
    controls();
    try { modelState = await M.availability(); } catch { modelState = "unavailable"; }
    $("model-note").textContent = modelState === "available" ? "Chrome’s AI is ready."
      : modelState === "downloadable" || modelState === "downloading" ? "Chrome may download its AI the first time you sort."
      : "Chrome’s AI is not available on this computer. You can still look for ads and choose by hand.";
    controls();
  }
  root.__EGSemanticUI = {ready: init().catch(e => { error(String(e.message || e)); controls(); }), scan, analyze, apply, restore, get batch() { return batch; }};
})(globalThis);

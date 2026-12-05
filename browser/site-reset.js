/* Confirmation is a separate extension tab so it stays open while the reviewed site tabs close. */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  let token = null;
  const send = (message) => chrome.runtime.sendMessage(message);
  const origins = (id, values) => $(id).replaceChildren(...values.map((origin) => {
    const row = document.createElement("li"); row.textContent = origin; return row;
  }));
  function failure(error, origin = null) {
    $("scope").hidden = true; $("finished").hidden = false;
    $("status").textContent = "Site reset could not finish.";
    $("error").textContent = error; $("error").hidden = false;
    $("review").hidden = Boolean(origin);
    if (origin) { $("reopen").href = origin; $("reopen").hidden = false; }
  }
  async function plan() {
    token = null;
    $("error").hidden = true; $("scope").hidden = true; $("finished").hidden = true;
    $("status").textContent = "Checking the site's open tabs and resource origins…";
    try {
      const reply = await send({type: "site-reset-plan"});
      if (!reply?.ok) return failure(reply?.error || "Could not review the site.");
      token = reply.token;
      $("site").textContent = reply.site;
      $("close-heading").textContent = `Close ${reply.tabs} site ${reply.tabs === 1 ? "tab" : "tabs"}`;
      $("publisher-count").textContent = `Site data · ${reply.publisher.length} ${reply.publisher.length === 1 ? "origin" : "origins"}`;
      $("cache-count").textContent = `HTTP cache · ${reply.cache.length} ${reply.cache.length === 1 ? "origin" : "origins"}`;
      origins("publisher-origins", reply.publisher); origins("cache-origins", reply.cache);
      $("status").textContent = "Review what will be cleared before continuing.";
      $("scope").hidden = false; $("confirm").disabled = false;
    } catch { failure("Could not contact Egress Guard. Review again."); }
  }
  $("confirm").addEventListener("click", async () => {
    if (!token) return;
    $("confirm").disabled = true; $("cancel").disabled = true;
    $("status").textContent = "Closing the site tabs and clearing saved data…";
    try {
      const reply = await send({type: "site-reset-confirm", token});
      if (!reply?.ok) return failure(reply?.error || "Chrome could not finish the reset.", reply?.tabsClosed ? reply.origin : null);
      $("scope").hidden = true; $("finished").hidden = false;
      $("status").textContent = `${reply.site} was reset. Its tabs were closed, its saved data and participating HTTP caches were cleared.`;
      $("reopen").href = reply.origin; $("reopen").hidden = false; $("review").hidden = true;
    } catch { failure("The browser did not confirm the reset. Check the site before trying again."); }
    finally { $("cancel").disabled = false; token = null; }
  });
  $("cancel").addEventListener("click", () => window.close());
  $("done").addEventListener("click", () => window.close());
  $("review").addEventListener("click", plan);
  plan();
})();

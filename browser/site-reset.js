/* Confirmation is a separate extension tab so it stays open while the reviewed site tabs close. */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  let token = null;
  const send = (message) => chrome.runtime.sendMessage(message);
  const origins = (id, values) => $(id).replaceChildren(...values.map((origin) => {
    const row = document.createElement("li"); row.textContent = origin; return row;
  }));
  const show = (on) => { $("scope").hidden = !on; $("reset-detail").hidden = !on; };
  const addresses = (n) => `${n} ${n === 1 ? "address" : "addresses"}`;
  function failure(error, origin = null) {
    show(false); $("finished").hidden = false;
    $("status").textContent = "The reset did not finish";
    $("error").textContent = error; $("error").hidden = false;
    $("review").hidden = Boolean(origin);
    if (origin) { $("reopen").href = origin; $("reopen").hidden = false; }
  }
  async function plan() {
    token = null;
    $("error").hidden = true; show(false); $("finished").hidden = true;
    $("title").textContent = "Start fresh on this site?";
    $("status").textContent = "Checking the site’s open tabs…";
    try {
      const reply = await send({type: "site-reset-plan"});
      if (!reply?.ok) return failure(reply?.error || "Could not review the site.");
      token = reply.token;
      $("site").textContent = reply.site;
      $("close-heading").textContent = `Closes ${reply.tabs === 1 ? "its open tab" : `its ${reply.tabs} open tabs`}.`;
      $("publisher-count").textContent = `Saved data at ${addresses(reply.publisher.length)}`;
      $("cache-count").textContent = `Stored files from ${addresses(reply.cache.length)}`;
      origins("publisher-origins", reply.publisher); origins("cache-origins", reply.cache);
      $("status").textContent = "Nothing has been cleared yet";
      show(true); $("confirm").disabled = false;
    } catch { failure("Could not contact Egress Guard. Check again."); }
  }
  $("confirm").addEventListener("click", async () => {
    if (!token) return;
    $("confirm").disabled = true; $("cancel").disabled = true;
    $("status").textContent = "Closing the tabs and clearing the site…";
    try {
      const reply = await send({type: "site-reset-confirm", token});
      if (!reply?.ok) return failure(reply?.error || "Chrome could not finish the reset.", reply?.tabsClosed ? reply.origin : null);
      show(false); $("finished").hidden = false;
      $("title").textContent = `${reply.site} is reset`;
      $("status").textContent = "Tabs closed, saved data and stored files cleared";
      $("reopen").href = reply.origin; $("reopen").hidden = false; $("review").hidden = true;
    } catch { failure("The browser did not confirm the reset. Check the site before trying again."); }
    finally { $("cancel").disabled = false; token = null; }
  });
  $("cancel").addEventListener("click", () => window.close());
  $("done").addEventListener("click", () => window.close());
  $("review").addEventListener("click", plan);
  plan();
})();

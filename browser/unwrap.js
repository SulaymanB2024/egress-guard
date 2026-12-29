/* Unwrap page and mail-scanner interstitial (Chrome). Reached only by a DNR redirect (…/unwrap.html#<link>): the page is
 * web-accessible by its per-session dynamic address alone, refuses to run inside a frame (here and through the
 * extension CSP's frame-ancestors 'none'), and shows anything it cannot read as text, never opening it.
 *
 *   - A link tracker (core/links.js WRAPPERS) whose navigation started on its own site: the destination is decoded,
 *     checked against the malware and phishing list, and opened with location.replace, so Back returns to the page
 *     the link was on. A listed destination goes to the local warning page instead.
 *   - A mail security scanner (SCANNERS): nothing opens by itself. The page shows the destination host (and its
 *     Unicode form for an internationalized name) and offers "Continue through the scanner" (the default: the worker
 *     lets the next navigation to that scanner in this tab pass, once) or "Open directly", which skips the scan and
 *     is checked against the threat list first. "Always open scanned links directly" in the popup skips the page. */
(function (root) {
  "use strict";
  const B = root.chrome;
  const $ = (id) => document.getElementById(id);
  const links = root.EGLinks;
  const send = (message) => Promise.resolve().then(() => B.runtime.sendMessage(message)).catch(() => null);
  let busy = false;
  // Button labels must fit one line at 390 px: the scanners' short names (the full name is in the headline).
  const SHORT = {safelinks: "Safe Links", proofpoint2: "Proofpoint", proofpoint3: "Proofpoint", mimecast: "Mimecast", barracuda: "Barracuda", trendmicro: "Trend Micro"};

  function fail(original, reason) {
    $("scan").hidden = true;
    $("card").hidden = false;
    $("url").textContent = original || "Unknown address";
    if (root.WebBugs) $("art").replaceChildren(root.WebBugs.figure("tracking", original || "link tracker", {rows: 28, turn: -12}));
    $("reason").textContent = reason ? `Reason: ${reason}.` : "";
    $("back").addEventListener("click", () => { if (root.history.length > 1) root.history.back(); else root.close(); });
    // Copy link: the address as text, for someone who knows where it should lead. Nothing is opened.
    $("copy").addEventListener("click", async () => {
      try { await root.navigator.clipboard.writeText(original || ""); $("copy").textContent = "Copied"; } catch {
        const range = document.createRange(); range.selectNodeContents($("url"));
        const selection = root.getSelection(); selection.removeAllRanges(); selection.addRange(range);
        $("copy").textContent = "Selected: press Ctrl+C or ⌘C";
      }
    });
    $("back").focus();
    return {error: reason || "failed"};
  }

  /** Open `url` unless it is on the threat list; a listed address goes to the warning page instead. */
  async function go(url, original) {
    const dest = links.safeDestination(url);
    if (!dest) return fail(original, "the destination is not a web address");
    const reply = await send({type: "check-destination", url: dest});
    if (!reply || reply.error || typeof reply.threat !== "boolean") return fail(original, (reply && reply.error) || "the destination could not be checked against the malware and phishing list");
    const next = reply.threat ? `warning.html?list=threats#${dest}` : dest;
    root.location.replace(next);
    return {url: next, threat: reply.threat};
  }

  /** A hostname as one box per label (dot included), so it wraps only between labels. */
  function byLabel(node, host) {
    const labels = host.split(".");
    node.replaceChildren(...labels.map((label, i) => Object.assign(document.createElement("span"), {className: "lbl", textContent: i < labels.length - 1 ? `${label}.` : label})));
  }

  function scanError(message) { $("scan-error").textContent = message; $("scan-error").hidden = !message; }

  /** The link's three stops: your email, the service in between, the site. Decoration beside the words. */
  function route(scan) {
    const icon = (id, name) => { if (root.EGIcons) $(id).replaceChildren(root.EGIcons.icon(name)); };
    icon("route-mail", "mail");
    icon("route-site", "link");
    $("route-name").textContent = SHORT[scan.scanner.id] || scan.scanner.name;
    const maker = scan.scanner.id === "safelinks" ? "Microsoft" : scan.scanner.name;
    if (scan.scanner.kind === "tracker") icon("route-via", "eye");
    else if (root.EGCompanies && root.EGCompanies.markNode) $("route-via").replaceChildren(root.EGCompanies.markNode({name: maker}));
  }

  function interstitial(scan, original) {
    $("card").hidden = true;
    $("scan").hidden = false;
    const name = scan.scanner.name;
    route(scan);
    document.title = `${name} link`;
    $("scan-title").textContent = `Open this link through ${name}?`;
    $("through").textContent = `Continue through ${SHORT[scan.scanner.id] || "the scanner"}`;
    if (scan.host) {
      byLabel($("scan-host"), scan.host);
      const unicode = links.unicodeHost(scan.host);
      if (unicode && unicode !== scan.host) {
        // A look-alike name: the status line carries the reduced state; one sentence says what it imitates.
        $("scan").setAttribute("data-state", "reduced");
        $("scan-dot").hidden = false;
        $("scan-eyebrow").textContent = "Mail scanner link with look-alike letters";
        $("scan-idn").hidden = false;
        $("scan-idn").replaceChildren(document.createTextNode("This name displays as "), Object.assign(document.createElement("b"), {textContent: unicode, className: "host"}),
          document.createTextNode(" but opens the address above."));
      }
    } else {
      $("scan-host").textContent = "Not shown by the scanner";
      $("scan-host").className = "unknown";
    }
    $("scan-url").textContent = scan.url || original;
    if (!scan.url) {
      // The scanner keeps the full address on its server: it can only be opened through the scanner.
      $("direct").hidden = true;
      $("scan-body").hidden = false;
      $("scan-body").textContent = `${name} keeps the full address on its own server${scan.host ? "; only the host above is in the link" : ""}.`;
    }
    if (scan.scanner.kind === "tracker") {
      // An email click tracker: the destination is on the sender's server, and opening it records the click. Not opening
      // is the default; "Open anyway" goes through the tracker once.
      $("scan-eyebrow").textContent = "Email click tracker";
      $("scan-title").textContent = `Opening this link tells ${name} you clicked`;
      $("scan-host").textContent = "Hidden by the sender";
      $("scan-host").className = "unknown";
      $("scan-url").textContent = original;
      $("direct").hidden = true;
      $("scan-body").hidden = false;
      $("scan-body").textContent = `${name} keeps the real address on its own server, so this link can only be opened through it, and it records that you did. If you know the site, go to it directly instead.`;
      $("through").textContent = "Open anyway";
      $("through").className = "btn lg";
      $("scan-back").className = "btn primary lg";
      $("scan-back").hidden = false;
      $("scan-back").addEventListener("click", () => { if (root.history.length > 1) root.history.back(); else root.close(); });
    }
    if (scan.scanner.kind === "candidate") {
      $("scan-eyebrow").textContent = "Unverified email-style link";
      $("scan-title").textContent = "Choose whether to open this link";
      $("scan-host").textContent = scan.host || "Original address";
      $("scan-body").hidden = false;
      $("scan-body").textContent = "This address does not match a known click tracker. Check the full address before choosing to open it.";
      $("through").textContent = "Open as entered";
      $("through").className = "btn lg";
      $("scan-back").className = "btn primary lg";
      $("scan-back").hidden = false;
      const address = $("scan-url").parentNode;
      const disclosure = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = "View full address";
      address.parentNode.insertBefore(disclosure, address);
      disclosure.append(summary, address);
      $("scan-back").addEventListener("click", () => { if (root.history.length > 1) root.history.back(); else root.close(); });
    }
    $("through").addEventListener("click", async () => {
      if (busy) return;
      busy = true; scanError("");
      const reply = await send({type: "scanner-continue", url: original});
      if (!reply || !reply.ok) { busy = false; scanError((reply && reply.error) || "Could not continue through the scanner."); return; }
      root.location.replace(original);
    });
    $("direct").addEventListener("click", async () => {
      if (busy || !scan.url) return;
      busy = true; scanError("");
      const r = await go(scan.url, original);
      if (r && r.error) busy = false;
    });
    (["tracker", "candidate"].includes(scan.scanner.kind) ? $("scan-back") : $("through")).focus();
    return {scanner: scan.scanner.id, url: scan.url, host: scan.host};
  }

  async function run() {
    const original = root.location.hash.slice(1);
    if (root.top !== root.self) return fail(original, "this page cannot run inside another page");
    // If anything changes the address after this page rendered, start over: never show one link and open another.
    root.addEventListener("hashchange", () => root.location.reload());
    const scan = links.scanned(original);
    if (scan) {
      const config = await send({type: "unwrap-config"});
      if (config && config.scannedDirect === true && scan.url) return go(scan.url, original);
      return interstitial(scan, original);
    }
    if (links.emailCandidateOf(original) && !links.wrapperOf(original)) {
      // Chrome's compact candidate pattern intentionally omits expensive token
      // counts. Full validation above did not identify a tracker: continue this
      // exact original navigation once, preserving query/signature bytes.
      const reply = await send({type: "unmatched-email-candidate", url: original});
      if (reply && reply.explicitChoice) return interstitial({scanner: {id: "candidate", name: "Original address", kind: "candidate"}, url: null, host: links.safeDestination(original) ? new URL(original).hostname : null}, original);
      if (!reply || !reply.ok) return fail(original, (reply && reply.error) || "The original link could not be opened safely");
      root.location.replace(original);
      return {url: original, unmatched: true};
    }
    // The navigation rule fired only because it started on the tracker's own site (or the tracker has no safety
    // check of its own), so its first layer may be unwrapped; inner layers only if they belong to that same site.
    const first = links.wrapperOf(original);
    const from = first && !first.open ? first.sites[0] : null;
    const result = links.unwrap(original, {from});
    if (result.error) return fail(original, result.error);
    const inner = links.scanned(result.url);
    if (inner) return interstitial(inner, result.url);
    return go(result.url, original);
  }

  root.__EGUnwrap = {ready: run().catch((error) => fail(root.location.hash.slice(1), String(error && error.message || error)))};
})(globalThis);

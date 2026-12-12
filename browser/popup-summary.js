/* One rule-match total in every feedback mode that supplies numbers. Company rows
 * are a breakdown, never a count of people or proof of tracking intent. */
(function (root) {
  "use strict";
  const CO = root.EGCompanies;
  const PURPOSES = ["ads", "tracking", "recording", "threat"];
  const WORD = {ads: "Ads", tracking: "Tracking", recording: "Recording", threat: "Malware"};
  const ROWS = 3;
  // An unmatched list or a user's own rule supplies no evidence of a specific purpose.
  const ATTRIBUTED = new Set(["threats", "easylist", "easyprivacy", "cname", "replay", "fp-trackers", "beacons"]);
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const plural = (n, one, many) => (n === 1 ? one : many);
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function purposeWords(c) {
    const p = el("span", "purposes");
    for (const k of c.threat ? ["threat"] : c.purposes) {
      const w = el("span", "purpose", CO.LABEL[k]);
      w.dataset.purpose = k;
      p.append(w);
    }
    return p;
  }

  /** Extras the page also got, as one sentence of facts we have. */
  function extras(state, page) {
    const c = state.cleaning || {}, slots = page && !page.paused && page.generic && page.generic.on ? page.generic.slots : 0;
    const parts = [];
    if (c.links > 0) parts.push([c.links, plural(c.links, "tracking link cleaned", "tracking links cleaned")]);
    if (c.cookies > 0) parts.push([c.cookies, plural(c.cookies, "tracking cookie removed", "tracking cookies removed")]);
    if (slots > 0) parts.push([slots, plural(slots, "ad space hidden", "ad spaces hidden")]);
    return parts;
  }
  function sentence(parts, lead) {
    if (!parts.length) return null;
    const p = el("p", "also");
    p.append(document.createTextNode(lead));
    parts.forEach(([n, words], i) => {
      if (i) p.append(document.createTextNode(i === parts.length - 1 ? " and " : ", "));
      p.append(el("strong", "num", fmt(n)), document.createTextNode(` ${words}`));
    });
    p.append(document.createTextNode("."));
    return p;
  }
  function allowances(state) {
    const n = (state.exceptions || []).filter((e) => e.msLeft > 0).length;
    if (!n) return null;
    return el("p", "allowed", `${fmt(n)} ${plural(n, "address is", "addresses are")} allowed for a few minutes at your request.`);
  }

  function threatCallout(blocked) {
    const hosts = [...new Set(blocked.filter((b) => b.list === "threats").map((b) => b.host))];
    if (!hosts.length) return null;
    const box = el("div", "callout threat-callout");
    box.dataset.state = "threat";
    if (root.EGIcons) box.append(root.EGIcons.icon("threat"));
    const p = el("p");
    // The full list has every address. Keep the unbroken label short on the popup.
    const single = hosts.length === 1;
    const label = single && hosts[0] && hosts[0].length <= 25 ? hosts[0] : `${fmt(hosts.length)} ${plural(hosts.length, "host", "hosts")}`;
    p.append(el("strong", "state-text", single ? "Threat blocked. " : "Threats blocked. "), el("span", "nowrap", label),
      document.createTextNode(` ${single ? "is" : "are"} on a malware and phishing list.`));
    box.append(p);
    return box;
  }

  function seeAll(open, label = "View activity") {
    const button = el("button", "link see-all", label);
    button.type = "button";
    if (root.EGIcons) button.append(root.EGIcons.icon("arrow"));
    button.addEventListener("click", open);
    return button;
  }

  function purposeBar(split) {
    const parts = PURPOSES.filter((k) => split[k] > 0);
    if (!parts.length) return null;
    const wrap = el("div", "purpose-split");
    const bar = el("div", "split");
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", "Rule matches by purpose: " + parts.map((k) => `${fmt(split[k])} ${WORD[k].toLowerCase()}`).join(", "));
    for (const k of parts) {
      const seg = el("i");
      seg.dataset.purpose = k;
      seg.style.setProperty("flex-grow", String(split[k]));
      bar.append(seg);
    }
    const legend = el("ul", "legend");
    legend.setAttribute("aria-hidden", "true");
    for (const k of parts) {
      const li = el("li");
      li.dataset.purpose = k;
      li.append(el("span", "key"), el("span", "", WORD[k]), el("span", "num", fmt(split[k])));
      legend.append(li);
    }
    wrap.append(bar, legend);
    return wrap;
  }

  function renderPage(box, {blocked, sum, split, state, page, open, hasAllowance}) {
    // Group only after separating list matches. One flagged host need not represent its siblings.
    const listed = CO.group(blocked.filter((b) => b.list !== "threats" && ATTRIBUTED.has(b.list)), state.site);
    const card = el("div", "answer-card");
    const h = el("h1", "answer");
    const total = el("span", "big num", fmt(sum));
    total.id = "blocked-count";
    total.hidden = !sum;
    if (sum) {
      h.append(total, el("span", "words", blocked.length >= 100 ? "recorded matches" : plural(sum, "rule match", "rule matches")));
    } else {
      h.append(el("span", "words solo", "No matches recorded."));
      card.append(total);
    }
    card.append(h);
    const bar = sum && split ? purposeBar(split) : null;
    if (bar) card.append(bar);
    if (!listed.length && !bar) card.className += " quiet";
    box.append(card);

    const warn = threatCallout(blocked);
    if (warn) box.append(warn);

    if (listed.length) {
      const ul = el("ul", "companies");
      ul.setAttribute("aria-label", "Top destinations by rule matches");
      // A dangerous site's warning takes the room of all but the first company.
      for (const c of listed.slice(0, warn ? 1 : ROWS)) {
        const li = el("li", "company");
        const main = el("span", "who");
        main.append(el("span", "name", c.name), purposeWords(c));
        const n = el("span", "count num", fmt(c.count));
        n.dataset.count = String(c.count);
        n.title = `${fmt(c.count)} ${plural(c.count, "rule match", "rule matches")}`;
        li.append(CO.markNode(c), main, n);
        ul.append(li);
      }
      box.append(el("span", "label", "Top destinations"), ul);
    }
    const foot = el("div", "summary-foot");
    if (sum && !hasAllowance) {
      const link = seeAll(open);
      if (blocked.length < 100) link.dataset.total = String(sum);
      foot.append(link);
    }
    const tail = warn ? null : sentence(extras(state, page), "Also ");
    if (tail) foot.append(tail);
    if ((sum && !hasAllowance) || tail) box.append(foot);

  }

  /** Counts-only builds name no addresses: the purpose rows are all there is. */
  function renderCounts(box, sums, labelOf, state) {
    const total = Object.values(sums).reduce((a, b) => a + b, 0);
    const card = el("div", "answer-card");
    const metric = el("h1", "answer");
    const value = el("span", "big num", fmt(total));
    value.id = "blocked-count";
    metric.append(value, el("span", "words", plural(total, "rule match", "rule matches")));
    const ul = el("ul", "kinds");
    const entries = Object.entries(sums).filter(([, n]) => n > 0).sort((a, b) => (b[0] === "threats") - (a[0] === "threats") || b[1] - a[1]);
    for (const [id, n] of entries.slice(0, ROWS + (sums.threats > 0 ? 1 : 0))) {
      const li = el("li");
      li.dataset.purpose = id === "threats" ? "threat" : id === "easylist" ? "ads" : id === "replay" ? "recording" : "tracking";
      li.append(el("span", "key"), el("span", "name", labelOf(id)), el("span", "num", fmt(n)));
      ul.append(li);
    }
    card.append(metric);
    if (entries.length) card.append(ul);
    box.append(card);

  }

  /**
   * Fill #summary. feedback "badge" has no numbers at all; "counts" has numbers by list only; otherwise the address log.
   * open() shows the full list.
   */
  function render(box, {state, page, sums, labelOf, open}) {
    box.replaceChildren();
    const allowed = allowances(state);
    if (state.feedback === "badge") {
      const p = el("p", "badge-only");
      p.append(el("span", "words solo", "Check the toolbar button"), el("span", "label", "Chrome shows the count there."));
      box.append(p, Object.assign(el("span", "", "–"), {id: "blocked-count", hidden: true}));   // no count in this build
    } else if (state.feedback === "counts") {
      renderCounts(box, sums, labelOf, state);
    } else {
      const blocked = state.blocked || [];
      const sum = blocked.reduce((n, b) => n + (Number(b.count) || 0), 0);
      const split = blocked.every(b => ATTRIBUTED.has(b.list)) ? CO.byPurpose(blocked) : null;
      renderPage(box, {blocked, sum, split, state, page, open, hasAllowance: Boolean(allowed)});
    }
    if (allowed) box.append(allowed, seeAll(open, "Review temporary access"));
  }

  /**
   * Keep the everyday view inside the popup's height budget without scrolling: drop company rows from the bottom
   * (keeping one), then the "Also" sentence, then the legend, as callouts (paused, reduced, a breakage) take room. Full addresses stay available in the blocked list. `main` is the scrolling element.
   */
  const BUDGET = 520;   // the whole popup, header and footer included (DESIGN.md)
  // Hides, never removes: every call starts from the full summary, so a call made while the popup is still laying out
  // cannot leave it short once the layout settles.
  function fit(box, main) {
    if (!box || !main || !main.clientHeight) return;
    const optional = [...[...box.querySelectorAll(".company")].slice(1).reverse(), ...[".also", ".legend"].map((sel) => box.querySelector(sel))].filter(Boolean);
    for (const n of optional) if (n.dataset.fit === "hidden") { n.hidden = false; delete n.dataset.fit; }
    const chrome = document.body.getBoundingClientRect().height - main.clientHeight;
    const over = () => main.scrollHeight > Math.min(main.clientHeight, BUDGET - chrome) + 1;
    for (const n of optional) { if (!over()) break; if (!n.hidden) { n.hidden = true; n.dataset.fit = "hidden"; } }
    const action = box.querySelector(".see-all[data-total]");
    if (action && action.firstChild) {
      const total = Number(action.dataset.total);
      const listed = [...box.querySelectorAll(".company:not([hidden]) .count")]
        .reduce((sum, row) => sum + Number(row.dataset.count), 0);
      const label = listed && listed < total ? `View all ${fmt(total)} matches` : "View activity";
      if (action.firstChild.nodeValue !== label) action.firstChild.nodeValue = label;
    }
  }

  root.EGSummary = Object.freeze({render, fit});
})(globalThis);

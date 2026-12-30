/* The popup's everyday view, in words anyone can read: how much was caught on this page, what kind, and who by.
 * "Caught" is one rule match, so repeats and cleaned redirects count each time. It is one total in every feedback mode
 * that supplies numbers. Company rows are a breakdown, never a count of people or proof of tracking intent. */
(function (root) {
  "use strict";
  const CO = root.EGCompanies;
  const PURPOSES = ["ads", "tracking", "recording", "threat"];
  const WORD = {ads: "Ads", tracking: "Trackers", recording: "Recorders", threat: "Dangerous", other: "Other"};
  const CAUGHT = "caught on this page", EACH = "Every catch counts, including repeats from the same address.";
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
    const label = single && hosts[0] && hosts[0].length <= 25 ? hosts[0] : `${fmt(hosts.length)} addresses`;
    p.append(el("strong", "state-text", single ? "Dangerous address blocked. " : "Dangerous addresses blocked. "), el("span", "nowrap", label),
      document.createTextNode(` ${single ? "is" : "are"} on a malware and phishing list.`));
    box.append(p);
    return box;
  }

  function seeAll(open, label = "See what was caught") {
    const button = el("button", "link see-all", label);
    button.type = "button";
    if (root.EGIcons) button.append(root.EGIcons.icon("arrow"));
    button.addEventListener("click", open);
    return button;
  }

  /** What kinds they were, as one quiet line under the number. */
  function kindsLine(counts) {
    const ONE = {ads: "ad", tracking: "tracker", recording: "recorder", threat: "dangerous", other: "other"};
    const parts = ["threat", "ads", "tracking", "recording", "other"].filter((k) => counts[k] > 0);
    if (!parts.length) return null;
    const p = el("p", "kinds-line");
    p.append(parts.map((k) => `${fmt(counts[k])}\u00a0${counts[k] === 1 ? ONE[k] : WORD[k].toLowerCase()}`).join(", "));
    if (counts.other) p.title = "Other: matched a list that covers more than one purpose, or your own rule";
    return p;
  }

  /** Matches by purpose. A list that mixes purposes, or a user's own rule, stays "other": never a guess. */
  function byKind(blocked) {
    const known = blocked.filter((b) => ATTRIBUTED.has(b.list)), counts = {...CO.byPurpose(known)};
    const rest = blocked.reduce((n, b) => n + (ATTRIBUTED.has(b.list) ? 0 : Number(b.count) || 0), 0);
    if (rest) counts.other = rest;
    return counts;
  }

  /** One fly set in the busiest address, or a wasp when something dangerous was blocked. Decoration. */
  function picture(card, counts, text) {
    const lead = Object.keys(counts).filter((k) => counts[k] > 0).sort((a, b) => (b === "threat") - (a === "threat") || counts[b] - counts[a])[0];
    if (!lead || !root.WebBugs) return;
    const slot = el("div", "answer-art");
    slot.dataset.state = lead === "threat" ? "threat" : "neutral";
    slot.append(root.WebBugs.figure(lead === "threat" ? "threat" : "ads", text(lead), {rows: 24, turn: 14}));
    card.append(slot);
  }
  const busiest = (blocked) => (kind) => {
    const of = (b) => (b.list === "threats" ? "threat" : !ATTRIBUTED.has(b.list) ? "other" : Object.keys(CO.byPurpose([b]))[0] || "other");
    const top = blocked.filter((b) => of(b) === kind).sort((a, b) => (b.count || 0) - (a.count || 0))[0];
    return top ? top.host : "";
  };

  function renderPage(box, {blocked, sum, state, page, open, hasAllowance}) {
    // Group only after separating list matches. One flagged host need not represent its siblings.
    const listed = CO.group(blocked.filter((b) => b.list !== "threats" && ATTRIBUTED.has(b.list)), state.site);
    const card = el("div", "answer-card");
    const h = el("h1", "answer");
    const total = el("span", "big num", fmt(sum));
    total.id = "blocked-count";
    total.hidden = !sum;
    if (sum) {
      h.title = EACH;
      h.append(total, el("span", "words", blocked.length >= 100 ? `or more ${CAUGHT}` : CAUGHT));
    } else {
      h.append(el("span", "words solo", "Nothing caught on this page."));
      card.append(total);
    }
    const words = el("div", "answer-text");
    words.append(h);
    card.append(words);
    if (!sum) card.className += " quiet";
    box.append(card);
    const counts = sum ? byKind(blocked) : {}, kinds = sum ? kindsLine(counts) : null;
    if (kinds) words.append(kinds);
    picture(card, counts, busiest(blocked));

    const warn = threatCallout(blocked);
    if (warn) box.append(warn);

    if (listed.length) {
      const ul = el("ul", "companies");
      ul.setAttribute("aria-label", "Who it was, most caught first");
      // A dangerous site's warning takes the room of all but the first company.
      for (const c of listed.slice(0, warn ? 1 : ROWS)) {
        const li = el("li", "company");
        const main = el("span", "who");
        main.append(el("span", "name", c.name));
        const n = el("span", "count num", fmt(c.count));
        n.dataset.count = String(c.count);
        n.title = EACH;
        li.append(CO.markNode(c), main, n);
        ul.append(li);
      }
      box.append(el("span", "label who-label", "Who it was"), ul);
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

  // Lists whose name says what they catch. Any other list covers several purposes.
  const COUNTED = {threats: "threat", easylist: "ads", easyprivacy: "tracking", cname: "tracking", "fp-trackers": "tracking", beacons: "tracking", replay: "recording"};
  /** Counts-only builds name no addresses: the purpose rows are all there is. */
  function renderCounts(box, sums, labelOf, state) {
    const total = Object.values(sums).reduce((a, b) => a + b, 0);
    const card = el("div", "answer-card");
    const metric = el("h1", "answer");
    metric.title = EACH;
    const value = el("span", "big num", fmt(total));
    value.id = "blocked-count";
    metric.append(value, el("span", "words", CAUGHT));
    const ul = el("ul", "kinds");
    const entries = Object.entries(sums).filter(([, n]) => n > 0).sort((a, b) => (b[0] === "threats") - (a[0] === "threats") || b[1] - a[1]);
    for (const [id, n] of entries.slice(0, ROWS + (sums.threats > 0 ? 1 : 0))) {
      const li = el("li", "kinds-row");
      li.dataset.purpose = COUNTED[id] || "other";
      li.append(el("span", "name", labelOf(id)), el("span", "num", fmt(n)));
      ul.append(li);
    }
    const words = el("div", "answer-text");
    words.append(metric);
    card.append(words);
    box.append(card);
    if (entries.length) box.append(ul);
    const counts = {};
    for (const [id, n] of entries) { const k = COUNTED[id] || "other"; counts[k] = (counts[k] || 0) + n; }
    picture(card, counts, () => "");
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
      renderPage(box, {blocked, sum, state, page, open, hasAllowance: Boolean(allowed)});
    }
    if (allowed) box.append(allowed, seeAll(open, "Review temporary access"));
  }

  /**
   * Keep the everyday view inside the popup's height budget without scrolling, so Pause is always in reach. As
   * callouts (paused, reduced, a breakage, a dangerous address) take room, give up in this order: the third company,
   * the "Also" sentence, the second company (all of them beside a threat), the kinds, the picture, the link to the
   * full list (the Blocked tab has it), who it was, and last the purpose rows of a counts-only build, smallest first.
   * A threat's own row and warning are never dropped. `main` is the scrolling element.
   */
  const BUDGET = 580;   // the whole popup, header and footer included (DESIGN.md)
  // Hides, never removes: every call starts from the full summary, so a call made while the popup is still laying out
  // cannot leave it short once the layout settles.
  function fit(box, main) {
    if (!box || !main || !main.clientHeight) return;
    const rows = [...box.querySelectorAll(".company")].slice(box.querySelector(".threat-callout") ? 0 : 1).reverse();
    const one = (selector) => box.querySelector(selector);
    const card = one(".answer-card");
    const hide = (n) => n && (() => { if (!n.hidden) { n.hidden = true; n.dataset.fit = "hidden"; } });
    const steps = [...rows.slice(0, -1), one(".also"), ...rows.slice(-1), one(".kinds-line")].map(hide);
    if (card) steps.push(() => { card.dataset.compact = "true"; });
    steps.push(...[...box.querySelectorAll(".see-all")].map(hide));
    steps.push(() => { for (const n of box.querySelectorAll(".company")) hide(n)(); });
    steps.push(...[...box.querySelectorAll(".kinds-row")].filter((li) => li.getAttribute("data-purpose") !== "threat").reverse().map(hide));
    for (const n of box.querySelectorAll("[data-fit]")) { n.hidden = false; delete n.dataset.fit; }
    if (card) delete card.dataset.compact;
    const label = box.querySelector(".who-label");
    if (label) label.hidden = false;   // measured with its rows, or a second pass brings back a row that does not fit
    const chrome = document.body.getBoundingClientRect().height - main.clientHeight;
    const over = () => main.scrollHeight > Math.min(main.clientHeight, BUDGET - chrome) + 1;
    for (const step of steps) {
      if (!over()) break;
      if (!step) continue;
      step();
      if (label) label.hidden = !box.querySelector(".company:not([hidden])");
    }
    if (label) label.hidden = !box.querySelector(".company:not([hidden])");
    const action = box.querySelector(".see-all[data-total]");
    if (action && action.firstChild) {
      const total = Number(action.dataset.total);
      const listed = [...box.querySelectorAll(".company:not([hidden]) .count")]
        .reduce((sum, row) => sum + Number(row.dataset.count), 0);
      const text = listed && listed < total ? `See all ${fmt(total)}` : "See what was caught";
      if (action.firstChild.nodeValue !== text) action.firstChild.nodeValue = text;
    }
  }

  root.EGSummary = Object.freeze({render, fit});
})(globalThis);

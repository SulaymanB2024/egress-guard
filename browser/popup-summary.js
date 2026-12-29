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
  // The drawings are decoration: a page or test without them still says everything in words.
  const drawings = () => root.WebBugs || null;
  const plural = (n, one, many) => (n === 1 ? one : many);
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  /** A company's insect: the kind it was caught as. The key above says what each one stands for. */
  function lead(c) {
    const word = c.threat ? "Dangerous" : c.purposes.map((k) => WORD[k]).join(", ") || WORD.other;
    const mark = drawings() ? drawings().glyph(c.threat ? "threat" : c.purposes[0] || "other") : el("span", "glyph", "   ");
    mark.title = word;
    return mark;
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
    box.append(el("span", "dot"));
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
    button.addEventListener("click", open);
    return button;
  }

  /** What each kind of insect stands for, and how many matches it had. The key to the picture above it. */
  function key(counts, total) {
    const parts = [...PURPOSES, "other"].filter((k) => counts[k] > 0);
    if (!parts.length) return null;
    const legend = el("ul", "legend");
    legend.setAttribute("aria-label", plural(total, "What kind it was", "What kinds they were"));
    for (const k of parts) {
      const li = el("li");
      li.dataset.purpose = k;
      if (k === "other") li.title = "Matched a list that covers more than one purpose, or your own rule";
      if (drawings()) li.append(drawings().glyph(k));
      li.append(el("span", "name", WORD[k]), el("span", "num", fmt(counts[k])));
      legend.append(li);
    }
    return legend;
  }

  /** Matches by purpose. A list that mixes purposes, or a user's own rule, stays "other": the drawing must not guess. */
  function byKind(blocked) {
    const known = blocked.filter((b) => ATTRIBUTED.has(b.list)), counts = {...CO.byPurpose(known)};
    const rest = blocked.reduce((n, b) => n + (ATTRIBUTED.has(b.list) ? 0 : Number(b.count) || 0), 0);
    if (rest) counts.other = rest;
    return counts;
  }

  /** The text each kind of insect is set in: its own busiest address, its purpose and how many matches it had. */
  function evidence(counts, blocked) {
    const text = {}, top = {};
    for (const b of blocked) {
      const k = ATTRIBUTED.has(b.list) ? (b.list === "threats" ? "threat" : null) : "other";
      for (const kind of k ? [k] : Object.keys(CO.byPurpose([b]))) {
        const n = Number(b.count) || 0;
        if (n > ((top[kind] || {}).n || 0)) top[kind] = {n, host: b.host};
      }
    }
    for (const [k, n] of Object.entries(counts)) text[k] = `${top[k] ? `${top[k].host} ` : ""}${WORD[k].toLowerCase()} x${n}`;
    return text;
  }

  /**
   * The picture on the sheet: the count built from cells, one large insect for the kind that matched most (a threat
   * always comes first) and a small one for each other match while there is room. Decorative: the heading and the key
   * say it in words.
   */
  const CAP = 40;
  const sheets = new WeakMap();   // card -> what to redraw it with once the layout settles
  function stick(card, counts, total, text) {
    const bugs = drawings();
    if (!bugs) return;
    sheets.set(card, [counts, total, text]);
    const width = card.clientWidth, height = card.clientHeight;
    if (!width) return;
    const old = card.querySelector(".type-art");
    if (old && old.dataset.size === `${width} ${height}`) return;
    if (old) old.remove();
    const at = bugs.cell(card), g = bugs.grid(Math.floor(width / at.w), Math.ceil(height / at.h), at.w / at.h);
    const edge = card.getBoundingClientRect(), words = card.querySelector(".words").getBoundingClientRect();
    const left = Math.round((words.left - edge.left) / at.w), base = Math.floor((words.top - edge.top) / at.h);
    const kinds = Object.keys(counts).filter((k) => counts[k] > 0).sort((a, b) => (b === "threat") - (a === "threat") || counts[b] - counts[a]);
    if (total) {
      const n = fmt(total), wide = bugs.spanOf(n), lead = kinds[0], size = g.rows - 1, room = Math.round(size / g.aspect);
      bugs.insect(g, {purpose: lead, text: text[lead] || WORD[lead], col: g.cols - room / 2 - 1, row: g.rows / 2, size, turn: 9, seed: text[lead]});
      bugs.reserve(g, g.cols - room - 1, 0, room + 1, g.rows);
      bugs.numeral(g, n, {col: left, row: base - 7});
      bugs.reserve(g, 0, base - 9, left + Math.max(wide, Math.ceil(words.width / at.w)) + 4, g.rows - base + 9);
      const rest = kinds.flatMap((k) => new Array(Math.min(CAP, counts[k] - (k === lead ? 1 : 0))).fill(k)).slice(0, CAP);
      bugs.specks(g, rest, text[lead]);
    } else {
      bugs.reserve(g, left - 1, base - 1, Math.ceil(words.width / at.w) + 3, g.rows - base + 1);
    }
    bugs.dots(g);
    const art = bugs.print(g);
    art.dataset.size = `${width} ${height}`;
    card.prepend(art);
  }

  function renderPage(box, {blocked, sum, state, page, open, hasAllowance}) {
    // Group only after separating list matches. One flagged host need not represent its siblings.
    const listed = CO.group(blocked.filter((b) => b.list !== "threats" && ATTRIBUTED.has(b.list)), state.site);
    const card = el("div", "answer-card sheet");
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
    card.append(h);
    if (!sum) card.className += " quiet";
    box.append(card);
    const counts = sum ? byKind(blocked) : {}, legend = sum ? key(counts, sum) : null;
    if (legend) box.append(legend);
    stick(card, counts, sum, evidence(counts, blocked));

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
        li.append(lead(c), main, n);
        ul.append(li);
      }
      box.append(el("span", "label", "Who it was"), ul);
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
    const card = el("div", "answer-card sheet");
    const metric = el("h1", "answer");
    metric.title = EACH;
    const value = el("span", "big num", fmt(total));
    value.id = "blocked-count";
    metric.append(value, el("span", "words", CAUGHT));
    const ul = el("ul", "kinds");
    const entries = Object.entries(sums).filter(([, n]) => n > 0).sort((a, b) => (b[0] === "threats") - (a[0] === "threats") || b[1] - a[1]);
    for (const [id, n] of entries.slice(0, ROWS + (sums.threats > 0 ? 1 : 0))) {
      const li = el("li");
      li.dataset.purpose = COUNTED[id] || "other";
      li.append(drawings() ? drawings().glyph(COUNTED[id] || "other") : el("span", "glyph", "   "), el("span", "name", labelOf(id)), el("span", "num", fmt(n)));
      ul.append(li);
    }
    card.append(metric);
    box.append(card);
    if (entries.length) box.append(ul);
    const counts = {}, text = {};
    for (const [id, n] of entries) { const k = COUNTED[id] || "other"; counts[k] = (counts[k] || 0) + n; text[k] = text[k] || `${labelOf(id)} x${n}`; }
    stick(card, counts, total, text);
  }

  /**
   * Fill #summary. feedback "badge" has no numbers at all; "counts" has numbers by list only; otherwise the address log.
   * open() shows the full list.
   */
  function render(box, {state, page, sums, labelOf, open}) {
    box.replaceChildren();
    const allowed = allowances(state);
    if (state.feedback === "badge") {
      const p = el("p", "badge-only sheet");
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
   * Keep the everyday view inside the popup's height budget without scrolling: drop company rows from the bottom
   * (keeping one, or none beside a threat), then the "Also" sentence, then the key, as callouts (paused, reduced, a breakage) take room. Full addresses stay available in the blocked list. `main` is the scrolling element.
   */
  const BUDGET = 520;   // the whole popup, header and footer included (DESIGN.md)
  // Hides, never removes: every call starts from the full summary, so a call made while the popup is still laying out
  // cannot leave it short once the layout settles.
  function fit(box, main) {
    if (!box || !main || !main.clientHeight) return;
    const optional = [...[...box.querySelectorAll(".company")].slice(box.querySelector(".threat-callout") ? 0 : 1).reverse(), ...[".also", ".legend"].map((sel) => box.querySelector(sel))].filter(Boolean);
    for (const n of optional) if (n.dataset.fit === "hidden") { n.hidden = false; delete n.dataset.fit; }
    const chrome = document.body.getBoundingClientRect().height - main.clientHeight;
    const over = () => main.scrollHeight > Math.min(main.clientHeight, BUDGET - chrome) + 1;
    for (const n of optional) { if (!over()) break; if (!n.hidden) { n.hidden = true; n.dataset.fit = "hidden"; } }
    const card = box.querySelector(".answer-card");
    if (card && sheets.has(card)) stick(card, ...sheets.get(card));
    const action = box.querySelector(".see-all[data-total]");
    if (action && action.firstChild) {
      const total = Number(action.dataset.total);
      const listed = [...box.querySelectorAll(".company:not([hidden]) .count")]
        .reduce((sum, row) => sum + Number(row.dataset.count), 0);
      const label = listed && listed < total ? `See all ${fmt(total)}` : "See what was caught";
      if (action.firstChild.nodeValue !== label) action.firstChild.nodeValue = label;
    }
  }

  root.EGSummary = Object.freeze({render, fit});
})(globalThis);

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

  const isAddress = (b) => b.list !== "links";   // a cleaned redirect is not a block
  const count = (list) => list.reduce((n, b) => n + (Number(b.count) || 0), 0);
  const clock = (ms) => new Date(ms).toLocaleTimeString("en-GB", {hour: "2-digit", minute: "2-digit"});
  const headline = (n, many) => `${n === 1 && !many ? "thing" : "things"} blocked here.`;

  function seeAll(open, label) {
    const button = el("button", "link see-all", label);
    button.type = "button";
    button.addEventListener("click", open);
    return button;
  }

  /** What kinds they were, in one plain phrase. */
  function kinds(counts) {
    const parts = ["ads", "tracking", "recording"].filter((k) => counts[k] > 0).map((k) => WORD[k].toLowerCase());
    if (!parts.length) return "";
    const last = parts.pop();
    const text = parts.length ? `${parts.join(", ")} and ${last}` : last;
    return text[0].toUpperCase() + text.slice(1);
  }

  /** Matches by purpose. A list that mixes purposes, or a user's own rule, stays "other": never a guess. */
  function byKind(blocked) {
    const known = blocked.filter((b) => ATTRIBUTED.has(b.list)), counts = {...CO.byPurpose(known)};
    const rest = count(blocked.filter((b) => !ATTRIBUTED.has(b.list)));
    if (rest) counts.other = rest;
    return counts;
  }
  // Group only after separating list matches. One flagged host need not represent its siblings.
  const companies = (blocked, site) => CO.group(blocked.filter((b) => b.list !== "threats" && ATTRIBUTED.has(b.list)), site);

  /** One insect drawn from an address, or a wasp when something dangerous was blocked. Decoration. */
  function picture(box, counts, text) {
    const lead = Object.keys(counts).filter((k) => counts[k] > 0).sort((a, b) => (b === "threat") - (a === "threat") || counts[b] - counts[a])[0];
    if (!root.WebBugs) return;
    const slot = el("div", "answer-art");
    slot.dataset.state = lead === "threat" ? "threat" : "neutral";
    slot.append(root.WebBugs.figure(lead === "threat" ? "threat" : lead ? "ads" : "other", text(lead) || "flypaper", {rows: 13, turn: 14}));
    box.append(slot);
  }
  const busiest = (blocked) => (kind) => {
    const of = (b) => (b.list === "threats" ? "threat" : !ATTRIBUTED.has(b.list) ? "other" : Object.keys(CO.byPurpose([b]))[0] || "other");
    const top = blocked.filter((b) => of(b) === kind).sort((a, b) => (b.count || 0) - (a.count || 0))[0];
    return top ? top.host : "";
  };

  /** The one big sentence. #blocked-count is the number in it, kept (hidden) when the sentence has none. */
  function answer(total, {words, solo, state}) {
    const h = el("h1", "answer");
    const value = el("span", "big num", fmt(total));
    value.id = "blocked-count";
    if (solo) {
      value.hidden = true;
      h.append(el("span", "words solo", solo));
      if (state) h.dataset.state = state;
      return [h, value];
    }
    h.title = EACH;
    h.append(value, document.createTextNode(" "), el("span", "words", words));
    return [h];
  }

  function renderPage(box, {all, state, page}) {
    const blocked = all.filter(isAddress), sum = count(blocked), paused = typeof state.paused === "number";
    const bad = [...new Set(blocked.filter((b) => b.list === "threats").map((b) => b.host))];
    if (paused) {
      picture(box, {}, () => state.site);
      box.append(...answer(sum, {solo: state.off ? "Turned off on this site." : `Paused until ${clock(state.paused)}.`}), el("p", "lede", "Dangerous sites are still blocked."));
      return;
    }
    const counts = byKind(blocked);
    if (sum) picture(box, counts, busiest(blocked));
    else picture(box, {}, () => state.site);
    if (bad.length) {
      box.append(...answer(sum, {state: "threat", solo: bad.length === 1 ? "We stopped a dangerous address." : `We stopped ${fmt(bad.length)} dangerous addresses.`}),
        el("p", "lede", `${bad.length === 1 ? "It is" : "They are"} on a list of sites that attack visitors. You don’t need to do anything.`),
        el("p", "address", bad.length === 1 ? bad[0] : `${bad[0]} and ${fmt(bad.length - 1)} more`));
      return;
    }
    if (sum) box.append(...answer(sum, {words: blocked.length >= 100 ? `or more ${headline(sum, true)}` : headline(sum)}));
    else box.append(...answer(0, {solo: "Nothing blocked here."}));
    const top = companies(blocked, state.site).find((c) => !c.own), what = kinds(counts);
    if (top) box.append(el("p", "lede", `${what ? `${what}, most` : "Most"} from ${top.name}.`));
    else if (what) box.append(el("p", "lede", `${what}.`));
    else if (!sum) {
      const tail = sentence(extras(state, page), "Also ");
      box.append(tail || el("p", "lede", "Ads and trackers show up here as pages load them."));
    }
  }

  // Lists whose name says what they catch. Any other list covers several purposes.
  const COUNTED = {threats: "threat", easylist: "ads", easyprivacy: "tracking", cname: "tracking", "fp-trackers": "tracking", beacons: "tracking", replay: "recording"};
  const entries = (sums) => Object.entries(sums || {}).filter(([id, n]) => n > 0 && id !== "links")
    .sort((a, b) => (b[0] === "threats") - (a[0] === "threats") || b[1] - a[1]);
  /** Counts-only builds name no addresses: a number and its kinds are all there is. */
  function renderCounts(box, sums, state) {
    const rows = entries(sums), total = rows.reduce((n, [, v]) => n + v, 0), counts = {};
    for (const [id, n] of rows) { const k = COUNTED[id] || "other"; counts[k] = (counts[k] || 0) + n; }
    picture(box, counts, () => "");
    if (typeof state.paused === "number") {
      box.append(...answer(total, {solo: state.off ? "Turned off on this site." : `Paused until ${clock(state.paused)}.`}), el("p", "lede", "Dangerous sites are still blocked."));
      return;
    }
    if (counts.threat) box.append(...answer(total, {state: "threat", solo: "We stopped a dangerous address."}),
      el("p", "lede", "It is on a list of sites that attack visitors. You don’t need to do anything."));
    else {
      box.append(...(total ? answer(total, {words: headline(total)}) : answer(0, {solo: "Nothing blocked here."})));
      const what = kinds(counts);
      if (what) box.append(el("p", "lede", `${what}.`));
    }
  }

  /** Fill #summary. feedback "badge" has no numbers at all; "counts" has numbers by list only; otherwise the address log. */
  function render(box, {state, page, sums, open}) {
    box.replaceChildren();
    const allowed = allowances(state);
    if (state.feedback === "badge") {   // an installed copy: Chrome shows the count, the popup cannot read it
      const off = typeof state.paused === "number", p = el("div", "badge-only");
      picture(box, {}, () => state.site);
      p.append(el("h1", "words solo", !off ? "Flypaper is on here." : state.off ? "Turned off on this site." : `Paused until ${clock(state.paused)}.`),
        el("p", "lede", off ? "Dangerous sites are still blocked." : "The number on its toolbar button counts what was blocked."));
      box.append(p, Object.assign(el("span", "", "–"), {id: "blocked-count", hidden: true}));   // no count in this build
    } else if (state.feedback === "counts") renderCounts(box, sums, state);
    else renderPage(box, {all: state.blocked || [], state, page});
    if (allowed) { allowed.append(document.createTextNode(" "), seeAll(open, "Review")); box.append(allowed); }
  }

  /**
   * The "What was blocked" view: who it came from, what each wanted, and what else was cleaned up.
   * Returns the number for the row that opens it, or null when this build has no numbers.
   */
  function list(title, ul, {state, page, sums, labelOf}) {
    const rows = [];
    const row = (name, note, n, kind) => {
      const li = el("li", "plain-row");
      if (kind) li.dataset.state = kind;
      const words = el("span", "name", name);
      if (note) words.append(el("small", "", note));
      li.append(words, el("span", "count num", n));
      rows.push(li);
    };
    let total = null;
    if (state.feedback === "counts") {
      const found = entries(sums);
      total = found.reduce((n, [, v]) => n + v, 0);
      for (const [id, n] of found) row(labelOf(id), "", fmt(n), id === "threats" ? "threat" : null);
    } else if (state.feedback !== "badge") {
      const blocked = (state.blocked || []).filter(isAddress);
      total = count(blocked);
      const bad = new Map();
      for (const b of blocked) if (b.list === "threats") bad.set(b.host, (bad.get(b.host) || 0) + b.count);
      for (const [host, n] of bad) row(host, "Dangerous", fmt(n), "threat");
      const NOTE = {ads: "Advertising", tracking: "Tracking", recording: "Records what you do"};
      for (const c of companies(blocked, state.site)) row(c.name, c.purposes.map((k) => NOTE[k]).filter(Boolean).join(", "), fmt(c.count));
      const rest = count(blocked.filter((b) => !ATTRIBUTED.has(b.list)));
      if (rest) row("Other addresses", "A broad block list or your own rule", fmt(rest));
    }
    for (const [n, words] of extras(state, page)) row(`Also: ${words}`, "", fmt(n));
    title.textContent = total === null ? "Your rules" : total ? `${fmt(total)} ${total === 1 ? "thing" : "things"} blocked` : "Nothing blocked";
    ul.replaceChildren(...rows);
    return total;
  }

  /** The popup never scrolls to reach Pause: short of room, the picture goes first, then the second sentence. */
  function fit(box, main) {
    if (!box || !main || !main.clientHeight) return;
    const spare = [".answer-art", ".lede"].map((selector) => box.querySelector(selector)).filter(Boolean);
    for (const n of spare) n.hidden = false;
    for (const n of spare) if (main.scrollHeight > main.clientHeight + 1) n.hidden = true;
  }

  root.EGSummary = Object.freeze({render, list, fit});
})(globalThis);

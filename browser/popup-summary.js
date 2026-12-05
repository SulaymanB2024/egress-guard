/* The popup's answer for this page: which companies were kept off it and what each wanted. Presentation only.
 * One card holds the answer (how many companies, a picture of them held outside the page, and one bar split by what
 * their requests were for); the companies follow as rows with their own marks. All page-derived strings are set with
 * textContent. */
(function (root) {
  "use strict";
  const CO = root.EGCompanies;
  const PURPOSES = ["ads", "tracking", "recording", "threat"];
  const WORD = {ads: "Ads", tracking: "Tracking", recording: "Recording", threat: "Malware"};
  const ROWS = 3, RING = 6;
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
      const w = el("span", "purpose", c.own && k === "tracking" ? "Disguised tracker" : CO.LABEL[k]);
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

  function threatCallout(companies) {
    const bad = companies.filter((c) => c.threat);
    if (!bad.length) return null;
    const box = el("div", "callout threat-callout");
    box.dataset.state = "threat";
    if (root.EGIcons) box.append(root.EGIcons.icon("threat"));
    const p = el("p");
    const host = el("span", "nowrap", bad.map((c) => c.domain).join(", "));
    p.append(el("strong", "state-text", "Dangerous site stopped. "), host, document.createTextNode(" is on a malware and phishing list."));
    box.append(p);
    return box;
  }

  /** The way into the full list, carrying the request total (#blocked-count). */
  function seeAll(sum, open) {
    const b = el("button", "link see-all");
    b.type = "button";
    const n = el("span", "num", fmt(sum));
    n.id = "blocked-count";
    b.append(document.createTextNode(sum ? "See the full list of " : ""), n, document.createTextNode(" blocked"));
    if (sum && root.EGIcons) b.append(root.EGIcons.icon("arrow"));
    b.hidden = !sum;
    b.addEventListener("click", open);
    return b;
  }

  /**
   * The picture: this page in the middle, a ring for the protection around it, and the blocked companies outside the
   * ring. Up to six marks; more show as "+N" in the last place.
   */
  function orbit(listed, site) {
    const fig = el("div", "orbit");
    fig.setAttribute("aria-hidden", "true");
    const page = el("span", "orbit-page");
    page.append(el("i"), el("i"), el("i"));
    const ring = el("span", "orbit-ring");
    fig.append(ring, page);
    // Only marks that still read at ring size go round the page; "+N" stands for everyone else.
    const marks = root.EGMarks, legible = listed.filter((c) => marks && marks.small(c.name));
    const shown = legible.length >= listed.length ? legible.slice(0, listed.length > RING ? RING - 1 : RING) : legible.slice(0, RING - 1);
    const rest = listed.length - shown.length;
    const slots = shown.length + (rest ? 1 : 0);
    const step = 360 / Math.max(slots, 1);
    const start = slots === 1 ? -45 : -90;
    shown.forEach((c, i) => {
      const m = CO.markNode(c);
      m.className += " orbit-mark";
      m.style.setProperty("--a", `${start + i * step}deg`);
      fig.append(m);
    });
    if (rest) {
      const more = el("span", "mark-tile orbit-mark more", `+${rest}`);
      more.style.setProperty("--a", `${start + shown.length * step}deg`);
      fig.append(more);
    }
    if (site) fig.dataset.site = site;
    return fig;
  }

  function purposeBar(split) {
    const parts = PURPOSES.filter((k) => split[k] > 0);
    if (!parts.length) return null;
    const wrap = el("div", "purpose-split");
    const bar = el("div", "split");
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", "Blocked requests by purpose: " + parts.map((k) => `${fmt(split[k])} ${WORD[k].toLowerCase()}`).join(", "));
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

  function renderPage(box, {companies, sum, split, state, page, open}) {
    const listed = companies.filter((c) => !c.threat);
    const card = el("div", "answer-card");
    const top = el("div", "answer-top");
    const h = el("h1", "answer");
    if (listed.length) {
      h.append(el("span", "big num", fmt(listed.length)), el("span", "words", `${plural(listed.length, "company", "companies")} blocked from tracking you`));
    } else {
      if (root.EGIcons) h.append(root.EGIcons.icon("shield"));
      h.append(el("span", "words solo", "Nothing to block on this page."));
    }
    top.append(h);
    if (listed.length) top.append(orbit(listed, state.site));
    card.append(top);
    const bar = sum ? purposeBar(split) : null;
    if (bar) card.append(bar);
    if (!listed.length && !bar) card.className += " quiet";
    box.append(card);

    const warn = threatCallout(companies);
    if (warn) box.append(warn);

    if (listed.length) {
      const ul = el("ul", "companies");
      ul.setAttribute("aria-label", "Blocked companies");
      // A dangerous site's warning takes the room of all but the first company.
      for (const c of listed.slice(0, warn ? 1 : ROWS)) {
        const li = el("li", "company");
        const main = el("span", "who");
        main.append(el("span", "name", c.name), purposeWords(c));
        const n = el("span", "count num", fmt(c.count));
        n.title = `${fmt(c.count)} ${plural(c.count, "request", "requests")} blocked`;
        li.append(CO.markNode(c), main, n);
        ul.append(li);
      }
      box.append(ul);
    }
    const foot = el("div", "summary-foot");
    foot.append(seeAll(sum, open));
    const tail = warn ? null : sentence(extras(state, page), "Also ");
    if (tail) foot.append(tail);
    box.append(foot);
    const a = allowances(state);
    if (a) box.append(a);
  }

  /** Counts-only builds name no addresses: the purpose rows are all there is. */
  function renderCounts(box, sums, labelOf, state) {
    const total = Object.values(sums).reduce((a, b) => a + b, 0);
    const card = el("div", "answer-card");
    const metric = el("p", "metric focal");
    const value = el("span", "value t-display num", fmt(total));
    value.id = "blocked-count";
    metric.append(value, el("span", "label", `${plural(total, "request", "requests")} blocked on this page`));
    const ul = el("ul", "kinds");
    const entries = Object.entries(sums).filter(([, n]) => n > 0).sort((a, b) => (b[0] === "threats") - (a[0] === "threats") || b[1] - a[1]);
    for (const [id, n] of entries.slice(0, ROWS + (sums.threats > 0 ? 1 : 0))) {
      const li = el("li");
      li.dataset.purpose = id === "threats" ? "threat" : id === "easylist" ? "ads" : id === "replay" ? "recording" : "tracking";
      li.append(el("span", "key"), el("span", "name", labelOf(id)), el("span", "num", fmt(n)));
      ul.append(li);
    }
    card.append(metric, ul);
    box.append(card);
    const a = allowances(state);
    if (a) box.append(a);
  }

  /**
   * Fill #summary. feedback "badge" has no numbers at all; "counts" has numbers by list only; otherwise the address log.
   * open() shows the full list.
   */
  function render(box, {state, page, sums, labelOf, open}) {
    box.replaceChildren();
    if (state.feedback === "badge") {
      const p = el("p", "badge-only");
      p.append(el("span", "words solo", "Blocking is on."), el("span", "label", " Chrome shows this page’s count on the toolbar button."));
      box.append(p, Object.assign(el("span", "", "–"), {id: "blocked-count", hidden: true}));   // no count in this build
      return;
    }
    if (state.feedback === "counts") return renderCounts(box, sums, labelOf, state);
    const blocked = state.blocked || [];
    const companies = CO.group(blocked, state.site);
    const sum = blocked.reduce((n, b) => n + (Number(b.count) || 0), 0);
    renderPage(box, {companies, sum, split: CO.byPurpose(blocked), state, page, open});
  }

  /**
   * Keep the everyday view inside the popup's height budget without scrolling: drop company rows from the bottom
   * (keeping one), then the "Also" sentence, then the legend, as callouts (paused, reduced, a breakage) take room. Every dropped
   * fact is still under "See the full list". `main` is the scrolling element.
   */
  const BUDGET = 520;   // the whole popup, header and footer included (DESIGN.md)
  // Hides, never removes: every call starts from the full summary, so a call made while the popup is still laying out
  // cannot leave it short once the layout settles.
  function fit(box, main) {
    if (!box || !main || !main.clientHeight) return;
    const optional = [...[...box.querySelectorAll(".company")].slice(1).reverse(), ...[".also", ".legend", ".allowed"].map((sel) => box.querySelector(sel))].filter(Boolean);
    for (const n of optional) if (n.dataset.fit === "hidden") { n.hidden = false; delete n.dataset.fit; }
    const chrome = document.body.getBoundingClientRect().height - main.clientHeight;
    const over = () => main.scrollHeight > Math.min(main.clientHeight, BUDGET - chrome) + 1;
    for (const n of optional) { if (!over()) return; if (!n.hidden) { n.hidden = true; n.dataset.fit = "hidden"; } }
  }

  root.EGSummary = Object.freeze({render, fit});
})(globalThis);

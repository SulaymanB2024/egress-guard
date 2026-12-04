/* The popup's answer for this page: who was blocked and what they wanted. Presentation only.
 * Direction "a" names companies first (marks and a sentence); direction "b" measures first (one number, a bar split by
 * purpose, a bar per company). The review picks one; ?d=b selects the second until then.
 * All page-derived strings are set with textContent. */
(function (root) {
  "use strict";
  const CO = root.EGCompanies;
  const PURPOSES = ["ads", "tracking", "recording", "threat"];
  const WORD = {ads: "Ads", tracking: "Tracking", recording: "Recording", threat: "Malware"};
  const ROWS = 3, FACES = 5;
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const plural = (n, one, many) => (n === 1 ? one : many);
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  const direction = () => (document.documentElement.dataset.direction === "b" ? "b" : "a");

  function face(c) {
    const f = el("span", "face", CO.initials(c.name, c.domain));
    f.dataset.purpose = c.threat ? "threat" : c.purposes[0] || "tracking";
    f.setAttribute("aria-hidden", "true");
    return f;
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
  function names(list) {
    const shown = list.slice(0, 2).map((c) => c.name);
    return list.length <= 2 ? shown.join(" and ") : `${shown.join(", ")} and ${fmt(list.length - 2)} more`;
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
    const p = el("p", "also");
    if (!parts.length) return null;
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
    const p = el("p");
    p.append(el("strong", "state-text", "Dangerous site stopped. "), document.createTextNode(`${bad.map((c) => c.domain).join(", ")} is on a malware and phishing list.`));
    box.append(p);
    return box;
  }

  /** The way into the full list, carrying the request total (#blocked-count). */
  function seeAll(sum, open) {
    const b = el("button", "link see-all");
    b.type = "button";
    const n = el("span", "num", fmt(sum));
    n.id = "blocked-count";
    b.append(document.createTextNode(sum ? "See all " : ""), n, document.createTextNode(` blocked ${plural(sum, "request", "requests")}`));
    b.hidden = !sum;
    b.addEventListener("click", open);
    return b;
  }
  function more(rest, open) {
    if (rest <= 0) return null;
    const b = el("button", "link more", `${fmt(rest)} more`);
    b.type = "button";
    b.addEventListener("click", open);
    return b;
  }

  // ---- Direction A: companies first -------------------------------------------------------------------------------
  function renderA(box, s) {
    const {companies, sum, state, page, open} = s;
    const listed = companies.filter((c) => !c.threat);
    const head = el("div", "lead");
    if (listed.length) {
      const faces = el("div", "faces");
      for (const c of listed.slice(0, FACES)) faces.append(face(c));
      if (listed.length > FACES) faces.append(el("span", "face extra", `+${listed.length - FACES}`));
      head.append(faces);
    }
    const h = el("h1", "answer");
    if (listed.length) {
      h.append(el("span", "big num", fmt(listed.length)), el("span", "words", `${plural(listed.length, "company", "companies")} blocked from tracking you here`));
    } else {
      h.append(el("span", "words solo", "Nothing to block on this page."));
    }
    head.append(h);
    box.append(head);
    const warn = threatCallout(companies);
    if (warn) box.append(warn);
    if (listed.length) {
      const ul = el("ul", "companies");
      ul.setAttribute("aria-label", "Blocked companies");
      for (const c of listed.slice(0, ROWS)) {
        const li = el("li", "company");
        const main = el("span", "who");
        main.append(el("span", "name", c.name), purposeWords(c));
        const n = el("span", "count num", fmt(c.count));
        n.title = `${fmt(c.count)} ${plural(c.count, "request", "requests")} blocked`;
        li.append(face(c), main, n);
        ul.append(li);
      }
      box.append(ul);
    }
    const tail = sentence(extras(state, page), "Also ");
    if (tail) box.append(tail);
    box.append(seeAll(sum, open));
    const a = allowances(state);
    if (a) box.append(a);
  }

  // ---- Direction B: measure first ---------------------------------------------------------------------------------
  function renderB(box, s) {
    const {companies, sum, split, state, page, open} = s;
    const metric = el("p", "metric focal");
    const value = el("span", "value t-display num", fmt(sum));
    value.id = "blocked-count";
    if (sum) metric.append(value, el("span", "label", `${plural(sum, "request", "requests")} blocked on this page`));
    else metric.append(el("span", "words solo", "Nothing to block on this page."), Object.assign(value, {className: "sr-only"}));
    box.append(metric);
    const warn = threatCallout(companies);
    if (warn) box.append(warn);
    if (sum) {
      const bar = el("div", "split");
      const parts = PURPOSES.filter((k) => split[k] > 0);
      bar.setAttribute("role", "img");
      bar.setAttribute("aria-label", parts.map((k) => `${fmt(split[k])} ${WORD[k].toLowerCase()}`).join(", "));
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
      box.append(bar, legend);
    }
    const listed = companies.filter((c) => !c.threat);
    if (listed.length) {
      const h = el("h2", "from", `From ${fmt(listed.length)} ${plural(listed.length, "company", "companies")}`);
      const ul = el("ul", "company-bars");
      const max = Math.max(...listed.map((c) => c.count), 1);
      for (const c of listed.slice(0, ROWS)) {
        const li = el("li");
        li.title = `${c.name}: ${c.purposes.map((k) => CO.LABEL[k]).join(", ")}`;
        const track = el("span", "track");
        const fill = el("i");
        fill.dataset.purpose = c.purposes[0] || "tracking";
        fill.style.setProperty("width", `${Math.max(4, 100 * c.count / max)}%`);
        track.append(fill);
        li.append(el("span", "name", c.name), track, el("span", "num", fmt(c.count)));
        ul.append(li);
      }
      box.append(h, ul);
      const m = more(listed.length - ROWS, open);
      if (m) box.append(m);
    }
    const tail = sentence(extras(state, page), "Also ");
    if (tail) box.append(tail);
    const a = allowances(state);
    if (a) box.append(a);
  }

  /** Counts-only builds name no addresses: the purpose rows are all there is. */
  function renderCounts(box, sums, labelOf) {
    const total = Object.values(sums).reduce((a, b) => a + b, 0);
    const metric = el("p", "metric focal");
    const value = el("span", "value t-display num", fmt(total));
    value.id = "blocked-count";
    metric.append(value, el("span", "label", `${plural(total, "request", "requests")} blocked on this page`));
    const ul = el("ul", "kinds");
    for (const [id, n] of Object.entries(sums).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]).slice(0, ROWS)) {
      const li = el("li");
      li.dataset.purpose = id === "threats" ? "threat" : id === "easylist" ? "ads" : id === "replay" ? "recording" : "tracking";
      li.append(el("span", "key"), el("span", "name", labelOf(id)), el("span", "num", fmt(n)));
      ul.append(li);
    }
    box.append(metric, ul);
  }

  /**
   * Fill #summary. feedback "badge" has no numbers at all; "counts" has numbers by list only; otherwise the address log.
   * open() shows the full list.
   */
  function render(box, {state, page, sums, labelOf, open}) {
    box.replaceChildren();
    box.dataset.direction = direction();
    if (state.feedback === "badge") {
      const p = el("p", "badge-only");
      p.append(el("span", "words solo", "Blocking is on."), el("span", "label", " Chrome shows this page’s count on the toolbar button."));
      box.append(p, Object.assign(el("span", "sr-only"), {id: "blocked-count", textContent: "–"}));
      return;
    }
    if (state.feedback === "counts") return renderCounts(box, sums, labelOf);
    const blocked = state.blocked || [];
    const companies = CO.group(blocked, state.site);
    const sum = blocked.reduce((n, b) => n + (Number(b.count) || 0), 0);
    const s = {companies, sum, split: CO.byPurpose(blocked), state, page, open};
    if (direction() === "b") renderB(box, s); else renderA(box, s);
  }

  root.EGSummary = Object.freeze({render, direction});
  // Review builds only: ?d=b shows the second direction.
  try { if (new URLSearchParams(root.location.search).get("d") === "b") document.documentElement.dataset.direction = "b"; } catch {}
})(globalThis);

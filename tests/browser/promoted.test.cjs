"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const {content, settle, parseHTML} = require("./support/content-harness.cjs");
const {isLabel} = require("../../browser/core/promoted.js");

const fragment = (p, markup) => { const node = parseHTML(`<html><body>${markup}</body></html>`).body.children[0]; return node; };
const item = (id, badge = "") => `<li class="feedItem" id="${id}"><div class="card"><div class="image"><img src="x.jpg">${badge}</div><a href="/deal/${id}">A very good deal on headphones</a><button type="button">Vote</button></div></li>`;
const badge = text => `<div class="badge">${text}</div>`;
const grid = (...items) => `<main><ul class="grid">${items.join("")}</ul></main>`;
const open = async (markup, extra = {}) => { const p = await content({markup, promoted: true, ...extra}); p.t.flush(); return p; };
const visible = (p, ...ids) => { for (const id of ids) assert.equal(p.hidden(id), false, `${id} stays`); };
const gone = (p, ...ids) => { for (const id of ids) assert.equal(p.hidden(id), true, `${id} is hidden`); };

test("short standalone labels only", () => {
  for (const s of ["Promoted", " SPONSORED ", "Ad", "Paid content", "Paid Partnership", "Partner Content", "Sponsored by Acme", "Ad · example.com", "Sponsored results"]) assert.equal(isLabel(s), true, s);
  for (const s of ["Promoted to manager", "ad", "Add", "Sponsored runners raise record sum", "Presented by Dr. Lee", "Promotions", "Sponsorship"]) assert.equal(isLabel(s), false, s);
});

test("labelled cards are hidden whole, without a bar, and neighbours stay", async () => {
  const p = await open(grid(item("a", badge("Promoted")), item("b"), item("c", badge("<span>Sponsored</span>")), item("d"),
    item("e", `<i aria-label="Sponsored"></i>`), `<li class="feedItem" data-promoted="true" id="f"><img src="y"><a href="/f">Another offer entirely</a></li>`,
    `<li class="feedItem" data-promoted="false" id="g"><img src="y"><a href="/g">Another offer entirely</a></li>`));
  gone(p, "a", "c", "e", "f"); visible(p, "b", "d", "g");
  assert.equal(p.doc.querySelectorAll("egress-guard-hidden[data-eg-page-ui]").length, 0);
});

test("articles, headlines, filters, forms and whole feeds are kept", async () => {
  const cases = [
    grid(item("k"), item("x", badge("Promoted to manager")), item("y")),
    `<ul class="filters"><li class="f" id="k"><a href="?s=1">Sponsored</a></li><li class="f"><a href="?s=2">Newest</a></li><li class="f"><a href="?s=3">Popular</a></li></ul>`,
    `<nav>${grid(item("k", badge("Sponsored")), item("x"), item("y"))}</nav>`,
    `<main><article id="k"><h1>How sponsorship works</h1>${badge("Sponsored content")}<img src="x"><a href="/o">Read more about our sponsors</a></article><article class="r"><a href="/r">Related story here</a></article></main>`,
    `<form><div class="row" id="k">${badge("Promoted")}<img src="x"><input type="text"><a href="/p">Delivery option details</a></div><div class="row"><a href="/q">q</a></div><div class="row"><a href="/r">r</a></div></form>`,
    `<main id="k">${badge("Sponsored")}<img src="x"><a href="/a">A long headline for this page</a></main>`,
    grid(...["k", "b", "c", "d", "e", "f", "g", "h"].map(id => item(id, badge("Sponsored")))),
  ];
  for (const markup of cases) visible(await open(markup), "k");
});

test("a Sponsored heading takes its own short block", async () => {
  const p = await open(`<div><section id="ads"><h2>Sponsored</h2><a href="/1"><img src="1">One product</a><a href="/2"><img src="2">Two product</a></section><section id="news"><h2>News</h2><a href="/3"><img src="3">Three</a><a href="/4">Four</a></section></div>`);
  gone(p, "ads"); visible(p, "news");
});

test("cards added while scrolling are hidden; off switch, pause and restore are respected", async () => {
  const p = await open(grid(item("a"), item("b"), item("c")));
  const list = p.doc.querySelector("ul.grid");
  const late = fragment(p, item("late", badge("Promoted")));
  list.append(late);
  p.t.emit([{type: "childList", target: list, addedNodes: [late], removedNodes: []}]); p.t.flush();
  gone(p, "late");
  await p.send({type: "restore-page"}); p.t.flush();
  visible(p, "late");
  await p.send({type: "resume"}); p.t.flush();
  gone(p, "late");
  p.api.semanticRestore(); p.t.flush();
  visible(p, "late");
  await p.send({type: "resume"}); p.t.flush();
  await p.send({type: "generic", on: false}); await settle(); p.t.flush();
  visible(p, "late");
});

test("a site with cleaning switched off or paused keeps its promoted cards", async () => {
  const p = await content({markup: "", promoted: true});
  await p.send({type: "generic", on: false});
  const main = fragment(p, grid(item("a", badge("Promoted")), item("b"), item("c")));
  p.doc.body.append(main);
  p.t.emit([{type: "childList", target: p.doc.body, addedNodes: [main], removedNodes: []}]); p.t.flush();
  visible(p, "a");
});

test("a Sponsored label written with a separator matches in any casing", () => {
  for (const s of ["Sponsored · Acme", "SPONSORED | Acme"]) assert.equal(isLabel(s), true, s);
});

test("initials, a Promoted section heading and a sponsor note inside a post are kept", async () => {
  const cases = [
    grid(item("k", badge("AD")), item("x"), item("y")),
    `<div><section id="k"><h3>Promoted</h3><a href="/1"><img src="1">Leicester City</a><a href="/2"><img src="2">Ipswich Town</a></section></div>`,
    `<div><div id="k"><p>Our release notes explain every change in this version at some length.</p><h2>Sponsored by Acme</h2><a href="/1"><img src="1">Acme</a><a href="/2">Docs</a></div></div>`,
  ];
  for (const markup of cases) visible(await open(markup), "k");
});

test("a reused card comes back when its badge is only switched off", async () => {
  const p = await open(grid(item("a", badge("Promoted")), item("b"), item("c")));
  gone(p, "a");
  const mark = p.doc.querySelector("#a .badge");
  mark.setAttribute("hidden", "");
  mark.getClientRects = () => []; // what a browser reports for a hidden element
  p.t.emit([{type: "attributes", target: mark, attributeName: "hidden", addedNodes: [], removedNodes: []}]); p.t.flush();
  visible(p, "a");
});

test("a card the native classifier also knows closes up without a bar", async () => {
  const card = (id, badge = "") => `<li class="c" id="${id}">${badge}<img src="x.gif"><a href="/d/${id}">A very good deal number ${id}</a></li>`;
  const p = await open(`<main><ul>${[1,2,3,4,5,6].map(i => card(`n${i}`, i % 3 === 2 ? `<div class="badge">Promoted</div>` : "")).join("")}</ul></main>`, {generic: true});
  gone(p, "n2", "n5"); visible(p, "n1", "n3");
  assert.equal(p.doc.querySelectorAll("egress-guard-hidden[data-eg-page-ui]").length, 0);
});

test("an ad slot inside a block of stories never takes the stories with it", async () => {
  const story = n => `<li><a href="/s${n}"><img src="x">A long enough headline for story ${n}</a></li>`;
  const chunk = (id, slot) => `<div class="chunk" id="${id}"><ul>${story(id + 1)}${story(id + 2)}${story(id + 3)}</ul><aside class="side">${slot}</aside></div>`;
  for (const slot of [`<div role="complementary" aria-label="Advertisement"></div>`, `<div>Advertisement</div>`, `<div aria-label="Sponsored"></div>`, `<div class="badge">Sponsored</div>`]) {
    visible(await open(`<main><div class="feed">${chunk("a", slot)}${chunk("b", "")}${chunk("c", "")}</div></main>`), "a", "b", "c");
  }
});

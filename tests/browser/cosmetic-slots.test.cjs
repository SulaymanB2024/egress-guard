"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const H = require("./support/content-harness.cjs"), C = require("../../browser/core/cosmetic.js");
const {compileCosmetics} = require("../../scripts/lib/cosmetic-compiler.cjs");
const page = (options = {}) => H.content({generic: true, semantic: false, data: compileCosmetics(["##.simple-ad", C.reviewedSiteRules()]), ...options});
const mutate = (p, target, type = "attributes", extra = {}) => { p.t.emit([{type, target, ...extra}]); p.t.flush(); };

test("dedicated ad frame recognition uses the actual hostname, never a substring in an ordinary embed", () => {
  const d = H.parseHTML('<html><body><iframe id="ad" src="https://sub.doubleclick.net/ad"></iframe><iframe id="query" src="https://video.example/embed?ref=doubleclick.net"></iframe><iframe id="suffix" src="https://doubleclick.net.example/embed"></iframe><iframe id="google_ads_iframe_1" src="about:blank"></iframe></body></html>');
  assert.equal(C.adFrame(d.getElementById("ad")), true);
  assert.equal(C.adFrame(d.getElementById("query")), false);
  assert.equal(C.adFrame(d.getElementById("suffix")), false);
  assert.equal(C.adFrame(d.getElementById("google_ads_iframe_1")), true);
  assert.ok(C.GENERIC_SELECTORS.length <= C.MAX_SELECTORS);
  assert.ok(!C.GENERIC_SELECTORS.some(s => s.startsWith('iframe[src*=')));
});

test("collapse a reserved ad-only outer box through an intermediate wrapper, with no replacement row", async () => {
  const p = await page({markup: '<div id="reserve" style="min-height:250px"><div><iframe id="ad" src="https://sub.doubleclick.net/ad"></iframe></div><span>Advertisement</span></div><p id="story">Keep the article</p>'});
  p.t.flush();
  assert.equal(p.hidden("reserve"), true);
  assert.equal(p.hidden("story"), false);
  assert.equal(H.walk(p.doc, n => n.localName === "egress-guard-hidden").length, 0);
  await p.send({type: "restore-page"}); assert.equal(p.hidden("reserve"), false);
  await p.send({type: "resume"}); p.t.flush(); assert.equal(p.hidden("reserve"), true);
  await p.send({type: "generic", on: false}); assert.equal(p.hidden("reserve"), false);
});

test("do not collapse an ad's surrounding content grid, valid iframe, or commerce controls", async () => {
  const p = await page({markup: '<div id="grid" style="min-height:300px"><div><iframe id="ad" src="https://sub.doubleclick.net/ad"></iframe></div><div id="organic"></div></div><div id="login" style="height:240px"><iframe id="legit" src="https://auth.example/login?ad=doubleclick.net"></iframe></div><div id="commerce" style="min-height:250px"><iframe src="https://sub.doubleclick.net/ad"></iframe><button>Add to cart</button></div>'});
  p.t.flush();
  assert.equal(p.hidden("ad"), true);
  for (const id of ["grid", "organic", "login", "legit", "commerce"]) assert.equal(p.hidden(id), false, id);
});

test("an ad-only sticky box can contain a close button; a newly inserted account control releases it", async () => {
  const p = await page({markup: '<div id="sticky" style="height:90px"><iframe src="https://sub.doubleclick.net/ad"></iframe><button type="button" aria-label="Close ad">Close</button></div>'});
  p.t.flush(); assert.equal(p.hidden("sticky"), true);
  const box = p.doc.getElementById("sticky"), input = p.doc.createElement("input"); box.append(input);
  mutate(p, box, "childList", {addedNodes: [input]}); assert.equal(p.hidden("sticky"), false);
});

test("reviewed named reservations hide only when ad-only, never on another site or after content is inserted", async () => {
  const markup = '<div id="taboola" class="gnt_tb gnt_tbb" style="min-height:400px">Advertisement</div><div id="other" class="gnt_tb gnt_tbr"><iframe src="https://payment.example/checkout"></iframe></div>';
  const p = await page({host: "www.usatoday.com", markup}); p.t.flush();
  assert.equal(p.hidden("taboola"), true); assert.equal(p.hidden("other"), false);
  const slot = p.doc.getElementById("taboola"); slot.textContent = "An actual article"; mutate(p, slot, "characterData");
  assert.equal(p.hidden("taboola"), false);
  const elsewhere = await page({host: "another.example", markup}); elsewhere.t.flush(); assert.equal(elsewhere.hidden("taboola"), false);
});

test("observed publisher vendor and sticky reservations collapse without touching editorial embeds", async () => {
  const fox = await page({host: "www.foxnews.com", markup: '<div class="vendor-unit" id="blank" style="min-height:600px">Advertisement</div><div class="vendor-unit" id="video"><iframe src="https://video.example/player"></iframe></div>'});
  fox.t.flush(); assert.equal(fox.hidden("blank"), true); assert.equal(fox.hidden("video"), false);
  const today = await page({host: "www.usatoday.com", markup: '<aside class="gnt_x__c gnt_x__bvd" id="sticky" style="height:60px">Advertisement - scroll to continue</aside><div id="news-player" class="gnt_em_vp_c"><video></video></div>'});
  today.t.flush(); assert.equal(today.hidden("sticky"), true); assert.equal(today.hidden("news-player"), false);
});

test("AOL's measured banner reservation may collapse in a header without suppressing its navigation", async () => {
  const p = await page({host: "www.aol.com", markup: '<header><div id="m-banner-bannerAd" style="height:102px">Advertisement</div><nav><a id="news" href="/news">News</a></nav></header>'});
  p.t.flush(); assert.equal(p.hidden("m-banner-bannerAd"), true); assert.equal(p.hidden("news"), false);
});

test("NPR's measured empty sponsor-message reservations collapse without hiding a story", async () => {
  const p = await page({host: "www.npr.org", markup: '<aside class="ad-wrap" id="ad-centerstage-wrap" style="min-height:250px">Sponsor Message</aside><article id="story"><h1>Story</h1><p>Keep reading.</p></article>'});
  p.t.flush(); assert.equal(p.hidden("ad-centerstage-wrap"), true); assert.equal(p.hidden("story"), false);
});

test("reviewed reservations ignore only actual hidden automatic review rows, not their contents or manual/user-revealed rows", async () => {
  const shell = (id, cls, text = "Advertisement", extra = "") => `<div id="${id}" data-component="advertisement-block"><div id="${id}-leaf" class="${cls}">${text}</div><span class="transient">Wait for content</span>${extra}</div>`;
  const p = await page({host: "www.bbc.com", data: compileCosmetics([C.reviewedSiteRules(), "bbc.com##.auto-leaf"]),
    rules: [{id: "manual", kind: "cosmetic", selector: ".manual-leaf"}], markup:
      shell("owned", "auto-leaf") + shell("manual", "manual-leaf") +
      shell("editorial", "auto-leaf", "Keep this story") + shell("lookalike", "auto-leaf", "Advertisement", '<egress-guard-hidden data-eg-page-ui=""></egress-guard-hidden>')});
  p.t.flush();
  for (const id of ["owned", "manual", "editorial", "lookalike"]) { assert.equal(p.hidden(id), false); assert.equal(p.hidden(`${id}-leaf`), true); }
  for (const n of H.walk(p.doc, n => n.className === "transient")) n.remove();
  mutate(p, p.doc.body, "childList");
  assert.equal(p.hidden("owned"), true, "a hidden list leaf may not perpetuate an empty ad reservation");
  for (const id of ["manual", "editorial", "lookalike"]) assert.equal(p.hidden(id), false, id);
  const control = p.doc.createElement("form"); p.doc.getElementById("owned-leaf").append(control);
  mutate(p, p.doc.getElementById("owned-leaf"), "childList", {addedNodes: [control]});
  assert.equal(p.hidden("owned"), false); assert.equal(p.hidden("owned-leaf"), false, "underlying controls are still checked");
  control.remove(); mutate(p, p.doc.body, "childList"); assert.equal(p.hidden("owned"), true);
  await p.send({type: "restore-page"});
  assert.equal(p.hidden("owned"), false); assert.equal(p.hidden("owned-leaf"), false); assert.equal(p.hidden("manual-leaf"), false);
  assert.equal(H.walk(p.doc, n => n.localName === "egress-guard-hidden").length, 1, "only the page-supplied lookalike remains");
});

test("new measured empty-only scopes retain exact exceptions and do not hide content or unrelated custom elements", async () => {
  const bbc = await page({host: "www.bbc.com", data: compileCosmetics([C.reviewedSiteRules(), 'bbc.com#@#[data-component="advertisement-block"]']), markup: '<div id="exempt" data-component="advertisement-block">Advertisement</div>'});
  bbc.t.flush(); assert.equal(bbc.hidden("exempt"), false);
  for (const [host, cls] of [["www.bonappetit.com", "ad-stickymidcontent"], ["www.buzzfeed.com", "js-ad-placement ad-inline"]]) {
    const p = await page({host, markup: `<div class="${cls}" id="blank"><span>Advertisement</span></div><div class="${cls}" id="story"><article>Keep recipes</article></div><div class="${cls}" id="unknown"><product-widget></product-widget></div><div class="${cls}" id="purchase"><a href="/checkout">Checkout</a></div>`});
    p.t.flush(); assert.equal(p.hidden("blank"), true);
    for (const id of ["story", "unknown", "purchase"]) assert.equal(p.hidden(id), false, `${host} ${id}`);
  }
});

test("shadow admission is exact to the reviewed site, component root and selector", () => {
  assert.ok(C.isShadowSite("www.msn.com"));
  assert.equal(C.isShadowSite("msn.com.example"), false);
  assert.deepEqual(C.shadowRule("www.msn.com", "cs-responsive-feed-layout", "#displayAdCard"), {paid: false, collapseHost: false, structure: "native-card"});
  assert.equal(C.shadowRule("www.msn.com", "cs-feed-layout", 'cs-responsive-card[id^="nativead"]').structure, "native-card");
  assert.equal(C.shadowRule("www.msn.com", "document", ".consumption-page-banner-wrapper").structure, "msn-banner");
  assert.equal(C.shadowRule("msn.com.example", "document", ".consumption-page-banner-wrapper"), null);
  assert.equal(C.shadowRule("www.rottentomatoes.com", "document", "aside.adColumn").structure, "rt-slot");
  assert.equal(C.shadowRule("rottentomatoes.com.example", "document", "aside.adColumn"), null);
  assert.equal(C.shadowRule("www.msn.com", "unknown-component", "#displayAdCard"), null);
  assert.equal(C.shadowRule("another.example", "cs-responsive-feed-layout", "#displayAdCard"), null);
  assert.equal(C.shadowRule("www.msn.com", "me-stripe-tile", ".me-stripe-tile-content:has(a[href*=\"?\"] .me-stripe-title-subtitle)"), null);
});

test("measured repeated reservations are scoped, bounded, empty-only and reversible", async () => {
  const css = C.cssSelectors();
  for (const selector of ["div.slide-ad-wrapper", "section.tp-display-ad", 'div[class^="AdsSpacer-"]', "div.ad.ad--hero.should-hold-space", "div.ad-slot-top", "div[data-ad-unit]"])
    assert.ok(!css.some(s => s.startsWith(selector)), `${selector} cannot bypass runtime protection through global CSS`);
  assert.ok(!css.some(s=>s.includes("grid-layout--adrail")), "mixed editorial/ad-rail grid is not an ad slot");
  const repeated = Array.from({length: 32}, (_, i) => `<div class="slide-ad-wrapper" id="blank-${i}" style="height:58px">Advertisement</div>`).join("");
  const markup = repeated + '<div class="slide-ad-wrapper" id="editorial">Keep this recipe</div><div class="slide-ad-wrapper" id="media"><img src="/recipe.jpg"></div><div class="slide-ad-wrapper" id="navigation" role="navigation"><span>Account route</span></div><div class="slide-ad-wrapper" id="edit"><div contenteditable>Draft</div></div><div class="slide-ad-wrapper" id="dialog"><div role="dialog">Payment</div></div>';
  const p = await page({host: "www.foodnetwork.com", markup}); p.t.flush();
  for (let i = 0; i < 32; i++) assert.equal(p.hidden(`blank-${i}`), true);
  for (const id of ["editorial", "media", "navigation", "edit", "dialog"]) assert.equal(p.hidden(id), false, id);
  const unrelated = await page({host: "another.example", markup: repeated}); unrelated.t.flush();
  assert.equal(unrelated.hidden("blank-0"), false);
  await p.send({type: "restore-page"}); assert.equal(p.hidden("blank-31"), false);
});

test("a reviewed empty slot can collapse its exclusive reserved-height ancestor", async () => {
  const data = compileCosmetics([C.reviewedSiteRules()]);
  const p = await page({host:"www.epicurious.com", data, markup:'<div id="reserved" class="ad should-hold-space" style="min-height:100px"><div id="ad" class="ad__slot--mid-content">Advertisement</div></div><div id="mixed" style="min-height:100px"><div class="ad__slot--mid-content">Advertisement</div><a href="/signin">Sign in</a></div><div id="hero" class="ad should-hold-space" style="min-height:90px"><div class="ad__slot--hero"></div></div>'});
  assert.equal(p.hidden("reserved"),true); assert.equal(p.hidden("mixed"),false); assert.equal(p.hidden("hero"),false);
  const parent=p.doc.getElementById("reserved"), story=p.doc.createElement("h2"); story.textContent="New recipe"; parent.append(story);
  mutate(p,parent,"childList",{addedNodes:[story]}); assert.equal(p.hidden("reserved"),false);
  story.remove(); mutate(p,parent,"childList",{removedNodes:[story]}); assert.equal(p.hidden("reserved"),true);
  const anchor=p.doc.getElementById("ad"); anchor.className="ordinary"; mutate(p,anchor,"attributes",{attributeName:"class"}); assert.equal(p.hidden("reserved"),false);
  await p.send({type:"generic",on:false}); p.t.flush(); assert.equal(p.hidden("reserved"),false);
});

test("Bon Appetit retains the measured header-dependent outer spacing", async () => {
  const p=await page({host:"www.bonappetit.com",markup:'<div id="outer" style="min-height:100px"><div id="slot" class="AdsSpacer-Fixture">Advertisement</div></div>'});
  assert.equal(p.hidden("slot"),true);assert.equal(p.hidden("outer"),false);
});

test("imported selectors cannot hide links in navigation/header or named account, search and purchase controls", async () => {
  const data = compileCosmetics(["##.ambiguous", "nbcnews.com##.ambiguous"]);
  const p = await page({host: "www.nbcnews.com", data, markup: '<header><div class="ambiguous" id="header-links"><a href="/section">News</a></div></header><div role="navigation"><span class="ambiguous" id="nav-links">Sports</span></div><div class="ambiguous" id="login"><a href="/account/signin">Continue</a></div><div class="ambiguous" id="cart"><a role="button" aria-label="Add to cart">Buy</a></div><div class="ambiguous" id="search"><a href="/search?q=">Find</a></div><div class="ambiguous" id="ad">Paid placement</div>'});
  p.t.flush();
  for (const id of ["header-links", "nav-links", "login", "cart", "search"]) assert.equal(p.hidden(id), false, id);
  assert.equal(p.hidden("ad"), true);
});

test("a built-in CSS slot never gets a second imported-rule replacement row", async () => {
  const data = compileCosmetics(["##.ad-slot", "publisher.example##.ad-slot"]);
  const p = await page({data, markup: '<div class="ad-slot" id="slot">An advertisement creative</div>'});
  p.t.flush();
  assert.equal(H.walk(p.doc, n => n.localName === "egress-guard-hidden").length, 0);
  assert.ok(p.api.status().generic.on, "native CSS remains the owner of hiding this slot");
});

test("inferred reservations cannot acquire unknown components, unrelated skeletons, backgrounds or generic controls", async () => {
  const frame = '<iframe src="https://sub.doubleclick.net/ad"></iframe>';
  const markup = `<div id="unknown" style="height:250px"><div class="ad-spacer">${frame}<checkout-widget></checkout-widget></div></div><div id="marked" class="ad-spacer" style="height:250px">${frame}<div id="skeleton"></div></div><div id="art" style="height:250px;background-image:url(/weather-map.png)">${frame}</div><div id="generic-close" style="height:250px">${frame}<button type="button" aria-label="Close">Close</button></div><div id="ad-close" style="height:250px">${frame}<button type="button" aria-label="Close ad">Close</button></div>`;
  const p = await page({markup}); p.t.flush();
  for (const id of ["unknown", "marked", "art", "generic-close"]) assert.equal(p.hidden(id), false, id);
  assert.equal(p.hidden("ad-close"), true, "explicit ad-only dismiss remains collapsible");
});

test("appearance and large sibling/text bounds fail closed without reading an unbounded label", async () => {
  const p = await page({markup: '<div id="box" style="height:250px"><iframe src="https://sub.doubleclick.net/ad"></iframe></div>'}); p.t.flush();
  assert.equal(p.hidden("box"), true);
  const box = p.doc.getElementById("box"); box.style.setProperty("background-image", "url(/weather-map.png)");
  mutate(p, box); assert.equal(p.hidden("box"), false);
  const q = await page({markup: '<div id="huge" style="height:250px"><iframe src="https://sub.doubleclick.net/ad"></iframe>' + '<span>Advertisement</span>'.repeat(161) + '</div>'}); q.t.flush();
  assert.equal(q.hidden("huge"), false);
  const r = await page({markup: '<div id="text" style="height:250px"><iframe src="https://sub.doubleclick.net/ad"></iframe><span>' + ' '.repeat(2049) + 'Advertisement</span></div>'}); r.t.flush();
  assert.equal(r.hidden("text"), false);
});

test("automatic procedural projection protects essential-link ancestors and unknown shadow content", async () => {
  const data = compileCosmetics(['publisher.example#?#.badge:has-text(Sign in)', 'publisher.example#?#.label:has-text(Sponsored):upward(1)']);
  const p = await page({data, markup: '<a href="/account/signin"><span class="badge" id="label">Sign in</span></a><div class="offer" id="ordinary"><span class="label">Sponsored</span></div>'});
  const host = p.doc.createElement("div"), label = p.doc.createElement("span"); host.id = "open-host"; label.className = "label"; label.textContent = "Sponsored";
  host.append(label); host.attachShadow({mode: "open"}).append(p.doc.createElement("form")); p.doc.body.append(host);
  const slotted = p.doc.createElement("div"), child = p.doc.createElement("span"); child.id = "slotted-label"; child.className = "badge"; child.textContent = "Sign in";
  slotted.append(child); slotted.attachShadow({mode: "open"}).append(p.doc.createElement("nav")); p.doc.body.append(slotted);
  mutate(p, p.doc.body, "childList", {addedNodes: [host, slotted]});
  assert.equal(p.hidden("label"), false); assert.equal(p.hidden("open-host"), false); assert.equal(p.hidden("ordinary"), true);
  assert.equal(p.hidden("slotted-label"), false);
});

test("the measured KHOU reservation collapses only while they hold nothing but an ad shell", async () => {
  for (const [host, cls] of [["www.khou.com", "universal-ad__ad"]]) {
    const p = await page({host, markup: `<header><div class="${cls}" id="blank"><div class="wrap"></div></div></header><div class="${cls}" id="used"><div><a href="/story">A story</a></div></div>`});
    p.t.flush();
    assert.equal(p.hidden("blank"), true, host);
    assert.equal(p.hidden("used"), false, host);
  }
});

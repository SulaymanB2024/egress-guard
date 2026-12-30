"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const H = require("./support/content-harness.cjs");
const C = require("../../browser/core/cosmetic.js");
const compiler = require("../../scripts/lib/cosmetic-compiler.cjs");
const data = (...extra) => compiler.compileCosmetics([C.reviewedSiteRules(), ...extra]);
const hidden = node => node.style.getPropertyValue("display") === "none";
const fixture = options => H.content({host: "www.msn.com", generic: true, semantic: false, data: data(), ...options});
function el(doc, tag, {id, cls, text, href} = {}) {
  const n = doc.createElement(tag);
  if (id) n.id = id;
  if (cls) n.className = cls;
  if (text) n.textContent = text;
  if (href) n.setAttribute("href", href);
  return n;
}
const attach = (doc, tag) => { const host = el(doc, tag); return {host, root: host.attachShadow({mode: "open"})}; };
function card(doc, id, mode = "open", text = "Advertisement") {
  const n = el(doc, "cs-responsive-card", {id});
  if (mode) { const scope = n.attachShadow({mode}); if (text) scope.append(el(doc, "div", {text})); }
  return n;
}
function tile(doc, label = "Ad") {
  const t = attach(doc, "me-stripe-tile"), content = el(doc, "div", {cls: "me-stripe-tile-content"}), link = el(doc, "a", {href: "https://partner.example/deal"});
  const subtitle = el(doc, "span", {cls: "me-stripe-title-subtitle", text: label});
  link.append(el(doc, "span", {text: "Partner"}), subtitle); content.append(link); t.root.append(el(doc, "style", {text: ".tile{}"}), content);
  return {...t, content, link, subtitle};
}
function river(doc, label = "Sponsored Content") {
  const t = attach(doc, "above-river-block"), view = attach(doc, "views-native-ad"), paidCard = attach(doc, "responsive-views-ad-card");
  const wrapper = el(doc, "div"), heading = el(doc, "h2", {cls: "heading c4", text: label}), container = el(doc, "div", {cls: "native-ad-container native-ad-multi"});
  const leaf = card(doc, "river-1-cms", "open", "Partner offer");
  leaf.setAttribute("role", "article");
  leaf.shadowRoot.append(el(doc, "a", {href: "https://partner.example/offer", text: "View offer"}));
  view.host.className = "fetched";
  paidCard.root.append(leaf); container.append(paidCard.host); view.root.append(el(doc, "style"), container); wrapper.append(heading, view.host);
  t.root.append(el(doc, "style"), wrapper);
  return {...t, wrapper, heading, view, paidCard, leaf};
}
function denseRiver(doc, padding = 110, modifier = "c4") {
  const t = river(doc), container = t.view.root.querySelector(".native-ad-container"), leaves = [];
  t.heading.className = `heading ${modifier}`;
  t.heading.textContent = "Sponsored Content "; // measured trailing framework whitespace
  for (const child of [...container.children]) child.remove();
  for (let index = 0; index < 3; index++) {
    const paid = attach(doc, "responsive-views-ad-card"), leaf = card(doc, `river-${index}`, "open", "");
    leaf.setAttribute("role", "article");
    const content = el(doc, "div", {cls: "content-card-container"});
    content.append(el(doc, "img"), el(doc, "span", {cls: "attribution", text: "Partner"}),
      el(doc, "a", {cls: "heading", href: "https://partner.example/offer", text: "A paid partner's offer"}), el(doc, "span", {text: "Sponsored"}));
    // Real Dec 6 cards have 241/241/245 composed nodes, including framework
    // markup. Keep similar density without copying public ads or their URLs.
    for (let i = 0; i < padding; i++) { const span = el(doc, "span"); span.append(doc.createTextNode(" ")); content.append(span); }
    leaf.shadowRoot.append(content); paid.root.append(leaf); container.append(paid.host); leaves.push(leaf);
  }
  return {...t, leaves};
}
function denseNative(doc, id = "nativead-paid", label = "Sponsored", padding = 100) {
  const n = card(doc, id, "open", ""), content = el(doc, "div", {cls: "content-card-container"});
  n.setAttribute("role", "article");
  const disclosure = el(doc, "a", {cls: "ad-label", href: "https://partner.example/about", text: label});
  content.append(el(doc, "img"), el(doc, "a", {cls: "heading", href: "https://partner.example/offer", text: "A partner's offer"}));
  for (let i = 0; i < padding; i++) { const span = el(doc, "span"); span.append(doc.createTextNode(" ")); content.append(span); }
  content.append(disclosure); n.shadowRoot.append(content); return {node: n, content, disclosure};
}
function mutation(p, target, type = "childList", more = {}) { p.t.emit([{target, type, ...more}]); p.t.flush(); }
function add(p, ...nodes) { p.doc.body.append(...nodes); mutation(p, p.doc.body, "childList", {addedNodes: nodes}); }

test("only exact reviewed MSN open-root pairs collapse proven empty reservations", async () => {
  const p = await fixture({data: data("msn.com##.arbitrary-ad\n##.generic-ad")}), d = p.doc;
  const feed = attach(d, "cs-responsive-feed-layout"), entry = attach(d, "entry-point"), view = attach(d, "views-native-ad"), wrong = attach(d, "unrelated-component");
  const blank = card(d, "displayAdCard"), native = card(d, "nativead-river-1", "open", ""), closed = card(d, "nativead-closed", "closed", ""), unknown = card(d, "nativead-unknown", null);
  const editorial = card(d, "nativead-editorial", "open", "Keep this ordinary story"), fake = el(d, "div", {id: "displayAdCard", text: "Editorial"});
  const banner = el(d, "div", {cls: "ad-banner-wrapper", text: "Advertisement"}), container = el(d, "div", {cls: "native-ad-container", text: "Advertisement"});
  const wrongCard = card(d, "displayAdCard"), arbitrary = el(d, "div", {cls: "arbitrary-ad generic-ad", text: "Keep"});
  blank.style.setProperty("display", "grid", "important");
  feed.root.append(blank, native, closed, unknown, editorial, fake, arbitrary); entry.root.append(banner); view.root.append(container); wrong.root.append(wrongCard);
  add(p, feed.host, entry.host, view.host, wrong.host);
  for (const n of [blank, native, banner, container]) assert.equal(hidden(n), true, n.localName + n.id + n.className);
  for (const n of [closed, unknown, editorial, fake, wrongCard, arbitrary]) assert.equal(hidden(n), false, n.localName + n.id + n.className);
  assert.equal(p.api.status().hidden, 4);
  assert.equal(H.walk(d, n => n.localName === "egress-guard-hidden").length, 0, "no replacement UI rows");
  await p.send({type: "restore-page"});
  assert.equal(blank.style.getPropertyValue("display"), "grid");
  assert.equal(blank.style.getPropertyPriority("display"), "important");
  assert.equal(p.api.status().imported.shadowRoots, 0);
  await p.send({type: "resume"}); p.t.flush(); assert.equal(hidden(blank), true);
});

test("nested open roots are observed and an acquired control or content releases a hidden shell", async () => {
  const p = await fixture(), d = p.doc, outer = attach(d, "site-component"), feed = attach(d, "cs-responsive-feed-layout"), blank = card(d, "displayAdCard", "open", "");
  const observed = new Set(), observe = p.t.MutationObserver.prototype.observe;
  p.t.MutationObserver.prototype.observe = function (target, options) { observed.add(target); return observe.call(this, target, options); };
  outer.root.append(feed.host); feed.root.append(blank); add(p, outer.host);
  assert.ok(observed.has(outer.root) && observed.has(feed.root) && observed.has(blank.shadowRoot));
  assert.equal(hidden(blank), true);
  const signIn = el(d, "a", {href: "/signin", text: "Sign in"}); blank.shadowRoot.append(signIn);
  mutation(p, blank.shadowRoot, "childList", {addedNodes: [signIn]}); assert.equal(hidden(blank), false);
  signIn.remove(); mutation(p, blank.shadowRoot, "childList", {removedNodes: [signIn]}); assert.equal(hidden(blank), true);
  const late = card(d, "nativead-river-late", "open", "Advertisement"); feed.root.append(late);
  mutation(p, feed.root, "childList", {addedNodes: [late]}); assert.equal(hidden(late), true, "late nested root discovered through observer");
  feed.host.remove(); mutation(p, outer.root, "childList", {removedNodes: [feed.host]});
  assert.equal(hidden(blank), false); assert.equal(hidden(late), false); assert.equal(p.api.status().hidden, 0);
});

test("native feed cards require an empty shell or the card's own paid disclosure", async () => {
  const p = await fixture(), d = p.doc, feed = attach(d, "cs-feed-layout");
  const paid = card(d, "nativead-river-2", "open", "A product placement"), ordinary = card(d, "nativead-editorial", "open", "An ordinary story");
  const label = el(d, "span", {cls: "ad-label", text: "Sponsored"});
  paid.shadowRoot.append(label, el(d, "a", {href: "https://partner.example/item", text: "View offer"}));
  feed.root.append(paid, ordinary); add(p, feed.host);
  assert.equal(hidden(paid), true); assert.equal(hidden(ordinary), false);
  label.textContent = "News"; mutation(p, label, "characterData");
  assert.equal(hidden(paid), false, "revalidate the disclosure");
  label.textContent = "Sponsored"; const login = el(d, "a", {href: "/signin", text: "Sign in"}); paid.shadowRoot.append(login);
  mutation(p, paid.shadowRoot, "childList", {addedNodes: [login]}); assert.equal(hidden(paid), false);
});

test("a simple MSN banner keeps its prior empty-shell collapse and restores on content", async () => {
  const p = await fixture(), d = p.doc, banner = el(d, "div", {cls: "consumption-page-banner-wrapper", text: "Advertisement"});
  add(p, banner); assert.equal(hidden(banner), true);
  const story = el(d, "h2", {text: "Real article"}); banner.append(story); mutation(p, banner, "childList", {addedNodes: [story]});
  assert.equal(hidden(banner), false);
});

test("RT's measured open ad-unit wrappers collapse without consuming neighboring content or links", async () => {
  const p = await fixture({host: "www.rottentomatoes.com"}), d = p.doc;
  const top = el(d,"div",{id:"header_and_leaderboard"}), wrap = el(d,"div",{id:"top_leaderboard_wrapper",cls:"leaderboard_wrapper"}), unit = attach(d,"ad-unit");
  const label = el(d,"a",{cls:"hide",text:"Advertise With Us"}); unit.root.append(el(d,"style"), label); wrap.append(unit.host); top.append(wrap);
  const rail = el(d,"aside",{cls:"adColumn"}), railWrap = el(d,"div",{cls:"adColumn__content"}), railUnit = attach(d,"ad-unit");
  railUnit.root.append(el(d,"a",{text:"Advertise With Us"})); railWrap.append(railUnit.host); rail.append(railWrap);
  const mixed = el(d,"aside",{cls:"adColumn"}), mixedWrap = el(d,"div",{cls:"adColumn__content"}), mixedUnit = attach(d,"ad-unit");
  mixedUnit.root.append(el(d,"a",{text:"Advertise With Us"})); mixedWrap.append(mixedUnit.host); mixed.append(mixedWrap,el(d,"h2",{text:"Featured movies"}));
  add(p,top,rail,mixed); assert.equal(hidden(top),true); assert.equal(hidden(rail),true); assert.equal(hidden(mixed),false);
  label.setAttribute("href",""); mutation(p,label,"attributes",{attributeName:"href"}); assert.equal(hidden(top),false);
  label.removeAttribute("href"); mutation(p,label,"attributes",{attributeName:"href"}); assert.equal(hidden(top),true);
  const checkout=el(d,"a",{href:"/checkout",text:"Checkout"}); unit.root.append(checkout); mutation(p,unit.root,"childList",{addedNodes:[checkout]}); assert.equal(hidden(top),false);
});

test("the measured MSN ad banner role permits only its own empty shimmer and display container", async () => {
  const p = await fixture(), d = p.doc, entry = attach(d, "entry-point"), banner = el(d,"div",{cls:"ad-banner-wrapper"});
  banner.setAttribute("role","banner");
  banner.append(el(d,"div",{cls:"display-ads-container"}),el(d,"div",{cls:"ad-banner-placeholder shimmer"}));
  entry.root.append(banner); add(p,entry.host); assert.equal(hidden(banner),true);
  const control=el(d,"a",{href:"/signin",text:"Sign in"}); banner.append(control); mutation(p,banner,"childList",{addedNodes:[control]});
  assert.equal(hidden(banner),false);
});

test("disabled Sponsored labels inside display-ads do not keep an empty native reservation", async () => {
  const p=await fixture(), d=p.doc, feed=attach(d,"cs-responsive-feed-layout"), c=card(d,"displayAdCard","open",""), display=attach(d,"display-ads");
  const label=el(d,"a",{cls:"adSlug adSlugDisabled"});label.setAttribute("tabindex","-1");label.append(el(d,"span",{text:"Sponsored"}));display.root.append(label);c.append(display.host);feed.root.append(c);
  add(p,feed.host);assert.equal(hidden(c),true);
  label.setAttribute("tabindex","0");mutation(p,label,"attributes",{attributeName:"tabindex"});assert.equal(hidden(c),false);
  label.removeAttribute("tabindex");mutation(p,label,"attributes",{attributeName:"tabindex"});assert.equal(hidden(c),true);
  label.setAttribute("href","");mutation(p,label,"attributes",{attributeName:"href"});assert.equal(hidden(c),false);
  label.removeAttribute("href");mutation(p,label,"attributes",{attributeName:"href"});assert.equal(hidden(c),true);
  label.setAttribute("href","/privacy");mutation(p,label,"attributes",{attributeName:"href"});assert.equal(hidden(c),false);
});

test("pinned empty shadow ad records observe style-only changes", async () => {
  const p = await fixture(), d = p.doc, feed = attach(d, "cs-feed-layout"), blank = card(d, "nativead-river-9", "open", ""), child = el(d, "div");
  const options = new Map(), observe = p.t.MutationObserver.prototype.observe;
  p.t.MutationObserver.prototype.observe = function (target, value) { options.set(target, value); return observe.call(this, target, value); };
  blank.shadowRoot.append(child); feed.root.append(blank); add(p, feed.host);
  assert.equal(hidden(blank), true); assert.ok(options.get(blank.shadowRoot).attributeFilter.includes("style"));
  child.style.setProperty("background-image", "url(editorial.png)"); mutation(p, child, "attributes", {attributeName: "style"});
  assert.equal(hidden(blank), false);
});

test("a newly assigned checkout control restores a pinned shadow reservation", async () => {
  const p = await fixture(), d = p.doc, view = attach(d, "views-native-ad");
  const reservation = el(d, "div", {cls: "native-ad-container"}), slot = el(d, "slot");
  slot.assignedNodes = () => []; reservation.append(slot); view.root.append(reservation); add(p, view.host);
  assert.equal(hidden(reservation), true);
  const checkout = el(d, "a", {href: "/checkout", text: "Checkout"});
  checkout.assignedSlot = slot; slot.assignedNodes = () => [checkout]; view.host.append(checkout);
  mutation(p, view.host, "childList", {addedNodes: [checkout]});
  assert.equal(hidden(reservation), false);
});

test("paid shortcuts project only an exclusive, label-proven component and revalidate the original seed", async () => {
  const p = await fixture(), d = p.doc, paid = tile(d, "AD"), organic = tile(d, "Newsletter"), mixed = tile(d, "ad");
  const other = el(d, "div", {text: "Weather widget"}); mixed.root.append(other);
  add(p, paid.host, organic.host, mixed.host);
  assert.equal(hidden(paid.host), true); assert.equal(hidden(paid.content), false);
  assert.equal(hidden(organic.host), false); assert.equal(hidden(organic.content), false);
  assert.equal(hidden(mixed.host), false); assert.equal(hidden(mixed.content), true); assert.equal(hidden(other), false);
  paid.subtitle.textContent = "Organic"; mutation(p, paid.subtitle);
  assert.equal(hidden(paid.host), false);
  paid.subtitle.textContent = "ad"; mutation(p, paid.subtitle); assert.equal(hidden(paid.host), true);
  const sibling = el(d, "div", {text: "Keep this branch"}); paid.root.append(sibling); mutation(p, paid.root);
  assert.equal(hidden(paid.host), false); assert.equal(hidden(paid.content), true); assert.equal(hidden(sibling), false);
  sibling.remove(); mutation(p, paid.root); assert.equal(hidden(paid.host), true); assert.equal(hidden(paid.content), false);
});

test("composed navigation/forms, ARIA fallback controls, split essential labels, slot assignments and focus stay protected", async () => {
  const p = await fixture(), d = p.doc, inNav = tile(d), inForm = tile(d), essential = tile(d), slotted = tile(d), focused = tile(d), aria = tile(d);
  const nav = el(d, "nav"), form = el(d, "form"); nav.append(inNav.host); form.append(inForm.host);
  // An essential link may be split across descendants and use an opaque URL.
  const split = el(d, "a", {href: "/opaque"}); split.append(el(d, "span", {text: "Sign "}), el(d, "span", {text: "in"})); essential.content.append(split);
  const slot = el(d, "slot"), purchase = el(d, "a", {href: "/checkout", text: "Checkout"}); slotted.host.append(purchase);
  slot.assignedNodes = () => [purchase]; purchase.assignedSlot = slot; slotted.content.append(slot);
  const control = el(d, "div", {text: "Help"}); control.setAttribute("role", "button menuitem"); control.setAttribute("aria-label", "Get help"); aria.content.append(control);
  d.activeElement = focused.host; focused.root.activeElement = focused.link;
  add(p, nav, form, essential.host, slotted.host, focused.host, aria.host);
  for (const t of [inNav, inForm, essential, slotted, focused, aria]) { assert.equal(hidden(t.host), false); assert.equal(hidden(t.content), false); }
  d.activeElement = null; focused.root.activeElement = null; mutation(p, focused.subtitle);
  assert.equal(hidden(focused.host), true);
  d.activeElement = focused.host; focused.root.activeElement = focused.link;
  d.dispatchEvent(H.event("focusin")); assert.equal(hidden(focused.host), false, "retargeted shadow focus releases a record");
});

test("scope exceptions and page controls do not execute shadow rules on other sites or disabled routes", async () => {
  const other = await fixture({host: "publisher.example", data: data("publisher.example##.ad-banner-wrapper")}), t1 = attach(other.doc, "entry-point"), n1 = el(other.doc, "div", {cls: "ad-banner-wrapper", text: "Advertisement"});
  t1.root.append(n1); add(other, t1.host); assert.equal(hidden(n1), false); assert.equal(other.api.status().imported.shadowRoots, undefined);
  const p = await fixture({href: "https://www.msn.com/private/start", data: data("@@||msn.com/private*$elemhide")}), t2 = tile(p.doc);
  add(p, t2.host); assert.equal(hidden(t2.host), false);
  p.ctx.location.href = "https://www.msn.com/feed"; await p.send({type: "page-location"}); p.t.flush(); assert.equal(hidden(t2.host), true);
  await p.send({type: "generic", on: false}); p.t.flush(); assert.equal(hidden(t2.host), false); assert.equal(p.api.status().imported.shadowRoots, 0);
  await p.send({type: "generic", on: true}); p.t.flush(); assert.equal(hidden(t2.host), true);
  p.ctx.location.href = "https://www.msn.com/private/settings"; await p.send({type: "page-location"}); p.t.flush(); assert.equal(hidden(t2.host), false);
  const exempt = await fixture({data: data("msn.com#@##displayAdCard")}), feed = attach(exempt.doc, "cs-responsive-feed-layout"), c = card(exempt.doc, "displayAdCard");
  feed.root.append(c); add(exempt, feed.host); assert.equal(hidden(c), false, "source selector exception retained");
});

test("root and traversal caps are explicit and do not enable arbitrary or partial matching", async () => {
  const p = await fixture(), d = p.doc, hosts = Array.from({length: 130}, () => attach(d, "unrelated-component").host); add(p, ...hosts);
  assert.equal(p.api.status().imported.shadowRoots, 128);
  assert.ok(p.api.status().imported.limits.includes("shadow-roots"));
  const q = await fixture(), entry = attach(q.doc, "entry-point"), banner = el(q.doc, "div", {cls: "ad-banner-wrapper", text: "Advertisement"});
  entry.root.append(banner, ...Array.from({length: 2050}, () => el(q.doc, "i"))); add(q, entry.host);
  assert.equal(hidden(banner), false); assert.ok(q.api.status().imported.limits.includes("shadow-root-nodes"));
});

test("reviewed roots and verified safety dependencies displace discovery-only roots at the cap", async () => {
  const p = await fixture(), d = p.doc, discovery = Array.from({length: 130}, () => attach(d, "unrelated-component"));
  const observed = new Set(), observe = p.t.MutationObserver.prototype.observe, disconnect = p.t.MutationObserver.prototype.disconnect;
  p.t.MutationObserver.prototype.observe = function (target, options) { observed.add(target); return observe.call(this, target, options); };
  p.t.MutationObserver.prototype.disconnect = function () { observed.clear(); return disconnect.call(this); };
  add(p, ...discovery.map(x => x.host));
  assert.equal(p.api.status().imported.shadowRoots, 128);
  const infopane = attach(d, "cs-responsive-infopane"), native = card(d, "nativead-undefined", "open", "");
  const ordinary = card(d, "editorial", "open", "Keep the real story"); infopane.root.append(native, ordinary);
  // A late target nested inside an admitted discovery root also needs to
  // keep that ancestor and its own card root observed after eviction.
  const parent = discovery[127]; assert.ok(observed.has(parent.root)); parent.root.append(infopane.host);
  mutation(p, parent.root, "childList", {addedNodes: [infopane.host]});
  assert.equal(hidden(native), true); assert.equal(hidden(ordinary), false);
  assert.equal(p.api.status().imported.shadowRoots, 128);
  assert.ok(observed.has(parent.root) && observed.has(infopane.root) && observed.has(native.shadowRoot));
  const paid = tile(d); add(p, paid.host); assert.equal(hidden(paid.host), true);
  assert.ok(observed.has(parent.root) && observed.has(infopane.root) && observed.has(native.shadowRoot));
  const login = el(d, "a", {href: "/signin", text: "Sign in"}); native.shadowRoot.append(login);
  mutation(p, native.shadowRoot, "childList", {addedNodes: [login]}); assert.equal(hidden(native), false);
});

test("a reviewed feed can make room after a long series of organic reviewed tiles", async () => {
  const p = await fixture(), d = p.doc;
  const organic = Array.from({length: 130}, () => tile(d, "News"));
  add(p, ...organic.map(t => t.host));
  assert.equal(p.api.status().imported.shadowRoots, 128);
  const feed = attach(d, "cs-feed-layout"), native = card(d, "nativead-river-7", "open", "");
  feed.root.append(native); add(p, feed.host);
  assert.equal(hidden(native), true); assert.ok(organic.every(t => !hidden(t.host)));
  assert.equal(p.api.status().imported.shadowRoots, 128);
});

test("discovery can reach a reviewed feed behind an unretained ordinary component", async () => {
  const p = await fixture(), d = p.doc;
  const ordinary = Array.from({length: 128}, () => attach(d, "unrelated-component"));
  add(p, ...ordinary.map(x => x.host));
  const outer = attach(d, "unrelated-component"), feed = attach(d, "cs-feed-layout"), native = card(d, "nativead-river-8", "open", "");
  feed.root.append(native); outer.root.append(feed.host); add(p, outer.host);
  assert.equal(hidden(native), true);
  assert.equal(p.api.status().imported.shadowRoots, 128, "only admitted dependencies are observed");
});

test("the exact sponsored river wrapper collapses only with its verified single paid branch", async () => {
  const p = await fixture(), d = p.doc;
  const paid = river(d), editorial = river(d, "More Stories"), mixed = river(d), sibling = river(d), unknown = river(d), checkout = river(d), inNav = river(d), wrongRoot = river(d);
  const other = el(d, "div", {text: "Real editorial content"}); mixed.wrapper.append(other);
  sibling.root.append(el(d, "div", {text: "Real section"}));
  unknown.leaf.shadowRoot.append(el(d, "closed-product-widget"));
  checkout.leaf.shadowRoot.append(el(d, "a", {href: "/checkout", text: "Checkout"}));
  const nav = el(d, "nav"); nav.append(inNav.host);
  const unrelated = attach(d, "unrelated-component"); unrelated.root.append(wrongRoot.wrapper);
  const light = river(d); d.body.append(light.wrapper);
  add(p, paid.host, editorial.host, mixed.host, sibling.host, unknown.host, checkout.host, nav, unrelated.host);
  assert.equal(hidden(paid.host), true); assert.equal(hidden(paid.wrapper), false);
  for (const t of [editorial, mixed, sibling, unknown, checkout, inNav, wrongRoot, light]) {
    assert.equal(hidden(t.host), false); assert.equal(hidden(t.wrapper), false);
  }
  const control = el(d, "button", {text: "Sign in"}); paid.leaf.shadowRoot.append(control);
  mutation(p, paid.leaf.shadowRoot, "childList", {addedNodes: [control]}); assert.equal(hidden(paid.host), false);
  control.remove(); mutation(p, paid.leaf.shadowRoot, "childList", {removedNodes: [control]}); assert.equal(hidden(paid.host), true);
  paid.heading.textContent = "Sponsored Content and News"; mutation(p, paid.heading); assert.equal(hidden(paid.host), false);
  paid.heading.textContent = "Sponsored Content"; mutation(p, paid.heading); assert.equal(hidden(paid.host), true);
  await p.send({type: "restore-page"}); assert.equal(hidden(paid.host), false);
  const selector = C.reviewedSiteRules().split("\n").find(s => s.includes("h2.heading.c4")).replace("#?#", "#@?#");
  const q = await fixture({data: data(selector)}), exempt = river(q.doc); add(q, exempt.host); assert.equal(hidden(exempt.host), false);
});

test("the measured three-card MSN paid row fits a scoped bound and restores for a late core control", async () => {
  const p = await fixture(), row = denseRiver(p.doc); add(p, row.host);
  assert.equal(hidden(row.host), true);
  const control = el(p.doc, "button", {text: "Sign in"}), last = row.leaves[2].shadowRoot;
  last.append(control); mutation(p, last, "childList", {addedNodes: [control]});
  assert.equal(hidden(row.host), false, "inspect controls beyond the old 160-node sample");
  control.remove(); mutation(p, last, "childList", {removedNodes: [control]}); assert.equal(hidden(row.host), true);
  row.heading.textContent = "More stories"; mutation(p, row.heading); assert.equal(hidden(row.host), false);
  row.heading.textContent = "Sponsored Content"; mutation(p, row.heading); assert.equal(hidden(row.host), true);
  await p.send({type: "restore-page"}); assert.equal(hidden(row.host), false);
});

test("the larger paid-row walk still rejects oversized rows, text, closed content and mixed branches", async () => {
  for (const kind of ["nodes", "text", "closed", "mixed"]) {
    const p = await fixture(), row = denseRiver(p.doc, kind === "nodes" ? 180 : 110);
    if (kind === "text") row.leaves[2].shadowRoot.append(el(p.doc, "p", {text: "x".repeat(2049)}));
    if (kind === "closed") row.leaves[2].shadowRoot.append(el(p.doc, "unknown-private-widget"));
    if (kind === "mixed") row.wrapper.append(el(p.doc, "p", {text: "Ordinary editorial content"}));
    add(p, row.host); assert.equal(hidden(row.host), false, kind);
  }
});

test("the phone c1 paid river retains the same structural and control protections", async () => {
  const p = await fixture(), paid = denseRiver(p.doc, 80, "c1"), unrelated = denseRiver(p.doc, 80, "c2");
  add(p, paid.host, unrelated.host); assert.equal(hidden(paid.host), true); assert.equal(hidden(unrelated.host), false);
  const button = el(p.doc, "button", {text: "Continue reading"}); paid.leaves[2].shadowRoot.append(button);
  mutation(p, paid.leaves[2].shadowRoot, "childList", {addedNodes: [button]}); assert.equal(hidden(paid.host), false);
});

test("dense native slots require their own Sponsored field and restore for a late core control", async () => {
  const p = await fixture(), feed = attach(p.doc, "cs-feed-layout"), paid = denseNative(p.doc), ordinary = denseNative(p.doc, "nativead-publisher", "Partner news");
  feed.root.append(paid.node, ordinary.node); add(p, feed.host);
  assert.equal(hidden(paid.node), true); assert.equal(hidden(ordinary.node), false);
  const input = el(p.doc, "input"); paid.content.append(input); mutation(p, paid.content, "childList", {addedNodes: [input]});
  assert.equal(hidden(paid.node), false); input.remove(); mutation(p, paid.content, "childList", {removedNodes: [input]}); assert.equal(hidden(paid.node), true);
  paid.disclosure.textContent = "Publisher"; mutation(p, paid.disclosure); assert.equal(hidden(paid.node), false);
});

test("native paid qualification keeps its physical bound, closed content and essential links", async () => {
  for (const kind of ["oversized", "closed", "privacy"]) {
    const p = await fixture(), feed = attach(p.doc, "cs-feed-layout"), paid = denseNative(p.doc, "nativead-case", "Sponsored", kind === "oversized" ? 180 : 100);
    if (kind === "closed") paid.content.append(el(p.doc, "unknown-private-widget"));
    if (kind === "privacy") paid.disclosure.setAttribute("href", "/privacy");
    feed.root.append(paid.node); add(p, feed.host); assert.equal(hidden(paid.node), false, kind);
  }
});

test("a qualified native paid child can leave the measured desktop navigation and its controls intact", async () => {
  const p = await fixture(), nav = el(p.doc, "div", {cls: "desktop-feed"}), feed = attach(p.doc, "cs-feed-layout"), paid = denseNative(p.doc), publisher = denseNative(p.doc, "nativead-publisher", "Partner news");
  nav.setAttribute("role", "navigation");
  const action = el(p.doc, "button", {text: "Search"}), story = el(p.doc, "a", {href: "/story", text: "Read an ordinary story"});
  feed.root.append(paid.node, publisher.node, story); nav.append(action, feed.host); add(p, nav);
  assert.equal(hidden(paid.node), true);
  for (const n of [nav, action, publisher.node, story]) assert.equal(hidden(n), false);
  await p.send({type: "generic", on: false}); assert.equal(hidden(paid.node), false);
  await p.send({type: "generic", on: true}); p.t.flush(); assert.equal(hidden(paid.node), true);
  await p.send({type: "restore-page"}); assert.equal(hidden(paid.node), false);
  await p.send({type: "resume"}); p.t.flush(); assert.equal(hidden(paid.node), true);
  const form = el(p.doc, "form"); feed.root.append(form); form.append(paid.node);
  mutation(p, feed.root); assert.equal(hidden(paid.node), false, "reparenting into a form restores the paid child");
  feed.root.append(paid.node); form.remove(); mutation(p, feed.root); assert.equal(hidden(paid.node), true);
  nav.setAttribute("role", "search"); mutation(p, nav, "attributes", {attributeName: "role"}); assert.equal(hidden(paid.node), false);
});

test("the native child exception never admits broad/deeper navigation or mixed/action content", async () => {
  for (const kind of ["broad", "nav-tag", "deeper", "duplicate", "link", "mixed", "action"]) {
    const p = await fixture(), nav = el(p.doc, kind === "nav-tag" ? "nav" : "div", {cls: kind === "broad" ? "primary-navigation" : "desktop-feed"}), feed = attach(p.doc, "cs-feed-layout"), paid = denseNative(p.doc);
    nav.setAttribute("role", "navigation");
    if (kind === "deeper" || kind === "duplicate") {
      const inner = el(p.doc, "div", {cls: kind === "duplicate" ? "desktop-feed" : "other-navigation"}); inner.setAttribute("role", "navigation"); inner.append(paid.node); feed.root.append(inner);
    } else if (kind === "link") { const link = el(p.doc, "a", {href: "/story"}); link.append(paid.node); feed.root.append(link); }
    else feed.root.append(paid.node);
    if (kind === "mixed") paid.content.append(el(p.doc, "article", {text: "A separate ordinary story"}));
    if (kind === "action") paid.content.append(el(p.doc, "button", {text: "Add to cart"}));
    nav.append(feed.host); add(p, nav); assert.equal(hidden(paid.node), false, kind); assert.equal(hidden(nav), false, kind);
  }
});

test("the exclusive paid river's reserved parent collapses and restores before editorial siblings", async () => {
  const p=await fixture(), d=p.doc, paid=river(d), outer=el(d,"div");
  outer.style.setProperty("min-height","373px"); outer.append(paid.host); add(p,outer);
  assert.equal(hidden(outer),true); assert.equal(hidden(paid.host),false);
  paid.heading.className="heading c4 fixture";mutation(p,paid.heading,"attributes",{attributeName:"class"});assert.equal(hidden(outer),true);
  const story=el(d,"h2",{text:"More stories"});outer.append(story);mutation(p,outer,"childList",{addedNodes:[story]});
  assert.equal(hidden(outer),false);assert.equal(hidden(paid.host),true);assert.equal(hidden(story),false);
  const mixed=attach(d,"div"), another=river(d), editorial=el(d,"h2",{text:"Editorial sibling"}), slot=el(d,"slot");
  mixed.host.append(another.host);mixed.root.append(slot,editorial);slot.assignedNodes=()=>[another.host];another.host.assignedSlot=slot;add(p,mixed.host);
  assert.equal(hidden(mixed.host),false);assert.equal(hidden(editorial),false);
  const interactive=el(d,"div"), third=river(d);interactive.setAttribute("tabindex","0");interactive.append(third.host);add(p,interactive);
  assert.equal(hidden(interactive),false);assert.equal(hidden(third.host),false);
});

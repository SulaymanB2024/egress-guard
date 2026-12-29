"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const U = require("../../browser/core/uninvited.js");
const asks = (text, ask, extra = {}) => assert.equal(U.judge({text, ...extra}).ask, ask, JSON.stringify([text, U.judge({text, ...extra})]));
const leaves = (text, why, extra = {}) => assert.equal(U.judge({text, ...extra}).leave, why, JSON.stringify([text, U.judge({text, ...extra})]));

test("requests seen on real sites are recognised by their own words", () => {
  asks("Welcome, neighbor! Get free Across America updates on schools, events, community alerts, and more — straight to your inbox. Get Local Updates By subscribing, you agree to our Terms", "newsletter");
  asks("Sign in to view more jobs Sign in with Email or New to LinkedIn? Join now By clicking Continue to join or sign in, you agree to LinkedIn’s User Agreement, Privacy Policy, and Cookie Policy.", "sign-up");
  asks("Welcome to Fox News! It looks like you're using an ad blocker. Our journalism is supported through advertising. Please consider disabling your ad blocker", "ad blocker");
  asks("We put our trust in you year-round, too. You trust us to deliver independent news 365 days a year. Sustain this service by making a gift today. Donate now", "donation");
  asks("Legal Terms and Privacy By clicking \"Agree\", you agree to the Terms of Use and to the collection and use of your information by cookies and similar technologies", "terms", {buttons: ["Agree"]});
  asks("Take 15% off your first order today, for new customers only", "offer");
  asks("Our site is better in the app. Open the Example app", "app");
});

test("anything the person needs to answer is left alone", () => {
  leaves("Press and hold to confirm you are a human", "captcha");
  leaves("Get our newsletter in your inbox", "captcha", {marks: "https://challenges.cloudflare.com/turnstile"});
  leaves("Already a subscriber? Log in. Get our newsletter too.", "paywall");
  leaves("Create a free account to continue reading", "paywall");
  leaves("You must be 21 or older to enter. Join our mailing list", "age check");
  leaves("We've updated our terms of service. Please review them.", "legal check", {buttons: ["Agree"]});
  leaves("Your cart: 2 items. Get 10% off your first order", "payment");
  leaves("Your session is about to expire. Stay signed in?", "security or session");
  leaves("You have unsaved changes. Sign up for our newsletter?", "your work");
  leaves("Severe weather emergency. Get alerts by email for your area", "safety notice");
  leaves("Card title. Description of the task and its due date for the team", "unclear");
});

test("cookie prompts belong to the consent automation", () => {
  leaves("We use cookies. By clicking Agree you accept our terms of use", "cookie prompt", {buttons: ["Agree", "Manage options"]});
  leaves("Join our mailing list and get updates from us", "cookie prompt", {marks: "onetrust-banner-sdk"});
});

test("other languages, forms, long text and silence are left alone", () => {
  leaves("Jetzt unseren Newsletter abonnieren und 10% Rabatt sichern", "not in English");
  leaves("Abonnez-vous à la newsletter pour recevoir nos offres et des conseils chaque semaine dans votre boîte", "not in English");
  leaves("Get our newsletter in your inbox", "not in English", {lang: "de-DE"});
  leaves("", "nothing readable");
  leaves("Get our newsletter in your inbox", "it is a form", {editor: true});
  leaves("Get our newsletter in your inbox", "it is a form", {fields: 6});
  leaves("Get our newsletter in your inbox. ".repeat(80), "it is content");
});

test("only a way out is ever pressed", () => {
  for (const s of ["Close", "×", "✕", "Dismiss", "Close dialog", "close this window", "Close modal"]) assert.equal(U.way(s), 2, s);
  for (const s of ["No thanks", "Not now", "Maybe later", "Skip for now", "No, thanks", "Continue without signing in"]) assert.equal(U.way(s), 1, s);
  for (const s of ["Agree", "Accept", "Accept and close", "Subscribe", "Sign in", "Join now", "Close account", "Close my order", "Cancel subscription", "No thanks, delete my account",
    "Continue", "OK", "Yes", "Continue with Google", "Skip payment", "Close and accept", "Install", "x", ""]) assert.equal(U.way(s), 0, s);
  assert(U.namedClose("modal-close")); assert(U.namedClose("btn close-icon")); assert(!U.namedClose("closest-store")); assert(!U.namedClose("accept-close"));
});

test("sign-in, account and checkout addresses are never touched", () => {
  for (const u of ["https://a.test/login", "https://a.test/account/settings", "https://a.test/checkout/step-2", "https://accounts.a.test/", "https://a.test/?next=signup", "https://a.test/#newsletter", "nonsense"]) assert(U.purposeful(u), u);
  for (const u of ["https://a.test/", "https://a.test/politics", "https://a.test/jobs/search?keywords=nurse", "https://a.test/2026/paying-attention"]) assert(!U.purposeful(u), u);
});

test("the setting is bounded, and an undone site is remembered once", () => {
  assert.equal(U.settings(undefined).on, U.DEFAULT_ON);
  assert.deepEqual(U.settings({on: "yes", sites: ["a.test", 4]}), {on: U.DEFAULT_ON, sites: ["a.test"]});
  const twice = U.withSite(U.withSite({on: true}, "a.test"), "a.test");
  assert.deepEqual(twice, {on: true, sites: ["a.test"]});
  assert.deepEqual(U.withSite(twice, "a.test", false), {on: true, sites: []});
  let s = {on: true}; for (let i = 0; i < 400; i++) s = U.withSite(s, `s${i}.test`);
  assert.equal(s.sites.length, 300); assert.equal(s.sites.at(-1), "s399.test");
});

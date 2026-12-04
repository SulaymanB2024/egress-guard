// Bounce tracking: cookies a redirector newly set while sending you on to another site are removed when the
// navigation ends; sign-in round trips, navigations you started and same-site redirects keep theirs.
const test = require("node:test");
const assert = require("node:assert/strict");
require("../../browser/core/psl-data.js");
const hosts = require("../../browser/core/hosts.js");
globalThis.EGHosts = hosts;
const dnr = require("../../browser/core/dnr.js");
require("../../browser/worker/bounce.js");
const {EGWorkerBounce: B} = globalThis;

function fake() {
  const event = () => { const fns = []; return {addListener: (fn) => fns.push(fn), fire: (d) => fns.forEach((fn) => fn(d))}; };
  const removed = [];
  const C = {webRequest: {onSendHeaders: event(), onBeforeRedirect: event(), onCompleted: event(), onErrorOccurred: event()},
    cookies: {remove: async (x) => { removed.push(`${new URL(x.url).hostname} ${x.name}`); }}};
  const api = B.create({chrome: C, hosts, exempt: (h) => dnr.bounceExempt(h), standsDown: (site) => site === "relaxed.example"});
  // One navigation: [url, sentCookie, setCookie, redirectUrl] hops, the last one the destination.
  let next = 1;
  const navigate = (initiator, hops, {error = false} = {}) => {
    const requestId = String(next++);
    for (const [url, sent, set, to] of hops) {
      C.webRequest.onSendHeaders.fire({requestId, url, initiator, requestHeaders: sent ? [{name: "Cookie", value: sent}] : []});
      if (to) C.webRequest.onBeforeRedirect.fire({requestId, url, initiator, redirectUrl: to, responseHeaders: (set || []).map((v) => ({name: "Set-Cookie", value: v}))});
    }
    (error ? C.webRequest.onErrorOccurred : C.webRequest.onCompleted).fire({requestId});
  };
  return {navigate, removed, api};
}

test("a redirector that sends you from one site to another loses the cookie it set on the way, and only that", async () => {
  const f = fake();
  f.navigate("https://site-a.example", [
    ["https://go.widgetly.example/b?u=x", "old=1", ["bt=abc; Path=/; Secure", "old=2; Path=/"], "https://site-b.example/landing"],
    ["https://site-b.example/landing", null, null, null]]);
  await Promise.resolve();
  assert.deepEqual(f.removed, ["go.widgetly.example bt"], "the minted id goes; the cookie it already had stays");
  assert.equal(f.api.chains.size, 0);
});

test("a chain that sets an id on a same-site hop before bouncing still loses it", async () => {
  const f = fake();
  f.navigate("https://site-a.example", [
    ["https://go.widgetly.example/a", null, ["bt=1"], "https://go.widgetly.example/b"],
    ["https://go.widgetly.example/b", "bt=1", null, "https://site-b.example/"],
    ["https://site-b.example/", null, null, null]]);
  await Promise.resolve();
  assert.deepEqual(f.removed, ["go.widgetly.example bt"]);
});

test("not bounces: a navigation you started, a site redirecting its own form, a redirect within the hop's site", async () => {
  const f = fake();
  f.navigate(undefined, [["https://amzn.example/x", null, ["s=1"], "https://shop.example/"], ["https://shop.example/", null, null, null]]);
  f.navigate("https://idp.example", [["https://idp.example/login", null, ["session=1"], "https://app.example/callback"], ["https://app.example/callback", null, null, null]]);
  f.navigate("https://mail.example", [["https://app.example/magic?t=1", null, ["session=1"], "https://app.example/home"], ["https://app.example/home", null, null, null]]);
  f.navigate("https://relaxed.example", [["https://go.widgetly.example/b", null, ["bt=1"], "https://site-b.example/"], ["https://site-b.example/", null, null, null]]);
  await Promise.resolve();
  assert.deepEqual(f.removed, []);
});

test("payment and sign-in hosts are exempt; a failed navigation still cleans up", async () => {
  const f = fake();
  const pay = dnr.FUNCTIONAL_HOSTS.find((h) => h.includes("paypal")) || dnr.FUNCTIONAL_HOSTS[0];
  f.navigate("https://shop.example", [[`https://www.${pay}/checkout`, null, ["p=1"], "https://shop.example/done"], ["https://shop.example/done", null, null, null]]);
  f.navigate("https://site-a.example", [["https://go.widgetly.example/b", null, ["bt=9"], "https://site-b.example/"]], {error: true});
  await Promise.resolve();
  assert.deepEqual(f.removed, ["go.widgetly.example bt"]);
});

test("cookie header parsing", () => {
  assert.deepEqual([...B.sentNames([{name: "cookie", value: "a=1; b=2;  c"}])], ["a", "b", "c"]);
  assert.deepEqual([...B.setNames([{name: "set-cookie", value: "x=1; Path=/"}, {name: "Set-Cookie", value: "y=2\nz=3; Secure"}])], ["x", "y", "z"]);
});

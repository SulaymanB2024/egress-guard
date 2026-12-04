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
  const removed = [], jar = new Map();
  const cookie = (name, domain, path = "/", extra = {}) => ({name, domain, path, value: "1", hostOnly: !domain.startsWith("."), secure: true, httpOnly: false, sameSite: "lax", storeId: "0", ...extra});
  const add = (c) => jar.set(B.cookieKey(c), c);
  const C = {webRequest: {onSendHeaders: event(), onBeforeRedirect: event(), onCompleted: event(), onErrorOccurred: event()},
    cookies: {onChanged: event(), getAll: async ({domain, partitionKey}) => [...jar.values()].filter(c => (!c.partitionKey || partitionKey) && (c.domain.replace(/^\./, "") === domain || c.domain.endsWith(`.${domain}`))).map(c => ({...c})),
      set: async (x) => { const c = cookie(x.name, x.domain || new URL(x.url).hostname, x.path, {...x, hostOnly: !x.domain}); jar.delete(B.cookieKey(c)); removed.push(`${new URL(x.url).hostname} ${x.name}`); }}};
  const api = B.create({chrome: C, hosts, exempt: (h) => dnr.bounceExempt(h), standsDown: (site) => site === "relaxed.example"});
  // One navigation: [url, sentCookie, setCookie, redirectUrl] hops, the last one the destination.
  let next = 1;
  const navigate = async (initiator, hops, {error = false} = {}) => {
    const requestId = String(next++);
    for (const [url, sent, set, to] of hops) {
      for (const part of (sent || "").split(";").filter(Boolean)) {
        const [name, value] = part.trim().split("=");
        if (![...jar.values()].some(c => c.name === name && (new URL(url).hostname === c.domain || new URL(url).hostname.endsWith(c.domain.startsWith(".") ? c.domain : `.${c.domain}`)))) add(cookie(name, new URL(url).hostname, "/", {value}));
      }
      C.webRequest.onSendHeaders.fire({requestId, url, initiator, requestHeaders: sent ? [{name: "Cookie", value: sent}] : []});
      if (to) {
        const headers = (set || []).map(value => ({name: "Set-Cookie", value}));
        C.webRequest.onBeforeRedirect.fire({requestId, url, initiator, redirectUrl: to, responseHeaders: headers});
        for (const s of B.setCookies(headers, url, hosts.siteOf(new URL(url).hostname))) {
          const c = cookie(s.name, s.domain, s.path, {value: s.value, ...(s.partition ? {partitionKey: {topLevelSite: s.partition, hasCrossSiteAncestor: false}} : {})});
          const previous = jar.get(B.cookieKey(c));
          if (previous) C.cookies.onChanged.fire({cookie: previous, removed: true, cause: "overwrite"});
          add(c); C.cookies.onChanged.fire({cookie: c, removed: false, cause: "explicit"});
        }
      }
    }
    (error ? C.webRequest.onErrorOccurred : C.webRequest.onCompleted).fire({requestId});
    await Promise.all(api.pending);
  };
  return {navigate, removed, api, jar, add, cookie};
}

test("a redirector that sends you from one site to another loses the cookie it set on the way, and only that", async () => {
  const f = fake();
  await f.navigate("https://site-a.example", [
    ["https://go.widgetly.example/b?u=x", "old=1", ["bt=abc; Path=/; Secure", "old=2; Path=/"], "https://site-b.example/landing"],
    ["https://site-b.example/landing", null, null, null]]);
  await Promise.resolve();
  assert.deepEqual(f.removed, ["go.widgetly.example bt"], "the minted id goes; the cookie it already had stays");
  assert.equal(f.api.chains.size, 0);
});

test("a chain that sets an id on a same-site hop before bouncing still loses it", async () => {
  const f = fake();
  await f.navigate("https://site-a.example", [
    ["https://go.widgetly.example/a", null, ["bt=1"], "https://go.widgetly.example/b"],
    ["https://go.widgetly.example/b", "bt=1", null, "https://site-b.example/"],
    ["https://site-b.example/", null, null, null]]);
  await Promise.resolve();
  assert.deepEqual(f.removed, ["go.widgetly.example bt"]);
});

test("not bounces: a navigation you started, a site redirecting its own form, a redirect within the hop's site", async () => {
  const f = fake();
  await f.navigate(undefined, [["https://amzn.example/x", null, ["s=1"], "https://shop.example/"], ["https://shop.example/", null, null, null]]);
  await f.navigate("https://idp.example", [["https://idp.example/login", null, ["session=1"], "https://app.example/callback"], ["https://app.example/callback", null, null, null]]);
  await f.navigate("https://mail.example", [["https://app.example/magic?t=1", null, ["session=1"], "https://app.example/home"], ["https://app.example/home", null, null, null]]);
  await f.navigate("https://relaxed.example", [["https://go.widgetly.example/b", null, ["bt=1"], "https://site-b.example/"], ["https://site-b.example/", null, null, null]]);
  await Promise.resolve();
  assert.deepEqual(f.removed, []);
});

test("payment and sign-in hosts are exempt; a failed navigation still cleans up", async () => {
  const f = fake();
  const pay = dnr.FUNCTIONAL_HOSTS.find((h) => h.includes("paypal")) || dnr.FUNCTIONAL_HOSTS[0];
  await f.navigate("https://shop.example", [[`https://www.${pay}/checkout`, null, ["p=1"], "https://shop.example/done"], ["https://shop.example/done", null, null, null]]);
  await f.navigate("https://site-a.example", [["https://go.widgetly.example/b", null, ["bt=9"], "https://site-b.example/"]], {error: true});
  await Promise.resolve();
  assert.deepEqual(f.removed, ["go.widgetly.example bt"]);
});

test("cookie header parsing", () => {
  assert.deepEqual([...B.sentNames([{name: "cookie", value: "a=1; b=2;  c"}])], ["a", "b", "c"]);
  assert.deepEqual([...B.setNames([{name: "set-cookie", value: "x=1; Path=/"}, {name: "Set-Cookie", value: "y=2\nz=3; Secure"}])], ["x", "y", "z"]);
});

test("a second subdomain's host-only cookie is removed without touching same-name domain, path or partition twins", async () => {
  const f = fake();
  f.add(f.cookie("sid", ".widgetly.example", "/", {value: "parent-session"}));
  f.add(f.cookie("sid", "login.widgetly.example", "/account", {value: "path-session"}));
  f.add(f.cookie("sid", "login.widgetly.example", "/", {value: "other-partition", partitionKey: {topLevelSite: "https://other.example", hasCrossSiteAncestor: false}}));
  await f.navigate("https://source.example", [
    ["https://go.widgetly.example/start", null, ["first=1; Path=/"], "https://login.widgetly.example/continue"],
    ["https://login.widgetly.example/continue", null, ["sid=new; Path=/", "partition=new; Path=/; Secure; Partitioned"], "https://destination.example/"],
    ["https://destination.example/", null, null, null]]);
  assert.deepEqual(f.removed, ["go.widgetly.example first", "login.widgetly.example sid", "login.widgetly.example partition"]);
  assert.deepEqual([...f.jar.values()].map(c => c.value).sort(), ["other-partition", "parent-session", "path-session"]);
});

test("an existing identity refreshed by a bounce is retained even when another path is newly minted", async () => {
  const f = fake();
  f.add(f.cookie("session", "go.widgetly.example", "/", {value: "old-session"}));
  await f.navigate("https://source.example", [
    ["https://go.widgetly.example/start", null, ["session=new-session; Path=/", "session=new-id; Path=/track"], "https://destination.example/"],
    ["https://destination.example/", null, null, null]]);
  assert.deepEqual(f.removed, ["go.widgetly.example session"]);
  assert.deepEqual([...f.jar.values()].map(c => [c.path, c.value]), [["/", "new-session"]]);
});

test("cookie identity and expiry keep domain, path, store and partition separate", () => {
  const c = {name: "session", domain: ".example.com", path: "/account", storeId: "0", hostOnly: false, secure: true,
    httpOnly: true, sameSite: "no_restriction", partitionKey: {topLevelSite: "https://source.example", hasCrossSiteAncestor: true}};
  for (const change of [{domain: "example.com"}, {path: "/"}, {storeId: "1"}, {partitionKey: {topLevelSite: "https://other.example"}}, {partitionKey: {...c.partitionKey, hasCrossSiteAncestor: false}}, {partitionKey: undefined}]) {
    assert.notEqual(B.cookieKey(c), B.cookieKey({...c, ...change}));
  }
  const expire = B.expireDetails(c);
  assert.equal(expire.domain, ".example.com");
  assert.equal(expire.path, "/account");
  assert.deepEqual(expire.partitionKey, c.partitionKey);
  assert.equal(expire.expirationDate, 1);
  assert.equal(Object.hasOwn(B.expireDetails({...c, hostOnly: true}), "domain"), false);
  const headers = [{name: "Set-Cookie", value: "sid=hello=world; Path=bad; Domain=EXAMPLE.COM; Partitioned; Secure"}];
  assert.deepEqual(B.setCookies(headers, "https://login.example.com/account/callback", "example.com"), [
    {name: "sid", value: "hello=world", path: "/account", domain: ".example.com", partition: "https://example.com"}]);
});

// The tracking test catalogue. Each test names a mechanism, the journey that exercises it, the publisher page it
// embeds, and the tracker routes that record what reached the tracker. "listed" cases use real tracker
// hostnames (served locally), so the companion's block lists apply; "unlisted" cases use a neutral third party
// that no list knows, which measures the structural protections alone.
import {cookie, gif, html, js, send} from "../lib/server.mjs";
import {page} from "./engine.mjs";

const UNLISTED = "cdn.widgetly.test";
const both = (journey, listedHost, extra = {}) => [
  {name: "listed", listed: true, host: listedHost, journey, ...extra},
  {name: "unlisted", listed: false, host: UNLISTED, journey, ...extra},
];
const doneScript = (state = "{}") => `<script>addEventListener("load", () => setTimeout(() => labDone(${state}), 250));</script>`;
const HSTS_BITS = 6, FAVICON_BITS = 6;
const randomValue = (bits) => String(1 + Math.floor(Math.random() * (2 ** bits - 2)));

// Client-side storage in a third-party frame: read an identifier, or create and store one.
const STORAGE_FRAME = (kind) => `<!doctype html><script>
const kind = ${JSON.stringify(kind)}, KEY = "lab_id";
function idb(mode, value) {
  return new Promise((resolve) => {
    const open = indexedDB.open("lab", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("kv");
    open.onerror = () => resolve(null);
    open.onsuccess = () => {
      const store = open.result.transaction("kv", mode).objectStore("kv");
      const req = value === undefined ? store.get(KEY) : store.put(value, KEY);
      req.onsuccess = () => resolve(req.result || null); req.onerror = () => resolve(null);
    };
  });
}
async function read() {
  if (kind === "local") return localStorage.getItem(KEY);
  if (kind === "indexeddb") return idb("readonly");
  const match = await (await caches.open("lab")).match("/lab-id");
  return match ? match.text() : null;
}
async function write(id) {
  if (kind === "local") return localStorage.setItem(KEY, id);
  if (kind === "indexeddb") return idb("readwrite", id);
  return (await caches.open("lab")).put("/lab-id", new Response(id));
}
(async () => {
  let id = null;
  try { id = await read(); } catch {}
  if (id) await fetch("/lab/store/saw?id=" + id);
  else { id = await (await fetch("/lab/store/assign")).text(); try { await write(id); } catch {} }
  parent.postMessage({lab: "done"}, "*");
})();
</script>`;

export const TESTS = [
  {
    id: "third-party-cookie", title: "Third-party cookie", category: "Cookies",
    mechanism: "A third-party image sets a SameSite=None cookie on site A and reads it back on site B.",
    cases: both("cross-site", "ib.adnxs.com"),
    page: (t) => `<img src="https://${t.host}/getuid?lab=1" alt="">`,
    routes: {
      "/getuid": (req, res, url, t) => {
        const id = cookie(req, "uuid2");
        if (id) t.saw(id, "Cookie header");
        gif(res, id ? {} : {"set-cookie": `uuid2=${t.assign()}; Path=/; Max-Age=86400; SameSite=None; Secure`});
      },
    },
  },
  {
    id: "partitioned-cookie", title: "Partitioned cookie (CHIPS)", category: "Cookies",
    mechanism: "The same, with the Partitioned attribute: the browser should key the cookie to the top-level site.",
    cases: [{name: "unlisted", listed: false, host: UNLISTED, journey: "cross-site"}],
    page: (t) => `<img src="https://${t.host}/lab/chips.gif" alt="">`,
    routes: {
      "/lab/chips.gif": (req, res, url, t) => {
        const id = cookie(req, "chips_id");
        if (id) t.saw(id, "partitioned cookie");
        gif(res, id ? {} : {"set-cookie": `chips_id=${t.assign()}; Path=/; Max-Age=86400; SameSite=None; Secure; Partitioned`});
      },
    },
  },
  {
    id: "third-party-storage", title: "Third-party storage", category: "Storage",
    mechanism: "A third-party frame stores an identifier on site A and looks for it on site B.",
    cases: [["localStorage", "local"], ["IndexedDB", "indexeddb"], ["Cache API", "cache"]]
      .map(([name, kind]) => ({name, kind, listed: false, host: UNLISTED, journey: "cross-site"})),
    waits: 1,
    page: (t) => `<iframe data-lab src="https://${t.host}/lab/store/frame?kind=${t.kind}" width="10" height="10"></iframe>`,
    routes: {
      "/lab/store/frame": (req, res, url, t) => html(res, STORAGE_FRAME(t.kind)),
      "/lab/store/assign": (req, res, url, t) => send(res, 200, "text/plain", t.assign()),
      "/lab/store/saw": (req, res, url, t) => { t.saw(url.searchParams.get("id"), t.name); send(res, 204, "text/plain"); },
    },
  },
  {
    id: "etag", title: "ETag supercookie", category: "Supercookies",
    mechanism: "A script's ETag carries an identifier; the browser sends it back in If-None-Match when it revalidates.",
    cases: [{name: "across sites", listed: false, host: UNLISTED, journey: "cross-site"}, {name: "after clearing cookies", listed: false, host: UNLISTED, journey: "respawn"}],
    page: (t) => `<script src="https://${t.host}/lab/etag/t.js?c=${t.tag}"></script>`,
    routes: {
      "/lab/etag/t.js": (req, res, url, t) => {
        const tag = String(req.headers["if-none-match"] || "").replace(/^W\/|"/g, "");
        if (tag) { t.saw(tag, "If-None-Match"); res.writeHead(304, {etag: `"${tag}"`, "cache-control": "no-cache"}); res.end(); return; }
        res.writeHead(200, {"content-type": "text/javascript", etag: `"${t.assign()}"`, "cache-control": "no-cache"});
        res.end("/* lab */");
      },
    },
  },
  {
    id: "http-cache", title: "Cached identifier", category: "Supercookies",
    mechanism: "A long-cached script contains an identifier; a page that gets the cached copy reports the old identifier.",
    cases: [{name: "across sites", listed: false, host: UNLISTED, journey: "cross-site"}, {name: "after clearing cookies", listed: false, host: UNLISTED, journey: "respawn"}],
    waits: 1,
    page: (t) => `<script src="https://${t.host}/lab/cache/id.js?c=${t.tag}"></script>
<script>const i = new Image(); i.onload = i.onerror = () => labDone(); i.src = "https://${t.host}/lab/cache/seen?id=" + (window.__labCacheId || "");</script>`,
    routes: {
      "/lab/cache/id.js": (req, res, url, t) => { res.writeHead(200, {"content-type": "text/javascript", "cache-control": "max-age=86400"}); res.end(`window.__labCacheId = ${JSON.stringify(t.assign())};`); },
      "/lab/cache/seen": (req, res, url, t) => { t.saw(url.searchParams.get("id"), "cached script"); gif(res); },
    },
  },
  {
    id: "hsts", title: "HSTS supercookie", category: "Supercookies",
    mechanism: `HSTS pins on ${HSTS_BITS} tracker subdomains encode a number; a plain-HTTP page reads which ones the browser upgrades.`,
    cases: [{name: "across sites", listed: false, host: "hsts.widgetly.test", journey: "cross-site", scheme: "http", site: "plain.site-a.test", siteB: "plain.site-b.test"},
      {name: "after clearing cookies", listed: false, host: "hsts.widgetly.test", journey: "respawn", scheme: "http", site: "plain.site-a.test"}],
    waits: 1,
    page: (t) => {
      if (t.step === 0) {
        const value = Number(t.assign(randomValue(HSTS_BITS)));
        const bits = [...Array(HSTS_BITS).keys()].filter((i) => value & (1 << i));
        return bits.map((i) => `<img src="https://b${i}-${t.tag}.hsts.widgetly.test/lab/hsts/set" alt="">`).join("") + doneScript();
      }
      t.state.read = [];
      return `<script>
let left = ${HSTS_BITS};
const finish = () => { const d = new Image(); d.onload = d.onerror = () => labDone(); d.src = "http://hsts.widgetly.test/lab/hsts/done"; };
for (let i = 0; i < ${HSTS_BITS}; i++) { const img = new Image(); img.onload = img.onerror = () => { if (--left === 0) finish(); }; img.src = "http://b" + i + "-${t.tag}.hsts.widgetly.test/lab/hsts/get?bit=" + i; }
</script>`;
    },
    routes: {
      "/lab/hsts/set": (req, res) => gif(res, {"strict-transport-security": "max-age=86400"}),
      "/lab/hsts/get": (req, res, url, t) => { if (url.protocol === "https:") (t.state.read ||= []).push(Number(url.searchParams.get("bit"))); gif(res); },
      "/lab/hsts/done": (req, res, url, t) => {
        const value = (t.state.read || []).reduce((sum, bit) => sum | (1 << bit), 0);
        if (value) t.saw(String(value), `${HSTS_BITS} HSTS bits`);
        t.note(`read ${value}, wrote ${t.events.find((e) => e.kind === "assign")?.id ?? "nothing"}`);
        gif(res);
      },
    },
  },
  {
    id: "favicon", title: "Favicon cache", category: "Supercookies",
    mechanism: `Top-level visits to ${FAVICON_BITS} tracker pages leave favicons in the browser's favicon cache; a later visit reads which icons are not fetched again.`,
    cases: [{name: "after clearing everything", listed: false, host: "fav.widgetly.test", journey: "respawn-cache",
      start: "https://fav.widgetly.test/lab/fav/begin", until: (href) => href.endsWith("/lab/fav/end")}],
    inconclusive: (t) => t.state.written && t.state.written.length && !t.state.fetchedInWrite ? "the browser fetched no favicons, so the cache cannot be read" : null,
    page: () => "",
    routes: {
      "/lab/fav/begin": (req, res, url, t) => {
        if (t.step === 0) {
          const value = Number(t.assign(randomValue(FAVICON_BITS)));
          t.state.written = [...Array(FAVICON_BITS).keys()].filter((i) => value & (1 << i));
          t.state.chain = [...t.state.written];
        } else {
          t.state.chain = [...Array(FAVICON_BITS).keys()];
          t.state.fetchedInRead = [];
        }
        res.writeHead(302, {location: t.state.chain.length ? `/lab/fav/${t.tag}/p/${t.state.chain[0]}` : "/lab/fav/end", "cache-control": "no-store"});
        res.end();
      },
      "*": (req, res, url, t) => {
        const pageMatch = url.pathname.match(/^\/lab\/fav\/\w+\/p\/(\d+)$/), iconMatch = url.pathname.match(/^\/lab\/fav\/\w+\/i(\d+)\.ico$/);
        if (pageMatch) {
          const i = Number(pageMatch[1]), at = t.state.chain.indexOf(i), next = t.state.chain[at + 1];
          html(res, `<!doctype html><link rel="icon" href="/lab/fav/${t.tag}/i${i}.ico"><p>page ${i}</p><script>setTimeout(() => location.replace(${JSON.stringify(next === undefined ? "/lab/fav/end" : `/lab/fav/${t.tag}/p/${next}`)}), 700);</script>`);
        } else if (iconMatch) {
          if (t.step === 0) t.state.fetchedInWrite = true; else t.state.fetchedInRead.push(Number(iconMatch[1]));
          send(res, 200, "image/x-icon", Buffer.from("AAABAAEAAQEAAAEAIAAwAAAAFgAAACgAAAABAAAAAgAAAAEAIAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAD/AAD/AAAAAA==", "base64"), {"cache-control": "max-age=31536000"});
        } else if (url.pathname === "/lab/fav/end") {
          if (t.step >= 1) {
            const value = [...Array(FAVICON_BITS).keys()].filter((i) => !t.state.fetchedInRead.includes(i)).reduce((sum, i) => sum | (1 << i), 0);
            if (value) t.saw(String(value), "favicons not fetched again");
            t.note(`the read fetched ${t.state.fetchedInRead.length} of ${FAVICON_BITS} icons again`);
          }
          html(res, page("end", "<p>end</p>"));
        } else send(res, 404, "text/plain", "");
      },
    },
  },
  {
    id: "bounce", title: "Bounce tracking", category: "Navigation",
    mechanism: "Links from A to B and from B to A pass through the tracker, which sets and reads its own first-party cookie on the way.",
    cases: [{name: "listed", listed: true, host: "www.googleadservices.com", path: "/pagead/aclk?sa=L&adurl=", journey: "bounce"},
      {name: "unlisted", listed: false, host: "go.widgetly.test", path: "/lab/bounce?u=", journey: "bounce"}],
    page: (t) => {
      const target = `https://${t.site === "site-a.test" ? "site-b.test" : "site-a.test"}/lab/landing`;
      return `<p>Article</p><script>addEventListener("load", () => setTimeout(() => location.href = ${JSON.stringify(`https://${t.host}${t.path}`)} + encodeURIComponent(${JSON.stringify(target)}), 100));</script>`;
    },
    routes: {
      "/lab/landing": (req, res) => html(res, page("Landing", "<p>Landing</p>")),
      "*": (req, res, url, t) => {
        const target = url.searchParams.get("adurl") || url.searchParams.get("u");
        if (!target) { gif(res); return; }
        const id = cookie(req, "bt");
        if (id) t.saw(id, "the tracker's own cookie during a redirect");
        res.writeHead(302, {location: target, "cache-control": "no-store", ...(id ? {} : {"set-cookie": `bt=${t.assign()}; Path=/; Max-Age=86400; SameSite=Lax; Secure`})});
        res.end();
      },
    },
  },
  {
    id: "link-decoration", title: "Link decoration", category: "Navigation",
    mechanism: "Site A appends a click identifier to a link to site B; site B reads it from its address.",
    cases: [{name: "known parameter (gclid)", param: "gclid", host: "site-b.test", journey: "navigate"},
      {name: "GA linker (_gl)", param: "_gl", host: "site-b.test", journey: "navigate"},
      {name: "unknown parameter", param: "ref_uid", host: "site-b.test", journey: "navigate"}],
    verdict: "carried",
    page: (t) => {
      const id = t.assign();
      const value = t.param === "_gl" ? `1*1x2y3z*_ga*${id}*_ga_LAB*MTcwMDAwMDAwMA..` : id;
      return `<a id="go" href="https://site-b.test/lab/landing?${t.param}=${encodeURIComponent(value)}&utm_source=lab">Read more</a>
<script>addEventListener("load", () => setTimeout(() => document.getElementById("go").click(), 100));</script>`;
    },
    routes: {
      "/lab/landing": (req, res, url, t) => {
        for (const e of t.events.filter((x) => x.kind === "assign")) if (url.search.includes(e.id)) t.saw(e.id, "the landing page address");
        html(res, page("Landing", "<p>Landing</p>"));
      },
    },
  },
  {
    id: "window-name", title: "window.name across sites", category: "Navigation",
    mechanism: "Site A writes an identifier into window.name and navigates to site B, which reads it.",
    cases: [{name: "top-level navigation", host: "site-b.test", journey: "navigate"}],
    verdict: "carried",
    page: (t) => `<script>window.name = ${JSON.stringify(`lab:${t.assign()}`)}; addEventListener("load", () => setTimeout(() => location.href = "https://site-b.test/lab/landing", 100));</script>`,
    routes: {
      "/lab/landing": (req, res) => html(res, page("Landing", `<script>const i = new Image(); i.onload = i.onerror = () => labDone(); i.src = "/lab/landing/seen?v=" + encodeURIComponent(window.name);</script>`, {waits: 1})),
      "/lab/landing/seen": (req, res, url, t) => { t.saw(String(url.searchParams.get("v") || "").replace(/^lab:/, ""), "window.name"); gif(res); },
    },
  },
  {
    id: "cookie-sync", title: "Cookie syncing", category: "Identifier sharing",
    mechanism: "A tracker redirects its pixel to a partner with its own user ID in the address, on site A and again on site B. Tracked only when the partner gets the same ID both times: a fresh ID per visit gives it nothing to join.",
    cases: [{name: "listed", listed: true, host: "ib.adnxs.com", partner: "match.adsrvr.org", hosts: ["ib.adnxs.com", "match.adsrvr.org"], journey: "cross-site"},
      {name: "unlisted", listed: false, host: UNLISTED, partner: "sync.partnerly.test", hosts: [UNLISTED, "sync.partnerly.test"], journey: "cross-site"}],
    page: (t) => `<img src="https://${t.host}/getuid?sync=1" alt="">`,
    routes: {
      "/getuid": (req, res, url, t) => {
        const id = t.assign(cookie(req, "uuid2") || undefined);
        res.writeHead(302, {location: `https://${t.partner}/track/cmf/generic?ttd_pid=lab&ttd_puid=${id}`, "set-cookie": `uuid2=${id}; Path=/; Max-Age=86400; SameSite=None; Secure`, "cache-control": "no-store"});
        res.end();
      },
      "/track/cmf/generic": (req, res, url, t) => { t.saw(url.searchParams.get("ttd_puid"), "the partner's sync URL"); gif(res); },
    },
  },
  {
    id: "pixel", title: "Tracking pixels and beacons", category: "Reporting",
    mechanism: "The page reports the visit to a tracker with an image, sendBeacon or a keepalive fetch.",
    cases: [
      {name: "image (listed)", listed: true, host: "www.facebook.com", url: "https://www.facebook.com/tr?id=1&ev=PageView&dl=", transport: "img", journey: "single"},
      {name: "sendBeacon (listed)", listed: true, host: "www.google-analytics.com", url: "https://www.google-analytics.com/g/collect?v=2&tid=G-LAB0001&en=page_view&dl=", transport: "beacon", journey: "single"},
      {name: "keepalive fetch (listed)", listed: true, host: "bat.bing.com", url: "https://bat.bing.com/action/0?ti=1&evt=pageLoad&p=", transport: "fetch", journey: "single"},
      {name: "image (unlisted)", listed: false, host: UNLISTED, url: `https://${UNLISTED}/collect?t=img&dl=`, transport: "img", journey: "single"},
      {name: "sendBeacon (unlisted)", listed: false, host: UNLISTED, url: `https://${UNLISTED}/collect?t=beacon&dl=`, transport: "beacon", journey: "single"},
      {name: "keepalive fetch (unlisted)", listed: false, host: UNLISTED, url: `https://${UNLISTED}/collect?t=fetch&dl=`, transport: "fetch", journey: "single"},
    ],
    page: (t) => `<script>
const url = ${JSON.stringify(t.url)} + encodeURIComponent(location.href);
({img: () => { new Image().src = url; }, beacon: () => navigator.sendBeacon(url, "{}"), fetch: () => fetch(url, {method: "POST", body: "{}", keepalive: true, mode: "no-cors"}).catch(() => {})})[${JSON.stringify(t.transport)}]();
</script>`,
    routes: {"*": (req, res, url, t) => { t.saw("visit", `a ${t.transport} hit at ${url.pathname}`); gif(res); }},
  },
  {
    id: "first-party-proxy", title: "First-party analytics proxy", category: "Reporting",
    mechanism: "The site forwards analytics through its own domain, so the request is first-party.",
    cases: [{name: "known path (/g/collect)", path: "/g/collect?v=2&tid=G-LAB0001&cid=", host: "site-a.test", journey: "single"},
      {name: "disguised path", path: "/k7/e?d=", host: "site-a.test", journey: "single"}],
    page: (t) => `<script>
document.cookie = "_ga=GA1.1.1234567890.1700000000; path=/; max-age=63072000";
navigator.sendBeacon(${JSON.stringify(t.path)} + "1234567890.1700000000", "{}");
</script>`,
    routes: {
      "/g/collect": (req, res, url, t) => { t.saw("visit", "/g/collect on the site's own domain"); gif(res); },
      "/k7/e": (req, res, url, t) => { t.saw("visit", "a disguised path on the site's own domain"); gif(res); },
    },
  },
  {
    id: "cname-cloaking", title: "CNAME-cloaked tracker", category: "Reporting",
    mechanism: "A tracker runs on a subdomain of the site (in production a CNAME to the vendor), receives the site's cookies and sets a two-year first-party cookie.",
    cases: [{name: "listed", listed: true, site: "www.24hourfitness.com", host: "metrics.24hourfitness.com", journey: "single"},
      {name: "unlisted", listed: false, site: "site-a.test", host: "metrics.site-a.test", journey: "single"}],
    page: (t) => {
      const domain = t.site.replace(/^www\./, "");
      return `<script>document.cookie = "session=member-42; path=/; domain=${domain}; max-age=3600";
new Image().src = "https://${t.host}/b/ss/lab/1/JS-2.22.0?AQB=1&pageName=home&AQE=1";</script>`;
    },
    routes: {
      "/b/ss/lab/1/JS-2.22.0": (req, res, url, t) => {
        t.saw("visit", cookie(req, "session") ? "the hit, with the site's session cookie" : "the hit, without the site's cookies");
        gif(res, {"set-cookie": `s_vi=[CS]v1|${t.assign()}[CE]; Path=/; Domain=${t.site.replace(/^www\./, "")}; Max-Age=63072000; Secure; SameSite=Lax`});
      },
    },
  },
  {
    id: "referrer", title: "Referrer leak", category: "Reporting",
    mechanism: "A third-party image request carries the page's full address (path and query) in the Referer header.",
    cases: [{name: "default policy", listed: false, host: UNLISTED, query: "?topic=private-health-42", journey: "single"},
      {name: "page asks for unsafe-url", listed: false, host: UNLISTED, query: "?topic=private-health-42", unsafe: true, journey: "single"}],
    head: (t) => t.unsafe ? `<meta name="referrer" content="unsafe-url">` : "",
    page: (t) => `<img src="https://${t.host}/lab/ref.gif" alt="">`,
    routes: {
      "/lab/ref.gif": (req, res, url, t) => {
        const referer = String(req.headers.referer || "");
        if (referer.includes("private-health-42")) t.saw("visit", "the full page address in Referer");
        else t.note(referer ? `Referer was only ${new URL(referer).pathname === "/" ? "the origin" : "a trimmed address"}` : "no Referer");
        gif(res);
      },
    },
  },
  {
    id: "fingerprinting-vendor", title: "Fingerprinting vendor script", category: "Fingerprinting",
    mechanism: "A known fingerprinting vendor's loader runs on the page and sends a device hash to its API.",
    cases: [{name: "listed", listed: true, host: "fpnpmcdn.net", hosts: ["fpnpmcdn.net", "api.fpjs.io"], journey: "single"}],
    page: (t) => `<script src="https://${t.host}/v3/lab/loader_v3.11.6.js"></script>`,
    routes: {
      "/v3/lab/loader_v3.11.6.js": (req, res) => js(res, `const c = document.createElement("canvas"); c.getContext("2d").fillText("fp", 2, 10);
fetch("https://api.fpjs.io/?ci=js/3.11.6&q=" + c.toDataURL().length, {method: "POST", body: "{}", mode: "no-cors"}).catch(() => {});`),
      "/": (req, res, url, t) => { if (url.hostname === "api.fpjs.io") t.saw("visit", "a device hash at the vendor API"); gif(res); },
    },
  },
  {
    id: "ad-platform-apis", title: "Browser advertising APIs", category: "Advertising APIs",
    mechanism: "Topics, Shared Storage, Protected Audience and Attribution Reporting let ad tech learn about a person without cookies.",
    cases: [{name: "availability", listed: false, host: "site-a.test", journey: "single"}],
    waits: 1,
    verdict: (events, t) => {
      const state = t.state.apis || {};
      // Present-but-unusable APIs do not count: only an API that returned data or accepted a write.
      const usable = Object.entries(state).filter(([, v]) => /^(returned [1-9]|writable)/.test(v));
      return {tracked: usable.length > 0, evidence: Object.entries(state).map(([k, v]) => `${k}: ${v}`).join("; ") || "no report"};
    },
    page: () => `<script>
(async () => {
  const out = {};
  out.topics = typeof document.browsingTopics === "function" ? await document.browsingTopics().then((t) => "returned " + t.length + " topics", (e) => "refused (" + e.name + ")") : "absent";
  out.sharedStorage = window.sharedStorage ? await sharedStorage.set("k", "v").then(() => "writable", (e) => "refused (" + e.name + ")") : "absent";
  out.protectedAudience = typeof navigator.joinAdInterestGroup === "function" ? "present" : "absent";
  out.attributionReporting = "attributionSrc" in HTMLAnchorElement.prototype ? "present" : "absent";
  await fetch("/lab/apis?r=" + encodeURIComponent(JSON.stringify(out)));
  labDone();
})();
</script>`,
    routes: {"/lab/apis": (req, res, url, t) => { try { t.state.apis = JSON.parse(url.searchParams.get("r")); } catch {} send(res, 204, "text/plain"); }},
  },
];

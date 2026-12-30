#!/usr/bin/env node
// Video ads: how many a viewer sees on YouTube and the other video sites of the real-sites sample, in plain Chrome and
// with the companion, and what blocking them breaks. Headless Chrome, a fresh throwaway profile per page, real network.
//
//   node lab/video-ads.mjs [--configs chrome,standard-before,standard] [--extension DIR] [--before DIR] [--only youtube|searches|other]
//                          [--videos ID,ID] [--direct] [--out FILE] [--shots DIR]
//
// For each YouTube video in lab/data/video-ads.json:
//   pre-roll   the player shows an ad (#movie_player.ad-showing) before 3 s of the video itself have played;
//   mid-roll   after a seek to the middle, the player shows an ad within 20 s (YouTube plays a skipped-over break);
//   in-feed    ad slots visible on the watch page (sidebar, companion, masthead) after a scroll;
//   breakage   playback (the video itself advances 3 s), seeking (it lands near the target and advances), captions (a
//              caption line is drawn once English captions are switched on), the "Sign in" link, and the
//              "ad blockers are not allowed" dialog.
// Each search in the file is loaded as a results page and its visible ad slots counted. The other sites are loaded and
// watched for 40 s: ad requests sent and blocked, ad markers drawn in any frame, and whether any video plays.
// Records keep counts, flags and host names only.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, sleep, stockProfile, removeProfile, DEFAULT_CHROME} from "../tests/browser/support/cdp.mjs";
import {setUpCompanion} from "./lib/browser.mjs";
import {buildCompanion} from "./lib/companion.mjs";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DATA = JSON.parse(fs.readFileSync(path.join(REPO, "lab/data/video-ads.json"), "utf8"));
const CONFIGS = {chrome: null, standard: "standard", strict: "strict", "standard-before": "standard"};
// The companion build a configuration runs: "standard-before" is the --before build (the release being replaced).
const extensionFor = (o, config) => config === "standard-before" ? o.before : o.extension;

// Selectors for ad slots YouTube draws outside the player. Counted only when they take up space on screen.
export const YT_AD_SLOTS = ["ytd-ad-slot-renderer", "ytd-in-feed-ad-layout-renderer", "ytd-promoted-sparkles-web-renderer",
  "ytd-display-ad-renderer", "ytd-companion-slot-renderer", "#player-ads", "#masthead-ad", "ytd-search-pyv-renderer",
  "ytd-promoted-video-renderer", "ytd-banner-promo-renderer", "ytd-merch-shelf-renderer", "ytd-player-legacy-desktop-watch-ads-renderer",
  "ytd-action-companion-ad-renderer", "ytd-video-masthead-ad-v3-renderer", "ytd-statement-banner-renderer", "ad-slot-renderer"];
// Requests whose only job is an ad or its measurement.
export const AD_REQUEST = /(^|\.)(doubleclick\.net|googleadservices\.com|googlesyndication\.com|imasdk\.googleapis\.com|adnxs\.com|amazon-adsystem\.com|springserve\.com|spotxchange\.com|teads\.tv|pubmatic\.com|rubiconproject\.com|freewheel\.tv|fwmrm\.net|innovid\.com|moatads\.com|doubleverify\.com|adsafeprotected\.com)$|youtube\.com\/(pagead|api\/stats\/ads|ptracking|get_midroll_)|\/(gampad\/ads|vast|vmap)\b/i;

const UA_MAJOR = () => "158";
function args() {
  const o = {configs: ["chrome", "standard"], extension: null, before: null, only: null, videos: null, out: null, shots: null, chrome: DEFAULT_CHROME, direct: false, inject: null};
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], next = () => argv[++i];
    if (a === "--configs") o.configs = next().split(",");
    else if (a === "--extension") o.extension = path.resolve(next());
    else if (a === "--before") o.before = path.resolve(next());
    else if (a === "--only") o.only = next();
    else if (a === "--videos") o.videos = next().split(",");
    else if (a === "--out") o.out = path.resolve(next());
    else if (a === "--shots") o.shots = path.resolve(next());
    else if (a === "--chrome") o.chrome = next();
    else if (a === "--direct") o.direct = true;
    else if (a === "--inject") o.inject = path.resolve(next());
    else { console.log(fs.readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").slice(1, 6).join("\n")); process.exit(64); }
  }
  for (const c of o.configs) if (!(c in CONFIGS)) throw new Error(`unknown config ${c}`);
  if (o.configs.includes("standard-before") && !o.before) throw new Error("standard-before needs --before DIR (a built companion)");
  return o;
}

/** A fresh headless Chrome, with the companion at `level` when given; the page session auto-attaches to its frames. */
async function openPage({chrome, extension, level, direct = false, inject = null}) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "eg-video-"));
  stockProfile(profile);
  // --direct: around this Mac's own proxy and DNS filter (Chrome's secure DNS to 1.1.1.1, no proxy), as a Chrome on a
  // machine without them would be. The Mac's network filter may still close connections it refuses.
  if (direct) fs.writeFileSync(path.join(profile, "Local State"), JSON.stringify({dns_over_https: {mode: "secure", templates: "https://1.1.1.1/dns-query"}}));
  const ua = `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${UA_MAJOR()}.0.0.0 Safari/537.36`;
  const browser = launch({bin: chrome, profile, timeout: 45000, args: ["--window-size=1440,900", "--lang=en-US", `--user-agent=${ua}`,
    "--disable-blink-features=AutomationControlled", "--autoplay-policy=no-user-gesture-required", "--mute-audio", ...(direct ? ["--no-proxy-server"] : [])]});
  const {cdp, on, evaluate} = browser;
  if (level) await setUpCompanion(browser, extension, level, []);
  const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
  const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
  const frames = new Map();       // sessionId -> frame url
  const net = {requests: 0, ad: 0, adBlocked: 0, blocked: 0, failed: 0, failedBy: {}, adHosts: {}, timedtext: 0, videoErrors: 0, videoStatus: {}, exceptions: 0};
  const sessions = new Set([page]);
  on("Target.attachedToTarget", async (p, parent) => {
    if (!sessions.has(parent)) return;
    sessions.add(p.sessionId);
    if (p.targetInfo.type === "iframe") frames.set(p.sessionId, p.targetInfo.url);
    try {
      await cdp("Network.enable", {}, p.sessionId);
      if (p.targetInfo.type === "iframe") await cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, p.sessionId);
    } catch {}
    try { await cdp("Runtime.runIfWaitingForDebugger", {}, p.sessionId); } catch {}
  });
  on("Target.detachedFromTarget", (p) => frames.delete(p.sessionId));
  const byId = new Map();
  on("Network.requestWillBeSent", (p, s) => {
    if (!sessions.has(s) || /^(data|blob):/.test(p.request.url)) return;
    net.requests++;
    const ad = AD_REQUEST.test(p.request.url.replace(/^https?:\/\//, "").split("?")[0]) || AD_REQUEST.test(new URL(p.request.url).hostname);
    byId.set(`${s}:${p.requestId}`, {ad, url: p.request.url});
    if (ad) { net.ad++; const h = new URL(p.request.url).hostname; net.adHosts[h] = (net.adHosts[h] || 0) + 1; }
  });
  on("Network.responseReceived", (p, s) => {
    const r = byId.get(`${s}:${p.requestId}`);
    if (r && /\/api\/timedtext/.test(r.url) && p.response.status === 200) net.timedtext++;
    if (r && /googlevideo\.com\/videoplayback/.test(r.url) && p.response.status >= 400) { net.videoErrors++; net.videoStatus[p.response.status] = (net.videoStatus[p.response.status] || 0) + 1; }
  });
  on("Network.loadingFailed", (p, s) => {
    const r = byId.get(`${s}:${p.requestId}`);
    if (!r) return;
    if (/BLOCKED_BY_CLIENT/.test(p.errorText || "")) { net.blocked++; if (r.ad) net.adBlocked++; }
    else if (!p.canceled) {
      net.failed++;
      const why = `${new URL(r.url).hostname} ${p.errorText || "failed"}`;
      net.failedBy[why] = (net.failedBy[why] || 0) + 1;
    }
  });
  on("Runtime.exceptionThrown", (_, s) => { if (s === page) net.exceptions++; });
  await cdp("Page.enable", {}, page);
  // --inject FILE: a page script added to every document of the tab, to try a scriptlet without a build.
  if (inject) await cdp("Page.addScriptToEvaluateOnNewDocument", {source: fs.readFileSync(inject, "utf8")}, page);
  await cdp("Runtime.enable", {}, page);
  await cdp("Network.enable", {}, page);
  await cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, page);
  const ev = (expr, timeout = 8000) => Promise.race([evaluate(page, expr), sleep(timeout).then(() => { throw new Error("evaluate timed out"); })]);
  async function close() { await browser.close(); await removeProfile(profile); }
  async function shot(file) {
    if (!file) return;
    try {
      const {data} = await Promise.race([cdp("Page.captureScreenshot", {format: "jpeg", quality: 50, clip: {x: 0, y: 0, width: 1440, height: 900, scale: 0.5}}, page), sleep(8000).then(() => ({}))]);
      if (data) fs.writeFileSync(file, Buffer.from(data, "base64"), {mode: 0o600});
    } catch {}
  }
  return {cdp, page, ev, frames, net, evaluate, close, shot};
}

async function waitUntil(fn, ms, step = 250) {
  const end = Date.now() + ms;
  while (Date.now() < end) { try { const v = await fn(); if (v) return v; } catch {} await sleep(step); }
  return null;
}

// One look at the player: is an ad on screen, and where is the video itself.
const PLAYER_STATE = `(() => {
  const mp = document.querySelector('#movie_player'), v = mp && mp.querySelector('video');
  if (!mp || !v) return null;
  const vis = (s) => [...mp.querySelectorAll(s)].some((e) => e.offsetWidth > 0 && e.offsetHeight > 0);
  const ad = mp.classList.contains('ad-showing') || mp.classList.contains('ad-interrupting') ||
    vis('.ytp-ad-player-overlay, .ytp-ad-player-overlay-layout, .ytp-ad-preview-container, .ytp-skip-ad-button, .ytp-ad-skip-button-modern, .ytp-ad-text, .ytp-ad-badge, .ad-simple-attributed-string');
  const enforcement = !!document.querySelector('ytd-enforcement-message-view-model') ||
    [...document.querySelectorAll('tp-yt-paper-dialog, yt-dialog-view-model')].some((d) => d.offsetHeight > 0 && /ad ?blockers?/i.test(d.innerText));
  let dur = null; try { dur = mp.getDuration ? mp.getDuration() : null; } catch {}
  let cur = null; try { cur = mp.getCurrentTime ? mp.getCurrentTime() : null; } catch {}
  return {ad, t: v.currentTime, d: v.duration, cur, dur, paused: v.paused, state: mp.getPlayerState ? mp.getPlayerState() : null, enforcement,
    error: !!mp.querySelector('.ytp-error') && mp.querySelector('.ytp-error').offsetHeight > 0};
})()`;

const AD_SLOTS = `(() => {
  const out = {};
  const selector = ${JSON.stringify(YT_AD_SLOTS.join(", "))};
  // One ad is one slot: an ad renderer inside another (an in-feed layout inside its slot) is not counted again.
  for (const e of document.querySelectorAll(selector)) {
    if (!(e.offsetHeight > 2 && e.offsetWidth > 2 && e.getClientRects().length)) continue;
    if (e.parentElement && e.parentElement.closest(selector)) continue;
    const s = ${JSON.stringify(YT_AD_SLOTS)}.find((x) => e.matches(x));
    out[s] = (out[s] || 0) + 1;
  }
  return out;
})()`;

/**
 * Watch the player for up to `ms`, until `done(state, log)` says stop. Returns the log: {ad seconds, saw ad, content
 * seconds played, enforcement, error}. Content time is only counted while no ad is on screen.
 */
async function watch(p, ms, done) {
  const log = {adTicks: 0, ticks: 0, sawAd: false, contentStart: null, contentEnd: null, played: 0, enforcement: false, error: false, last: null};
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const s = await p.ev(PLAYER_STATE, 4000).catch(() => null);
    if (s) {
      log.ticks++;
      if (s.ad) { log.adTicks++; log.sawAd = true; }
      else if (Number.isFinite(s.cur ?? s.t)) {
        const t = s.cur ?? s.t;
        if (log.contentStart === null) log.contentStart = t;
        log.contentEnd = t;
        log.played = log.contentEnd - log.contentStart;
      }
      log.enforcement ||= s.enforcement;
      log.error ||= s.error;
      log.last = s;
      if (done && done(s, log)) break;
    }
    await sleep(250);
  }
  log.adSeconds = Math.round(log.adTicks * 0.25 * 10) / 10;
  log.played = Math.round(log.played * 10) / 10;
  return log;
}

async function youtubeVideo(p, config, id, shots) {
  const r = {id, config};
  const before = {...p.net, adHosts: {...p.net.adHosts}};
  try {
    const started = Date.now();
    await p.cdp("Page.navigate", {url: `https://www.youtube.com/watch?v=${id}`}, p.page);
    // This Mac runs other labs at once; YouTube's player can take a minute to appear under that load.
    const ready = await waitUntil(() => p.ev(PLAYER_STATE, 3000), 120000);
    r.playerMs = ready ? Date.now() - started : null;
    if (!ready) { r.error = "no player"; await p.shot(shots && path.join(shots, `${config}-${id}-noplayer.jpg`)); return r; }
    r.planned = await p.ev(`(() => { const pr = window.ytInitialPlayerResponse || {}; return {placements: (pr.adPlacements || []).length, kinds: [...new Set(JSON.stringify(pr.adPlacements || []).match(/[a-zA-Z]+(AdRenderer|SequenceRenderer)|adBreakServiceRenderer/g) || [])], playerAds: (pr.playerAds || []).length, adSlots: (pr.adSlots || []).length, captions: !!pr.captions, length: +(pr.videoDetails || {}).lengthSeconds || null}; })()`).catch(() => null);
    await p.ev(`(() => { const mp = document.querySelector('#movie_player'); try { mp.mute(); mp.playVideo(); } catch {} return true; })()`).catch(() => {});
    // Pre-roll: until the video itself has played 3 s, at most 75 s (two unskippable ads and a slow start).
    const pre = await watch(p, 75000, (s, log) => log.played >= 3 && !s.ad);
    r.preroll = {shown: pre.sawAd, adSeconds: pre.adSeconds, played: pre.played};
    r.playback = pre.played >= 3;
    await p.shot(shots && path.join(shots, `${config}-${id}-start.jpg`));
    // In-feed: the watch page's sidebar and companion slots, after a scroll down and back.
    await p.ev(`(async () => { scrollTo(0, 1600); await new Promise((r) => setTimeout(r, 2500)); scrollTo(0, 0); return true; })()`, 10000).catch(() => {});
    r.inFeed = await p.ev(AD_SLOTS).catch(() => ({}));
    r.signIn = Boolean(await waitUntil(() => p.ev(`[...document.querySelectorAll('a[href*="ServiceLogin"], a[href*="accounts.google.com"]')].some((a) => a.getClientRects().length > 0)`, 3000), 10000, 500));
    // Captions: switch English on and wait for a caption line.
    if (r.planned?.captions) {
      const before = p.net.timedtext;
      // English if the video has it, else its first track (a Spanish-language video may have no English one).
      await p.ev(`(async () => { const mp = document.querySelector('#movie_player'); try { mp.loadModule('captions'); } catch {}
        for (let i = 0; i < 20; i++) { let list = []; try { list = mp.getOption('captions', 'tracklist') || []; } catch {}
          if (list.length) { const t = list.find((x) => /^en/.test(x.languageCode)) || list[0]; mp.setOption('captions', 'track', {languageCode: t.languageCode}); return true; }
          await new Promise((r) => setTimeout(r, 250)); }
        try { mp.setOption('captions', 'track', {languageCode: 'en'}); } catch {} return false; })()`, 10000).catch(() => {});
      const seen = await waitUntil(() => p.ev(`[...document.querySelectorAll('.ytp-caption-segment')].some((e) => e.textContent.trim().length > 0)`, 3000), 20000, 500);
      r.captions = {shown: Boolean(seen), fetched: p.net.timedtext > before};
    } else r.captions = null;
    // Mid-roll: seek to the middle; YouTube plays a break the seek skipped over.
    const length = pre.last?.dur || r.planned?.length;
    if (length && length > 60) {
      const target = Math.floor(length * 0.5);
      await p.ev(`(() => { const mp = document.querySelector('#movie_player'); mp.seekTo(${target}, true); mp.playVideo(); return true; })()`).catch(() => {});
      // Content time counts only once the seek has landed near the target.
      const mid = await watch(p, 60000, (s, log) => {
        if (!s.ad && Math.abs((s.cur ?? s.t) - target) >= 40) { log.contentStart = null; log.played = 0; }
        return log.played >= 3 && !s.ad;
      });
      r.midroll = {shown: mid.sawAd, adSeconds: mid.adSeconds, played: mid.played};
      const at = mid.last ? (mid.last.cur ?? mid.last.t) : null;
      r.seek = at !== null && Math.abs(at - target) < 40 && mid.played >= 2;
      await p.shot(shots && path.join(shots, `${config}-${id}-mid.jpg`));
      r.enforcement = pre.enforcement || mid.enforcement;
      r.playerError = pre.error || mid.error;
    } else { r.enforcement = pre.enforcement; r.playerError = pre.error; }
    return r;
  } catch (error) {
    r.error = String(error.message || error).slice(0, 200);
    return r;
  } finally {
    // This video's share of the session's requests.
    r.network = Object.fromEntries(Object.entries(p.net).filter(([, v]) => typeof v === "number").map(([k, v]) => [k, v - before[k]]));
    r.network.videoStatus = {...p.net.videoStatus};
    r.network.adHosts = Object.fromEntries(Object.entries(p.net.adHosts).map(([h, n]) => [h, n - (before.adHosts[h] || 0)]).filter(([, n]) => n > 0));
  }
}

/**
 * One viewer per configuration: a fresh profile that watches the videos one after another, the way a person does.
 * YouTube rarely runs an ad break for a visitor's first video; from the second on it does.
 */
async function youtubeSession(o, config, ids, shots) {
  const p = await openPage({chrome: o.chrome, extension: extensionFor(o, config), level: CONFIGS[config], direct: o.direct, inject: config === "chrome" ? o.inject : null});
  const out = [];
  try {
    for (const id of ids) {
      const r = await youtubeVideo(p, config, id, shots);
      out.push(r);
      console.log(line(r));
    }
  } finally { await p.close(); }
  return out;
}

function line(r) {
  return `video ${r.config.padEnd(8)} ${r.id}  pre ${r.preroll?.shown ? `AD ${r.preroll.adSeconds}s` : "-"}  mid ${r.midroll ? (r.midroll.shown ? `AD ${r.midroll.adSeconds}s` : "-") : "n/a"}  ` +
    `feed ${Object.values(r.inFeed || {}).reduce((a, b) => a + b, 0)}  play ${r.playback ? "ok" : "NO"} seek ${r.seek === undefined ? "n/a" : r.seek ? "ok" : "NO"} ` +
    `cc ${r.captions ? (r.captions.shown ? "ok" : "NO") : "n/a"} signin ${r.signIn ? "ok" : "NO"}${r.enforcement ? " ENFORCEMENT" : ""}${r.error ? ` error ${r.error}` : ""}  ` +
    `planned ${r.planned ? `${r.planned.placements}${r.planned.kinds?.length ? ` ${r.planned.kinds.join("+")}` : ""}` : "?"}  ad req ${r.network?.ad ?? "?"} (${r.network?.adBlocked ?? "?"} blocked)`;
}

async function youtubeSearch(o, config, query, shots) {
  const p = await openPage({chrome: o.chrome, extension: extensionFor(o, config), level: CONFIGS[config], direct: o.direct, inject: config === "chrome" ? o.inject : null});
  try {
    await p.cdp("Page.navigate", {url: `https://www.youtube.com/results?search_query=${encodeURIComponent(query)}`}, p.page);
    const ok = await waitUntil(() => p.ev(`document.querySelectorAll('ytd-video-renderer').length > 3`, 3000), 45000);
    await p.ev(`(async () => { for (const y of [800, 1600, 2400, 0]) { scrollTo(0, y); await new Promise((r) => setTimeout(r, 1500)); } return true; })()`, 15000).catch(() => {});
    const slots = await p.ev(AD_SLOTS).catch(() => ({}));
    await p.shot(shots && path.join(shots, `${config}-search-${query.replace(/\W+/g, "-")}.jpg`));
    return {query, config, loaded: Boolean(ok), slots, total: Object.values(slots).reduce((a, b) => a + b, 0), network: {...p.net}};
  } finally { await p.close(); }
}

// Any frame: a playing video, and the ad markers common video ad players draw (IMA, Dailymotion, Twitch, JW).
const FRAME_STATE = `(() => {
  const vids = [...document.querySelectorAll('video')].map((v) => ({t: v.currentTime, paused: v.paused, w: v.offsetWidth}));
  const marker = [...document.querySelectorAll('[class*="ad-countdown"], [class*="AdCountdown"], [data-a-target*="ad-countdown"], [data-a-target="video-ad-label"], [class*="ima-ad"], .jw-flag-ads, [class*="dmp_AdUI"], [class*="np_AdUI"], [class*="AdUi"], [aria-label="Advertisement"]')]
    .filter((e) => e.offsetHeight > 0).length;
  return {vids, marker, text: /\\b(Ad \\d|Ad · |Your video will (begin|play) in|Advertisement)\\b/.test(document.body ? document.body.innerText.slice(0, 20000) : '')};
})()`;

async function otherSite(o, config, entry, shots) {
  const p = await openPage({chrome: o.chrome, extension: extensionFor(o, config), level: CONFIGS[config], direct: o.direct, inject: config === "chrome" ? o.inject : null});
  try {
    await p.cdp("Page.navigate", {url: entry.url}, p.page);
    await sleep(8000);
    // A home page: open the first video it links to, the way a viewer would.
    if (entry.url.endsWith(".com/") || entry.url.endsWith(".tv/")) {
      const link = await p.ev(`(() => { const a = [...document.querySelectorAll('a[href*="/video/"], a[href*="/videos/"], a[data-a-target="preview-card-image-link"], a[data-test-selector="preview-card-image-link"]')].find((x) => x.offsetHeight > 0); return a ? a.href : null; })()`).catch(() => null);
      if (link) { await p.cdp("Page.navigate", {url: link}, p.page); await sleep(4000); }
    }
    let adSeen = 0, played = 0, ticks = 0;
    const firstT = new Map();
    const end = Date.now() + 40000;
    while (Date.now() < end) {
      const states = [];
      for (const s of [p.page, ...p.frames.keys()]) {
        const v = await Promise.race([p.evaluate(s, FRAME_STATE), sleep(2000).then(() => null)]).catch(() => null);
        if (v) states.push([s, v]);
      }
      ticks++;
      if (states.some(([, v]) => v.marker > 0 || v.text)) adSeen++;
      for (const [s, v] of states) v.vids.forEach((x, i) => {
        const k = `${s}:${i}`;
        if (!firstT.has(k)) firstT.set(k, x.t);
        played = Math.max(played, x.t - firstT.get(k));
      });
      await sleep(1000);
    }
    await p.shot(shots && path.join(shots, `${config}-${entry.site}.jpg`));
    const href = await p.ev("location.href").catch(() => null);
    return {site: entry.site, config, href: href && href.replace(/\?.*/, ""), adMarkerSeconds: adSeen, played: Math.round(played), network: {...p.net}};
  } finally { await p.close(); }
}

async function main() {
  const o = args();
  if (o.configs.some((c) => CONFIGS[c]) && !o.extension) {
    o.extension = buildCompanion({repo: REPO, ref: "HEAD", worktree: true, cacheDir: path.join(REPO, ".cache", "lab"), log: (m) => console.log(`video: ${m}`)}).chrome;
  }
  if (o.shots) fs.mkdirSync(o.shots, {recursive: true});
  const out = {started: new Date().toISOString(), extension: o.extension, configs: o.configs, direct: o.direct, videos: [], searches: [], other: []};
  const ids = o.videos || DATA.youtube.videos.map((v) => v.id);
  // Interleaved: each video in every configuration before the next, so a change in what YouTube serves hits both alike.
  // The configurations' viewers run side by side, so a change in what YouTube serves over the run hits both alike.
  if (!o.only || o.only === "youtube") {
    const sessions = await Promise.all(o.configs.map((c) => youtubeSession(o, c, ids, o.shots)));
    for (const list of sessions) out.videos.push(...list);
  }
  if (!o.only || o.only === "searches") for (const q of DATA.youtube.searches) for (const c of o.configs) {
    const r = await youtubeSearch(o, c, q, o.shots);
    out.searches.push(r);
    console.log(`search ${c.padEnd(8)} ${q}: ${r.loaded ? `${r.total} ad slots ${JSON.stringify(r.slots)}` : "did not load"}`);
  }
  if (!o.only || o.only === "other") for (const entry of DATA.other) for (const c of o.configs) {
    const r = await otherSite(o, c, entry, o.shots);
    out.other.push(r);
    console.log(`site ${c.padEnd(8)} ${entry.site}: ${r.href}  ad markers ${r.adMarkerSeconds}s  played ${r.played}s  ad req ${r.network.ad} (${r.network.adBlocked} blocked) ${JSON.stringify(r.network.adHosts)}`);
  }
  out.summary = summarize(out);
  console.log(JSON.stringify(out.summary, null, 1));
  const file = o.out || path.join(REPO, ".cache", "lab", "video", `video-ads-${out.started.replace(/[:.]/g, "-")}.json`);
  fs.mkdirSync(path.dirname(file), {recursive: true});
  fs.writeFileSync(file, JSON.stringify(out, null, 1));
  console.log(`saved ${file}`);
}

export function summarize(out) {
  const s = {};
  for (const c of out.configs) {
    const v = out.videos.filter((r) => r.config === c && !r.error);
    const searches = out.searches.filter((r) => r.config === c && r.loaded);
    s[c] = {
      videos: v.length,
      preroll: v.filter((r) => r.preroll?.shown).length,
      midroll: v.filter((r) => r.midroll?.shown).length,
      adSeconds: Math.round(v.reduce((a, r) => a + (r.preroll?.adSeconds || 0) + (r.midroll?.adSeconds || 0), 0)),
      inFeedSlots: v.reduce((a, r) => a + Object.values(r.inFeed || {}).reduce((x, y) => x + y, 0), 0),
      searchAdSlots: searches.reduce((a, r) => a + r.total, 0),
      broken: {playback: v.filter((r) => !r.playback).length, seek: v.filter((r) => r.seek === false).length,
        captions: v.filter((r) => r.captions && !r.captions.shown).length, signIn: v.filter((r) => !r.signIn).length,
        enforcement: v.filter((r) => r.enforcement).length, errors: out.videos.filter((r) => r.config === c && r.error).length},
    };
  }
  return s;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch((e) => { console.error(e); process.exit(1); });

/*
 * Shield: one browser persona applied natively, through the DevTools protocol (chrome.debugger in the companion, CDP in
 * the lab). Chrome then reports the values itself in every frame, worker and request header, so there is no patched
 * function for a page to catch and no realm that disagrees.
 *
 * A crowd of one cannot hide by looking like everyone else: a fixed persona, however common its values, is the same
 * person on every site. So the values that identify a machine are drawn per site and per session (keyed by the
 * top-level site, as Brave does), each draw an ordinary Mac: a real screen size, a plausible storage quota, a viewport a
 * few pixels smaller than the window, an Apple-silicon CPU count. Values that only add detail (minor version numbers)
 * are rounded away; the user agent string stays true.
 *
 * This file only plans: it returns protocol commands. The caller sends them to the page and to each worker it starts.
 */
(function (root) {
  "use strict";

  const COMMON = {
    hardwareConcurrency: 8,
    screen: {width: 1440, height: 900, deviceScaleFactor: 2},
    languages: ["en-US", "en"],
    platform: "MacIntel",
  };
  // Letterboxing: the page sees its viewport rounded down to these steps, as in Tor Browser.
  const STEP = {width: 200, height: 100};
  // Mac screens in CSS pixels at their default scaling, weighted roughly by how many are in use: MacBook Air 13" (M1;
  // M2 and later), MacBook Pro 14" and 16", MacBook Air 15", and common external displays.
  const MAC_SCREENS = [
    {width: 1440, height: 900, weight: 22}, {width: 1470, height: 956, weight: 20}, {width: 1512, height: 982, weight: 18},
    {width: 1728, height: 1117, weight: 9}, {width: 1710, height: 1112, weight: 8}, {width: 1920, height: 1080, weight: 12},
    {width: 2560, height: 1440, weight: 7}, {width: 1680, height: 1050, weight: 4},
  ];
  // Logical CPU counts of Apple-silicon Macs, weighted roughly by how many are in use: 8 (M1 to M3), 10 (M4 and M5, M1
  // Pro and M2 Pro binned), 12 (M2 Pro to M4 Pro), 14 (M4 Pro, M3 Max binned). Fingerprint.com keys its visitor ID on
  // this count and ignores screen size, exit city and client-hint versions, so it is the native value that makes each
  // site and session a new visitor there. Measured December 4, 2026: three counts gave three IDs, no rare-device or
  // suspect-score change, and no drop in browserscan's authenticity score.
  const MAC_CORES = [{value: 8, weight: 40}, {value: 10, weight: 30}, {value: 12, weight: 20}, {value: 14, weight: 10}];
  // The macOS menu bar takes this much of the screen's height from the page's available area.
  const MENU_BAR = 25;
  // The viewport is this much smaller than the window at most, drawn per site: a thin unused strip at the right and bottom.
  const MARGIN = {width: 48, height: 32};
  // Storage quota band, in bytes: Chrome reports a share of the disk, so the real figure names the disk size.
  const QUOTA = {min: 100e9, max: 400e9, grain: 1e6};

  /** FNV-1a over a string, as an unsigned 32-bit integer. */
  function hash32(text) {
    let h = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) { h ^= text.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h >>> 0;
  }
  /** A number in [0, 1) fixed for this session, site and purpose. */
  function drawn(seed, site, purpose) { return hash32(`${seed}\u0000${site}\u0000${purpose}`) / 0x100000000; }

  /** The viewport rounded down to the letterbox steps, never larger than the common screen. */
  function letterbox(real) {
    const width = Math.min(COMMON.screen.width, Math.max(STEP.width, Math.floor(real.width / STEP.width) * STEP.width));
    const height = Math.min(COMMON.screen.height, Math.max(STEP.height, Math.floor(real.height / STEP.height) * STEP.height));
    return {width, height};
  }

  const major = (version) => String(version || "").split(".")[0] || "0";

  /**
   * User-agent client hints with the identifying detail removed: browser and OS versions keep only their major
   * number, and device model is empty. `real` is what Chrome reports (navigator.userAgentData and its high-entropy
   * values), so brands, architecture and bitness stay true and agree with the GPU and the user agent string.
   */
  function uaMetadata(real) {
    const v = major(real.fullVersion || (real.brands || []).find((b) => /Chrome|Chromium/.test(b.brand))?.version);
    const brands = (real.brands || []).map((b) => ({brand: b.brand, version: b.version}));
    return {
      brands,
      fullVersionList: brands.map((b) => ({brand: b.brand, version: /Not.A.Brand/i.test(b.brand) ? `${b.version}.0.0.0` : `${v}.0.0.0`})),
      fullVersion: `${v}.0.0.0`,
      platform: real.platform || "macOS",
      platformVersion: `${major(real.platformVersion)}.0.0`,
      architecture: real.architecture || "arm",
      model: "",
      mobile: false,
      bitness: real.bitness || "64",
      wow64: false,
      formFactors: ["Desktop"],
    };
  }

  /**
   * Commands for one page (tab or frame target). `real`: {userAgent, uaData, viewport: {width, height}}.
   * Returns {page, worker}: arrays of [method, params]. `worker` is for each dedicated or shared worker the page starts.
   * The CPU count is drawn per site (forSite and forFrames), so it is not here.
   */
  function plan(real) {
    // Accept-Language stays Chrome's own: forcing it cost 10 to 15 points of browserscan's authenticity score.
    const ua = {userAgent: real.userAgent, platform: COMMON.platform, userAgentMetadata: uaMetadata(real.uaData || {})};
    return {page: [["Emulation.setUserAgentOverride", ua]], worker: [["Network.setUserAgentOverride", ua]]};
  }

  /** The CPU count a top-level site sees in this session: an Apple-silicon count, the same in the page and its workers. */
  function cores(site, seed) { return pick(MAC_CORES, drawn(seed, site, "cores")).value; }

  /**
   * Commands for each frame and worker a page on `site` starts: the site's CPU count, so a worker never disagrees with
   * its page (CreepJS compares them).
   */
  function forFrames(site, seed) {
    return [["Emulation.setHardwareConcurrencyOverride", {hardwareConcurrency: cores(site, seed)}]];
  }

  /** One item of a weighted list, chosen by u in [0, 1). */
  function pick(list, u) {
    const total = list.reduce((sum, x) => sum + x.weight, 0);
    let at = u * total;
    for (const x of list) { if ((at -= x.weight) < 0) return x; }
    return list[list.length - 1];
  }

  /**
   * Commands for a top-level site about to load, drawn for this site and session: the screen it sees (a real Mac
   * screen) and a viewport a few pixels smaller than the window, so neither the screen nor the window size links sites.
   * `real.viewport` is the window's actual viewport.
   */
  function forSite(site, seed, real) {
    const screen = pick(MAC_SCREENS, drawn(seed, site, "screen"));
    const view = real.viewport || {width: screen.width, height: screen.height - MENU_BAR};
    const width = Math.max(STEP.width, Math.min(view.width, screen.width) - Math.floor(drawn(seed, site, "width") * MARGIN.width));
    const height = Math.max(STEP.height, Math.min(view.height, screen.height - MENU_BAR) - Math.floor(drawn(seed, site, "height") * MARGIN.height));
    return [["Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: COMMON.screen.deviceScaleFactor, mobile: false,
      screenWidth: screen.width, screenHeight: screen.height}], ...forFrames(site, seed)];
  }

  /** Commands for one origin about to load, drawn for this site and session: the storage quota it will see. */
  function forOrigin(origin, site, seed) {
    const span = (QUOTA.max - QUOTA.min) / QUOTA.grain;
    const quotaSize = QUOTA.min + Math.floor(drawn(seed, site, "quota") * span) * QUOTA.grain;
    return [["Storage.overrideQuotaForOrigin", {origin, quotaSize}]];
  }

  const api = {COMMON, STEP, QUOTA, MAC_SCREENS, MAC_CORES, MENU_BAR, MARGIN, hash32, drawn, pick, letterbox, uaMetadata, plan, cores,
    forFrames, forSite, forOrigin};
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.EgressShield = api;
})(typeof globalThis !== "undefined" ? globalThis : this);

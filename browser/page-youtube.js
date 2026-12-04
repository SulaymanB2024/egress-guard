/* YouTube video ads, in the page's MAIN world (Chrome). Registered by worker/scriptlets.js for YouTube's own hosts only,
 * so no other site loads it; switching YouTube to Relaxed or pausing it there unregisters it.
 *
 * YouTube hands its player the ads to play in the same data as the video: `adPlacements`, `playerAds` and `adSlots` in
 * the player response (the page's ytInitialPlayerResponse, the /youtubei/v1/player reply, an embed's player vars).
 * This removes them before the player reads them, so no pre-roll or mid-roll break is scheduled and the player sends no
 * ad pings. It also drops in-feed ad items (adSlotRenderer and kin) from page and feed data before they render, so they
 * leave no gap, and the "ad blockers are not allowed" message YouTube ships with the player response.
 *
 * The hooks: a Proxy around JSON.parse and Response.prototype.json, and setters for the two page globals that inline
 * scripts assign. Each hook first checks for a YouTube reply shape and returns at once for anything else. Nothing is
 * fetched, no request is blocked, and no other field of the data changes. */
(function () {
  "use strict";
  const W = window;
  // Fields of a player response that schedule ads. adBreakHeartbeatParams stays: without it YouTube's video servers
  // answer the stream with 403 and seeking stalls (measured Dec 4, 2026, lab/video-ads.mjs).
  const PLAYER_AD_KEYS = ["adPlacements", "playerAds", "adSlots"];
  // Items that are ads wherever they appear in a feed, a search, a watch page's sidebar or a Shorts sequence.
  const AD_ITEMS = new Set(["adSlotRenderer", "inFeedAdLayoutRenderer", "promotedSparklesWebRenderer", "promotedSparklesTextSearchRenderer",
    "displayAdRenderer", "searchPyvRenderer", "promotedVideoRenderer", "compactPromotedVideoRenderer", "videoMastheadAdV3Renderer",
    "actionCompanionAdRenderer", "carouselAdRenderer", "brandVideoSingletonRenderer", "brandVideoShelfRenderer", "statementBannerRenderer",
    "bannerPromoRenderer", "adSlotAndLayoutMetadata"]);
  const MAX_DEPTH = 48;

  const isObject = (v) => v !== null && typeof v === "object";
  const isPlayerResponse = (v) => isObject(v) && !Array.isArray(v) && ("playabilityStatus" in v || "videoDetails" in v) && "responseContext" in v;

  function prunePlayer(r) {
    for (const key of PLAYER_AD_KEYS) if (key in r) delete r[key];
    const ui = r.auxiliaryUi && r.auxiliaryUi.messageRenderers;
    if (isObject(ui) && "enforcementMessageViewModel" in ui) delete ui.enforcementMessageViewModel;
  }

  /** An array element that is an ad: an ad renderer, a grid cell holding one, or a Short served as an ad. */
  function adItem(x) {
    if (!isObject(x) || Array.isArray(x)) return false;
    for (const key in x) if (AD_ITEMS.has(key)) return true;
    const cell = x.richItemRenderer && x.richItemRenderer.content;
    if (isObject(cell)) for (const key in cell) if (AD_ITEMS.has(key)) return true;
    const reel = x.command && x.command.reelWatchEndpoint;
    if (isObject(reel) && reel.adClientParams) return true;
    const panel = x.engagementPanelSectionListRenderer;
    return isObject(panel) && panel.targetId === "engagement-panel-ads";
  }

  /** One pass over a YouTube reply: ad items out of every array, ads out of every player response inside it. */
  function prune(root) {
    const stack = [[root, 0]];
    while (stack.length) {
      const [node, depth] = stack.pop();
      if (depth > MAX_DEPTH) continue;
      if (Array.isArray(node)) {
        let write = 0;
        for (let i = 0; i < node.length; i++) {
          const item = node[i];
          if (adItem(item)) continue;
          node[write++] = item;
          if (isObject(item)) stack.push([item, depth + 1]);
        }
        node.length = write;
        continue;
      }
      if (isPlayerResponse(node)) prunePlayer(node);
      if ("masthead" in node && adItem(node.masthead)) delete node.masthead;
      for (const key in node) {
        const value = node[key];
        if (isObject(value)) stack.push([value, depth + 1]);
      }
    }
  }

  /** Whatever YouTube parsed or assigned: cleaned when it is one of its replies, left alone otherwise. */
  function clean(value) {
    if (!isObject(value) || Array.isArray(value)) return;
    if (!("responseContext" in value) && !("playerResponse" in value)) return;
    try { prune(value); } catch (e) { /* leave the data as YouTube sent it */ }
  }

  function wrap(owner, name) {
    const original = owner[name];
    if (typeof original !== "function") return;
    try {
      owner[name] = new Proxy(original, {
        apply(target, self, args) {
          const result = Reflect.apply(target, self, args);
          if (result instanceof Promise) return result.then((value) => { clean(value); return value; });
          clean(result);
          return result;
        },
      });
    } catch (e) { /* a frozen owner: leave it */ }
  }

  /** `var ytInitialPlayerResponse = {...}` in an inline script assigns through an accessor defined before it runs. */
  function trap(name) {
    const existing = Object.getOwnPropertyDescriptor(W, name);
    if (existing) { clean(existing.value); return; }
    let value;
    try {
      Object.defineProperty(W, name, {configurable: true, enumerable: true,
        get() { return value; },
        set(next) { clean(next); value = next; }});
    } catch (e) { /* defined meanwhile */ }
  }

  wrap(JSON, "parse");
  if (W.Response && W.Response.prototype) wrap(W.Response.prototype, "json");
  trap("ytInitialPlayerResponse");
  trap("ytInitialData");
})();

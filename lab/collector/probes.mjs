// Fingerprint probes in the evaluation registry's contract (tests/browser/fingerprint/registry.mjs and
// docs/collaboration/FINGERPRINT_ADAPTER.md): {id, version, family, scope, contexts, timeout_ms, permission, source, run}.
// They cover families the registry did not have. The registry serializes each `run` into every execution realm, so
// a run uses only its argument and the platform: no imports and no closure. `run(env)` returns
// {value, positive, checks} or calls env.unsupported(reason). `positive` is a control that the API really answered;
// each check is a named invariant (true when it holds). The lab's own collector calls the same functions.
const DOC = ["top", "same-frame", "cross-frame"];
const ALL = [...DOC, "dedicated-worker", "shared-worker", "service-worker"];
const probe = (id, family, scope, contexts, timeout_ms, source, run) =>
  Object.freeze({id, version: 1, family, scope, contexts: Object.freeze(contexts), timeout_ms, permission: "none", source, run});

export const LAB_PROBES = Object.freeze([
  probe("lab-speech-voices", "media", "device", DOC, 1500, "https://webaudio.github.io/web-speech-api/#tts-section", async function (env) {
    if (typeof speechSynthesis === "undefined") env.unsupported("speech-synthesis-unavailable");
    let list = speechSynthesis.getVoices();
    if (!list.length) {
      await new Promise((resolve) => { speechSynthesis.addEventListener("voiceschanged", resolve, {once: true}); setTimeout(resolve, 1200); });
      list = speechSynthesis.getVoices();
    }
    // Chrome fills the list asynchronously; an empty list is an answer not yet given, not a measurement.
    return {value: list.map((v) => [v.name, v.lang, v.localService, v.default]).sort((a, b) => (a[0] + a[1] < b[0] + b[1] ? -1 : 1)),
      positive: list.length > 0 && list.every((v) => v instanceof SpeechSynthesisVoice)};
  }),

  probe("lab-media-devices", "media", "device", DOC, 1500, "https://w3c.github.io/mediacapture-main/#dom-mediadevices-enumeratedevices", async function (env) {
    if (!globalThis.navigator?.mediaDevices?.enumerateDevices) env.unsupported("media-devices-unavailable");
    const list = await navigator.mediaDevices.enumerateDevices();
    const counts = {};
    for (const d of list) counts[d.kind] = (counts[d.kind] || 0) + 1;
    return {value: {counts, idsExposed: list.some((d) => d.deviceId), labelsExposed: list.some((d) => d.label)},
      positive: Array.isArray(list) && list.every((d) => d instanceof MediaDeviceInfo),
      checks: {"labels-hidden-without-permission": list.every((d) => d.label === "")}};
  }),

  probe("lab-media-codecs", "media", "device", DOC, 800, "https://html.spec.whatwg.org/multipage/media.html#dom-navigator-canplaytype", function (env) {
    if (typeof document !== "object") env.unsupported("document-unavailable");
    const types = ['video/mp4; codecs="avc1.42E01E"', 'video/mp4; codecs="hev1.1.6.L93.B0"', 'video/mp4; codecs="av01.0.05M.08"',
      'video/webm; codecs="vp8"', 'video/webm; codecs="vp9"', 'video/ogg; codecs="theora"', 'audio/mp4; codecs="mp4a.40.2"',
      'audio/mp4; codecs="flac"', "audio/mpeg", 'audio/ogg; codecs="vorbis"', 'audio/ogg; codecs="opus"', 'audio/wav; codecs="1"',
      'audio/webm; codecs="opus"', "application/vnd.apple.mpegurl", "audio/x-m4a", "video/quicktime"];
    const video = document.createElement("video");
    const ask = (fn) => { try { return fn(); } catch { return null; } };
    const value = types.map((t) => [t, video.canPlayType(t), ask(() => MediaSource.isTypeSupported(t)), ask(() => MediaRecorder.isTypeSupported(t))]);
    // VP8 in WebM is in every Chromium and Firefox build, licensed codecs or not.
    return {value, positive: video.canPlayType('video/webm; codecs="vp8"') !== ""};
  }),

  probe("lab-permission-states", "platform", "realm", ALL, 1500, "https://w3c.github.io/permissions/#dom-permissions-query", async function (env) {
    if (!globalThis.navigator?.permissions?.query) env.unsupported("permissions-unavailable");
    const names = ["accelerometer", "background-fetch", "background-sync", "camera", "clipboard-read", "clipboard-write", "display-capture",
      "geolocation", "gyroscope", "idle-detection", "local-fonts", "magnetometer", "microphone", "midi", "notifications", "payment-handler",
      "persistent-storage", "push", "screen-wake-lock", "storage-access", "top-level-storage-access", "window-management",
      "captured-surface-control", "keyboard-lock", "pointer-lock", "speaker-selection", "web-app-installation"];
    const states = await Promise.all(names.map((name) => navigator.permissions.query({name}).then((s) => s.state, () => "unsupported")));
    const control = await navigator.permissions.query({name: "notifications"}).then((s) => s.state, () => null);
    return {value: names.map((n, i) => `${n}:${states[i]}`), positive: ["granted", "denied", "prompt"].includes(control)};
  }),

  probe("lab-storage-quota", "platform", "device", ALL, 1000, "https://storage.spec.whatwg.org/#dom-storagemanager-estimate", async function (env) {
    if (!globalThis.navigator?.storage?.estimate) env.unsupported("storage-manager-unavailable");
    const estimate = await navigator.storage.estimate();
    const persisted = navigator.storage.persisted ? await navigator.storage.persisted().catch(() => null) : null;
    return {value: {quota: estimate.quota, persisted}, positive: typeof estimate.quota === "number" && estimate.quota > 0};
  }),

  probe("lab-keyboard-layout", "platform", "device", ["top"], 1000, "https://wicg.github.io/keyboard-map/#dom-keyboard-getlayoutmap", async function (env) {
    if (!globalThis.navigator?.keyboard?.getLayoutMap) env.unsupported("keyboard-map-unavailable");
    let map;
    try { map = await navigator.keyboard.getLayoutMap(); } catch { env.unsupported("keyboard-map-denied"); }
    return {value: [...map.entries()].sort(), positive: map.size > 0 && map.has("KeyA")};
  }),

  probe("lab-webrtc-capabilities", "media", "device", DOC, 800, "https://w3c.github.io/webrtc-pc/#dom-rtcrtpsender-getcapabilities", function (env) {
    if (typeof RTCRtpSender === "undefined" || !RTCRtpSender.getCapabilities) env.unsupported("webrtc-unavailable");
    const list = (kind) => (RTCRtpSender.getCapabilities(kind) || {codecs: [], headerExtensions: []});
    const codecs = (kind) => list(kind).codecs.map((c) => `${c.mimeType}/${c.clockRate}/${c.channels || ""}/${c.sdpFmtpLine || ""}`);
    const audio = codecs("audio");
    return {value: {audio, video: codecs("video"), headerExtensions: [...list("audio").headerExtensions, ...list("video").headerExtensions].map((h) => h.uri).sort()},
      positive: audio.some((c) => c.startsWith("audio/opus/"))};
  }),

  probe("lab-engine-quirks", "runtime", "realm", ALL, 1000, "https://tc39.es/ecma262/", function () {
    const ask = (fn) => { try { const v = fn(); return v === undefined ? null : v; } catch { return null; } };
    const errors = [() => null.x, () => new Array(-1), () => (1).toFixed(101), () => JSON.parse("{"), () => undefinedName, () => ({}).x.y] // eslint-disable-line no-undef
      .map((fn) => { try { fn(); return "none"; } catch (e) { return `${e.name}:${e.message}`; } });
    const features = ["Array.prototype.findLast", "Array.prototype.toSorted", "Object.groupBy", "Promise.withResolvers", "Set.prototype.union",
      "Iterator.prototype.map", "Array.fromAsync", "RegExp.escape", "Promise.try", "Float16Array", "Math.sumPrecise", "Error.isError",
      "Intl.DurationFormat", "Temporal", "Atomics.pause", "Uint8Array.fromBase64", "URL.parse", "CSS.highlights", "navigator.ink",
      "navigator.gpu", "navigator.ml", "document.startViewTransition", "Document.prototype.moveBefore", "HTMLElement.prototype.showPopover",
      "CloseWatcher", "Scheduler", "TaskController", "CompressionStream", "ViewTimeline", "LanguageModel", "Translator", "Summarizer",
      "documentPictureInPicture", "navigator.storageBuckets", "CookieStore", "IdentityCredential", "PressureObserver", "Sanitizer",
      "HTMLSelectedContentElement", "Observable", "SharedStorage", "Fence", "AdAuctionComponent", "PrivateAttribution"]
      .map((p) => ask(() => p.split(".").reduce((o, k) => o[k], globalThis) !== undefined) === true ? "1" : "0").join("");
    const tick = (clock) => {
      let smallest = Infinity, last = clock();
      const end = performance.now() + 20;
      while (performance.now() < end) { const now = clock(); if (now !== last) { smallest = Math.min(smallest, now - last); last = now; } }
      return Number.isFinite(smallest) ? Number(smallest.toPrecision(3)) : null;
    };
    let depth = 0;
    const dive = () => { depth++; dive(); };
    try { dive(); } catch { /* the engine's stack limit */ }
    const native = Function.prototype.toString.call(Math.max);
    return {
      value: {errors, features, globalCount: Object.getOwnPropertyNames(globalThis).length, nativeToString: native,
        timerResolution: tick(() => performance.now()), dateResolution: tick(() => Date.now()), heapLimit: ask(() => performance.memory.jsHeapSizeLimit),
        stackDepthK: depth > 0 ? Math.round(depth / 1000) : null,
        supportedValues: ask(() => ["timeZone", "currency", "unit", "collation", "calendar", "numberingSystem"].map((k) => Intl.supportedValuesOf(k).length))},
      positive: errors.length === 6 && errors[0].startsWith("TypeError:") && depth > 0,
      checks: {"native-function-text": native === "function max() { [native code] }"},
    };
  }),

  probe("lab-css-system-styles", "screen", "device", DOC, 500, "https://drafts.csswg.org/css-color-4/#css-system-colors", function (env) {
    if (typeof document !== "object" || !document.documentElement) env.unsupported("document-unavailable");
    const colors = ["Canvas", "CanvasText", "LinkText", "VisitedText", "ActiveText", "ButtonFace", "ButtonText", "ButtonBorder", "Field",
      "FieldText", "Highlight", "HighlightText", "SelectedItem", "SelectedItemText", "Mark", "MarkText", "GrayText", "AccentColor", "AccentColorText"];
    const fonts = ["caption", "icon", "menu", "message-box", "small-caption", "status-bar"];
    const el = document.createElement("div");
    (document.body || document.documentElement).append(el);
    try {
      const style = getComputedStyle(el);
      const colorValues = colors.map((c) => { el.style.color = ""; el.style.color = c; return `${c}:${style.color}`; });
      const fontValues = fonts.map((f) => { el.style.font = ""; el.style.font = f; return `${f}:${style.fontFamily} ${style.fontSize}`; });
      el.style.color = "rgb(1, 2, 3)";
      return {value: {colors: colorValues, fonts: fontValues, propertyCount: getComputedStyle(document.documentElement).length},
        positive: style.color === "rgb(1, 2, 3)"};
    } finally { el.remove(); }
  }),
]);

/** The same probes by id, for the lab's own collector. */
export const LAB_PROBE = Object.freeze(Object.fromEntries(LAB_PROBES.map((p) => [p.id, p])));

export async function intl() {
  const dates = [Date.UTC(2020, 0, 2, 3, 4, 5), Date.UTC(2020, 6, 2, 3, 4, 5)];
  const rows = [undefined, "en-US", "de-DE", "ar-EG", "ja-JP"].map(locale => ({
    date: new Intl.DateTimeFormat(locale, {dateStyle: "full", timeStyle: "long"}).format(dates[0]),
    number: new Intl.NumberFormat(locale, {style: "currency", currency: "EUR"}).format(1234567.89),
    plural: new Intl.PluralRules(locale).select(2), resolved: new Intl.DateTimeFormat(locale).resolvedOptions(),
  }));
  return {value: {rows, offsets: dates.map(date => new Date(date).getTimezoneOffset()),
    segment: typeof Intl.Segmenter === "function" ? [...new Intl.Segmenter(undefined, {granularity: "grapheme"}).segment("👨‍👩‍👧‍👦ffiΩ")].map(s => s.segment) : null}, positive: rows.length === 5};
}

export async function navigatorCore() {
  return {value: {userAgent: navigator.userAgent, platform: navigator.platform, vendor: navigator.vendor ?? null,
    language: navigator.language, languages: Array.from(navigator.languages || []), product: navigator.product,
    cookieEnabled: navigator.cookieEnabled ?? null, webdriver: navigator.webdriver ?? null}, positive: typeof navigator.userAgent === "string"};
}

export async function clientHints(env) {
  const data = navigator.userAgentData;
  if (!data || typeof data.getHighEntropyValues !== "function") env.unsupported("ua-client-hints-unavailable");
  const high = await data.getHighEntropyValues(["architecture", "bitness", "model", "platformVersion", "fullVersionList", "wow64", "formFactors"]);
  return {value: {brands: data.brands, mobile: data.mobile, platform: data.platform, high}, positive: typeof data.platform === "string",
    checks: {low_entropy_platform_consistent: !high.platform || high.platform === data.platform}};
}

export async function hardware() {
  return {value: {cores: navigator.hardwareConcurrency ?? null, memory: navigator.deviceMemory ?? null,
    touch: navigator.maxTouchPoints ?? null, secure: globalThis.isSecureContext,
    sab: typeof SharedArrayBuffer === "function", isolated: globalThis.crossOriginIsolated ?? null},
    positive: Number.isFinite(navigator.hardwareConcurrency) && navigator.hardwareConcurrency > 0};
}

export async function screenGeometry() {
  const view = globalThis.visualViewport;
  return {value: {screen: [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth, screen.pixelDepth],
    viewport: [innerWidth, innerHeight, outerWidth, outerHeight, devicePixelRatio],
    visual: view ? [view.width, view.height, view.scale] : null, orientation: screen.orientation ? [screen.orientation.type, screen.orientation.angle] : null},
    positive: screen.width > 0 && screen.height > 0};
}

export async function cssMedia() {
  const queries = ["(hover:hover)", "(hover:none)", "(any-hover:hover)", "(pointer:fine)", "(pointer:coarse)", "(pointer:none)",
    "(any-pointer:fine)", "(any-pointer:coarse)", "(color-gamut:srgb)", "(color-gamut:p3)", "(color-gamut:rec2020)",
    "(dynamic-range:high)", "(prefers-color-scheme:dark)", "(prefers-color-scheme:light)", "(prefers-reduced-motion:reduce)",
    "(prefers-contrast:more)", "(forced-colors:active)", "(inverted-colors:inverted)", "(resolution:1dppx)", "(min-resolution:2dppx)",
    "(display-mode:standalone)", "(orientation:landscape)", "(monochrome)", "(scripting:enabled)"];
  return {value: queries.map(query => matchMedia(query).matches), positive: true,
    checks: {zero_min_width_matches: matchMedia("(min-width:0px)").matches, impossible_width_does_not_match: !matchMedia("(width:-1px)").matches}};
}

export async function mathEngine() {
  const values = [];
  for (const value of [Math.PI / 7, 0.123456789, 1e-7, 1e12, 1e20]) {
    values.push([Math.sin(value), Math.cos(value), Math.tan(value), Math.log1p(value), Math.expm1(Math.min(value, 10)), Math.cbrt(value), Math.fround(value)]);
  }
  return {value: values, positive: true, checks: {sin_zero_is_zero: Math.sin(0) === 0, negative_zero_preserved: Object.is(Math.sin(-0), -0)}};
}

export async function audio(env) {
  const Audio = globalThis.OfflineAudioContext || globalThis.webkitOfflineAudioContext;
  if (!Audio) env.unsupported("offline-audio-unavailable");
  const context = new Audio(1, 4096, 44100), oscillator = context.createOscillator(), compressor = context.createDynamicsCompressor();
  oscillator.type = "triangle"; oscillator.frequency.value = 10000; compressor.threshold.value = -37; compressor.knee.value = 31;
  oscillator.connect(compressor); compressor.connect(context.destination); oscillator.start();
  const rendered = await context.startRendering(), channel = rendered.getChannelData(0);
  const copy = new Float32Array(channel.length); rendered.copyFromChannel(copy, 0);
  return {value: {samples: Array.from(channel.slice(1000, 2000)), sampleRate: rendered.sampleRate, length: rendered.length},
    positive: channel.some(value => value !== 0) && channel.every(Number.isFinite),
    checks: {audio_copy_matches_read: channel.every((value, i) => value === copy[i])}};
}

export async function webgpu(env) {
  if (!navigator.gpu) env.unsupported("webgpu-unavailable");
  const adapter = await navigator.gpu.requestAdapter({powerPreference: "low-power"});
  if (!adapter) env.unsupported("webgpu-adapter-unavailable");
  const info = adapter.info || (adapter.requestAdapterInfo ? await adapter.requestAdapterInfo() : null);
  const limits = {};
  for (const key of Object.getOwnPropertyNames(Object.getPrototypeOf(adapter.limits)).sort()) {
    if (key !== "constructor" && typeof adapter.limits[key] === "number") limits[key] = adapter.limits[key];
  }
  return {value: {info: info ? {vendor: info.vendor, architecture: info.architecture, device: info.device, description: info.description,
    subgroupMinSize: info.subgroupMinSize, subgroupMaxSize: info.subgroupMaxSize} : null,
    features: Array.from(adapter.features).sort(), limits, fallback: adapter.isFallbackAdapter ?? null}, positive: limits.maxTextureDimension2D > 0};
}

export async function runtimeApis() {
  const names = ["OffscreenCanvas", "WebAssembly", "SharedArrayBuffer", "Atomics", "BigInt", "CompressionStream", "DecompressionStream",
    "WebSocket", "WebTransport", "RTCPeerConnection", "AudioContext", "OfflineAudioContext", "VideoEncoder", "VideoDecoder",
    "ImageDecoder", "SharedWorker", "Worker", "FontFace", "EyeDropper", "BarcodeDetector"];
  return {value: {apis: Object.fromEntries(names.map(name => [name, typeof globalThis[name]])),
    navigator: ["gpu", "userAgentData", "serviceWorker", "storage", "locks", "connection", "keyboard"].map(name => name in navigator)}, positive: true};
}

// Lie detection: does anything patch the APIs a fingerprinter reads? A patched function behaves unlike a native
// one in ways that are hard to hide (toString text, own properties, how it fails as a constructor, prototype
// cycles). An anti-fingerprinting change that leaves these marks makes the browser rarer, not safer.
//
// The checks are adapted from CreepJS src/lies/index.ts (MIT License, Copyright (c) 2021 abrahamjuliot,
// https://github.com/abrahamjuliot/creepjs at 10aa6724cd33a1015db1574211890518cd04f0cc). See lab/NOTICE.md.

const TARGETS = {
  Navigator: ["userAgent", "appVersion", "platform", "vendor", "language", "languages", "hardwareConcurrency", "deviceMemory", "maxTouchPoints",
    "webdriver", "doNotTrack", "globalPrivacyControl", "plugins", "mimeTypes", "userAgentData", "connection", "getBattery", "permissions"],
  Screen: ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth"],
  HTMLCanvasElement: ["toDataURL", "toBlob", "getContext"],
  CanvasRenderingContext2D: ["getImageData", "measureText", "fillText", "strokeText", "isPointInPath", "font"],
  OffscreenCanvasRenderingContext2D: ["getImageData", "measureText"],
  WebGLRenderingContext: ["getParameter", "getExtension", "getSupportedExtensions", "readPixels", "getShaderPrecisionFormat", "getContextAttributes"],
  WebGL2RenderingContext: ["getParameter", "getExtension", "getSupportedExtensions", "readPixels", "getShaderPrecisionFormat"],
  AudioBuffer: ["getChannelData", "copyFromChannel"],
  AnalyserNode: ["getFloatFrequencyData", "getByteFrequencyData"],
  OfflineAudioContext: ["startRendering"],
  Date: ["getTimezoneOffset", "toString", "toLocaleString"],
  Element: ["getBoundingClientRect", "getClientRects"],
  Range: ["getBoundingClientRect", "getClientRects"],
  HTMLElement: ["offsetWidth", "offsetHeight"],
  SVGTextContentElement: ["getComputedTextLength"],
  Function: ["toString"],
  MediaDevices: ["enumerateDevices"],
  Permissions: ["query"],
  SpeechSynthesis: ["getVoices"],
  StorageManager: ["estimate"],
  RTCPeerConnection: ["createOffer", "setLocalDescription"],
  Intl_DateTimeFormat: ["resolvedOptions", "format"],
};

/** True when `spawn` does not throw a TypeError (a native function would). */
function failsTypeError(spawn, restore) {
  try { spawn(); throw new Error("no error"); } catch (error) { return !(error instanceof TypeError || error?.constructor?.name === "TypeError"); } finally { if (restore) restore(); }
}

const nativeText = (name) => new Set([`function ${name}() { [native code] }`, `function get ${name}() { [native code] }`,
  `function set ${name}() { [native code] }`, "function () { [native code] }"]);

function checksFor(fn, name, proto, prop, isGetter, instance) {
  const original = Object.getPrototypeOf(fn);
  const toString = Function.prototype.toString;
  const restore = () => Object.setPrototypeOf(fn, original);
  return {
    "toString is not native": !nativeText(name).has(toString.call(fn)),
    "has a prototype": "prototype" in fn,
    "own properties": Object.getOwnPropertyNames(fn).sort().join() !== "length,name",
    "own keys": Reflect.ownKeys(fn).map(String).sort().join() !== "length,name",
    "constructs": failsTypeError(() => new fn()),
    "extends": failsTypeError(() => { class Fake extends fn {} return Fake; }),
    "null prototype toString": failsTypeError(() => Object.setPrototypeOf(fn, null).toString(), restore),
    "object toString": failsTypeError(() => Object.create(fn).toString()),
    "cyclic prototype": failsTypeError(() => Object.setPrototypeOf(fn, Object.create(fn)).toString(), restore),
    "reflect cycle": failsTypeError(() => { Reflect.setPrototypeOf(fn, Object.create(fn)); "lab-probe" in fn; throw new TypeError(); }, restore),
    "arguments access": failsTypeError(() => { fn.arguments; fn.caller; }),
    "illegal invocation": isGetter && failsTypeError(() => proto[prop]),
    "instance descriptor": Boolean(instance && Object.getOwnPropertyDescriptor(instance, prop)),
  };
}

/** Returns [{api, checks: [failed check names]}] for every patched target found. */
export function prototypeLies() {
  const found = [];
  const instances = {Navigator: globalThis.navigator, Screen: globalThis.screen};
  for (const [owner, props] of Object.entries(TARGETS)) {
    const ctor = owner === "Intl_DateTimeFormat" ? Intl.DateTimeFormat : globalThis[owner];
    const proto = ctor && ctor.prototype;
    if (!proto) continue;
    for (const prop of props) {
      const descriptor = Object.getOwnPropertyDescriptor(proto, prop);
      if (!descriptor) continue;
      const isGetter = typeof descriptor.get === "function";
      const fn = isGetter ? descriptor.get : descriptor.value;
      if (typeof fn !== "function") continue;
      let checks;
      try { checks = checksFor(fn, prop, proto, prop, isGetter, instances[owner]); } catch (error) { checks = {[`threw ${error?.name}`]: true}; }
      const failed = Object.keys(checks).filter((k) => checks[k]);
      if (failed.length) found.push({api: `${owner.replace("_", ".")}.${prop}`, checks: failed});
    }
  }
  return found;
}

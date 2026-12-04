// JavaScript engine and platform quirks: floating-point maths, error text, feature presence, the global
// object's shape, and how finely the clocks tick.
import {hash, read} from "../util.js";

const MATH = [
  () => Math.acos(0.123124234234234242), () => Math.acosh(1e308), () => Math.asin(0.123124234234234242), () => Math.asinh(1),
  () => Math.atanh(0.5), () => Math.atan(0.5), () => Math.sin(-1e300), () => Math.sinh(1), () => Math.cos(10.000000000123),
  () => Math.cosh(1), () => Math.tan(-1e300), () => Math.tanh(1), () => Math.exp(1), () => Math.expm1(1), () => Math.log1p(10),
  () => Math.pow(Math.PI, -100), () => Math.cbrt(100), () => Math.log10(7) * 1e15, () => Math.hypot(1e154, 1e154),
];
// Recent web platform features: their presence pins the engine version closely.
const FEATURES = [
  "Array.prototype.findLast", "Array.prototype.toSorted", "Object.groupBy", "Promise.withResolvers", "Set.prototype.union",
  "Iterator.prototype.map", "Array.fromAsync", "RegExp.escape", "Promise.try", "Float16Array", "Math.sumPrecise", "Error.isError",
  "Intl.DurationFormat", "Temporal", "Atomics.pause", "Uint8Array.fromBase64", "URL.parse", "CSS.highlights", "navigator.ink",
  "navigator.gpu", "navigator.ml", "document.startViewTransition", "Document.prototype.moveBefore", "HTMLElement.prototype.showPopover",
  "CloseWatcher", "Scheduler", "TaskController", "CompressionStream", "ViewTimeline", "LanguageModel", "Translator", "Summarizer",
  "window.documentPictureInPicture", "navigator.storageBuckets", "CookieStore", "IdentityCredential", "PressureObserver", "Sanitizer",
  "HTMLSelectedContentElement", "Observable", "SharedStorage", "Fence", "AdAuctionComponent", "PrivateAttribution",
];
const has = (path) => read(() => path.split(".").reduce((o, k) => o[k], globalThis) !== undefined) === true;

function errorText() {
  const out = [];
  for (const fn of [() => null.x, () => new Array(-1), () => (1).toFixed(101), () => JSON.parse("{"), () => undefinedName, () => ({}).x.y]) {
    try { fn(); out.push("none"); } catch (e) { out.push(`${e.name}:${e.message}`); }
  }
  return out;
}

function tickSize(clock) {
  let smallest = Infinity;
  const end = performance.now() + 20;
  let last = clock();
  while (performance.now() < end) {
    const now = clock();
    if (now !== last) { smallest = Math.min(smallest, now - last); last = now; }
  }
  return Number.isFinite(smallest) ? Number(smallest.toPrecision(3)) : null;
}

export default async function engineSurface() {
  const globals = Object.getOwnPropertyNames(globalThis);
  return {
    math: hash(MATH.map((f) => read(f))),
    errorText: hash(errorText()),
    features: FEATURES.map((f) => has(f) ? "1" : "0").join(""),
    globalCount: globals.length,
    globals: hash(globals.sort()),
    nativeToString: Function.prototype.toString.call(Math.max),
    performanceResolution: tickSize(() => performance.now()),
    dateResolution: tickSize(() => Date.now()),
    crossOriginIsolated: read(() => crossOriginIsolated),
    heapLimit: read(() => performance.memory.jsHeapSizeLimit),
    stackDepth: (() => { let depth = 0; const f = () => { depth++; f(); }; try { f(); } catch {} return depth > 0 ? Math.round(depth / 1000) : null; })(),
  };
}

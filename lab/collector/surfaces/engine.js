// JavaScript engine and platform quirks: floating-point maths, error text, feature presence, the global
// object's shape, and how finely the clocks tick.
import {hash, measure, read} from "../util.js";
import {LAB_PROBE} from "../probes.mjs";

const MATH = [
  () => Math.acos(0.123124234234234242), () => Math.acosh(1e308), () => Math.asin(0.123124234234234242), () => Math.asinh(1),
  () => Math.atanh(0.5), () => Math.atan(0.5), () => Math.sin(-1e300), () => Math.sinh(1), () => Math.cos(10.000000000123),
  () => Math.cosh(1), () => Math.tan(-1e300), () => Math.tanh(1), () => Math.exp(1), () => Math.expm1(1), () => Math.log1p(10),
  () => Math.pow(Math.PI, -100), () => Math.cbrt(100), () => Math.log10(7) * 1e15, () => Math.hypot(1e154, 1e154),
];
// Error text, feature presence, clocks, heap and stack limits come from the registry probe lab-engine-quirks.

export default async function engineSurface() {
  const globals = Object.getOwnPropertyNames(globalThis);
  const quirks = (await measure(LAB_PROBE["lab-engine-quirks"]))?.value || {};
  return {
    math: hash(MATH.map((f) => read(f))),
    errorText: quirks.errors ? hash(quirks.errors) : null,
    features: quirks.features ?? null,
    globalCount: globals.length,
    globals: hash(globals.sort()),
    nativeToString: Function.prototype.toString.call(Math.max),
    performanceResolution: quirks.timerResolution ?? null,
    dateResolution: quirks.dateResolution ?? null,
    crossOriginIsolated: read(() => crossOriginIsolated),
    heapLimit: quirks.heapLimit ?? null,
    stackDepth: quirks.stackDepthK ?? null,
    intlSupportedValues: quirks.supportedValues ?? null,
  };
}

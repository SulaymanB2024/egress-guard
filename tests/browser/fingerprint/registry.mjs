import * as rendering from "./rendering.mjs";
import * as platform from "./platform.mjs";
import * as integrity from "./integrity.mjs";
import {renderControl} from "./render-control.mjs";
import {LAB_PROBES} from "../../../lab/collector/probes.mjs";

export const CONTEXTS = Object.freeze(["top", "same-frame", "cross-frame", "dedicated-worker", "shared-worker", "service-worker"]);
const ALL = [...CONTEXTS], DOC = CONTEXTS.slice(0, 3);
const make = (id, family, scope, contexts, timeout_ms, run, source, version = 1) => Object.freeze({id, version, family, scope,
  contexts: Object.freeze(contexts), timeout_ms, permission: "none", source, run});
export const REGISTRY = Object.freeze([
  make("canvas2d-render", "rendering", "device", ALL, 1500, rendering.canvas2d, "https://html.spec.whatwg.org/multipage/canvas.html", 2),
  make("canvas-text-metrics", "rendering", "device", ALL, 500, rendering.textMetrics, "https://html.spec.whatwg.org/multipage/canvas.html"),
  make("canvas-png-roundtrip", "integrity", "device", ALL, 1200, rendering.canvasRoundtrip, "https://html.spec.whatwg.org/multipage/canvas.html"),
  make("webgl-capabilities-precision", "gpu", "device", ALL, 1000, rendering.webglParameters, "https://registry.khronos.org/webgl/specs/latest/1.0/"),
  make("webgl-shader-pixels", "gpu", "device", ALL, 1000, rendering.webglPixels, "https://registry.khronos.org/webgl/specs/latest/1.0/"),
  make("font-metrics", "fonts", "device", DOC, 800, rendering.fonts, "https://drafts.csswg.org/css-fonts/"),
  make("domrect-layout", "layout", "device", DOC, 500, rendering.layout, "https://drafts.csswg.org/cssom-view/"),
  make("svg-path-geometry", "layout", "device", DOC, 500, rendering.svg, "https://svgwg.org/svg2-draft/"),
  make("intl-locale-timezone", "platform", "environment", ALL, 500, platform.intl, "https://tc39.es/ecma402/"),
  make("navigator-identity", "platform", "realm", ALL, 300, platform.navigatorCore, "https://html.spec.whatwg.org/multipage/system-state.html"),
  make("ua-client-hints", "platform", "environment", ALL, 1200, platform.clientHints, "https://wicg.github.io/ua-client-hints/"),
  make("hardware-capabilities", "platform", "realm", ALL, 300, platform.hardware, "https://html.spec.whatwg.org/multipage/workers.html"),
  make("screen-viewport-geometry", "screen", "viewport", DOC, 300, platform.screenGeometry, "https://drafts.csswg.org/cssom-view/"),
  make("css-media-capabilities", "screen", "viewport", DOC, 300, platform.cssMedia, "https://drafts.csswg.org/mediaqueries-5/"),
  make("math-engine", "runtime", "device", ALL, 300, platform.mathEngine, "https://tc39.es/ecma262/"),
  make("offline-audio-render", "audio", "device", ALL, 1500, platform.audio, "https://webaudio.github.io/web-audio-api/"),
  make("webgpu-adapter", "gpu", "device", [...DOC, "dedicated-worker"], 1500, platform.webgpu, "https://gpuweb.github.io/gpuweb/"),
  make("runtime-api-availability", "runtime", "realm", ALL, 300, platform.runtimeApis, "https://html.spec.whatwg.org/multipage/workers.html"),
  make("gpc-receiver-integrity", "integrity", "signal", ALL, 300, integrity.gpc, "https://w3c.github.io/gpc/"),
  make("navigator-webidl-brand", "integrity", "realm", ALL, 300, integrity.navigatorBrand, "https://webidl.spec.whatwg.org/#es-attributes"),
  // Families from the tracking lab (lab/collector/probes.mjs): speech, media, permissions, storage, keyboard, WebRTC, engine, CSS.
  ...LAB_PROBES,
]);

// Same runner in every execution realm; the host performs keyed redaction.
export async function execute(registry, context) {
  const out = [], env = {
    unsupported(code) { const error = new Error(code); error.code = "UNSUPPORTED"; throw error; },
    canvas(width, height) {
      if (typeof document === "object") { const canvas = document.createElement("canvas"); canvas.width = width; canvas.height = height; return canvas; }
      if (typeof OffscreenCanvas === "function") return new OffscreenCanvas(width, height);
      this.unsupported("canvas-unavailable");
    },
  };
  const render = typeof document === "object" && registry.some(probe => probe.family === "layout" && probe.contexts.includes(context))
    ? await globalThis.__egRenderControl() : null;
  for (const probe of registry) {
    const base = {probe_id: probe.id, probe_version: probe.version, context, budget_ms: probe.timeout_ms};
    if (!probe.contexts.includes(context)) { out.push({...base, status: "NOT_APPLICABLE", control: "NOT_RUN", timing_ms: 0}); continue; }
    if (probe.family === "layout" && render) {
      base.precondition = render;
      if (render.status !== "PASS") { out.push({...base, status: "CONTROL_FAILED", control: "FAIL", timing_ms: 0, reason: render.reason}); continue; }
    }
    let timer;
    const start = performance.now();
    try {
      const result = await Promise.race([Promise.resolve().then(() => probe.run(env)), new Promise((_, reject) => {
        timer = setTimeout(() => { const error = new Error("probe-timeout"); error.code = "TIMEOUT"; reject(error); }, probe.timeout_ms);
      })]);
      // A synchronous probe can block its own timer. Discard an over-budget
      // result as well; the coordinator separately bounds the whole realm.
      if (performance.now() - start > probe.timeout_ms) { const error = new Error("probe-timeout"); error.code = "TIMEOUT"; throw error; }
      const valid = result && result.positive === true && result.value !== undefined;
      out.push({...base, status: valid ? "MEASURED" : "CONTROL_FAILED", control: valid ? "PASS" : "FAIL", value: result?.value,
        ...(result?.control_facts ? {control_facts: Object.fromEntries(Object.entries(result.control_facts).filter(([key, value]) => /^[a-z_]{1,40}$/.test(key) && typeof value === "boolean").slice(0, 8))} : {}),
        checks: Object.fromEntries(Object.entries(result?.checks || {}).map(([key, value]) => [key, value === true ? "PASS" : "MISMATCH"])), timing_ms: Math.round((performance.now() - start) * 1000) / 1000});
    } catch (error) {
      out.push({...base, status: ["UNSUPPORTED", "TIMEOUT"].includes(error.code) ? error.code : "ERROR", control: "NOT_RUN",
        reason: error.code === "UNSUPPORTED" ? error.message : "probe-did-not-complete", timing_ms: Math.round((performance.now() - start) * 1000) / 1000});
    } finally { clearTimeout(timer); }
  }
  return out;
}

export function browserSource() {
  const entries = REGISTRY.map(({run, ...meta}) => `{...${JSON.stringify(meta)},run:(${run.toString()})}`);
  return `globalThis.__egRenderControl=(${renderControl.toString()});globalThis.__egFingerprintRun=(context)=>(${execute.toString()})([${entries.join(",")}],context);`;
}

export const catalog = () => REGISTRY.map(({run, ...meta}) => meta);

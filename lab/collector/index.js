// The fingerprint collector: `fingerprint()` returns {attributes, lies, realms, errors, timings}. Attribute
// keys are "surface.name"; values are JSON (large outputs are already hashed). Surfaces run one at a time so
// timing-sensitive probes do not disturb each other; a surface that throws or stalls costs only its own keys.
import navigatorSurface from "./surfaces/navigator.js";
import displaySurface from "./surfaces/display.js";
import localeSurface from "./surfaces/locale.js";
import engineSurface from "./surfaces/engine.js";
import canvasSurface from "./surfaces/canvas.js";
import gpuSurface from "./surfaces/gpu.js";
import audioSurface from "./surfaces/audio.js";
import fontsSurface from "./surfaces/fonts.js";
import devicesSurface from "./surfaces/devices.js";
import webrtcSurface from "./surfaces/webrtc.js";
import {prototypeLies} from "./lies.js";
import {realms} from "./realms.js";
import {noiseTraps, TRAP_CHECKS} from "./traps.js";

export const SURFACES = {
  navigator: navigatorSurface, display: displaySurface, locale: localeSurface, engine: engineSurface, canvas: canvasSurface,
  gpu: gpuSurface, audio: audioSurface, fonts: fontsSurface, devices: devicesSurface, webrtc: webrtcSurface,
};

const timeout = (ms) => new Promise((_, reject) => setTimeout(() => reject(new Error(`timed out after ${ms} ms`)), ms));

/** Values that contradict each other or change between two reads: evidence of injected noise or spoofing. */
function valueLies(a, realmMismatches, traps = {}) {
  const lies = [];
  const flag = (api, check, bad) => { if (bad) lies.push({api, checks: [check]}); };
  flag("canvas.image", "changes between identical draws", a["canvas.repeatable"] === false);
  flag("canvas.pixels", "a solid fill does not read back exactly", a["canvas.solidReadsBack"] === false);
  flag("gpu.image", "changes between identical renders", a["gpu.imageRepeatable"] === false);
  flag("audio.samples", "changes between identical renders", a["audio.repeatable"] === false);
  flag("audio.samples", "getChannelData and copyFromChannel disagree", a["audio.copyAgrees"] === false);
  flag("display.screen", "CSS device size disagrees with screen", a["display.deviceSizeAgrees"] === false);
  for (const [name, [api, check]] of Object.entries(TRAP_CHECKS)) flag(api, check, traps[name] === false);
  for (const key of realmMismatches) lies.push({api: `realm.${key}`, checks: ["differs from the page"]});
  return lies;
}

export async function fingerprint() {
  const started = performance.now();
  const attributes = {}, errors = {}, timings = {};
  for (const [name, collect] of Object.entries(SURFACES)) {
    const t0 = performance.now();
    try {
      const values = await Promise.race([collect(), timeout(8000)]);
      for (const [key, value] of Object.entries(values)) attributes[`${name}.${key}`] = value === undefined ? null : value;
    } catch (error) {
      errors[name] = String(error && error.message || error);
    }
    timings[name] = Math.round(performance.now() - t0);
  }
  let realm = {mismatches: []};
  try { realm = await realms(); } catch (error) { errors.realms = String(error && error.message || error); }
  let traps = {};
  try { traps = await Promise.race([noiseTraps(), timeout(4000)]); } catch (error) { errors.traps = String(error && error.message || error); }
  let lies = [];
  try { lies = prototypeLies(); } catch (error) { errors.lies = String(error && error.message || error); }
  lies = lies.concat(valueLies(attributes, realm.mismatches, traps));
  return {attributes, lies, traps, realms: realm, errors, timings, ms: Math.round(performance.now() - started)};
}

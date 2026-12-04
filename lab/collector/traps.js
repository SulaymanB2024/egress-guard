// Noise traps: readings whose native answer is exact and known in advance, so any injected noise or read hook shows
// as a detectable lie even when it is stable within a session (which a repeat-read check misses). Ported in idea
// from CreepJS (MIT, see lab/NOTICE.md): src/audio/index.ts (silence, float frequency, sentinel), src/canvas/index.ts
// (pixel modifications), src/domrect/index.ts (unshift, equal elements, API agreement). Each trap is true when it
// holds, false when it is broken, and null when the API is missing.
import {read, within} from "./util.js";

async function audioTraps() {
  const Offline = globalThis.OfflineAudioContext;
  if (!Offline) return {silence: null, analyser: null, sentinel: null};
  // A 0 Hz oscillator renders exact zeros.
  const quiet = new Offline(1, 100, 44100);
  const oscillator = quiet.createOscillator();
  oscillator.frequency.value = 0;
  oscillator.connect(quiet.destination); oscillator.start(0);
  const rendered = await within(quiet.startRendering(), 2000);
  const silence = rendered ? rendered.getChannelData(0).every((v) => v === 0) : null;
  // An analyser with no input reports only -Infinity.
  const analyser = read(() => {
    const node = new Offline(1, 128, 44100).createAnalyser();
    const bins = new Float32Array(node.frequencyBinCount);
    node.getFloatFrequencyData(bins);
    return new Set(bins).size === 1 && bins[0] === -Infinity;
  });
  // A value written into the buffer reads back unchanged through both read paths.
  const sentinel = read(() => {
    const buffer = new AudioBuffer({length: 64, sampleRate: 44100});
    const value = 0.123456789;
    buffer.getChannelData(0)[7] = value;
    const copy = new Float32Array(64);
    buffer.copyFromChannel(copy, 0);
    buffer.copyToChannel(new Float32Array(64).fill(value), 0);
    const written = buffer.getChannelData(0);
    return copy[7] === Math.fround(value) && written.every((v) => v === Math.fround(value));
  });
  return {silence, analyser, sentinel};
}

function canvasTraps() {
  if (typeof document !== "object") return {randomPixels: null, clearedIsEmpty: null};
  const size = 8, first = document.createElement("canvas"), second = document.createElement("canvas");
  first.width = second.width = first.height = second.height = size;
  const a = first.getContext("2d", {willReadFrequently: true}), b = second.getContext("2d", {willReadFrequently: true});
  if (!a || !b) return {randomPixels: null, clearedIsEmpty: null};
  // Opaque pixels round-trip exactly; translucent ones may not (premultiplied alpha), so alpha stays 255.
  const source = a.createImageData(size, size);
  for (let i = 0; i < source.data.length; i++) source.data[i] = i % 4 === 3 ? 255 : Math.floor(Math.random() * 256);
  a.putImageData(source, 0, 0);
  const once = a.getImageData(0, 0, size, size);
  b.putImageData(once, 0, 0);
  const twice = b.getImageData(0, 0, size, size);
  let changed = 0;
  for (let i = 0; i < source.data.length; i++) if (source.data[i] !== once.data[i] || once.data[i] !== twice.data[i]) changed++;
  a.clearRect(0, 0, size, size);
  return {randomPixels: changed === 0, clearedIsEmpty: a.getImageData(0, 0, size, size).data.every((v) => v === 0)};
}

function layoutTraps() {
  if (typeof document !== "object" || !document.body) return {rectAgreement: null, rectUnshift: null, rectEqualTwins: null};
  const host = document.createElement("div");
  host.style.cssText = "position:absolute;left:-2000px;top:0;width:300px;height:300px;";
  // The twins sit at the same place: boxes at different sub-pixel offsets may round to different sizes natively.
  const twin = '<div style="position:absolute;left:50px;top:50px;width:100px;height:100px;transform:rotate(45deg) skewX(5deg)">x</div>';
  host.innerHTML = twin + twin;
  document.body.append(host);
  try {
    const [one, two] = host.children;
    const range = document.createRange();
    range.selectNode(one);
    const views = [one.getBoundingClientRect(), one.getClientRects()[0], range.getBoundingClientRect(), range.getClientRects()[0]]
      .map((r) => [r.width, r.height, r.right - r.left, r.bottom - r.top]);
    const same = (p, q) => p.every((v, i) => v === q[i]);
    // Every API reports the same box, and right - left equals width.
    const rectAgreement = views.every((v) => same(v, views[0]) && v[0] === v[2] && v[1] === v[3]);
    // Moving an element and moving it back restores its box exactly.
    const before = one.getBoundingClientRect().toJSON();
    one.style.marginTop = "1px"; one.getBoundingClientRect(); one.style.marginTop = "";
    const after = one.getBoundingClientRect().toJSON();
    const rectUnshift = Object.keys(before).every((k) => before[k] === after[k]);
    // Two identical elements have identical sizes.
    const p = one.getBoundingClientRect(), q = two.getBoundingClientRect();
    return {rectAgreement, rectUnshift, rectEqualTwins: p.width === q.width && p.height === q.height};
  } finally { host.remove(); }
}

/** Run every trap; returns {name: true | false | null}. */
export async function noiseTraps() {
  return {...await audioTraps(), ...canvasTraps(), ...layoutTraps()};
}

export const TRAP_CHECKS = {
  silence: ["audio.samples", "a 0 Hz oscillator does not render silence"],
  analyser: ["audio.frequency", "an unconnected analyser reports values other than -Infinity"],
  sentinel: ["audio.buffer", "a written sample does not read back unchanged"],
  randomPixels: ["canvas.pixels", "random opaque pixels do not read back exactly"],
  clearedIsEmpty: ["canvas.pixels", "a cleared canvas does not read back empty"],
  rectAgreement: ["layout.rect", "the four rectangle APIs disagree, or right - left is not the width"],
  rectUnshift: ["layout.rect", "a box moved and moved back does not return to the same place"],
  rectEqualTwins: ["layout.rect", "two identical elements report different sizes"],
};

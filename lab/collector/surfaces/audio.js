// Web Audio: an offline oscillator through a compressor (the widely used FingerprintJS vector), the audio
// context's properties, and two noise checks (repeat render; getChannelData versus copyFromChannel).
import {hashArray, read, within} from "../util.js";

async function renderOnce() {
  const Offline = globalThis.OfflineAudioContext || globalThis.webkitOfflineAudioContext;
  const context = new Offline(1, 5000, 44100);
  const oscillator = context.createOscillator();
  oscillator.type = "triangle"; oscillator.frequency.value = 10000;
  const compressor = context.createDynamicsCompressor();
  for (const [key, value] of [["threshold", -50], ["knee", 40], ["ratio", 12], ["attack", 0], ["release", 0.25]]) compressor[key].value = value;
  oscillator.connect(compressor); compressor.connect(context.destination); oscillator.start(0);
  const buffer = await context.startRendering();
  const data = buffer.getChannelData(0).slice(4500, 5000);
  const copy = new Float32Array(500);
  buffer.copyFromChannel(copy, 0, 4500);
  let sum = 0;
  for (const v of data) sum += Math.abs(v);
  return {sum, hash: hashArray(data), copyAgrees: hashArray(copy) === hashArray(data)};
}

export default async function audioSurface() {
  const first = await within(renderOnce(), 3000), second = await within(renderOnce(), 3000);
  let context = null;
  try {
    const live = new AudioContext();
    context = [live.sampleRate, live.baseLatency, live.destination.maxChannelCount, live.destination.channelCountMode, live.destination.channelInterpretation];
    await read(() => live.close());
  } catch {}
  return {
    compressorSum: first ? Number(first.sum.toFixed(10)) : null,
    samples: first ? first.hash : null,
    repeatable: first && second ? first.hash === second.hash : null,
    copyAgrees: first ? first.copyAgrees : null,
    context,
  };
}

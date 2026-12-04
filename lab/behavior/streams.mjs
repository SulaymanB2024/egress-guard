// The fixed raw input the behaviour fixture replays: what a 1000 Hz mouse, a trackpad with inertia and a typist
// would hand Chrome. Deterministic test data for a local page only; times in milliseconds, wheel deltas in DOM
// pixels (positive = down). Records use the shaper's `simulate` format.

export const PHRASE = "the quick brown fox jumps over the lazy dog";
export const TARGET = {x: 680, y: 324};            // centre of #target in page.html
export const FIELD = {x: 250, y: 416};             // inside #phrase
const SCROLL_AT = {x: 300, y: 620};                // over the page, clear of the fixed controls

/** A fixed pseudo-random sequence, so every run replays the same input. */
function sequence(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

/** Minimum-jerk movement between two points, sampled at `rate` Hz, with a slight bow. */
function reach(records, t, from, to, ms, rate, buttons = 0) {
  const n = Math.round(ms * rate / 1000);
  let [px, py] = from;
  for (let i = 1; i <= n; i++) {
    const s = i / n, f = 10 * s ** 3 - 15 * s ** 4 + 6 * s ** 5;
    const bow = Math.sin(Math.PI * s) * 18;
    const x = Math.round(from[0] + (to[0] - from[0]) * f), y = Math.round(from[1] + (to[1] - from[1]) * f - bow);
    if (x === px && y === py) continue;
    records.push({t: round(t + i * 1000 / rate), type: "move", x, y, dx: x - px, dy: y - py, buttons});
    px = x; py = y;
  }
  return t + ms;
}

const round = (v) => Math.round(v * 1000) / 1000;

function click(records, t, at, dwell) {
  records.push({t: round(t), type: "down", button: 0, x: at.x, y: at.y});
  records.push({t: round(t + dwell), type: "up", button: 0, x: at.x, y: at.y});
  return t + dwell;
}

/** Two-finger scroll: phase began, changed samples at ~120 Hz with a bell-shaped speed and sideways drift, ended,
 *  then the momentum tail macOS adds after the fingers lift. */
function swipe(records, t, distance, rand) {
  records.push({t: round(t), type: "wheel", ...SCROLL_AT, deltaX: 0, deltaY: 0, continuous: true, phase: 1, momentum: 0});
  const n = 40;
  let sum = 0;
  const weights = Array.from({length: n}, (_, i) => Math.sin(0.8 * Math.PI * (i + 0.5) / n));   // still moving at lift-off
  const scale = distance / weights.reduce((a, b) => a + b, 0);
  for (let i = 0; i < n; i++) {
    t += 8.33;
    const dy = Math.round(weights[i] * scale * 10) / 10;
    sum += dy;
    records.push({t: round(t), type: "wheel", ...SCROLL_AT, deltaX: rand() < 0.4 ? (rand() < 0.5 ? -1 : 1) : 0, deltaY: dy, continuous: true, phase: 2, momentum: 0});
  }
  t += 8.33;
  records.push({t: round(t), type: "wheel", ...SCROLL_AT, deltaX: 0, deltaY: 0, continuous: true, phase: 4, momentum: 0});
  let v = weights[n - 1] * scale * 2;                                      // per 60 Hz frame
  for (let i = 0; i < 60 && v >= 0.5; i++) {
    t += 16.67;
    records.push({t: round(t), type: "wheel", ...SCROLL_AT, deltaX: 0, deltaY: Math.round(v * 10) / 10, continuous: true, phase: 0, momentum: i === 0 ? 1 : 2});
    v *= 0.93;
  }
  return t;
}

function type(records, t, text, rand) {
  for (const ch of text) {
    const code = ch === " " ? "Space" : "Key" + ch.toUpperCase();
    const dwell = 70 + rand() * 60, flight = 30 + rand() * 140;
    records.push({t: round(t), type: "keydown", code, key: ch, text: ch});
    records.push({t: round(t + dwell), type: "keyup", code, key: ch});
    t += dwell + flight;
  }
  return t;
}

/** The whole session: reach and click the target four times, two trackpad swipes, click the field, type the phrase. */
export function rawSession({rate = 1000} = {}) {
  const rand = sequence(20261204), records = [];
  let t = 50, at = [120, 140];
  for (const dwell of [62, 85, 140, 48]) {
    const to = [TARGET.x + Math.round(rand() * 30 - 15), TARGET.y + Math.round(rand() * 10 - 5)];
    t = reach(records, t, at, to, 650, rate) + 120;
    t = click(records, t, {x: to[0], y: to[1]}, dwell) + 150;
    at = to;
    const away = [to[0] - 180, to[1] + 90];
    t = reach(records, t, at, away, 300, rate) + 80;
    at = away;
  }
  t = reach(records, t, at, [SCROLL_AT.x, SCROLL_AT.y], 400, rate) + 100;
  t = swipe(records, t, 700, rand) + 400;
  t = swipe(records, t, 420, rand) + 400;
  t = reach(records, t, [SCROLL_AT.x, SCROLL_AT.y], [FIELD.x, FIELD.y], 400, rate) + 100;
  t = click(records, t, FIELD, 90) + 200;
  type(records, t, PHRASE, rand);
  return records;
}

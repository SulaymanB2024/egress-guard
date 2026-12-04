// Behavioural measures a fingerprinting script could take from pointer, wheel and key events, and the sanity checks
// the input shaper must keep. A classic script so the fixture page also works from file:// in the owner's own
// Chrome; node loads it for the lab and its tests. Pure functions over the page's in-memory records.
(function (root) {
  "use strict";
  const sorted = (v) => [...v].sort((a, b) => a - b);
  const quantile = (v, q) => { const s = sorted(v); return s.length ? s[Math.min(s.length - 1, Math.floor(q * s.length))] : null; };
  const mean = (v) => v.length ? v.reduce((a, b) => a + b, 0) / v.length : null;
  const sd = (v) => { const m = mean(v); return v.length > 1 ? Math.sqrt(v.reduce((a, b) => a + (b - m) ** 2, 0) / (v.length - 1)) : null; };
  const round = (x, d = 2) => x == null || !Number.isFinite(x) ? null : Math.round(x * 10 ** d) / 10 ** d;
  const summary = (v) => ({n: v.length, median: round(quantile(v, 0.5)), p10: round(quantile(v, 0.1)), p90: round(quantile(v, 0.9)), sd: round(sd(v))});

  /** Pointer samples as the page can see them (coalesced events included): the effective polling rate and how
   *  regular the intervals are. Pauses over 100 ms are left out; equal timestamps count as bursts. `jitterMs` is the
   *  spread of back-to-back samples only (intervals within half to one and a half of the median), so a pointer that
   *  stops for a tick does not count as jitter. */
  function pointerRate(samples) {
    const t = sorted(samples.map((s) => s.t));
    const gaps = [];
    let bursts = 0;
    for (let i = 1; i < t.length; i++) {
      const d = t[i] - t[i - 1];
      if (d <= 0) bursts++;
      else if (d < 100) gaps.push(d);
    }
    const median = quantile(gaps, 0.5);
    const steady = median ? gaps.filter((d) => d >= median / 2 && d <= median * 1.5) : [];
    return {samples: t.length, rateHz: median ? round(1000 / median, 1) : null, intervalMs: summary(gaps), jitterMs: round(sd(steady), 3),
      cv: gaps.length > 1 ? round(sd(gaps) / mean(gaps), 3) : null, underFourMs: gaps.length ? round(gaps.filter((d) => d < 4).length / gaps.length, 3) : null,
      bursts};
  }

  /** Shannon entropy, in bits, of the wheel step sizes the page saw; and how often a vertical step carried sideways drift. */
  function wheelEntropy(wheels) {
    const steps = wheels.map((w) => Math.abs(w.dy) || Math.abs(w.dx)).filter((v) => v > 0).map((v) => v.toFixed(2));
    const counts = new Map();
    for (const s of steps) counts.set(s, (counts.get(s) || 0) + 1);
    let bits = 0;
    for (const c of counts.values()) { const p = c / steps.length; bits -= p * Math.log2(p); }
    const vertical = wheels.filter((w) => Math.abs(w.dy) > 0);
    return {events: steps.length, distinct: counts.size, bits: round(bits, 3), drift: vertical.length ? round(vertical.filter((w) => Math.abs(w.dx) > 0).length / vertical.length, 3) : null,
      total: round(wheels.reduce((a, w) => a + (w.mode === 0 ? w.dy : 0), 0), 1)};
  }

  /** Key dwell (press to release) and flight (release to next press), from the order the page saw them. */
  function keyTimings(keys) {
    const down = new Map(), dwell = [], flight = [];
    let lastUp = null;
    for (const k of keys) {
      if (k.type === "keydown" && !k.repeat) {
        if (lastUp != null) flight.push(k.t - lastUp);
        down.set(k.code, k.t);
      } else if (k.type === "keyup" && down.has(k.code)) {
        dwell.push(k.t - down.get(k.code));
        down.delete(k.code);
        lastUp = k.t;
      }
    }
    return {dwellMs: summary(dwell), flightMs: summary(flight)};
  }

  /** What must stay true with the shaper on. Each check is true, false, or null when the session has nothing to check. */
  function sanity(log) {
    const all = [...log.pointer, ...log.buttons, ...log.clicks, ...log.wheel, ...log.keys];
    let available = 0, inputOk = true, upOk = true;
    const held = new Set();
    for (const k of log.keys) {
      if (k.type === "keydown") { available++; held.add(k.code); }
      else if (k.type === "input") { if (available === 0) inputOk = false; else available--; }
      else if (k.type === "keyup") { if (!held.has(k.code)) upOk = false; held.delete(k.code); }
    }
    const typed = log.keys.some((k) => k.type === "keydown");
    const clicks = log.clicks.filter((c) => c.onTarget);
    const total = log.wheel.reduce((a, w) => a + (w.mode === 0 ? w.dy : 0), 0);
    const moved = log.scrollY - log.scrollStart;
    const scrollable = log.wheel.length > 0 && !log.wheel.some((w) => w.mode !== 0) && !log.clamped;
    return {
      trusted: all.length ? all.every((e) => e.trusted) : null,
      inputAfterKeydown: typed ? inputOk : null,
      keyupAfterKeydown: typed ? upOk : null,
      clicksInside: clicks.length ? clicks.every((c) => c.inside) : null,
      scrollMatchesWheel: scrollable ? Math.abs(moved - total) <= Math.max(2, Math.abs(total) * 0.01) : null,
      scrolled: round(moved, 1), wheelTotal: round(total, 1),
    };
  }

  function report(log) {
    return {pointer: pointerRate(log.pointer), wheel: wheelEntropy(log.wheel), keys: keyTimings(log.keys.filter((k) => k.type !== "input")), sanity: sanity(log),
      counts: {pointer: log.pointer.length, buttons: log.buttons.length, clicks: log.clicks.length, wheel: log.wheel.length, keys: log.keys.length}};
  }

  root.BehaviorMetrics = {pointerRate, wheelEntropy, keyTimings, sanity, report, summary};
})(typeof globalThis !== "undefined" ? globalThis : this);

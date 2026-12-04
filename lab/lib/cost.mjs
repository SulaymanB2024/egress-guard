// Page-load cost as an experiment rather than a side measurement: the arms (plain Chrome, a Protection level) are
// open at the same time and loaded in alternating order each round, so drift on the machine falls on every arm
// alike. Sampling stops once every median's 95% interval is within `target` of the median.
import {medianInterval, medianDifference} from "./stats.mjs";

/**
 * `arms` maps a name to an object with `load(url)` returning {ms, sent, blocked}; `pages` maps a name to a URL.
 * Returns {rounds, converged, target, arms: {arm: {page: interval + requests}}, overhead: {arm: {page: difference}}}.
 */
export async function costStudy(arms, pages, {min = 30, max = 300, target = 0.05, warmup = 3, base = Object.keys(arms)[0], onRound = () => {}} = {}) {
  const names = Object.keys(arms), samples = {};
  for (const arm of names) { samples[arm] = {}; for (const page of Object.keys(pages)) samples[arm][page] = []; }
  for (let i = 0; i < warmup; i++) for (const arm of names) for (const url of Object.values(pages)) await arms[arm].load(url);
  const intervals = () => Object.fromEntries(names.map((arm) => [arm, Object.fromEntries(Object.keys(pages).map((page) => [page, medianInterval(samples[arm][page].map((s) => s.ms))]))]));
  let rounds = 0, converged = false;
  while (rounds < max) {
    const order = rounds % 2 ? [...names].reverse() : names;
    for (const [page, url] of Object.entries(pages)) for (const arm of order) samples[arm][page].push(await arms[arm].load(url));
    rounds++;
    if (rounds >= min) {
      const all = Object.values(intervals()).flatMap((byPage) => Object.values(byPage));
      converged = all.every((i) => i.relative !== null && i.relative < target);
      onRound(rounds, all);
      if (converged) break;
    }
  }
  const result = intervals();
  const requests = (list, key) => medianInterval(list.map((s) => s[key])).median;
  for (const arm of names) for (const page of Object.keys(pages)) Object.assign(result[arm][page], {sent: requests(samples[arm][page], "sent"), blocked: requests(samples[arm][page], "blocked")});
  const overhead = {};
  for (const arm of names.filter((n) => n !== base)) {
    overhead[arm] = Object.fromEntries(Object.keys(pages).map((page) => [page, medianDifference(samples[base][page].map((s) => s.ms), samples[arm][page].map((s) => s.ms))]));
  }
  const raw = Object.fromEntries(names.map((arm) => [arm, Object.fromEntries(Object.keys(pages).map((page) => [page, samples[arm][page].map((s) => s.ms == null ? null : Math.round(s.ms * 100) / 100)]))]));
  return {rounds, converged, target, base, arms: result, overhead, samples: raw};
}

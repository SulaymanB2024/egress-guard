// Small, dependency-free statistics for timing samples. Pure and deterministic.
const sorted = (values) => values.filter((v) => typeof v === "number" && Number.isFinite(v)).sort((a, b) => a - b);
const round = (v) => v === null ? null : Math.round(v * 100) / 100;

export function median(values) {
  const v = sorted(values);
  if (!v.length) return null;
  const m = v.length >> 1;
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
}

/**
 * The median with a distribution-free 95% confidence interval from order statistics (the normal approximation to
 * the binomial ranks; Conover, Practical Nonparametric Statistics, 3rd ed., section 3.2). `relative` is the
 * half-width as a share of the median, the stopping measure for an adaptive measurement.
 */
export function medianInterval(values, z = 1.96) {
  const v = sorted(values), n = v.length, m = median(v);
  if (n < 6) return {n, median: round(m), low: null, high: null, relative: null};
  const lowRank = Math.max(1, Math.floor((n - z * Math.sqrt(n)) / 2));
  const highRank = Math.min(n, Math.ceil(1 + (n + z * Math.sqrt(n)) / 2));
  const low = v[lowRank - 1], high = v[highRank - 1];
  return {n, median: round(m), low: round(low), high: round(high), relative: m > 0 ? Math.round((high - low) / 2 / m * 1000) / 1000 : null};
}

/**
 * The difference of medians (b minus a) with a 95% percentile bootstrap interval. A fixed seed keeps the report
 * reproducible from the same samples.
 */
export function medianDifference(a, b, {resamples = 4000, seed = 20261204} = {}) {
  const x = sorted(a), y = sorted(b);
  if (x.length < 6 || y.length < 6) return {difference: null, low: null, high: null};
  let s = seed % 2147483647 || 1;
  const draw = (v) => { const out = new Array(v.length); for (let i = 0; i < v.length; i++) { s = s * 16807 % 2147483647; out[i] = v[s % v.length]; } return out; };
  const diffs = [];
  for (let i = 0; i < resamples; i++) diffs.push(median(draw(y)) - median(draw(x)));
  diffs.sort((p, q) => p - q);
  return {difference: round(median(y) - median(x)), low: round(diffs[Math.floor(0.025 * resamples)]), high: round(diffs[Math.ceil(0.975 * resamples) - 1])};
}

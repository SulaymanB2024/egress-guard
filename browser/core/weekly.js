/* Seven days of the companion's own results, for the popup's "This week": requests the lists blocked (malware and
 * phishing counted again on their own), links cleaned, tracking cookies removed, cookie prompts rejected, confirmed by
 * reading back what the site saved, earlier acceptances changed, and email click trackers skipped or stopped.
 * Counts per local day only (no sites, no addresses), kept in this Chrome profile and never sent anywhere.
 * Pure data: the worker loads, adds and saves; anything malformed reads as empty. */
(function (root) {
  "use strict";
  const DAYS = 7;
  const NAMES = Object.freeze(["blocked", "threats", "links", "cookies", "consent_rejected", "consent_confirmed", "consent_corrected", "email_direct", "email_stopped"]);
  const MAX = 1e9;
  const pad = (n) => String(n).padStart(2, "0");
  function dayOf(now) { const d = new Date(now); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }
  /** The last seven local days, today first. */
  function window(now) {
    const d = new Date(now);
    return Array.from({length: DAYS}, (_, i) => dayOf(new Date(d.getFullYear(), d.getMonth(), d.getDate() - i, 12).getTime()));
  }

  function create() { return {schema: 1, days: {}}; }

  /** Stored state from storage.local, or empty. Unknown names, bad counts and days outside the window are dropped. */
  function clean(value, now = Date.now()) {
    const out = create();
    if (!value || typeof value !== "object" || value.schema !== 1 || !value.days || typeof value.days !== "object") return out;
    for (const day of window(now)) {
      if (!Object.hasOwn(value.days, day)) continue;
      const counts = value.days[day];
      if (!counts || typeof counts !== "object") continue;
      const row = {};
      for (const name of NAMES) if (Number.isInteger(counts[name]) && counts[name] > 0) row[name] = Math.min(counts[name], MAX);
      if (Object.keys(row).length) out.days[day] = row;
    }
    return out;
  }

  function add(state, name, now = Date.now(), n = 1) {
    if (!NAMES.includes(name) || !Number.isInteger(n) || n < 1) return false;
    const key = dayOf(now);
    const row = state.days[key] || (state.days[key] = {});
    row[name] = Math.min((row[name] || 0) + n, MAX);
    const keep = new Set(window(now));
    for (const day of Object.keys(state.days)) if (!keep.has(day)) delete state.days[day];
    return true;
  }

  /** Sums over the last seven days, every name present (zero when nothing happened). */
  function totals(state, now = Date.now()) {
    const out = Object.fromEntries(NAMES.map((name) => [name, 0]));
    for (const row of Object.values(clean(state, now).days)) {
      for (const [name, count] of Object.entries(row)) out[name] += count;
    }
    return out;
  }

  root.EGWeekly = Object.freeze({DAYS, NAMES, dayOf, create, clean, add, totals});
})(globalThis);

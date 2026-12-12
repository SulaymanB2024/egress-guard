// Source availability, the age of our copy and the publisher's date are separate facts.
export const FILTER_MAX_AGE = 24 * 3600;
const FEED_MAX_AGE = 48 * 3600;

export function clockStatus(stamp, limit, now) {
  if (!Number.isFinite(stamp) || stamp <= 0 || stamp > now) return "invalid";
  return now - stamp > limit ? "stale" : "fresh";
}

/** Recheck the original dates at inspection or packaging time. Never trust a saved fresh flag. */
export function freshnessReport(coverage, now = Date.now() / 1000) {
  const dates = coverage?.sourceDates;
  if (!Array.isArray(dates) || !dates.length || dates.length !== coverage.sourceCount || !Number.isFinite(now) || now <= 0) {
    throw new Error("No usable source dates. Rebuild with a current companion builder.");
  }
  const stale = [], invalid = [], missing = [], olderPublications = [], seen = new Set();
  const sources = dates.map(({id, kind, present, retrievedAt, publishedAt}) => {
    const key = kind + "/" + id;
    if ((kind !== "feed" && kind !== "filter") || typeof id !== "string" || !/^[a-z0-9.+-]{1,80}$/.test(id)
        || typeof present !== "boolean" || seen.has(key)) throw new Error("Invalid or duplicate source dates");
    seen.add(key);
    const limitSeconds = kind === "feed" ? FEED_MAX_AGE : FILTER_MAX_AGE;
    const status = present ? clockStatus(retrievedAt, limitSeconds, now) : "missing";
    if (status === "missing") missing.push(id);
    if (status === "invalid") invalid.push(id);
    if (status === "invalid" || status === "stale") stale.push(id);
    if (present && kind === "feed" && clockStatus(publishedAt, limitSeconds, now) === "stale") olderPublications.push(id);
    return {id, kind, status, retrievedAt, publishedAt, limitSeconds};
  });
  return {checkedAt: now, fresh: !stale.length && !missing.length, stale, missing, invalid, olderPublications, sources};
}

export function requireFreshSources(coverage, now) {
  const report = freshnessReport(coverage, now);
  if (!report.fresh) {
    throw new Error("Fresh sources required. Refresh domain feeds and rebuild with network access. Check " +
      [...report.missing, ...report.stale].join(", "));
  }
}

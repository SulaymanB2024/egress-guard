// Publicly documented marketing destinations, mapped to an owned loopback
// receiver in fingerprint-network.mjs. No vendor SDK or real identifier is run.
const script = (id, group, host, path) => ({id, group, host, path, kind: "script"});
const collector = (id, group, host, path) => ({id, group, host, path, kind: "post"});
export const PUBLISHERS = Object.freeze(["fp-network-a.test", "fp-network-b.test"]);
export const CASES = Object.freeze([
  script("zori-root", "candidate", "cdn.zorihq.com", "/script.min.js"),
  script("zori-latest", "candidate", "cdn.zorihq.com", "/latest/script.min.js"),
  script("zori-version", "candidate", "cdn.zorihq.com", "/v1.0.6/script.min.js"),
  collector("zori-collector", "candidate", "ingestion.zorihq.com", "/ingest"),
  script("calibermind-listed", "listed", "cdn.calibermind.com", "/js/fingerprint.js"),
  script("same-host-other-script", "functional", "cdn.zorihq.com", "/account.js"),
  collector("same-host-other-post", "functional", "ingestion.zorihq.com", "/account"),
  script("unrelated-cdn-script", "functional", "fp-compat.test", "/script.min.js"),
  script("security-control-script", "functional", "fp-compat.test", "/challenge.js"),
  collector("checkout-control", "functional", "fp-compat.test", "/checkout"),
].map(Object.freeze));

export const MARKER = "egress-owned-fixture-only";
export const HOSTS = Object.freeze([...new Set([...PUBLISHERS, ...CASES.map(c => c.host)])]);

export function routeCase(host, pathname, method) {
  return CASES.find(c => c.host === host && c.path === pathname && method === (c.kind === "script" ? "GET" : "POST"));
}

// A timeout, generic fetch error, unknown receiver, or unexecuted loader is
// not evidence of protection. Require observed browser blocking plus no receipt.
export function classifyObservation({received, executed, blocked, finished}) {
  if (received === true && executed === true && finished === true) return "DELIVERED";
  if (received === false && executed === false && blocked === true && finished === true) return "BLOCKED";
  return "UNKNOWN";
}

export const ACTIVE_JOURNEYS = Object.freeze(["initial-a", "initial-b", "resumed-a", "fresh-a"]);

// Evaluate all attempts without filtering failures out of the denominator.
// Known marketing-specific blocking and site pause are separate from the
// existing first-party/six-realm measurement; neither implies anonymity.
export function qualifyNetwork(arms, {requireCovered = false} = {}) {
  const failures = [], gaps = [];
  const plainJourneys = ["initial-a", "initial-b", "fresh-a"];
  const companionJourneys = [...ACTIVE_JOURNEYS, "paused-a", "other-site-b"];
  for (const arm of ["chrome", "standard"]) if (!Array.isArray(arms[arm])) failures.push(`${arm}: missing arm`);
  for (const [arm, rows] of Object.entries(arms)) {
    const journeys = arm === "chrome" ? plainJourneys : companionJourneys;
    if (!["chrome", "standard-before", "standard"].includes(arm) || !Array.isArray(rows) || rows.length !== journeys.length * CASES.length) {
      failures.push(`${arm}: invalid observation count or arm`); continue;
    }
    for (const row of rows) if (!journeys.includes(row.journey) || !CASES.some(item => item.id === row.id) || !["DELIVERED", "BLOCKED"].includes(row.status)) failures.push(`${arm}/${row.journey}/${row.id}: invalid or unknown observation`);
  }
  function expect(arm, journey, item, expected) {
    const rows = (Array.isArray(arms[arm]) ? arms[arm] : []).filter(row => row.journey === journey && row.id === item.id);
    if (rows.length !== 1 || rows[0].status !== expected) failures.push(`${arm}/${journey}/${item.id}: expected ${expected}; ${rows.length === 1 ? rows[0].status : "missing or duplicate"}`);
  }
  for (const item of CASES) for (const journey of plainJourneys) expect("chrome", journey, item, "DELIVERED");
  for (const arm of Object.keys(arms).filter(name => name !== "chrome" && Array.isArray(arms[name]))) {
    for (const item of CASES) {
      for (const journey of companionJourneys) {
        if (item.group === "functional") expect(arm, journey, item, "DELIVERED");
        else if (item.group === "listed" && journey !== "paused-a") expect(arm, journey, item, "BLOCKED");
        else if (item.group === "listed") {
          const rows = arms[arm].filter(row => row.journey === journey && row.id === item.id);
          if (rows.length !== 1 || !["DELIVERED", "BLOCKED"].includes(rows[0].status)) failures.push(`${arm}/${journey}/${item.id}: not qualified`);
        }
        else if (item.group === "candidate") {
          const rows = arms[arm].filter(row => row.journey === journey && row.id === item.id);
          if (rows.length !== 1 || !["DELIVERED", "BLOCKED"].includes(rows[0].status)) {
            failures.push(`${arm}/${journey}/${item.id}: not qualified`);
          } else if (journey !== "paused-a" && rows[0].status === "DELIVERED") {
            gaps.push(`${arm}/${journey}/${item.id}`);
            if (requireCovered && arm === "standard") failures.push(`${arm}/${journey}/${item.id}: collector still received the request`);
          } else if (journey === "paused-a" && requireCovered && arm === "standard") {
            expect(arm, journey, item, "DELIVERED");
          }
        }
      }
    }
  }
  return {qualified: failures.length === 0, failures, gaps};
}

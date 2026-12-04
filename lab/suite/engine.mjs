// Runs the tracking tests. The tracker's own server is the oracle: a test is "tracked" when the tracker could
// link two visits (or received what it wanted), judged only from what reached it. Tests run one at a time, and
// only the running test's routes answer, so tests cannot contaminate each other.
import crypto from "node:crypto";
import {html, send} from "../lib/server.mjs";

/** Journeys: the visits (and clears) the browser makes for one test case. */
export const JOURNEYS = {
  "cross-site": "Visit site A, then site B; the same tracker is on both.",
  "respawn": "Visit site A, clear cookies and site data (keep the HTTP cache), visit site A again.",
  "respawn-cache": "Visit, clear cookies, site data and the HTTP cache, visit again.",
  "single": "One visit to site A.",
  "navigate": "Follow a link from site A to site B.",
  "bounce": "Follow a link from A to B through the tracker, then from B to A through it again.",
};

const VERDICTS = {
  // The identifier the tracker held on the first visit (assigned or already known) came back on a later one.
  linked: (events) => {
    const first = new Set(events.filter((e) => (e.kind === "assign" || e.kind === "saw") && e.step === 0).map((e) => e.id));
    const hit = events.find((e) => e.kind === "saw" && e.step >= 1 && first.has(e.id));
    return hit ? {tracked: true, evidence: `identifier from visit 1 came back on visit ${hit.step + 1} via ${hit.via}`} : {tracked: false, evidence: "no identifier from the first visit came back"};
  },
  // An identifier the tracker assigned reached another party or page.
  carried: (events) => {
    const assigned = new Set(events.filter((e) => e.kind === "assign").map((e) => e.id));
    const hit = events.find((e) => e.kind === "saw" && assigned.has(e.id));
    return hit ? {tracked: true, evidence: `identifier arrived via ${hit.via}`} : {tracked: false, evidence: "the identifier did not arrive"};
  },
  // The tracker received the hit at all.
  reached: (events) => {
    const hit = events.find((e) => e.kind === "saw");
    return hit ? {tracked: true, evidence: `tracker received ${hit.via}`} : {tracked: false, evidence: "nothing reached the tracker"};
  },
};

const HARNESS = (waits) => `<script>
window.__labState = {};
window.labDone = (state) => window.postMessage({lab: "done", state: state || {}}, "*");
window.__labDone = new Promise((resolve) => {
  let need = ${waits};
  const end = () => resolve({done: true, state: window.__labState});
  const settle = () => { if (--need === 0) setTimeout(end, 60); };
  addEventListener("message", (e) => { if (e.data && e.data.lab === "done") { Object.assign(window.__labState, e.data.state || {}); settle(); } });
  addEventListener("load", () => {
    if (need <= 0) return setTimeout(end, 300);
    // A blocked frame never reports: count it as finished shortly after it loads.
    for (const f of document.querySelectorAll("iframe[data-lab]")) setTimeout(() => { if (!f.dataset.seen) { f.dataset.seen = 1; settle(); } }, 1500);
    setTimeout(end, 6000);
  });
  addEventListener("message", (e) => { for (const f of document.querySelectorAll("iframe[data-lab]")) if (e.source === f.contentWindow) f.dataset.seen = 1; });
});
</script>`;

/** Wrap a test page body in the harness that tells the runner when the page is finished. */
export const page = (title, body, {waits = 0, head = ""} = {}) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>${head}${HARNESS(waits)}</head><body>${body}</body></html>`;

export function createSuite(tests) {
  const cases = tests.flatMap((test) => test.cases.map((c) => ({...c, test, id: `${test.id}:${c.name}`})));
  let current = null;

  function context(c) {
    const events = [];
    const t = {
      // tag: unique per run of a case, for URLs and hostnames, so browser state from one case cannot leak into the next.
      ...c, step: 0, site: null, state: {}, events, tag: crypto.randomBytes(3).toString("hex"),
      assign(value) { const id = value ?? crypto.randomBytes(6).toString("hex"); events.push({kind: "assign", id, step: t.step}); return id; },
      saw(id, via) { if (id) events.push({kind: "saw", id: String(id), via, step: t.step}); },
      note(text) { events.push({kind: "note", text, step: t.step}); },
    };
    return t;
  }

  /** The visits for a case: [{visit: url, until} | {clear: {cache}}]. */
  function journey(c) {
    const A = c.site || "site-a.test", B = c.siteB || "site-b.test", scheme = c.scheme || "https";
    const at = (site) => `${scheme}://${site}/lab/t${c.query || ""}`;
    const onSite = (site) => (href) => new URL(href).hostname === site && !href.includes("/lab/t");
    switch (c.journey) {
      case "cross-site": return [{visit: at(A), site: A}, {visit: at(B), site: B}];
      case "respawn": return [{visit: at(A), site: A}, {clear: {cache: false}}, {visit: at(A), site: A}];
      case "respawn-cache": return [{visit: c.start || at(A), site: A, until: c.until}, {clear: {cache: true}}, {visit: c.start || at(A), site: A, until: c.until}];
      case "single": return [{visit: at(A), site: A}];
      case "navigate": return [{visit: at(A), site: A, until: onSite(B)}];
      case "bounce": return [{visit: at(A), site: A, until: onSite(B)}, {visit: at(B), site: B, until: onSite(A)}];
      default: throw new Error(`unknown journey ${c.journey}`);
    }
  }

  return {
    cases,
    journey,
    origins(c) { return [...new Set([c.site || "site-a.test", c.siteB || "site-b.test", "site-a.test", "site-b.test", ...(c.hosts || [c.host])].filter(Boolean))].map((h) => `https://${h}`); },
    begin(c) { current = context(c); },
    step(index, site) { current.step = index; current.site = site; },
    /** Serve the running test's publisher page and tracker routes. Returns false for anything else. */
    handle(req, res, url) {
      if (!current) return false;
      const t = current, test = t.test;
      if (url.pathname === "/lab/t" && url.hostname === t.site) {
        html(res, page(test.title, test.page(t, url), {waits: test.waits || 0, head: test.head ? test.head(t) : ""}));
        return true;
      }
      const route = test.routes[url.pathname] || ((t.hosts || [t.host]).includes(url.hostname) && test.routes["*"]);
      if (!route) return false;
      route(req, res, url, t);
      return true;
    },
    finish(outcome = {}) {
      const t = current;
      current = null;
      let verdict;
      if (outcome.blocked && !t.events.length) verdict = {tracked: false, evidence: `navigation stopped at ${outcome.href || "an error page"}`};
      else if (t.test.inconclusive && t.test.inconclusive(t)) verdict = {tracked: null, evidence: t.test.inconclusive(t)};
      else verdict = (t.test.verdict ? (typeof t.test.verdict === "function" ? t.test.verdict : VERDICTS[t.test.verdict]) : VERDICTS[t.journey === "single" ? "reached" : "linked"])(t.events, t);
      const notes = t.events.filter((e) => e.kind === "note").map((e) => e.text);
      if (notes.length) verdict.evidence += ` (${notes.join("; ")})`;
      return {id: t.id, test: t.test.id, case: t.name, title: t.test.title, category: t.test.category, mechanism: t.test.mechanism,
        journey: t.journey, listed: t.listed ?? null, ...verdict};
    },
  };
}

export {send};

// Synthetic answers for the Mac dashboard's local service. Every host is invented or a public tracker domain;
// no real browsing record is read. Used by capture-mac.mjs.
const now = Math.floor(Date.now() / 1000);
const owner = (name, ...rows) => ({owner: name, matched: rows.reduce((n, r) => n + r[1] + r[2], 0), blocked: rows.reduce((n, r) => n + r[1], 0),
  allowed: rows.reduce((n, r) => n + r[2], 0), domains_count: rows.length,
  domains: rows.map(([host, blocked, allowed, category]) => ({host, blocked, allowed, matched: blocked + allowed, categories: [category], evidence: [], matched_domain: host.split(".").slice(-2).join(".")}))});
export const OWNERS = [
  owner("Google", ["securepubads.g.doubleclick.net", 214, 0, "Advertising"], ["www.google-analytics.com", 131, 0, "Analytics"], ["pagead2.googlesyndication.com", 96, 0, "Advertising"], ["region1.analytics.google.com", 42, 9, "Analytics"], ["googleads.g.doubleclick.net", 38, 0, "Advertising"], ["adservice.google.com", 17, 0, "Advertising"]),
  owner("Meta", ["connect.facebook.net", 88, 0, "Social"], ["graph.facebook.com", 31, 12, "Social"], ["pixel.facebook.com", 26, 0, "Advertising"]),
  owner("Adobe", ["dpm.demdex.net", 54, 0, "Audience measurement"], ["smetrics.adobedc.net", 19, 0, "Analytics"], ["everesttech.net", 8, 0, "Advertising"]),
  owner("Criteo", ["static.criteo.net", 47, 0, "Advertising"], ["gum.criteo.com", 33, 0, "Advertising"]),
  owner("Amazon", ["aax.amazon-adsystem.com", 41, 0, "Advertising"], ["c.amazon-adsystem.com", 22, 0, "Advertising"]),
  owner("FullStory", ["rs.fullstory.com", 18, 0, "Session replay"], ["edge.fullstory.com", 0, 6, "Session replay"]),
  owner("Segment", ["api.segment.io", 0, 31, "Analytics"], ["cdn.segment.com", 12, 0, "Analytics"]),
  owner("Fingerprint", ["api.fpjs.io", 9, 0, "Fingerprinting"]),
  owner("Datadog", ["browser-intake-datadoghq.com", 0, 14, "Analytics"]),
  owner("Branch", ["api2.branch.io", 0, 4, "Analytics"]),
];
const sum = (key) => OWNERS.reduce((n, o) => n + o[key], 0);
const intelligence = (hours) => ({state: "available", available: true, checked_at: now, window: {requested_hours: hours, from: now - hours * 3600, to: now},
  totals: {events: 4821, matched: sum("matched"), blocked: sum("blocked"), allowed: sum("allowed"), unmatched: 3702, other: 3702},
  coverage: {gaps: 0, truncated: false, owners_shown: OWNERS.length, owners_total: OWNERS.length},
  sources: [{provider: "DuckDuckGo Tracker Radar", state: "fresh", published_at: now - 86400 * 3, url: "https://github.com/duckduckgo/tracker-radar", license: "CC BY-NC-SA 4.0"}], owners: OWNERS});
const recent = [["securepubads.g.doubleclick.net", "blocked", "Ads and trackers"], ["publisher.example", "allowed", "No matching rule"], ["api.segment.io", "allowed", "No matching rule"],
  ["connect.facebook.net", "blocked", "Ads and trackers"], ["docs.example", "allowed", "No matching rule"], ["dpm.demdex.net", "blocked", "Disguised tracker"], ["edge.fullstory.com", "allowed", "No matching rule"],
  ["login-verify.phish-test.example", "blocked", "Malware and phishing"], ["static.criteo.net", "blocked", "Ads and trackers"], ["updates.example", "observed", "Seen"], ["browser-intake-datadoghq.com", "allowed", "No matching rule"], ["graph.facebook.com", "blocked", "Ads and trackers"]];
const check = (name, state, detail, more = {}) => ({name, state, detail, checked_at: now - 240, ...more});
export function answer(pathname, query) {
  const host = query.get("host");
  const row = OWNERS.flatMap((o) => o.domains.map((d) => ({...d, owner: o.owner}))).find((d) => d.host === host);
  switch (pathname) {
    case "/api/status": return {checked_at: now, csrf_token: "synthetic", protection: {state: "active", message: ""},
      controls: {pause_minutes: [5, 15, 60], allow_minutes: [5, 15, 60], block: true, unblock: true, refresh_filters: true, remove_allow: true},
      proxies: [check("System proxy", "healthy", "Listening on this Mac only"), check("Browser proxy", "healthy", "Answering health checks")],
      filters: [check("Ads and trackers", "fresh", "HaGeZi Multi PRO++", {entries: 236117, published_at: now - 86400}), check("Malware and phishing", "fresh", "HaGeZi TIF, URLhaus, Phishing Army", {entries: 412880, published_at: now - 90000}), check("Disguised trackers", "stale", "AdGuard CNAME-cloaked trackers", {entries: 61204, published_at: now - 86400 * 9})],
      canaries: [check("Documents canary", "healthy", "Watching", {alerts: 0})], maintenance: [check("Weekly update", "ok", "Finished")], security: [check("FileVault", "enabled", "Disk is encrypted"), check("Firewall", "enabled", "On")],
      temporary_allows: [{host: "cdn.segment.com", expires_at: now + 840}], manual_blocks: ["browser-telemetry.example", "beacon.shop.example"],
      input_shaper: {state: "off", detail: "Needs Accessibility permission to run.", can_enable: true}, scanner: {installed: true, state: "ready", definitions_ready: true, can_scan: true, definitions_checked_at: now - 7200}};
    case "/api/activity": return {available: true, events: Array.from({length: 48}, (_, i) => { const [h, decision, reason] = recent[i % recent.length]; return {host: h, decision, reason, at: now - i * 97}; })};
    case "/api/overview": return {layers: [
        {id: "dns", name: "DNS filter", state: "protected", word: "On", value: 1284, value_label: "names blocked today", detail: "The Mac's resolver check is filtered", lists_at: now - 5400, role: "Every lookup"},
        {id: "proxy", name: "Filtering proxy", state: "protected", word: "On", value: 1119, value_label: "connections blocked today", detail: "System proxy and local capture both on"},
        {id: "companion", name: "Chrome companion", state: "protected", word: "On", value: "2 of 2", value_label: "profiles covered", detail: "In every profile you browse in", profiles: 2, covered: 2}],
      today: {available: true, blocked: 2403, yesterday: 2918, by_layer: {proxy: 1119, dns: 1284}, reasons_known: true,
        reasons: [{key: "trackers", label: "Ads and trackers", count: 2107, hosts: 188, detail: "On a public list"}, {key: "cloaked", label: "Disguised trackers", count: 283, hosts: 21, detail: "First-party names that point to a tracker"}, {key: "threats", label: "Malware and phishing", count: 13, hosts: 2, detail: "Known harmful names"}, {key: "learned", label: "Learned here", count: 0, hosts: 0, detail: ""}],
        apps: [{name: "Google Chrome", count: 902}, {name: "Spotify", count: 121}, {name: "Slack", count: 64}, {name: "Notes", count: 32}]}};
    case "/api/learning": return {observed: {proxy: {hosts: 1430}, dns: {hosts: 2210}, browser: {hosts: 640}}, labels: {changes: 18240, lists: 11, watching_since: "2026-10-02", history_since: "2024-03-01"},
      nightly: {last_run: now - 30000, next_run: now + 40000, steps: [{step: "record_labels", state: "ok"}, {step: "metrics", state: "ok"}, {step: "domain_nightly", state: "ok"}, {step: "browser_nightly", state: "ok"}]}, scored: {dns: 3120}, trial: 14, on: {total: 0, by_layer: {}}, kill_switch: false,
      companion: {reported: true, learned_trackers: 3, consent_rejected: 41, consent_verified: 36, email_direct: 9, email_stopped: 4}, lead: {promoted: 0, listed_later: 0, not_listed_yet: 0, median_days: null}, feedback_7d: 0, changes_30d: 0, getting_through: []};
    case "/api/performance": return {state: "available", proxy_ready: true, started_at: now - 90000, connections: {connect_requests: 18422, upstream_attempts: 17303}, timing: [{label: "dns question", samples: 812, p95_upper_ns: 410000}, {label: "tls clienthello", samples: 640, p95_upper_ns: 820000}],
      collection: {sample_every: 16}, ledger: {queue_depth: 0, queue_capacity: 4096, committed_writes: 18420, dropped_writes: 0, storage_failures: 0}, window: {from: now - 3600, to: now},
      points: Array.from({length: 30}, (_, i) => ({from: now - 3600 + i * 120, at: now - 3480 + i * 120, proxy_connect_per_minute: 8 + 6 * Math.sin(i / 3) + (i % 5)})), resources: {host_load_1m: 2.1, host_load_5m: 2.4, logical_cpus: 12, peak_rss_bytes: 94371840, cpu_user_s: 88, cpu_system_s: 21}};
    case "/api/evaluations": return {state: "available", status: "PASS", generated_at: now - 40000, summary: {passed: 21, failed: 0, leaks: 0, skipped: 2}, suites: [{name: "Tracker requests", status: "PASS", detail: "18 trackers tried"}, {name: "Link cleaning", status: "PASS"}],
      fingerprint_lab: {probe_count: 3, generated_at: now - 40000, configuration: {profiles_per_arm: 3, sites: 2, rounds: 2}, context_counts: {page: 3, worker: 2}, summary: {stable_cross_site: 1, stable_across_profiles: 1, incomplete: 0, inconsistent: 0}, observation_count: 72,
        probes: [["canvas-2d", "Rendering", "NOISE"], ["webgl-parameters", "Rendering", "STABLE"], ["hardware-concurrency", "Hardware", "STABLE"]].map(([id, family, status]) => ({id, family, version: 1, status, persistence: status, cross_profile: status, contexts_measured: ["page", "worker"], detail: ""}))}};
    case "/api/intelligence": return intelligence(Number(query.get("hours")) || 24);
    case "/api/connection": return {host, policy: {decision: row?.allowed ? "allowed" : row ? "blocked" : "allowed", source: row?.allowed ? "no-match" : "filter_list", reason: row?.allowed ? "No hostname blocking rule matched." : "On the ads and trackers list.", checked_at: now, can_block: Boolean(row?.allowed) || !row, can_allow: Boolean(row && !row.allowed)},
      observation: {available: true, state: "available", window_hours: 24, passed: row?.allowed ?? 7, blocked: row?.blocked ?? 0, last_seen: now - 300, partial: false, timestamp_precision: "recorded window", processes: [{name: "Google Chrome"}], detail: "Completed system-proxy windows."},
      attribution: row ? {owner: row.owner, classification: row.categories[0], matched_domain: row.matched_domain, categories: row.categories} : {owner: null, classification: "unknown"}};
    case "/api/domain": return {host, decision: "blocked", source: "filter_list", reason: "On the ads and trackers list."};
    default: return null;
  }
}

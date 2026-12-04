const counts = values => Object.fromEntries([...new Set(values)].sort().map(value => [value, values.filter(item => item === value).length]));
const quantile = (values, fraction) => { const sorted = values.filter(Number.isFinite).sort((a,b) => a-b); return sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * fraction))] : null; };
const cellKey = row => [row.arm, row.profile, row.site, row.round, row.context].join(":");
const measured = row => row.status === "MEASURED" && row.control === "PASS" && /^[a-f0-9]{64}$/.test(row.digest || "");
const unavailable = row => row.status === "UNSUPPORTED";
const attempted = rows => rows.filter(row => !["NOT_APPLICABLE", "NOT_TESTED"].includes(row.status));

export function assessRegistry(observations, catalog, {profiles, rounds, total_ms, contextRuns}) {
  const expected = contexts => {
    const keys = [];
    for (const arm of ["baseline", "protected"]) for (let profile = 0; profile < profiles; profile++) for (const site of ["a", "b"])
      for (let round = 0; round < rounds; round++) for (const context of contexts) keys.push([arm, profile, site, round, context].join(":"));
    return keys;
  };
  const contextsExpected = [...new Set(catalog.flatMap(row => row.contexts))].filter(value => value !== "network");
  const contextKeys = contextRuns.map(cellKey), expectedContexts = expected(contextsExpected);
  const contextComplete = contextKeys.length === expectedContexts.length && new Set(contextKeys).size === contextKeys.length && expectedContexts.every(key => contextKeys.includes(key));
  const probes = catalog.map(probe => {
    const all = observations.filter(row => row.probe_id === probe.id && probe.contexts.includes(row.context));
    const keys = all.map(cellKey), expectedKeys = expected(probe.contexts);
    const latticeComplete = keys.length === expectedKeys.length && new Set(keys).size === keys.length && expectedKeys.every(key => keys.includes(key));
    const protectedRows = all.filter(row => row.arm === "protected");
    const usable = all.filter(measured), protectedUsable = protectedRows.filter(measured);
    const contextAssessments = probe.contexts.map(context => {
      const rows = protectedRows.filter(row => row.context === context);
      const contextRows = all.filter(row => row.context === context), baselineRows = contextRows.filter(row => row.arm === "baseline");
      const contextExpected = expected([context]), contextKeys = contextRows.map(cellKey);
      const complete = contextKeys.length === contextExpected.length && new Set(contextKeys).size === contextKeys.length && contextExpected.every(key => contextKeys.includes(key));
      // A failed baseline cell is part of this comparison. Filtering to usable
      // protected values would hide a failed control while claiming stability.
      const baselineQualified = baselineRows.every(measured) || baselineRows.every(unavailable);
      const ready = complete && baselineQualified && rows.every(measured);
      const state = !complete || !baselineQualified ? "INCOMPLETE" : rows.every(unavailable) ? "UNAVAILABLE" : !ready ? "INCOMPLETE" : "MEASURED";
      const perProfile = Array.from({length: profiles}, (_, profile) => rows.filter(row => row.profile === profile));
      return {context, status: state,
        persistence: !ready ? state : perProfile.every(group => new Set(group.map(row => row.digest)).size === 1) ? "STABLE" : "VARIABLE",
        cross_profile: profiles < 2 ? "NOT_TESTED" : !ready ? state : new Set(rows.map(row => row.digest)).size === 1 ? "STABLE" : "VARIABLE"};
    });
    const present = contextAssessments.filter(row => row.status === "MEASURED");
    const incomplete = !latticeComplete || contextAssessments.some(row => row.status === "INCOMPLETE");
    const persistence = incomplete ? "INCOMPLETE" : !present.length ? "NOT_TESTED" : present.every(row => row.persistence === "STABLE") ? "STABLE" : "VARIABLE";
    const crossProfile = profiles < 2 ? "NOT_TESTED" : incomplete ? "INCOMPLETE" : !present.length ? "NOT_TESTED" : present.every(row => row.cross_profile === "STABLE") ? "STABLE" : "VARIABLE";
    const by = (rows, fields) => { const groups = new Map(); for (const row of rows) { const key = fields.map(field => row[field]).join(":"); if (!groups.has(key)) groups.set(key, []); groups.get(key).push(row); } return [...groups.values()]; };
    const realmGroups = by(protectedUsable, ["profile", "site", "round"]);
    const realmDiffers = realmGroups.some(group => new Set(group.map(row => row.context)).size >= 2 && new Set(group.map(row => row.digest)).size > 1);
    const realmConsistency = !realmGroups.length ? "NOT_TESTED" : ["realm", "viewport", "signal", "transport"].includes(probe.scope) ? "CONTEXT_DEPENDENT" : realmDiffers ? "DIFFERS" : "AGREES_WHERE_MEASURED";
    const invariantChecks = all.filter(row => ["MEASURED", "CONTROL_FAILED"].includes(row.status)).flatMap(row => Object.values(row.checks || {}));
    const lieBehavior = invariantChecks.includes("MISMATCH") ? "INVARIANT_MISMATCH" : invariantChecks.length ? "NO_MISMATCH_OBSERVED" : "NOT_TESTED";
    const status = incomplete || all.some(row => ["ERROR", "TIMEOUT", "CONTROL_FAILED", "NOT_TESTED"].includes(row.status)) ? "PARTIAL" : !usable.length ? "UNAVAILABLE" : "MEASURED";
    const unchangedContexts = probe.contexts.filter(context => {
      const rows = usable.filter(row => row.context === context);
      return rows.length === profiles * 2 * rounds * 2 && new Set(rows.map(row => row.digest)).size === 1;
    });
    const invalid = all.filter(row => !measured(row) && !unavailable(row));
    const failureDetail = invalid.length ? ` ${invalid.length} invalid cell(s): ` + invalid.slice(0, 3).map(row => `${row.arm}/profile${row.profile}/${row.site}/round${row.round}/${row.context} ${row.status}${row.reason ? " (" + row.reason + ")" : ""}`).join("; ") + "." : "";
    return {id: probe.id, version: probe.version, family: probe.family, scope: probe.scope, status,
      contexts_measured: [...new Set(usable.map(row => row.context))].sort(), samples: usable.length, lattice_complete: latticeComplete,
      status_counts: counts(all.map(row => row.status)), persistence, cross_profile: crossProfile, realm_consistency: realmConsistency,
      lie_behavior: lieBehavior, unchanged_from_baseline_contexts: unchangedContexts, contexts: contextAssessments,
      timing_ms: {p50: quantile(attempted(all).map(row => row.timing_ms), .5), p95: quantile(attempted(all).map(row => row.timing_ms), .95)},
      detail: persistence === "STABLE" ? `Stable within every measured profile across two sites and reloads (${present.length} contexts); one-machine repeatability, not population uniqueness.` : `Persistence ${persistence.toLowerCase()}; availability, variation and incomplete groups are reported separately.${failureDetail}`};
  });
  const lab = {schema: 1, probe_count: catalog.length, observation_count: observations.length,
    context_counts: counts(contextRuns.map(row => row.context)), context_status_counts: counts(contextRuns.map(row => row.status)),
    status_counts: counts(observations.map(row => row.status)),
    timing: {total_ms, p50_probe_ms: quantile(attempted(observations).map(row => row.timing_ms), .5), p95_probe_ms: quantile(attempted(observations).map(row => row.timing_ms), .95), scope: "Elapsed wall time; not CPU time or normal-browsing overhead."},
    summary: {stable_cross_site: probes.filter(row => row.persistence === "STABLE").length,
      stable_across_profiles: probes.filter(row => row.cross_profile === "STABLE").length,
      variable: probes.filter(row => row.persistence === "VARIABLE").length, incomplete: probes.filter(row => row.persistence === "INCOMPLETE").length,
      inconsistent: probes.filter(row => row.realm_consistency === "DIFFERS").length,
      invariant_mismatches: probes.filter(row => row.lie_behavior === "INVARIANT_MISMATCH").length,
      unsupported: probes.filter(row => row.status === "UNAVAILABLE").length}, probes};
  const harnessProblems = !contextComplete || contextRuns.some(row => row.status === "ERROR") || probes.some(row => !row.lattice_complete || row.status === "PARTIAL") || observations.some(row => ["ERROR", "TIMEOUT", "CONTROL_FAILED", "NOT_TESTED"].includes(row.status));
  const checks = [{name: "Expanded fingerprint lattice completed", status: harnessProblems ? "ERROR" : "PASS", detail: `${contextRuns.length}/${expectedContexts.length} context attempts; every cell must exist exactly once. Unsupported APIs remain explicit.`}];
  const exposures = [];
  for (const probe of probes) {
    const stable = probe.persistence === "STABLE";
    checks.push({name: probe.id + ": observed fingerprint surface", status: probe.lie_behavior === "INVARIANT_MISMATCH" || stable ? "LEAK" : "NOT_TESTED",
      detail: probe.lie_behavior === "INVARIANT_MISMATCH" ? "An explicit API consistency invariant differed; this is observed interference, not proof of malicious behavior." : probe.detail});
    exposures.push({id: "fingerprint-" + probe.id, surface: probe.id, status: stable ? "EXPOSED" : "NOT_TESTED", detail: probe.detail});
  }
  // GPC is an opt-out signal. Neither its delivery nor a correct receiver brand
  // check can be presented as general fingerprint resistance.
  const protectedGpc = observations.filter(row => row.arm === "protected" && row.probe_id === "gpc-receiver-integrity" && measured(row));
  const docs = protectedGpc.filter(row => ["top", "same-frame", "cross-frame"].includes(row.context));
  const workers = protectedGpc.filter(row => row.context.endsWith("worker"));
  const docReady = docs.length === profiles * 2 * rounds * 3;
  checks.push({name: "GPC document and frame delivery", status: !docReady ? "NOT_TESTED" : docs.every(row => row.signal?.enabled) ? "PASS" : "LEAK", detail: "Only the controlled document/frame opt-out signal is assessed; site compliance is unmeasured."});
  checks.push({name: "GPC worker delivery", status: !workers.length ? "NOT_TESTED" : workers.every(row => row.signal?.enabled) ? "PASS" : "LEAK", detail: "Document injection cannot normalize WorkerNavigator. Missing worker opt-out remains an explicit difference."});
  return {lab, checks, exposures};
}

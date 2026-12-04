// The lab run in the shape the privacy evaluation runner reads from a native profile (src/egress_guard/evaluations.py):
// {nativeExecuted, qualification, checks: [{id, name, status, detail}], exposures: [...]}. Pure.
//
// Plain Chrome is the positive control. A case earns protection credit at a level only if the same case was tracked
// in plain Chrome during this run; otherwise the harness never showed the technique working, so the result is
// NOT COVERED rather than PASS.
const ROW = 1200;
const clip = (text) => String(text ?? "").slice(0, ROW);

function caseRow(level, c, control) {
  const id = `tracking:${level}:${c.id}`;
  const name = `${c.title} (${c.id.split(":").slice(1).join(":")})`;
  if (!control || control.tracked !== true) return {id, name, status: "NOT COVERED", detail: clip(`Plain Chrome did not show this technique working in this run, so no protection credit is given. ${control?.evidence || ""}`)};
  if (c.tracked === null) return {id, name, status: "NOT COVERED", detail: clip(`Inconclusive at this level. ${c.evidence}`)};
  return {id, name, status: c.tracked ? "LEAK" : "PASS", detail: clip(`${c.mechanism} ${c.evidence}`)};
}

/** `primary` gets one row per case; every other level gets one summary row per measure. */
export function nativeReport(run, {primary = "standard"} = {}) {
  const checks = [], exposures = [];
  const baseline = run.configs.chrome && !run.configs.chrome.error ? run.configs.chrome : null;
  const control = new Map((baseline?.suite || []).map((c) => [c.id, c]));
  const working = [...control.values()].filter((c) => c.tracked === true).length;
  checks.push({id: "tracking:control", name: "Plain Chrome positive control",
    status: working ? "PASS" : baseline ? "FAIL" : "NOT COVERED",
    detail: baseline ? `${working} of ${control.size} tracking cases worked in plain Chrome, so the harness can see them.` : "Plain Chrome was not run; no case earns protection credit."});
  for (const [level, c] of Object.entries(run.configs)) {
    if (level === "chrome") continue;
    if (c.error) { checks.push({id: `tracking:${level}:run`, name: `${c.label}: run`, status: "ERROR", detail: clip(c.error)}); continue; }
    const fp = c.card.fingerprint;
    checks.push({id: `tracking:${level}:fingerprint`, name: `${c.label}: fingerprint-link model`, status: fp.linksSites ? "LEAK" : "PASS",
      detail: `${fp.bits} bits in the published-entropy model remain stable. The model threshold is 21.98 bits; this is an estimate using independence assumptions, not a measured uniqueness rate for this Mac.`});
    const l = fp.linkability;
    if (l?.sites && l?.profiles) checks.push({id: `tracking:${level}:linkability`, name: `${c.label}: fingerprint linkability`, status: l.sites.linked || l.profiles.linked ? "LEAK" : "PASS",
      detail: `${l.sites.linked} of ${l.sites.pairs} site pairs and ${l.profiles.linked} of ${l.profiles.pairs} fresh-profile pairs link under the same model; median ${l.profiles.medianBits} bits match across profiles.`});
    checks.push({id: `tracking:${level}:lies`, name: `${c.label}: detectable lies`, status: fp.lies ? "LEAK" : "PASS",
      detail: clip(c.detail?.lies?.map((l) => `${l.api}: ${l.checks.join(", ")}`).join("; ") || "No API failed the lie checks.")});
    const rows = c.suite.map((t) => caseRow(level, t, control.get(t.id)));
    if (level === primary) checks.push(...rows);
    else {
      const leaks = rows.filter((r) => r.status === "LEAK"), credited = rows.filter((r) => r.status === "LEAK" || r.status === "PASS");
      checks.push({id: `tracking:${level}:suite`, name: `${c.label}: tracking techniques`, status: !credited.length ? "NOT COVERED" : leaks.length ? "LEAK" : "PASS",
        detail: clip(`${leaks.length} of ${credited.length} techniques that work in plain Chrome still work: ${leaks.map((r) => r.name).join(", ")}`)});
    }
    if (level === primary) {
      for (const r of rows.filter((x) => x.status === "LEAK")) exposures.push({id: r.id, surface: r.name, status: "EXPOSED", detail: r.detail});
      if (fp.linksSites) exposures.push({id: `tracking:${level}:fingerprint`, surface: "Browser fingerprint", status: "EXPOSED", detail: `The published-entropy model flags possible linking (${fp.bits} estimated bits). Population uniqueness was not measured.`});
    }
  }
  const failed = Object.values(run.configs).some((c) => c.error);
  return {nativeExecuted: true, qualification: failed || !baseline ? "FAIL" : "PASS", source: run.source, chrome: run.chrome, checks, exposures};
}

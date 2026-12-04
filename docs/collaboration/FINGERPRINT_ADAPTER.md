# Fingerprint collector convergence

December 3, 2026. Codex owns `tests/browser/fingerprint/`, its CLI boundary and the packaged evaluation summary/store. Claude owns `lab/` collectors and tracking journeys under [roadmap.md](../roadmap.md). Neither lane edits the other's files. Root integrates and releases. This note adds no automation.

There is one outcome contract: the registry controls realm/profile/site/round identity, deadlines, positive controls, redaction and assessment. Collectors provide measurements; tracking journeys retain their independent receiver-confirmed tracking oracle. A passing browser test does not make every collector value trustworthy, and absence at a receiver earns protection credit only after its emission/delivery control succeeds.

`lab/collector/index.js` currently exports `fingerprint()` returning `{attributes,lies,realms,errors,timings,ms}`. Its surface modules return attribute dictionaries. The compatible adapter boundary is one versioned descriptor per surface, not a second all-in-one runner:

```js
{
  id: 'collector-canvas', version: 1, family: 'rendering',
  scope: 'device', contexts: ['top','same-frame','cross-frame'],
  timeout_ms: 1500, permission: 'none', source: 'https://…primary specification…',
  async run(env) {
    // Locally served module; shared Window/Worker eligibility is declared above.
    const result = await collect();
    // Explicit positive control + typed availability must be supplied by the
    // collector. Object keys or null fallback alone cannot establish success.
    return {value: result.values, positive: result.control === 'PASS',
            checks: result.invariants};
  }
}
```

Registry serialization currently uses self-contained functions. Module-backed collectors require an explicit local module-serving adapter with the same fixture allowlist and an input source hash; do not stringify a function whose imports disappear. A compatible collector result is `{values,control,availability,invariants}`. Availability should distinguish unsupported API, inapplicable context, denied access, timeout and execution error. Legacy `read()/within()` null fallbacks cannot reconstruct these distinctions; retain them as unqualified observations until a surface supplies its own control and status.

The registry consumes named invariants, not a generic “lie” flag. A normal WorkerNavigator difference or context-dependent API is not proof of spoofing. Raw/public 53-bit equality hashes from collector helpers must still be wrapped in the registry's per-run HMAC and discarded before persistence. They are comparison inputs, not security boundaries or permanent identifiers. No population entropy estimate is admitted from one Mac.

Current product DTO is `fingerprint_lab:{schema,engine,generated_at,artifact,configuration,probe_count,observation_count,context_counts,context_status_counts,status_counts,timing,summary,catalog,probes}`. `fingerprint_report.py` validates that same DTO at production and read time. The private direct output additionally contains observations and execution-context runs; HTTP/UI responses never include them. The actual sample for root integration is `.cache/fingerprint-expanded-summary.json` and its measured-run method is [fingerprint-lab.md](../fingerprint-lab.md).

Next handoff: Claude supplies disjoint module-backed surface descriptors with positive controls and status semantics, plus primary citations; Codex/root registers them through the existing native/packaged runner. Preserve the independent pinned CreepJS adapter and its source revision. Do not activate a collector in normal browsing, add permissions, upload fingerprints, or schedule runs through this handoff.

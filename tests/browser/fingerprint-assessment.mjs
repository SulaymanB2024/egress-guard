import crypto from "node:crypto";

export const SURFACES = Object.freeze(["canvas", "audio", "webgl", "screen", "timezone", "hardware"]);
export const CREEP_COMPONENTS = Object.freeze(["canvas2d", "canvasWebgl", "offlineAudioContext", "fonts", "clientRects", "timezone", "screen", "navigator", "workerScope", "svg", "maths"]);

export function sanitizeCreep(raw, key) {
  const components = {};
  for (const field of CREEP_COMPONENTS) {
    const value = raw?.components?.[field];
    components[field] = typeof value === "string" && /^[a-f0-9]{8,128}$/i.test(value)
      ? crypto.createHmac("sha256", key).update(value).digest("hex") : null;
  }
  return {completed: true, components,
    lieCount: Number.isInteger(raw?.lieCount) && raw.lieCount >= 0 && raw.lieCount <= 10000 ? raw.lieCount : null,
    lieProperties: Array.isArray(raw?.lieProperties) ? raw.lieProperties.filter(value => typeof value === "string" && /^[\w .]+$/.test(value)).slice(0, 100) : []};
}

export function assessCreep(baseline, protectedArm) {
  if (!baseline?.completed || !protectedArm?.completed) return [{name: "Pinned local CreepJS execution", status: "NOT_TESTED", detail: "Both upstream suites must finish and expose valid observations; no protection credit was given."}];
  const available = CREEP_COMPONENTS.filter(field => baseline.components[field] && protectedArm.components[field]);
  if (available.length < 5 || baseline.lieCount === null || protectedArm.lieCount === null) return [{name: "Pinned local CreepJS execution", status: "ERROR", detail: "The local upstream tool completed without the required component and lie-detector controls."}];
  const unchanged = available.filter(field => baseline.components[field] === protectedArm.components[field]);
  const extra = protectedArm.lieProperties.filter(value => !baseline.lieProperties.includes(value));
  return [
    {name: "Pinned local CreepJS execution", status: "PASS", detail: `${available.length} component hashes and prototype-lie totals were observed in baseline and protected arms. No remote result service was used.`},
    {name: "CreepJS component exposure", status: unchanged.length ? "LEAK" : "NOT_TESTED", detail: unchanged.length
      ? `${unchanged.length}/${available.length} observed component signatures were unchanged with the companion: ${unchanged.join(", ")}. This is an arm comparison, not population anonymity.`
      : "No observed component hash was unchanged between arms. Hash variation alone does not prove resistance."},
    {name: "CreepJS prototype-lie regression", status: extra.length || protectedArm.lieCount > baseline.lieCount ? "LEAK" : "PASS",
      detail: `Prototype-lie totals: baseline ${baseline.lieCount}, protected ${protectedArm.lieCount}.${extra.length ? " New detected properties: " + extra.join(", ") + "." : " No additional lie properties were observed in this one-machine run."}`},
  ];
}

// Every signature is keyed per run. Reports cannot become a cross-run device-ID
// database; raw renderer strings, pixel/audio arrays and screen values are discarded.
export function sanitize(raw, key) {
  const hmac = value => crypto.createHmac("sha256", key).update(JSON.stringify(value)).digest("hex");
  const signals = {};
  for (const field of SURFACES) signals[field] = raw?.[field] === null || raw?.[field] === undefined ? null : hmac(raw[field]);
  return {signals, gpc: typeof raw?.gpc === "boolean" ? raw.gpc : null,
    descriptor: raw?.descriptor && typeof raw.descriptor === "object" ? {
      present: raw.descriptor.present === true, own: raw.descriptor.own === true,
      nativeLike: raw.descriptor.nativeLike === true, foreignReceiverThrows: raw.descriptor.foreignReceiverThrows === true,
    } : null};
}

export function assess(arms) {
  const checks = [], exposures = [];
  const add = (name, status, detail) => checks.push({name, status, detail});
  const complete = arm => Array.isArray(arm?.samples) && arm.samples.length >= 4 &&
    new Set(arm.samples.map(row => row.site)).size === 2 &&
    arm.samples.every(row => row.control === true && ["window", "sameFrame", "crossFrame", "worker"].every(ctx => row.contexts[ctx]));
  if (!complete(arms.baseline) || !complete(arms.protected)) {
    add("Complete cross-site and execution-context controls", "ERROR", "Every origin, reload, frame and worker must finish; missing samples cannot count as a blocked fingerprint.");
    return {checks, exposures};
  }
  add("Complete cross-site and execution-context controls", "PASS", "Both arms completed two independent sites, repeated document loads, same/cross-origin frames and dedicated workers.");
  for (const surface of SURFACES) {
    const baseline = arms.baseline.samples.map(row => row.contexts.window.signals[surface]);
    const protectedValues = arms.protected.samples.map(row => row.contexts.window.signals[surface]);
    const all = values => values.every(value => typeof value === "string" && value.length === 64);
    if (!all(baseline) || !all(protectedValues)) {
      const reduced = all(baseline) && protectedValues.every(value => value === null);
      add(`${surface}: cross-site persistence`, "NOT_TESTED", reduced ? "The surface was present in baseline and unavailable when protected; unavailability alone does not prove safe normalization." : "The surface was unavailable in at least one sample. No fingerprint protection credit was given.");
      exposures.push({id: "fingerprint-" + surface, surface, status: reduced ? "REDUCED" : "NOT_TESTED", detail: "Availability observed in disposable headless Chrome; no population estimate."});
      continue;
    }
    const stable = new Set(protectedValues).size === 1;
    const unchanged = new Set([...baseline, ...protectedValues]).size === 1;
    add(`${surface}: cross-site persistence`, stable ? "LEAK" : "NOT_TESTED", stable
      ? `A stable ${surface} signature remained across sites and reloads${unchanged ? ", unchanged from baseline" : ""}. This is one-machine persistence, not uniqueness or an anonymity percentage.`
      : "Values varied. Variation alone does not establish resistance; the distribution and attacker remain unmeasured.");
    exposures.push({id: "fingerprint-" + surface, surface, status: stable ? "EXPOSED" : "NOT_TESTED",
      detail: stable ? "Stable across two sites and repeated loads on this test machine." : "Variable in this run; resistance unmeasured."});
  }
  const protectedSamples = arms.protected.samples;
  const documentAgrees = protectedSamples.every(row => row.headerGpc === "1" &&
    ["window", "sameFrame", "crossFrame"].every(ctx => row.contexts[ctx].gpc === true));
  add("Document and frame GPC agrees with request header", documentAgrees ? "PASS" : "LEAK", documentAgrees
    ? "Sec-GPC: 1 and JavaScript true were both observed in all document and frame samples. Site compliance is unmeasured."
    : "At least one document/frame JavaScript GPC value did not match the observed opt-out request header.");
  const workerMismatch = protectedSamples.some(row => row.headerGpc === "1" && row.contexts.worker.gpc !== true);
  add("Worker GPC agrees with document opt-out", workerMismatch ? "LEAK" : "PASS", workerMismatch
    ? "The worker exposed a different GPC value from the document/header opt-out. The current document shim does not cover workers."
    : "Worker and document GPC agreed in the sampled contexts; no native conformance claim.");
  const detectable = protectedSamples.some(row => row.contexts.window.descriptor?.present && !row.contexts.window.descriptor.foreignReceiverThrows);
  add("GPC accessor WebIDL receiver behavior", detectable ? "LEAK" : "PASS", detectable
    ? "The opt-out accessor accepts a foreign receiver, a detectable difference from a branded native Navigator accessor. This is an opt-out shim, not fingerprint resistance."
    : "No foreign-receiver difference was observed in this probe; broader tampering detection remains untested.");
  return {checks, exposures};
}

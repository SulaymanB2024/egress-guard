import crypto from "node:crypto";
import {performance} from "node:perf_hooks";

export function canonical(value) {
  let leaves = 0;
  const visit = (item, depth = 0) => {
    if (depth > 12 || ++leaves > 50000) throw Error("probe-value-limit");
    if (typeof item === "number") return Number.isNaN(item) ? {$number: "NaN"} : !Number.isFinite(item) ? {$number: String(item)} : Object.is(item, -0) ? {$number: "-0"} : item;
    if (item === undefined) return {$undefined: true};
    if (item === null || typeof item === "boolean") return item;
    if (typeof item === "string") { if (item.length > 8192) throw Error("probe-value-limit"); return item; }
    if (Array.isArray(item)) { if (item.length > 40000) throw Error("probe-value-limit"); return item.map(value => visit(value, depth + 1)); }
    if (typeof item === "object" && Object.getPrototypeOf(item) === Object.prototype) {
      const keys = Object.keys(item).sort(); if (keys.length > 256) throw Error("probe-value-limit");
      return Object.fromEntries(keys.map(key => [key, visit(item[key], depth + 1)]));
    }
    throw Error("non-data-probe-value");
  };
  const text = JSON.stringify(visit(value));
  if (Buffer.byteLength(text) > 256 * 1024) throw Error("probe-value-limit");
  return text;
}

export function redact(observation, key, identity) {
  const {value, ...metadata} = observation;
  const result = {...metadata, ...identity};
  if (observation.status !== "MEASURED") return result;
  const started = performance.now();
  try {
    const data = canonical(value);
    result.digest = crypto.createHmac("sha256", key).update(data).digest("hex");
    result.shape = {type: Array.isArray(value) ? "array" : typeof value, fields: value && typeof value === "object" ? Object.keys(value).length : 1};
    result.redaction_ms = Math.round((performance.now() - started) * 1000) / 1000;
    // Opt-out state is a control fact, not a device attribute. Retain just these
    // booleans so request/document/worker delivery can be assessed explicitly.
    if (identity.probe_id === "gpc-receiver-integrity") result.signal = {available: value?.present === true, enabled: value?.value === true};
  } catch {
    result.status = "ERROR"; result.control = "FAIL"; result.reason = "probe-value-rejected";
  }
  return result;
}

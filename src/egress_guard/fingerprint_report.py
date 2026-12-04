"""Small, bounded summary boundary; never publish the fingerprint observation lattice."""
import math
import re
from datetime import datetime

CONTEXTS = {"top", "same-frame", "cross-frame", "dedicated-worker", "shared-worker", "service-worker", "network"}
OBSERVATION_STATES = {"MEASURED", "UNSUPPORTED", "NOT_APPLICABLE", "TIMEOUT", "ERROR", "CONTROL_FAILED", "NOT_TESTED"}
PERSISTENCE = {"STABLE", "VARIABLE", "INCOMPLETE", "NOT_TESTED", "UNAVAILABLE"}


def _number(value, *, nullable=False, maximum=10_000_000):
    if value is None and nullable:
        return None
    if type(value) not in (float, int) or not math.isfinite(value) or not 0 <= value <= maximum:
        raise ValueError("Invalid fingerprint count or timing")
    return value


def _text(value, *, maximum=600, pattern=None):
    if not isinstance(value, str) or not value or len(value) > maximum or (pattern and not re.fullmatch(pattern, value)):
        raise ValueError("Invalid fingerprint text")
    return value


def _enum(value, choices):
    if not isinstance(value, str) or value not in choices:
        raise ValueError("Invalid fingerprint state")
    return value


def _contexts(value):
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value) or len(value) > len(CONTEXTS) or len(set(value)) != len(value):
        raise ValueError("Invalid fingerprint contexts")
    return [_enum(item, CONTEXTS) for item in value]


def _counts(value, choices):
    if not isinstance(value, dict) or set(value) - set(choices):
        raise ValueError("Invalid fingerprint counters")
    if any(type(count) is not int for count in value.values()):
        raise ValueError("Fingerprint counters must be integers")
    return {key: _number(count, maximum=10000) for key, count in value.items()}


def summarize_fingerprint(native):
    """Copy allowlisted metadata only; invalid optional lab data cannot earn a pass."""
    lab = native.get("lab")
    if not isinstance(lab, dict) or type(lab.get("schema")) is not int or lab.get("schema") != 1:
        raise ValueError("Missing fingerprint lab schema")
    probes, catalog = lab.get("probes"), native.get("catalog")
    if not isinstance(probes, list) or not 1 <= len(probes) <= 64 or not isinstance(catalog, list) or len(probes) != len(catalog):
        raise ValueError("Invalid fingerprint catalog")
    configuration = native.get("configuration")
    if not isinstance(configuration, dict):
        raise ValueError("Missing fingerprint configuration")
    conf = {key: _number(configuration.get(key), maximum=10) for key in ("profiles_per_arm", "sites", "rounds")}
    if conf["profiles_per_arm"] not in (1, 2, 3) or conf["sites"] != 2 or conf["rounds"] not in (2, 3, 4):
        raise ValueError("Invalid fingerprint experiment")
    conf["contexts"] = _contexts(configuration.get("contexts"))
    viewport = configuration.get("viewport")
    if not isinstance(viewport, list) or len(viewport) != 2:
        raise ValueError("Invalid fingerprint viewport")
    conf["viewport"] = [_number(value, maximum=10000) for value in viewport]
    for key in ("fixture_secure_context_override", "nonproxied_webrtc_udp", "public_uploads"):
        if type(configuration.get(key)) is not bool:
            raise ValueError("Invalid fingerprint privacy configuration")
        conf[key] = configuration[key]
    if conf["public_uploads"] or conf["nonproxied_webrtc_udp"]:
        raise ValueError("Public fingerprint collection is not supported")
    conf["render_scheduler"] = _enum(configuration.get("render_scheduler", "default"), {"default", "unthrottled"})
    clean_catalog, clean_probes, ids = [], [], set()
    for entry, probe in zip(catalog, probes):
        if not isinstance(entry, dict) or not isinstance(probe, dict):
            raise ValueError("Invalid fingerprint probe")
        identifier = _text(entry.get("id"), maximum=80, pattern=r"[a-z0-9][a-z0-9-]*")
        if identifier in ids or probe.get("id") != identifier or probe.get("version") != entry.get("version"):
            raise ValueError("Duplicate or mismatched fingerprint probe")
        ids.add(identifier)
        descriptor = {"id": identifier, "version": _number(entry.get("version"), maximum=1000),
                      "family": _text(entry.get("family"), maximum=40, pattern=r"[a-z-]+"),
                      "scope": _enum(entry.get("scope"), {"device", "environment", "realm", "viewport", "signal", "transport"}),
                      "contexts": _contexts(entry.get("contexts")), "timeout_ms": _number(entry.get("timeout_ms"), maximum=10000),
                      "permission": _enum(entry.get("permission"), {"none"}),
                      "source": _text(entry.get("source"), maximum=256, pattern=r"https://[^\s]+")}
        if type(descriptor["version"]) is not int or descriptor["version"] < 1 or not descriptor["contexts"]:
            raise ValueError("Invalid fingerprint probe version or contexts")
        clean_catalog.append(descriptor)
        item = {key: descriptor[key] for key in ("id", "version", "family", "scope")}
        item.update(status=_enum(probe.get("status"), {"MEASURED", "PARTIAL", "UNAVAILABLE"}),
                    contexts_measured=_contexts(probe.get("contexts_measured")), samples=_number(probe.get("samples"), maximum=10000),
                    status_counts=_counts(probe.get("status_counts"), OBSERVATION_STATES),
                    persistence=_enum(probe.get("persistence"), PERSISTENCE), cross_profile=_enum(probe.get("cross_profile"), PERSISTENCE),
                    realm_consistency=_enum(probe.get("realm_consistency"), {"NOT_TESTED", "CONTEXT_DEPENDENT", "DIFFERS", "AGREES_WHERE_MEASURED"}),
                    lie_behavior=_enum(probe.get("lie_behavior"), {"INVARIANT_MISMATCH", "NO_MISMATCH_OBSERVED", "NOT_TESTED"}),
                    unchanged_from_baseline_contexts=_contexts(probe.get("unchanged_from_baseline_contexts")),
                    detail=_text(probe.get("detail")))
        if type(probe.get("lattice_complete")) is not bool:
            raise ValueError("Invalid fingerprint completeness")
        item["lattice_complete"] = probe["lattice_complete"]
        context_rows = probe.get("contexts")
        if not isinstance(context_rows, list) or len(context_rows) != len(descriptor["contexts"]):
            raise ValueError("Invalid fingerprint context assessment")
        item["contexts"] = [{"context": _enum(row.get("context"), set(descriptor["contexts"])),
                             "status": _enum(row.get("status"), {"MEASURED", "INCOMPLETE", "UNAVAILABLE"}),
                             "persistence": _enum(row.get("persistence"), PERSISTENCE),
                             "cross_profile": _enum(row.get("cross_profile"), PERSISTENCE)} for row in context_rows if isinstance(row, dict)]
        if len(item["contexts"]) != len(context_rows) or len({row["context"] for row in item["contexts"]}) != len(context_rows):
            raise ValueError("Duplicate fingerprint context")
        if (set(item["contexts_measured"]) - set(descriptor["contexts"])
                or set(item["unchanged_from_baseline_contexts"]) - set(descriptor["contexts"])
                or item["samples"] != item["status_counts"].get("MEASURED", 0)
                or (not item["lattice_complete"] and item["persistence"] == "STABLE")
                or (item["status"] == "PARTIAL" and (item["persistence"] == "STABLE" or item["cross_profile"] == "STABLE"))
                or (conf["profiles_per_arm"] < 2 and item["cross_profile"] == "STABLE")):
            raise ValueError("Inconsistent fingerprint assessment")
        timing = probe.get("timing_ms", {})
        if not isinstance(timing, dict):
            raise ValueError("Invalid fingerprint probe timing")
        item["timing_ms"] = {key: _number(timing.get(key), nullable=True) for key in ("p50", "p95")}
        clean_probes.append(item)
    if lab.get("probe_count") != len(clean_probes):
        raise ValueError("Fingerprint count mismatch")
    timing, summary = lab.get("timing", {}), lab.get("summary", {})
    if not isinstance(timing, dict) or not isinstance(summary, dict):
        raise ValueError("Invalid fingerprint summary")
    generated = _text(native.get("generated_at"), maximum=50)
    try:
        moment = datetime.fromisoformat(generated.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            raise ValueError("Naive fingerprint timestamp")
    except (ValueError, OverflowError) as error:
        raise ValueError("Invalid fingerprint timestamp") from error
    result = {"schema": 1, "engine": _text(native.get("engine"), maximum=80, pattern=r"egress-fingerprint-lab/[0-9]+"),
              "generated_at": generated, "configuration": conf,
              "probe_count": len(clean_probes), "observation_count": _number(lab.get("observation_count"), maximum=10000),
              "context_counts": _counts(lab.get("context_counts"), CONTEXTS),
              "context_status_counts": _counts(lab.get("context_status_counts"), {"COMPLETE", "UNSUPPORTED", "ERROR"}),
              "status_counts": _counts(lab.get("status_counts"), OBSERVATION_STATES),
              "timing": {**{key: _number(timing.get(key), nullable=key != "total_ms") for key in ("total_ms", "p50_probe_ms", "p95_probe_ms")},
                         "scope": _text(timing.get("scope"), maximum=200)},
              "summary": {key: _number(summary.get(key), maximum=64) for key in ("stable_cross_site", "stable_across_profiles", "variable", "incomplete", "inconsistent", "invariant_mismatches", "unsupported")},
              "catalog": clean_catalog, "probes": clean_probes}
    if sum(result["status_counts"].values()) != result["observation_count"]:
        raise ValueError("Fingerprint observation mismatch")
    derived = {"stable_cross_site": sum(row["persistence"] == "STABLE" for row in clean_probes),
               "stable_across_profiles": sum(row["cross_profile"] == "STABLE" for row in clean_probes),
               "variable": sum(row["persistence"] == "VARIABLE" for row in clean_probes),
               "incomplete": sum(row["persistence"] == "INCOMPLETE" for row in clean_probes),
               "inconsistent": sum(row["realm_consistency"] == "DIFFERS" for row in clean_probes),
               "invariant_mismatches": sum(row["lie_behavior"] == "INVARIANT_MISMATCH" for row in clean_probes),
               "unsupported": sum(row["status"] == "UNAVAILABLE" for row in clean_probes)}
    if result["summary"] != derived:
        raise ValueError("Fingerprint summary disagrees with probes")
    artifact = native.get("artifact")
    if not isinstance(artifact, dict):
        raise ValueError("Missing fingerprint artifact identity")
    result["artifact"] = {"sha256": _text(artifact.get("sha256"), maximum=64, pattern=r"[a-f0-9]{64}"),
                          "file_count": _number(artifact.get("file_count"), maximum=2048),
                          "total_bytes": _number(artifact.get("total_bytes"), maximum=256 * 1024 * 1024),
                          "manifest_version": _text(artifact.get("manifest_version"), maximum=40)}
    return result


def read_fingerprint_summary(raw):
    """Read a stored DTO through the same boundary used by its producer."""
    if not isinstance(raw, dict):
        return None
    try:
        return summarize_fingerprint({"lab": raw, **{key: raw.get(key) for key in
                                     ("engine", "generated_at", "configuration", "catalog", "artifact")}})
    except (ValueError, TypeError):
        return None

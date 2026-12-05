#!/usr/bin/env python3
"""Offline schema/support check of candidates against locally downloaded Chromium YAML.

Usage: python3 chrome-policy-template-check.py --templates DIR PROFILE...
Use the exact Chrome 158.0.8127.108 tag; see chrome-mandatory-policy.md.
The Mac's system Ruby parses YAML as data. No policy is set, and values/owner
extension IDs are never printed.
"""
import argparse
import json
from pathlib import Path
import plistlib
import re
import subprocess
import sys


def supported(template, major):
    for value in template.get("supported_on") or []:
        m = re.fullmatch(r"chrome\.\*:(\d+)-(\d*)", value)
        if m and int(m[1]) <= major and (not m[2] or major <= int(m[2])):
            return True
    return False


def matches_schema(value, schema):
    classes = {"boolean": bool, "integer": int, "string": str, "array": list, "object": dict}
    typ = schema.get("type")
    if typ not in classes or type(value) is not classes[typ]:
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    if typ == "array":
        return all(matches_schema(item, schema.get("items", {})) for item in value)
    if typ == "object":
        for key, item in value.items():
            child = schema.get("properties", {}).get(key)
            if child is None:
                child = next((s for pattern, s in schema.get("patternProperties", {}).items() if re.search(pattern, key)), None)
            if child is None or not matches_schema(item, child):
                return False
    return True


def load_templates(directory):
    # Use the platform's YAML parser in safe-load mode; templates are never
    # executed. Keep the generator independent of Ruby or third-party packages.
    source = '''d = {}; Dir.glob(File.join(ARGV.fetch(0), "*.yaml")).each do |f|
      d[File.basename(f, ".yaml")] = YAML.safe_load(File.read(f), aliases: false)
    end; puts JSON.generate(d)'''
    result = subprocess.run(["/usr/bin/ruby", "-ryaml", "-rjson", "-e", source, str(directory)],
                            capture_output=True, check=True)
    return json.loads(result.stdout)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--templates", required=True, type=Path)
    p.add_argument("--major", default=158, type=int)
    p.add_argument("profiles", nargs="+", type=Path)
    a = p.parse_args()
    templates = load_templates(a.templates)
    sandbox = {name for name in templates if name.startswith("PrivacySandbox")}
    if len(sandbox) != 6:
        raise ValueError("Expected all six PrivacySandbox templates from the M158 policy tree")
    proxy = templates.get("ProxySettings", {})
    if not supported(proxy, a.major) or not matches_schema({"ProxyMode": "pac_script", "ProxyPacUrl": "https://example.invalid/proxy.pac", "ProxyPacMandatory": False}, proxy.get("schema", {})):
        raise ValueError("ProxySettings PAC alternative does not match the checked template")
    for profile_path in a.profiles:
        with profile_path.open("rb") as source:
            p = plistlib.load(source)
        payload = p["PayloadContent"][0]
        if p["PayloadType"] != "Configuration" or p["PayloadScope"] != "System" or len(p["PayloadContent"]) != 1 or payload["PayloadType"] != "com.apple.ManagedClient.preferences":
            raise ValueError("Invalid managed-profile envelope")
        values = payload["PayloadContent"]["com.google.Chrome"]["Forced"][0]["mcx_preference_settings"]
        for key, value in values.items():
            template = templates.get(key, {})
            if not supported(template, a.major) or not matches_schema(value, template.get("schema", {})):
                raise ValueError(f"{key}: unsupported version or invalid template type/value")
        active_sandbox = {name for name in sandbox if supported(templates[name], a.major)}
        if set(values) & sandbox != active_sandbox or any(values[name] is not False for name in active_sandbox):
            raise ValueError("Current PrivacySandbox coverage is not complete and false")
        if "ProxySettings" in values:
            raise ValueError("Rejected proxy policy must not be emitted")
        print(f"PASS: {len(values)} emitted policy keys match M{a.major} desktop schemas and support; {len(active_sandbox)} supported PrivacySandbox keys off; rejected proxy absent")
    print("PASS: draft PAC field schema; no profile or policy installed")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, IndexError, ValueError, subprocess.CalledProcessError) as exc:
        # Validation errors name policy keys, not personal values or profile data.
        print(str(exc) if type(exc) is ValueError else "Template/profile input is incomplete or invalid", file=sys.stderr)
        raise SystemExit(1)

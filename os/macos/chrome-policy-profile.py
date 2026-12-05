#!/usr/bin/env python3
"""Render a review-only Chrome configuration profile; never install or set policy.

The policy catalog is checked against Chromium 158.0.8127.108's policy templates.
The existing Recommended-policy apply/revert commands are deliberately separate.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import sys
import uuid
from urllib.parse import urlsplit


PROFILE_ID = "local.egress-guard.chrome-mandatory"
CHROME_TEMPLATE_VERSION = "158.0.8127.108"
TIER_A = {
    "DnsOverHttpsMode": "off",
    "BuiltInDnsClientEnabled": False,
    "QuicAllowed": False,
    # Four deprecated ad/privacy-prompt settings still have desktop support
    # ranges in the exact M158 templates. Do not include the expired IP/FPP keys.
    "PrivacySandboxAdTopicsEnabled": False,
    "PrivacySandboxSiteEnabledAdsEnabled": False,
    "PrivacySandboxAdMeasurementEnabled": False,
    "PrivacySandboxPromptEnabled": False,
    "BlockThirdPartyCookies": True,
    "MetricsReportingEnabled": False,
    "DomainReliabilityAllowed": False,
    "UrlKeyedAnonymizedDataCollectionEnabled": False,
    "NetworkPredictionOptions": 2,
    "DefaultLocalFontsSetting": 2,
    "DefaultSensorsSetting": 2,
    "DefaultWebUsbGuardSetting": 2,
    "DefaultWebHidGuardSetting": 2,
    "DefaultSerialGuardSetting": 2,
    "DefaultWebBluetoothGuardSetting": 2,
}

# ManifestLocation in the matching Chromium extensions/common/mojom/manifest.mojom.
# 5 and 10 are Chrome's own components, not installed user/third-party extensions.
# A stale preference without an installation location is not an installed extension.
INSTALLED_LOCATIONS = frozenset((1, 2, 3, 4, 6, 7, 8, 9))
EXTENSION_ID = re.compile(r"[a-p]{32}\Z")
REGULAR_PROFILE = re.compile(r"(?:Default|Profile [0-9]+)\Z")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
MAX_ID_FILE_BYTES = 65536


def installed_extension_ids(root: Path) -> list[str]:
    """Union installed, non-component IDs across regular profiles, read-only.

    Chrome 158 stores installation records in Secure Preferences on macOS.
    Only record keys, installation location and presence of installation metadata
    are used; names, profile labels, paths and the rest of the preferences are
    never returned or logged. A corrupt existing file fails the whole snapshot.
    """
    if not root.is_dir():
        raise ValueError("Chrome user-data directory unavailable")
    found: set[str] = set()
    profiles = sorted(p for p in root.iterdir() if REGULAR_PROFILE.fullmatch(p.name) and p.is_dir() and not p.is_symlink())
    if not profiles:
        raise ValueError("No regular Chrome profiles found")
    for profile in profiles:
        for name in ("Preferences", "Secure Preferences"):
            file = profile / name
            if not file.exists():
                continue
            if not file.is_file() or file.is_symlink():
                raise ValueError("A regular profile preference file is not a regular file")
            try:
                with file.open(encoding="utf-8") as source:
                    prefs = json.load(source)
                if not isinstance(prefs, dict):
                    raise ValueError
                extensions = prefs.get("extensions", {})
                if not isinstance(extensions, dict):
                    raise ValueError
                settings = extensions.get("settings", {})
                if not isinstance(settings, dict):
                    raise ValueError
            except (OSError, ValueError, TypeError) as exc:
                # Do not include the file path, parser excerpt, or profile name.
                raise ValueError("A regular Chrome preference file is unreadable or invalid; refusing a partial allowlist") from exc
            for ident, entry in settings.items():
                if not EXTENSION_ID.fullmatch(ident) or not isinstance(entry, dict):
                    continue
                location = entry.get("location")
                if type(location) is not int or location not in INSTALLED_LOCATIONS or entry.get("external_uninstalled"):
                    continue
                if isinstance(entry.get("manifest"), dict) or isinstance(entry.get("path"), str):
                    found.add(ident)
    if not found:
        raise ValueError("No installed non-component extension IDs found; refusing an empty snapshot")
    return sorted(found)


def read_extension_allowlist(file: Path) -> list[str]:
    try:
        if not file.is_file() or file.stat().st_size > MAX_ID_FILE_BYTES:
            raise ValueError
        raw = file.read_text(encoding="ascii")
    except (OSError, ValueError, UnicodeError) as exc:
        raise ValueError("Extension allowlist must be a readable bounded text file of IDs") from exc
    ids = [line.strip() for line in raw.splitlines() if line.strip()]
    if not ids or any(not EXTENSION_ID.fullmatch(ident) for ident in ids):
        raise ValueError("Extension allowlist must contain at least one valid 32-letter ID, one per line")
    return sorted(set(ids))


def exact_origin(value: str) -> str:
    """Accept reviewed exact HTTP(S) origins, not global/wildcard grants."""
    if not value.isascii() or any(char.isspace() for char in value) or "*" in value or "%" in value:
        raise ValueError("JIT exceptions must be exact HTTP(S) origins")
    try:
        parsed = urlsplit(value)
        hostname, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise ValueError("JIT exceptions must be exact HTTP(S) origins") from exc
    if parsed.scheme not in ("http", "https") or not hostname or parsed.username is not None or parsed.password is not None or parsed.path not in ("", "/") or parsed.query or parsed.fragment or "?" in value or "#" in value:
        raise ValueError("JIT exceptions must be exact HTTP(S) origins, without a path, query, or credentials")
    try:
        address = ipaddress.ip_address(hostname)
        host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    except ValueError:
        host = hostname.lower()
        if len(host) > 253 or any(not DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError("Invalid host in JIT exception") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid port in JIT exception")
    authority = host + (f":{port}" if port is not None else "")
    return f"{parsed.scheme}://{authority}"


def candidate_policies(*, jitless=False, jit_allow=(), extension_ids=None,
                       https_only=False, no_search_suggestions=False, webrtc=False) -> dict:
    policies = dict(TIER_A)
    if jit_allow and not jitless:
        raise ValueError("--jit-allow requires --jitless")
    if jitless:
        policies["DefaultJavaScriptJitSetting"] = 2
        policies["JavaScriptJitAllowedForSites"] = sorted({exact_origin(origin) for origin in jit_allow})
    if extension_ids is not None:
        if not extension_ids or any(not EXTENSION_ID.fullmatch(ident) for ident in extension_ids):
            raise ValueError("Refusing an empty or invalid installed-extension allowlist")
        policies["ExtensionSettings"] = {
            "*": {"installation_mode": "blocked"},
            **{ident: {"installation_mode": "allowed"} for ident in sorted(set(extension_ids))},
        }
    if https_only:
        policies["HttpsOnlyMode"] = "force_enabled"
    if no_search_suggestions:
        policies["SearchSuggestEnabled"] = False
    if webrtc:
        policies["WebRtcIPHandling"] = "disable_non_proxied_udp"
    return policies


def stable_uuid(identifier: str) -> str:
    # Both variants use the same ID/UUID: a selected-B profile is a replacement,
    # not a second managed-preferences payload to install alongside Tier A.
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, identifier)).upper()


def profile(policies: dict) -> dict:
    managed_id = PROFILE_ID + ".chrome"
    tier = "Tier A + selected Tier B" if set(policies) - set(TIER_A) else "Tier A"
    return {
        "PayloadType": "Configuration",
        "PayloadIdentifier": PROFILE_ID,
        "PayloadUUID": stable_uuid(PROFILE_ID),
        "PayloadVersion": 1,
        "PayloadDisplayName": f"Egress Guard: mandatory Chrome privacy ({tier})",
        "PayloadDescription": "Review before installation. Device-wide managed Chrome preferences; removable by the owner.",
        "PayloadOrganization": "Egress Guard",
        "PayloadScope": "System",
        "PayloadRemovalDisallowed": False,
        "PayloadContent": [{
            "PayloadType": "com.apple.ManagedClient.preferences",
            "PayloadIdentifier": managed_id,
            "PayloadUUID": stable_uuid(managed_id),
            "PayloadVersion": 1,
            "PayloadDisplayName": "Chrome mandatory preferences",
            "PayloadContent": {"com.google.Chrome": {"Forced": [{"mcx_preference_settings": policies}]}},
        }],
    }


def write_output(data: bytes, file: Path | None) -> None:
    if file is None:
        sys.stdout.buffer.write(data)
        return
    # Never overwrite an existing artifact, and never write the owner ID list
    # or a generated profile with group/world access.
    fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(data)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tier-a", action="store_true", help="Generate the mandatory candidate, not a live policy")
    mode.add_argument("--list-extension-ids", action="store_true", help="Read installed IDs only; no Chrome changes")
    p.add_argument("--jitless", action="store_true", help="Select Tier B JIT restriction")
    p.add_argument("--jit-allow", action="append", default=[], metavar="ORIGIN", help="Reviewed exact JIT exception (repeatable)")
    p.add_argument("--extension-allowlist", type=Path, metavar="ID_FILE", help="Select Tier B using an explicitly reviewed ID file")
    p.add_argument("--https-only", action="store_true", help="Select Tier B strict HTTPS-only mode")
    p.add_argument("--no-search-suggestions", action="store_true", help="Select Tier B no search suggestions")
    p.add_argument("--webrtc", action="store_true", help="Select Tier B WebRTC non-proxied UDP restriction")
    p.add_argument("--chrome-user-data", type=Path, help="Read-only profile root for --list-extension-ids")
    p.add_argument("--output", type=Path, help="Create a new mode-0600 file; default is stdout")
    a = p.parse_args(argv)
    try:
        if a.list_extension_ids:
            if a.jitless or a.jit_allow or a.extension_allowlist or a.https_only or a.no_search_suggestions or a.webrtc:
                raise ValueError("Tier B selections are not valid in extension-ID listing mode")
            root = a.chrome_user_data or Path.home() / "Library/Application Support/Google/Chrome"
            output = ("\n".join(installed_extension_ids(root)) + "\n").encode("ascii")
        else:
            if a.chrome_user_data is not None:
                raise ValueError("--chrome-user-data is only for the read-only ID listing")
            ids = read_extension_allowlist(a.extension_allowlist) if a.extension_allowlist is not None else None
            policies = candidate_policies(jitless=a.jitless, jit_allow=a.jit_allow, extension_ids=ids,
                                          https_only=a.https_only, no_search_suggestions=a.no_search_suggestions, webrtc=a.webrtc)
            output = plistlib.dumps(profile(policies), fmt=plistlib.FMT_XML, sort_keys=True)
        write_output(output, a.output)
        return 0
    except (ValueError, OSError) as exc:
        # OSError may include a private path; flags and inputs have no reason to
        # be included in diagnostics or project logs.
        print(str(exc) if isinstance(exc, ValueError) else "Cannot create the requested output file (it may already exist)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

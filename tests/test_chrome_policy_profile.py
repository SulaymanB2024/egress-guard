"""Generation/ID snapshot checks. Never read real Chrome or install a profile."""
import json
from pathlib import Path
import plistlib
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "macos/chrome-policy/chrome-policies.sh"
EXPECTED_A = {
    "DnsOverHttpsMode": "off", "BuiltInDnsClientEnabled": False, "QuicAllowed": False,
    "PrivacySandboxAdTopicsEnabled": False, "PrivacySandboxSiteEnabledAdsEnabled": False,
    "PrivacySandboxAdMeasurementEnabled": False, "PrivacySandboxPromptEnabled": False,
    "BlockThirdPartyCookies": True, "MetricsReportingEnabled": False,
    "DomainReliabilityAllowed": False, "UrlKeyedAnonymizedDataCollectionEnabled": False,
    "NetworkPredictionOptions": 2, "DefaultLocalFontsSetting": 2, "DefaultSensorsSetting": 2,
    "DefaultWebUsbGuardSetting": 2, "DefaultWebHidGuardSetting": 2,
    "DefaultSerialGuardSetting": 2, "DefaultWebBluetoothGuardSetting": 2,
}


def run(*args):
    return subprocess.run(["bash", str(SCRIPT), *map(str, args)], capture_output=True, check=False)


def managed(profile):
    payload = profile["PayloadContent"][0]
    assert payload["PayloadType"] == "com.apple.ManagedClient.preferences"
    return payload["PayloadContent"]["com.google.Chrome"]["Forced"][0]["mcx_preference_settings"]


class ChromePolicyProfileTests(unittest.TestCase):
    def test_tier_a_is_forced_typed_removable_and_only_supported_contract(self):
        r = run("mobileconfig", "--tier-a")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        p = plistlib.loads(r.stdout)
        self.assertEqual(p["PayloadType"], "Configuration")
        self.assertEqual(p["PayloadScope"], "System")
        self.assertEqual(p["PayloadIdentifier"], "local.egress-guard.chrome-mandatory")
        self.assertIs(p["PayloadRemovalDisallowed"], False)
        self.assertEqual(len(p["PayloadContent"]), 1)
        policies = managed(p)
        self.assertEqual(policies, EXPECTED_A)
        for name, value in EXPECTED_A.items():
            self.assertIs(type(policies[name]), type(value), name)
        for absent in ("ProxySettings", "DefaultJavaScriptJitSetting", "ExtensionSettings", "HttpsOnlyMode",
                       "SearchSuggestEnabled", "WebRtcIPHandling", "PrivacySandboxIpProtectionEnabled",
                       "PrivacySandboxFingerprintingProtectionEnabled", "UrlKeyedMetricsAllowed", "UserAgentClientHintsEnabled"):
            self.assertNotIn(absent, policies)

    def test_selected_b_and_stable_replacement_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            ids = Path(tmp) / "ids.txt"
            a, b = "a" * 32, "b" * 32
            ids.write_text(f"{b}\n{a}\n{b}\n", encoding="ascii")
            r = run("mobileconfig", "--tier-a", "--jitless", "--jit-allow", "https://example.com/",
                    "--jit-allow", "https://example.com", "--jit-allow", "http://localhost:8080",
                    "--extension-allowlist", ids, "--https-only", "--no-search-suggestions", "--webrtc")
            self.assertEqual(r.returncode, 0, r.stderr.decode())
            combined = plistlib.loads(r.stdout)
            a_only = plistlib.loads(run("mobileconfig", "--tier-a").stdout)
            self.assertEqual(combined["PayloadUUID"], a_only["PayloadUUID"])
            self.assertEqual(combined["PayloadIdentifier"], a_only["PayloadIdentifier"])
            p = managed(combined)
            self.assertEqual(p, {**EXPECTED_A, "DefaultJavaScriptJitSetting": 2,
                                 "JavaScriptJitAllowedForSites": ["http://localhost:8080", "https://example.com"],
                                 "ExtensionSettings": {"*": {"installation_mode": "blocked"},
                                                       a: {"installation_mode": "allowed"}, b: {"installation_mode": "allowed"}},
                                 "HttpsOnlyMode": "force_enabled", "SearchSuggestEnabled": False,
                                 "WebRtcIPHandling": "disable_non_proxied_udp"})
            only_jit = managed(plistlib.loads(run("mobileconfig", "--tier-a", "--jitless").stdout))
            self.assertEqual(only_jit, {**EXPECTED_A, "DefaultJavaScriptJitSetting": 2, "JavaScriptJitAllowedForSites": []})

    def test_invalid_jit_exception_and_extension_file_fail_closed(self):
        for bad in ("*", "https://[*.]example.com", "https://example.com/a", "https://a:b@example.com",
                    "https://example.com/?q=1", "https://example.com/#x", "not-an-origin", "https://example.com:0"):
            r = run("mobileconfig", "--tier-a", "--jitless", "--jit-allow", bad)
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertEqual(r.stdout, b"")
        self.assertNotEqual(run("mobileconfig", "--tier-a", "--jit-allow", "https://example.com").returncode, 0)
        with tempfile.TemporaryDirectory() as tmp:
            ids = Path(tmp) / "ids.txt"
            for content in ("", "not an ID\n", "a" * 32 + "\n*\n"):
                ids.write_text(content)
                r = run("mobileconfig", "--tier-a", "--extension-allowlist", ids)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, b"")

    def test_id_snapshot_uses_only_installed_non_component_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Chrome"
            a, b, c, d, e, f = [letter * 32 for letter in "abcdef"]
            records = {
                a: {"location": 1, "manifest": {"name": "DO NOT EXPORT THIS NAME"}, "path": "PRIVATE PATH"},
                b: {"location": 5, "manifest": {"name": "Chrome component"}},
                c: {"location": 10, "path": "built-in"},
                d: {"lastpingday": "stale"},
                e: {"location": 4, "path": "unpacked"},
                f: {"location": 6, "path": "removed", "external_uninstalled": True},
            }
            for directory, name, settings in (("Default", "Preferences", {a: records[a]}),
                                               ("Default", "Secure Preferences", records),
                                               ("Profile 2", "Secure Preferences", {e: records[e]}),
                                               ("Guest Profile", "Secure Preferences", {d: {"location": 1, "path": "guest"}})):
                p = root / directory / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps({"extensions": {"settings": settings}, "profile": {"name": "DO NOT EXPORT"}}))
            before = {p: p.read_bytes() for p in root.rglob("*Preferences")}
            out = Path(tmp) / "installed.txt"
            result = run("extension-ids", "--chrome-user-data", root, "--output", out)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(result.stdout + result.stderr, b"")
            self.assertEqual(out.read_text(), f"{a}\n{e}\n")
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual(before, {p: p.read_bytes() for p in before})
            self.assertNotEqual(run("extension-ids", "--chrome-user-data", root, "--output", out).returncode, 0)
            # An existing corrupt regular record must not silently admit a partial allowlist.
            (root / "Profile 2" / "Secure Preferences").write_text("{")
            r = run("extension-ids", "--chrome-user-data", root)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(r.stdout, b"")

    def test_output_no_overwrite_and_pac_remains_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "a.mobileconfig"
            self.assertEqual(run("mobileconfig", "--tier-a", "--output", file).returncode, 0)
            before = file.read_bytes()
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            self.assertNotEqual(run("mobileconfig", "--tier-a", "--output", file).returncode, 0)
            self.assertEqual(file.read_bytes(), before)
        pac = run("proxy-fallback-pac")
        self.assertEqual(pac.returncode, 0)
        self.assertIn(b"PROXY 127.0.0.1:17982; DIRECT", pac.stdout)
        self.assertNotIn("ProxySettings", managed(plistlib.loads(run("mobileconfig", "--tier-a").stdout)))
        # Existing reporting-only output remains available; there is no change to apply.
        self.assertEqual(plistlib.loads(run("mobileconfig").stdout)["PayloadIdentifier"], "local.egress-guard.chrome-reporting")


if __name__ == "__main__":
    unittest.main()

# Chrome 158: review-only mandatory policy candidate

**Status: generated, not installed.** These are proposed device-wide managed preferences for your Mac, not proof of installed enforcement. Standard Chrome remains unchanged. The existing Recommended `apply`, `status`, `verify`, `profiles`, legacy reporting-only `mobileconfig` and revert routes are unchanged. The candidate uses Apple's [ManagedPreferences](https://developer.apple.com/documentation/devicemanagement/managedpreferences) payload with the `Forced` preference dictionary for `com.google.Chrome`, not ordinary `defaults write`. The pinned [M158 macOS policy loader](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/core/common/policy_loader_mac.mm) maps a genuinely forced OS preference to Mandatory level. The candidate is removable, has the stable identifier `local.egress-guard.chrome-mandatory`, and replaces (does not stack with) another candidate of the same ID.

## A — baseline candidate (18 policies)

Every link below is to the exact installed Chrome version's [Chromium policy-definition tree, 158.0.8127.108](https://github.com/chromium/chromium/tree/158.0.8127.108/components/policy/resources/templates/policy_definitions). Support ranges and allowed values refer to the desktop Chrome schema. “A” is the lower-risk recommendation, not a guarantee of zero breakage.

| Policy | Value | Desktop support | Effect / breakage risk |
|---|---|---|---|
| [DnsOverHttpsMode](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/DnsOverHttpsMode.yaml) | `off` | 78+ | Disable Chrome's secure-DNS mode; depends on the Mac's system resolver. An unhealthy system resolver can stop browsing. Does not prove all apps use the DNS guard. |
| [BuiltInDnsClientEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/BuiltInDnsClientEnabled.yaml) | `false` | 25+ | Use the OS DNS stack when DoH is also off; resolver timing/behavior may change. |
| [QuicAllowed](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/QuicAllowed.yaml) | `false` | 43+ | Disable QUIC/HTTP/3; ordinary HTTPS falls back to TCP where available, potentially increasing latency. Restart required. |
| [PrivacySandboxAdTopicsEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/PrivacySandbox/PrivacySandboxAdTopicsEnabled.yaml) | `false` | 111+, deprecated | Keep Topics preference off; API deprecated/removed, not additional measured protection. Advertising may lose this capability. |
| [PrivacySandboxSiteEnabledAdsEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/PrivacySandbox/PrivacySandboxSiteEnabledAdsEnabled.yaml) | `false` | 111+, deprecated | Keep Protected Audience preference off; compatibility impact limited to site-ad capability where still available. |
| [PrivacySandboxAdMeasurementEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/PrivacySandbox/PrivacySandboxAdMeasurementEnabled.yaml) | `false` | 111+, deprecated | Keep ad measurement preference off; may suppress advertiser attribution, not page functionality by design. API retirement means preference readback is not proof of behavior. |
| [PrivacySandboxPromptEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/PrivacySandbox/PrivacySandboxPromptEnabled.yaml) | `false` | 111+, deprecated | Prompt configuration retired; kept false because the template requires it alongside the three ad preferences. No extra protection claimed. |
| [BlockThirdPartyCookies](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/BlockThirdPartyCookies.yaml) | `true` | 10+ | Restrict cross-site cookies; may break federated sign-in, embedded services or checkout. Browser exemptions/grants and partitioned storage are separate. |
| [MetricsReportingEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/MetricsReportingEnabled.yaml) | `false` | 8+ | Disable usage and crash reporting; less diagnostic reporting. Restart required. |
| [DomainReliabilityAllowed](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/DomainReliabilityAllowed.yaml) | `false` | 111+ | Disable Chrome's domain-reliability reports; less connection-failure telemetry. |
| [UrlKeyedAnonymizedDataCollectionEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/UrlKeyedAnonymizedDataCollectionEnabled.yaml) | `false` | 69+ | Disable URL-keyed usage collection / make searches and browsing better. Does not disable Safe Browsing or all Google services. |
| [NetworkPredictionOptions](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/NetworkPredictionOptions.yaml) | `2` | 38+ | Disable Chrome network prediction and speculative work; some subsequent navigations may start slower. Page-initiated preconnections are separate. |
| [DefaultLocalFontsSetting](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/DefaultLocalFontsSetting.yaml) | `2` | 103+ | Deny local font enumeration; web design/layout tools may lose installed fonts. Ordinary CSS font metrics remain readable. |
| [DefaultSensorsSetting](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/DefaultSensorsSetting.yaml) | `2` | 88+ | Deny sensor access; motion/orientation/light interactions may stop. |
| [DefaultWebUsbGuardSetting](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/DefaultWebUsbGuardSetting.yaml) | `2` | 67+ | Deny WebUSB; device setup, web flashing and specialized hardware may stop. |
| [DefaultWebHidGuardSetting](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/DefaultWebHidGuardSetting.yaml) | `2` | 100+ | Deny WebHID; specialized peripherals/controllers may stop. |
| [DefaultSerialGuardSetting](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/DefaultSerialGuardSetting.yaml) | `2` | 86+ | Deny serial access; browser equipment consoles/debugging may stop. |
| [DefaultWebBluetoothGuardSetting](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/DefaultWebBluetoothGuardSetting.yaml) | `2` | 50+ | Deny Web Bluetooth; browser accessory setup/measurement tools may stop. |

**All six Privacy Sandbox definitions were inspected.** The four supported, deprecated settings above are emitted as false. [PrivacySandboxFingerprintingProtectionEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/PrivacySandbox/PrivacySandboxFingerprintingProtectionEnabled.yaml) (140–145, Incognito) and [PrivacySandboxIpProtectionEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/PrivacySandbox/PrivacySandboxIpProtectionEnabled.yaml) (138–143) are expired, so neither is emitted. [UrlKeyedMetricsAllowed](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/UrlKeyedMetricsAllowed.yaml) is future-only in this tag; do not count it as an M158 setting. [Client Hints](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/UserAgentClientHintsEnabled.yaml) and [UA-reduction](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/UserAgentReduction.yaml) enterprise switches ended at 93 and 144 respectively; these are also not emitted. There is no identity spoofing or suppression of active security checks.

## B — choose explicitly (six keys / five switches)

| Candidate key | Value | Desktop support | Availability / breakage risk |
|---|---|---|---|
| [DefaultJavaScriptJitSetting](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/DefaultJavaScriptJitSetting.yaml) | `2` | 93+ | `--jitless` decision: scripts may be slower; WebAssembly-dependent video, editors, graphics and other applications can fail. Do not default-enable. |
| [JavaScriptJitAllowedForSites](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/ContentSettings/JavaScriptJitAllowedForSites.yaml) | List; empty until reviewed | 93+ | Explicit exact origin exceptions, not broad wildcards. M158 applies by frame/origin; a permitted top-level site does not automatically permit embedded origins. New tabs and dedicated processes may be needed; memory may rise. |
| [ExtensionSettings](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Extensions/ExtensionSettings.yaml) | `*` blocked, reviewed IDs allowed | 62+ | Existing or new unlisted extensions can be disabled/blocked; review every Chrome profile, including the companion and password manager. No force-install or enrollment is attempted. |
| [HttpsOnlyMode](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/HttpsOnlyMode.yaml) | `force_enabled` | 94+; value 112+ | Strict HTTPS upgrades/warnings. Old HTTP-only devices, captive portals and the guard's local HTTP dashboard may need repair. No implicit HTTP exception is emitted. |
| [SearchSuggestEnabled](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/SearchSuggestEnabled.yaml) | `false` | 8+ | Stop remote address-bar suggestions; less convenient search. Submitted searches still reach the provider. |
| [WebRtcIPHandling](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/WebRtc/WebRtcIPHandling.yaml) | `disable_non_proxied_udp` | 91+ | Restrict non-proxied WebRTC UDP; calls can fall back to TCP or fail. Does not hide the public IP or all network identity. |

The allowlist snapshot reads only `extensions.settings` installation records in regular profile `Preferences` and `Secure Preferences`, with no Chrome startup, writes, profile labels, extension names or metadata exported. The [M158 manifest-location enum](https://github.com/chromium/chromium/blob/158.0.8127.108/extensions/common/mojom/manifest.mojom) distinguishes installed non-component records from internal Chrome components; stale records without installation evidence are omitted. The ID file and personal selected-B preview stay local and mode 0600. Regenerate/review it before installing new extensions. An empty/invalid or partially unreadable snapshot is rejected, not treated as permission to block everything. The [M158 sensitive-policy filter](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/core/common/policy_loader_common.cc) checks custom update URLs for forced/normal extension installation on unmanaged machines; our blocked/allowed choices neither force-install nor use update URLs. Still verify the actual Mandatory readback after the owner installs.

**JIT measurement (Dec 5, M158.0.8127.108):** the standalone `chrome-jit-cost.mjs` compares otherwise identical disposable bare Chrome processes, normal vs `--js-flags=--jitless`, using the unchanged lab `/lab/load` and `/lab/load-clean` pages. It verifies the flag in Chrome's command line, requires the lab app/readiness and every navigation timer, alternates load order, excludes warm-ups and bootstraps matched round pairs. It also reads top-renderer TaskDuration/ScriptDuration from a fresh CDP `threadTicks` agent per navigation. The 30 paired rounds per page plus three warm-up rounds completed successfully:

| Lab page | Load event median: normal → JITless | Difference (paired 95% CI), ms | Renderer task CPU: normal → JITless | Difference (paired 95% CI), ms |
|---|---:|---:|---:|---:|
| Clean | 6.95 → 6.95 ms | 0.00 [−0.40, +0.65] | 4.76 → 4.80 ms | +0.04 [−0.25, +0.34] |
| Trackers | 20.95 → 21.30 ms | +0.35 [−1.50, +1.25] | 7.75 → 8.04 ms | +0.29 [−0.29, +0.67] |

The simple lab pages show no resolved slowdown (both intervals include zero), but the sampled one-minute machine load was 11.92–13.05, above the shared quiet-elapsed threshold of 4. The elapsed result is diagnostic, not a quiet production cost gate. Renderer CPU covers the measured top renderer, not every process; the test does not include the companion or JS-heavy real sites. The flag was read back in the JITless arm, and **WebAssembly was present normally and absent with JITless** on the fixture. That compatibility cost is real even though these light pages are fast. Keep JIT restriction opt-in until the owner reviews Wasm-heavy workflows and exceptions. The benchmark measures the flag, not enforced policy or site exceptions; no policy was applied.

## C — rejected: mandatory pinned proxy without a fallback

The valid M158 [ProxySettings](https://github.com/chromium/chromium/blob/158.0.8127.108/components/policy/resources/templates/policy_definitions/Miscellaneous/ProxySettings.yaml) dictionary could enforce `ProxyMode=fixed_servers`, but a failed proxy would make Chrome unreachable. **Neither candidate emits ProxySettings.** Draft alternative, available with `chrome-policies.sh proxy-fallback-pac`:

```javascript
function FindProxyForURL(url, host) {
  return "PROXY 127.0.0.1:17982; DIRECT";
}
```

If separately approved, serve the PAC on an approved reliable local endpoint (or use the schema's supported inline PAC data URL) and use `ProxyMode=pac_script`, `ProxyPacUrl=<reviewed PAC URL>`, `ProxyPacMandatory=false`. `DIRECT` is an **availability tradeoff**, not privacy enforcement. It can expose traffic during an outage, and the kernel lane's direct-socket restrictions may deny it anyway. Qualify the scoreboard's alert/chaos and kernel checks before considering it; never silently approve or install fail-open. The draft PAC is not in either profile.

## Generate, verify, and owner-only installation/removal

Generate private artifacts without opening Chrome or modifying any policy:

```sh
umask 077
# Choose a new local review directory (not the repository).
work="$HOME/Projects/egress-guard/work/20261205-chromepolicy"
mkdir -p "$work"
macos/chrome-policy/chrome-policies.sh mobileconfig --tier-a --output "$work/egress-chrome-tier-a.mobileconfig"
macos/chrome-policy/chrome-policies.sh extension-ids --output "$work/installed-extension-ids.txt"
# Example of selecting B; add only the choices you explicitly approve.
macos/chrome-policy/chrome-policies.sh mobileconfig --tier-a --jitless \
  --jit-allow https://reviewed-performance-critical.example \
  --extension-allowlist "$work/installed-extension-ids.txt" --https-only \
  --no-search-suggestions --webrtc --output "$work/egress-chrome-tier-ab-preview.mobileconfig"
plutil -lint -- "$work/egress-chrome-tier-a.mobileconfig" "$work/egress-chrome-tier-ab-preview.mobileconfig"
```

The `.example` origin is an illustration, not an approved exception; the local generated all-B preview has no JIT exceptions. The generator refuses to overwrite a prior artifact. For the pinned-template check, download the linked YAML files (including the two excluded Privacy Sandbox definitions and ProxySettings) from the exact 158.0.8127.108 tag into one directory, then run:

```sh
python3 macos/chrome-policy/chrome-policy-template-check.py --templates "$work/templates" \
  "$work/egress-chrome-tier-a.mobileconfig" "$work/egress-chrome-tier-ab-preview.mobileconfig"
```

Observed validation: both generated artifacts passed `plutil -lint` and all 18/24 emitted keys, nested dictionary/list values, supported versions and PAC field schema matched the pinned templates. No owner extension names or IDs enter the repo. The generator is source-only; the live browser was not changed to try these settings.

**Only you**, after choosing a single candidate and considering the breakage risks, may install it. On the actual macOS 27.2.1 `profiles help` has no configuration-profile installation verb; use the [Apple profile installation UI](https://support.apple.com/en-ie/guide/mac-help/mh35561/27/mac/27). The owner-run command is:

```sh
open "$work/egress-chrome-tier-a.mobileconfig"
# System Settings > General > Device Management: review the downloaded profile, Install,
# and authenticate with the Mac administrator password. Do not install A and A+B together.
```

Review existing managed profiles first (including the legacy reporting profile); do not stack conflicting managed Chrome payloads. Restart Chrome for startup-only settings, use `chrome://policy` → Reload policies, and confirm the exact selected keys have **Mandatory** level, expected values and no rejection (deprecated entries may warn). Validate ordinary sign-in/payment, video/calls, hardware workflows, local dashboard and actual DNS/QUIC packet/chaos controls. The extension pause cannot override managed Chrome policy.

**Owner-only rollback** (admin password):

```sh
sudo /usr/bin/profiles remove -type=configuration -identifier=local.egress-guard.chrome-mandatory
```

Alternatively remove that exact profile in Device Management. Restart Chrome/reload policies and verify that candidate policy source is gone; previous Recommended or separately managed values may still be in effect. Do not delete Chrome preferences, other profiles or managed files to remove this candidate.

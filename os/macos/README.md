# macOS: Chrome policies

**Review-only mandatory candidate:** see [Chrome 158 tier A/B/C, exact template validation, and owner-only installation/rollback](chrome-mandatory-policy.md). Generate with `chrome-policies.sh mobileconfig --tier-a`; this does not apply any policy. The legacy commands below remain unchanged.

[`chrome-policies.sh`](chrome-policies.sh) sets ten Chrome policies. They cut cross-site tracking and
what Chrome itself reports to Google, and change nothing a page reads about this Chrome. The input shaper, which re-times
mouse, scroll and key events below Chrome, is in [`macos/input-shaper/`](../../macos/input-shaper/README.md).
The network layer (VPN, timezone, untouched TLS) and the browser layer (`browser/`) are separate.

```bash
os/macos/chrome-policies.sh          # apply (idempotent)
os/macos/chrome-policies.sh verify   # read chrome://policy and the resulting prefs, headless
os/macos/chrome-policies.sh profiles # read-only: which of your profiles override a policy with their own setting
os/macos/chrome-policies-revert.sh   # put back exactly what was there before
```

| Policy | Value | Effect |
| --- | --- | --- |
| `BlockThirdPartyCookies` | `true` | Third-party cookies off, so embedded trackers cannot follow a visitor from site to site with a cookie. First-party pages read the same cookies as before. |
| `DomainReliabilityAllowed` | `false` | No connection-failure reports to Google. Pages cannot see this. |
| `PrivacySandboxAdTopicsEnabled` | `false` | Topics off. Chrome 158 has removed the API (`document.browsingTopics()` throws), so this only keeps the pref off. |
| `PrivacySandboxSiteEnabledAdsEnabled` | `false` | "Site-suggested ads" (Protected Audience) off. Also removed in Chrome 158. |
| `PrivacySandboxAdMeasurementEnabled` | `false` | Ad measurement off. Chrome 158 still parses `attributionsrc`, so this one still matters. |
| `PrivacySandboxPromptEnabled` | `false` | No "ad privacy" prompt. |
| `UrlKeyedAnonymizedDataCollectionEnabled` | `false` | "Make searches and browsing better" off: Chrome stops sending the URL of each page you open to Google. |
| `UrlKeyedMetricsAllowed` | `false` | No usage metrics keyed by the page's URL. |
| `SearchSuggestEnabled` | `false` | What you type in the address bar is not sent to the search engine before you press Return. |
| `NetworkPredictionOptions` | `2` | No DNS prefetch, preconnect or prerender of links before you click, which would reach hosts you never chose to open (DNR rules do not see these). |

The four Privacy Sandbox policies and the four after them were already in this Mac's Chrome defaults (since Oct
29, outside this script); the script now owns them, and the revert puts back exactly those values.
`MetricsReportingEnabled` (usage and crash reports) works only at Mandatory level, so Chrome ignores it here; Local
State already has reporting off, which `profiles` checks.

Both were checked against Chromium's `policy_definitions` (Dec 2026) and confirmed in a headless Chrome 158.
Neither changes the user agent, client hints, request headers, TLS, HTTP/2 or QUIC, or removes a JS feature.

**How Chrome treats them.** Chrome on macOS loads the `com.google.Chrome` user defaults at *Recommended*
level, the same route as the policies already on this Mac. A Recommended value becomes the pref's default in
every profile. A profile's own setting still wins, and so does an extension. Chrome picks the policies up within
about 15 minutes, or at once from chrome://policy › Reload policies.

**Where a policy is not in effect.** `profiles` reads each profile's own settings (read-only, nothing else
printed). On Dec 4, six signed-in profiles, "Sulayman" and "Syb" among them, had URL-keyed collection switched on
in their own settings (turning on sync switches it on), and five had network prediction on, so the policy loses
there. Two ways to close that, both the owner's choice: switch off "Make searches and browsing better" in
Settings › You and Google › Sync and Google services in each of those profiles (sync stays on), or install the
configuration profile `chrome-policies.sh mobileconfig` writes, which sets reporting and URL-keyed collection at
Mandatory level for every profile (System Settings asks for the admin password).

**Google services in their own profile (recommendation, the owner decides).** Keep Gmail, Drive, YouTube and the
Google account sign-in in one Chrome profile, and browse everything else in a profile that is not signed in to
Google, so Chrome's sync, history and URL-keyed features never see the rest of your browsing.

Looked at and left out. The rule: if a page could read the change, leave Chrome stock.

- **`WebRtcIPHandling`:** with the VPN on, the server-reflexive candidate a page sees is already the VPN exit,
  the address every site sees, and host candidates are already mDNS `.local` names. Restricting the interfaces
  would change the candidate set a page reads, which is rarer, for no privacy gain.
- **`PaymentMethodQueryEnabled`:** turning it off changes what `canMakePayment()` answers.
- **Deprecated:** `RelatedWebsiteSetsEnabled` (Chrome 144), `PrivacySandboxIpProtectionEnabled` and
  `PrivacySandboxFingerprintingProtectionEnabled`.
- **Would make this Chrome rarer:** user-agent and client-hint policies, `QuicAllowed`, `ChromeVariations`,
  and `--disable-*` flags.
- **Blocking permissions by default** (geolocation, notifications, local fonts, window management): this turns
  `permissions.query()` from the common `prompt` into a rarer `denied`.
- **Nothing to gain here:** `DnsOverHttpsMode` (Mullvad already resolves DNS) and `HttpsOnlyMode` (stock
  Chrome already upgrades to HTTPS).

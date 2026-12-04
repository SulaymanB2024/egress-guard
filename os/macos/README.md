# macOS: Chrome policies

[`chrome-policies.sh`](chrome-policies.sh) sets two Chrome policies. They cut cross-site tracking and
reporting to Google, and change nothing a page reads about this Chrome. The input shaper, which re-times
mouse, scroll and key events below Chrome, is in [`macos/input-shaper/`](../../macos/input-shaper/README.md).
The network layer (VPN, timezone, untouched TLS) and the browser layer (`browser/`) are separate.

```bash
os/macos/chrome-policies.sh          # apply (idempotent)
os/macos/chrome-policies.sh verify   # read chrome://policy and the resulting prefs, headless
os/macos/chrome-policies-revert.sh   # put back exactly what was there before
```

| Policy | Value | Effect |
| --- | --- | --- |
| `BlockThirdPartyCookies` | `true` | Third-party cookies off, so embedded trackers cannot follow a visitor from site to site with a cookie. First-party pages read the same cookies as before. |
| `DomainReliabilityAllowed` | `false` | No connection-failure reports to Google. Pages cannot see this. |

Both were checked against Chromium's `policy_definitions` (Dec 2026) and confirmed in a headless Chrome 158.
Neither changes the user agent, client hints, request headers, TLS, HTTP/2 or QUIC, or removes a JS feature.

**How Chrome treats them.** Chrome on macOS loads the `com.google.Chrome` user defaults at *Recommended*
level, the same route as the policies already on this Mac. A Recommended value becomes the pref's default in
every profile. A profile's own setting still wins, and so does an extension. Chrome picks the policies up within
about 15 minutes, or at once from chrome://policy › Reload policies.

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

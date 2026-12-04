# macOS layer

Two pieces that cut what a site can learn about the person and the machine behind Chrome, below the browser:

- **[`shaper/`](shaper/)**: `egress-shaper` puts mouse, scroll and key timing on fixed grids while Chrome is
  frontmost, so behavioural fingerprinting (cursor dynamics, keystroke rhythm, scroll signatures) sees the
  grid rather than the person.
- **[`chrome-policies.sh`](chrome-policies.sh)**: four Chrome policies that close tracking and fingerprinting
  exposure without making this Chrome look any different from a stock Chrome on the wire.

The network layer (VPN, timezone, untouched TLS) and the browser layer (`browser/`) are separate.

## Input shaper

Behavioural signals are measured from input events, and hooks inside the page leak through other realms,
workers and `getCoalescedEvents()`. So the shaper works at the OS event layer, where every page and every realm
sees the same thing. It never creates an event: each delivered event is a real one the hardware produced. It
is held for a moment and handed back with at most its timestamp, its summed mouse delta or its quantized scroll
delta changed, so pages still get trusted (`isTrusted`) input. The aim is anonymity: there is no human-like
jitter, no replay and no auto-typing.

| Channel | What leaves the shaper | Added delay |
| --- | --- | --- |
| Pointer | Moves and drags resampled onto a 60 Hz grid: at most one per frame, carrying the latest position and the summed delta. Clicks leave on the same frames, in order. | Under one frame (16.7 ms). The on-screen cursor is drawn by the window server and never lags. |
| Wheel | Trackpad and Magic Mouse scrolls in whole 10-point steps, at most one per frame; momentum updates under 10 points dropped. Wheel mice: every notch is exactly one line, so macOS wheel acceleration never reaches the page. Gesture starts and ends are always delivered. | Under one frame. |
| Keys | Key-down, key-up and modifier events leave on a 15 ms grid, strictly in order, never dropped or merged. Events in one slot leave together. | Under 15 ms; hard cap 60 ms in config. |

Timestamps are set to the grid point, on a grid counted from zero on the uptime clock, so `event.timeStamp`
carries nothing finer than the grid and nothing about the session.

**Limits.** Shaping only happens while a configured app (Google Chrome) is frontmost. Password fields turn on
macOS Secure Input, which hides keys from every event tap, so typing there is not shaped. Trackpad scrolling
feels slightly notched. If the shaper is stopped or crashes, input flows normally again; a crash can lose at
most the events of the current grid slot (SIGTERM hands everything back first).

**Safety net.** Held events go back into the stream with the tap's own proxy. A second, listen-only tap
further down checks that they arrive. Until it has seen one, only moves are held; clicks, scrolls and keys pass
straight through. If held moves do not arrive, the shaper switches to session-level posting, and if those do
not arrive either it hands everything back and exits (`status` then says `delivery-failed`).

### Install

```bash
os/macos/shaper/install.sh
```

This builds the shaper and installs `EgressShaper.app` in
`~/Library/Application Support/egress-guard/shaper/`. It also writes the LaunchAgent
`~/Library/LaunchAgents/com.egressguard.shaper.plist` (not loaded yet) and links `egress-shaper` into
`~/.local/bin`. Then it opens the app in the background, and the app asks macOS to list it under
Accessibility. The one step left is yours:

> System Settings › Privacy & Security › Accessibility → turn on “EgressShaper”

As soon as the switch is on, the app loads the LaunchAgent and the shaper starts. It starts again at every
login. A rebuilt binary has a new ad-hoc signature, so after an update that changed the code, switch the entry
off and on again.

```bash
egress-shaper status                                   # what is running, delivered, waiting
launchctl bootout gui/$(id -u)/com.egressguard.shaper  # turn it off now (until next login)
"$HOME/Library/Application Support/egress-guard/shaper/uninstall.sh"  # remove it
```

Settings live in `~/Library/Application Support/egress-guard/shaper/config.json` (defaults in
[`Resources/config.default.json`](shaper/Resources/config.default.json)). Each channel has its own
`enabled` switch. After editing, apply the change with
`launchctl kill HUP gui/$(id -u)/com.egressguard.shaper`. The shaper writes counters, never key codes or
positions, to `state.json` next to it.

### Build and test

```bash
os/macos/shaper/swiftpm.sh test
```

`swiftpm.sh` runs `swift` in the package. It works around two stale files that a Command Line Tools upgrade
left on this Mac, an old `PackageDescription` private interface and a duplicate `SwiftBridging` module map,
without touching them. On a healthy toolchain it adds nothing, and `swift build` / `swift test` work directly.
The pure scheduling logic lives in `ShaperCore` (no CoreGraphics) and is unit-tested with Swift Testing:
frame bucketing, the key FIFO's order and latency bound, wheel step quantization, config validation and the
event clock.

**Why the key bound holds.** A shaped key leaves at `max(grid.ceil(arrival), previous release)`. Every earlier
release is at most `grid.ceil` of an earlier arrival. So for arrivals in order, a key leaves at
`grid.ceil(arrival)`, less than one grid step after it arrived. The config refuses a grid wider than
`maxLatencyMs`, and `maxLatencyMs` above 60. The same argument with the frame grid bounds pointer lag below
one frame.

## Chrome policies

```bash
os/macos/chrome-policies.sh          # apply (idempotent)
os/macos/chrome-policies.sh verify   # read chrome://policy and the resulting prefs, headless
os/macos/chrome-policies-revert.sh   # put back exactly what was there before
```

| Policy | Value | Effect |
| --- | --- | --- |
| `WebRtcIPHandling` | `default_public_interface_only` | WebRTC offers only the default route's public address: no local addresses and no VPN tunnel address, even on sites granted camera or microphone. |
| `BlockThirdPartyCookies` | `true` | Third-party cookies off. |
| `PaymentMethodQueryEnabled` | `false` | `canMakePayment()` stops revealing whether payment methods are saved (most people have none saved, so this is the common answer). |
| `DomainReliabilityAllowed` | `false` | No connection-failure reports to Google. |

Each one was checked against Chromium's `policy_definitions` (Dec 2026) and confirmed in a headless Chrome 158.
None changes the user agent, client hints, request headers, TLS, HTTP/2 or QUIC, or removes a JS feature.

**How Chrome treats them.** Chrome on macOS loads the `com.google.Chrome` user defaults at *Recommended*
level, the same route as the policies already on this Mac. A Recommended value becomes the pref's default in
every profile. A profile's own setting still wins, and so does an extension: Egress Guard's stricter optional
"Restrict WebRTC UDP" control overrides `WebRtcIPHandling` when it is on. Chrome picks the policies up within
about 15 minutes, or at once from chrome://policy › Reload policies.

Looked at and left out:

- **Deprecated:** `RelatedWebsiteSetsEnabled` (Chrome 144), `PrivacySandboxIpProtectionEnabled` and
  `PrivacySandboxFingerprintingProtectionEnabled`.
- **Would make this Chrome rarer:** user-agent and client-hint policies, `QuicAllowed`, `ChromeVariations`,
  and `--disable-*` flags.
- **Blocking permissions by default** (geolocation, notifications, local fonts, window management): this turns
  `permissions.query()` from the common `prompt` into a rarer `denied`.
- **Nothing to gain here:** `DnsOverHttpsMode` (Mullvad already resolves DNS) and `HttpsOnlyMode` (stock
  Chrome already upgrades to HTTPS).

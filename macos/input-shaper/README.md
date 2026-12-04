# Input shaper (macOS, opt-in)

Behavioural fingerprinting links visitors by how they move: the mouse's polling rate (125, 500 or 1000 Hz, or
ProMotion's 120 Hz), trackpad scroll steps and inertia, click dwell, and key dwell and flight. Scripts in the page
cannot hide these without lying detectably, and synthetic events are untrusted. So the shaper works below Chrome:
a CoreGraphics event tap re-times the owner's own real events before Chrome receives them, much as Whonix's kloak
does on Linux. It adds no page code, no browser flags and no synthetic input, and every event stays trusted.

It is off by default. The control center (Diagnostics → Input shaping) turns it on and off.

## What it does to events bound for Chrome

| Input | Shaping |
| --- | --- |
| Pointer moves and drags | One sample per 60 Hz tick (±0.4 ms jitter), carrying the newest real position and the summed deltas. Positions are never smoothed: the cursor is moved by the HID system before any tap, and a lagged position would warp it back. |
| Clicks | A press goes out at once, right after the waiting pointer sample, so it lands where the cursor is. A release is held so short clicks stretch toward a log-normal dwell (median 105 ms), adding at most 45 ms. |
| Trackpad and wheel scroll | The inertial (momentum) tail is dropped. Each gesture locks to its main axis, so sideways drift is zeroed. Movement becomes one-line wheel notches (40 px in Chrome) at most one per tick; a fast flick widens to 2 or 3 lines instead of falling behind. |
| Keys | Strict first in, first out, each waiting a uniform 0 to 35 ms, never released sooner than 25 ms after its press, at most 60 ms added. Shortcuts with Command, Control or Option, and those modifier keys, pass with nothing added. |

Keys and clicks keep their order against each other, so a modifier-click stays one and click-then-type stays in that
order. Pointer samples and notches do not wait for typing. Events for any other app pass untouched. An event goes to
"Chrome" when macOS has routed it to a Chrome process (or, if it names no target, while Chrome is in front).

It never logs, stores or sends input. Events are copies held in memory only until they are posted. Its two files
hold the on/off switch and a status line. Password fields are never seen at all: macOS Secure Input hides them from
every event tap.

Trade-offs while it is on: no scroll inertia in Chrome, two-finger swipe back/forward stops working there, diagonal
scrolling snaps to one axis, and typing lags by up to 60 ms.

## Off switches

- **Control-Option-Command-Period**: posts anything still waiting, turns the switch off and exits.
- The control center's **Turn off**: unloads the LaunchAgent and removes it, so nothing starts at login.
- If macOS disables the tap three times in a minute, the shaper stops shaping and passes everything through.

## Build and install

```bash
macos/input-shaper/build.sh --install
```

This builds with plain `swiftc` (these Command Line Tools cannot link SwiftPM or XCTest; the script also hides a
stale `module.modulemap` that otherwise breaks every Foundation import), runs the schedule's checks, signs the app
ad hoc and copies it to `~/Library/Application Support/egress-guard/input-shaper/`. It turns nothing on.

The first time it is turned on, macOS asks for **Accessibility** permission. Grant it in System Settings → Privacy &
Security → Accessibility → Egress Input Shaper. Until then it shapes nothing. An ad hoc signature changes with every
build, so after a rebuild remove the old entry there and allow the new one.

Other commands: `egress-input-shaper simulate` (JSON events in, shaped events out: the lab uses it), `timing` (how
late 60 Hz ticks land; on this Mac p99 is about 21 µs) and `status`.

## Measurement

`node lab/run.mjs --behavior` replays a fixed session raw and through the shaper's schedule into
`lab/behavior/page.html` in headless Chrome. On December 4, 2026:

| Measure | Raw | Shaped |
| --- | --- | --- |
| Pointer rate | 1000 Hz | 59.9 Hz |
| Pointer tick jitter (sd) | 0.05 ms | 0.33 ms |
| Wheel step entropy | 6.4 bits, 94 sizes | 0 bits, 1 size |
| Vertical steps with sideways drift | 13% | 0% |
| Key dwell median / sd | 96 / 16.2 ms | 95 / 20.2 ms |
| Every event trusted, no `input` or `keyup` before its `keydown`, clicks inside the target, `scrollY` equals the summed wheel deltas | holds | holds |

Headless Chrome gets no real HID input, so the tap itself needs one check by hand in the owner's own Chrome:

1. Open `lab/behavior/page.html` in Chrome with the shaper off. Follow its four steps and note the panel.
2. Turn the shaper on in the control center and click **Start over**. Repeat the steps.
3. With it on, the pointer rate reads about 60 Hz, wheel steps one size with no sideways drift, and all five checks
   read "holds". The dwell spread should not shrink.
4. Open CreepJS (abrahamjuliot.github.io/creepjs) with the shaper on and off. The headless and stealth percentages
   should be the same; the shaper changes nothing a script can read except input timing.

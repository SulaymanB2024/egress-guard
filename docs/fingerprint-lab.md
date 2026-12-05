# Fingerprint laboratory

The lab observes what a permissionless page can learn, whether those observations repeat across sites and fresh browser profiles, and whether explicit API invariants disagree. It is an evaluation tool alongside the privacy product. It never runs on normal browsing pages.

```sh
node tests/browser/fingerprint-lab.mjs \
  --chrome '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' \
  --extension /absolute/built/chrome \
  --creepjs /absolute/pinned/local/creepjs \
  --out /absolute/new/private-result.json
```

The default experiment is two fresh profiles in each of two arms, two local sites, two reload rounds, and six execution realms: top document, same-origin frame, cross-origin frame, dedicated worker, shared worker and service worker. The baseline has no companion; protected profiles load the supplied artifact. `--profiles 1` is an explicitly incomplete fresh-profile comparison; `--profiles 1–3` and `--rounds 2–4` bound the direct harness. The output file must be new. The packaged `fingerprint` profile uses the default experiment and registers its small summary in Diagnostics.

### Receiver and live-demo checks

The first-party probe above cannot give credit for a third-party tracker that never loads. The separate [network qualification](architecture/fingerprint-privacy.md) runs documented marketing endpoints against an owned TLS receiver using synthetic messages and companion builds. `--require-covered` is a release assertion for the candidate rules, not a claim that arbitrary first-party fingerprinting is prevented:

```sh
node tests/browser/fingerprint-network.mjs --before /built/before/chrome \
  --extension /built/after/chrome --require-covered
node tests/browser/fingerprint-demo.mjs --extension /built/after/chrome \
  --proxy http://127.0.0.1:17982
```

The second command visits the owner's public demo in disposable headless profiles and compares only its aggregate estimates and displayed-reading equality counts. `--brave /path/to/existing/Brave` adds the native browser as a comparison, without altering settings. Off-origin page requests are denied; it is not a sign-in or fraud-check test. Both commands keep the owner profile untouched, and neither exports a device fingerprint.

## Probe catalog

| Family | Measurements | Realms |
|---|---|---|
| Canvas | Gradient/composite/text/emoji pixels, text bounding metrics, opaque PNG encode/decode round trip | Documents and workers using OffscreenCanvas |
| GPU | WebGL limits, extensions, unmasked renderer when exposed, 12 precision formats, rendered shader pixels | Documents and workers |
| WebGPU | Available adapter information, features and limits; no device allocation or workload | Documents and dedicated worker |
| Fonts and layout | Fixed 22-font fallback metric panel, transformed DOMRects, SVG path geometry | Documents |
| Locale | Five fixed locale formats, resolved options, timezone offsets and grapheme segmentation | Documents and workers |
| Identity and hardware | Navigator fields, low/high Client Hints, CPU/memory/touch/API availability | Documents and workers |
| Display | Screen/viewport geometry and 24 fixed CSS media capabilities | Documents |
| Runtime | Fixed floating-point vector and API-presence panel | Documents and workers |
| Audio | Offline oscillator/compressor render and two readback APIs | Documents; unsupported workers remain explicit |
| Integrity | Branded Navigator receiver rejection, positive real Navigator control, GPC getter/control state | Documents and workers |
| HTTP | Receiver-observed UA, Client Hints after an identical Accept-CH handshake, and GPC delivery | Owned local receiver |

The registry currently contains 20 executable browser probes plus the independent HTTP observation. Missing APIs and inapplicable realms have different statuses. A WebGL/OffscreenCanvas text-metric difference is a realm difference, not automatically a lie. Named invariants such as opaque PNG pixel equality, audio readback equality and invalid WebIDL receiver rejection supply separate consistency checks.

## Contract and implementation boundaries

`tests/browser/fingerprint/registry.mjs` owns `{id, version, family, scope, contexts, timeout_ms, permission, source, run}`. The serializable `run(env)` implementation returns `{value, positive, checks}` or calls `env.unsupported(reason)`. `positive` validates actual measurement, not object-key presence. Each `checks` entry is a narrowly named boolean invariant. Semantic changes require a new probe version. New collectors must preserve undefined/unavailable/error distinctions rather than turn failures into ordinary null fingerprints.

Rendering, platform and integrity modules own measurement semantics. `contexts.mjs` owns realm lifecycle and message correlation. `runner.mjs` owns fresh profiles, arm/site/round identity and local receiver controls. `redaction.mjs` owns bounded canonicalization and HMAC. `assessment.mjs` owns the complete observation lattice, repeatability, fresh-profile comparison and invariant interpretation. `fingerprint_report.py` is the single allowlist boundary used by both the packaged producer and dashboard reader.

An observation records probe ID/version, arm, profile, site, round, context, scope (through the catalog), control, status, budget, elapsed wall time and a per-run digest. Status is `MEASURED`, `UNSUPPORTED`, `NOT_APPLICABLE`, `CONTROL_FAILED`, `TIMEOUT`, `ERROR` or `NOT_TESTED`. Missing/duplicate cells, failed controls and timeouts make qualification fail; they cannot earn resistance or stability credit. Each context comparison validates both arms, so even one failed baseline control makes that context and probe `INCOMPLETE`. Details name the failed arm/profile/site/round/context; invalid measurements are never filtered into a stable result. The stored-summary reader also rejects a `PARTIAL` probe claiming `STABLE`. Uniformly unsupported contexts remain visible while complete measured contexts can still establish repeatability. One-profile runs cannot claim fresh-profile stability.

The direct private JSON includes keyed observations and explicit contexts; it is bounded to 4 MiB. The default run is below the packaged native-input limit of 1 MiB. Diagnostics receives only a roughly 32 KiB summary: catalog, per-probe assessments, aggregate statuses/cost, configuration, timestamp and artifact identity. It receives no observation lattice or digests. `artifact.sha256` covers the entire supplied extension, including injected scripts and rules; a version number alone is insufficient provenance.

## Privacy and resource limits

The two fixture HTTP origins are treated as secure only in the disposable Chrome processes. Domains resolve only to the owned loopback receiver; all other HTTP(S) traffic is sent to a closed local proxy, with additional page request interception. Non-proxied WebRTC UDP and QUIC are disabled. No IP-routing result is inferred from that restricted harness. The service worker has no fetch interceptor. No camera, microphone, geolocation, Local Font Access, Bluetooth, USB or other permission prompt is requested. Audio rendering is offline; WebGPU only requests an adapter.

Every run uses one ephemeral 256-bit HMAC key across its arms/profiles/sites, then zeroes and discards it. Raw pixels, audio samples, fonts, renderer strings and hardware values are never written. The opt-out signal's enabled/available booleans are retained solely as delivery controls. No public fingerprint endpoint is visited. This is a local tool for evaluating privacy, not a cross-run device identity database.

Probes run sequentially per realm to avoid contaminating audio/rendering timing. Cooperative per-probe deadlines are 300–1,500 ms; synchronous results arriving over budget are also discarded. A 12-second realm cutoff and the packaged 180-second process-group deadline provide further bounds. Disposable Chrome inherits that process group, so a timed-out runner cannot leave a detached browser behind. The headless target is activated to render cross-origin frames; no owner window or profile is opened. Timings are elapsed wall time, not CPU measurements or a normal-browsing overhead benchmark.

Before layout measurements, a separate cooperative 1,500 ms render precondition waits for document visibility and two frame opportunities, then reads one fixed-size sentinel exactly once. It does not retry a fingerprint measurement. A failed precondition produces visible `CONTROL_FAILED` observations. The isolated fixture is reactivated on each navigation, and only that disposable extension's exact welcome page is closed so asynchronous onboarding cannot steal its target. Boolean render facts and precondition timings remain in the private direct output. `fingerprint-render-native.mjs --out /new/private/result.json` supplies a deterministic native negative control: a hidden fixture must fail before measurement, and its activated fixture must calibrate.

Concurrent independent headless Chrome processes can starve compositor callbacks even when `document.visibilityState` reports visible. The fingerprint processes therefore use Chrome's automation scheduler flags `--disable-renderer-backgrounding`, `--disable-backgrounding-occluded-windows` and `--disable-background-timer-throttling`, following the official [Chrome launcher defaults](https://github.com/GoogleChrome/chrome-launcher/blob/main/src/flags.ts). Both arms record `configuration.render_scheduler: "unthrottled"`. Visibility and the exact sentinel remain required controls; first/second-frame completion facts identify starvation explicitly. `fingerprint-competing-native.mjs` creates a second independent Chrome that repeatedly activates and renders its own target; `--extension` additionally runs the complete fingerprint lattice under that contention. Unobserved negative-control conditions remain `NOT_TESTED`.

Canvas2D probe version 2 has a 1,500 ms deadline, within the existing maximum probe tier. The change follows an observed 912 ms cold first draw under contention; version 1's 700 ms limit correctly recorded a timeout, while later measured draws were at most 31.8 ms. There is no GPU warm-up or repeated sample. Pixel controls, the 12-second realm limit and 180-second profile deadline remain enforced, and any further timeout remains incomplete.

## Measured development run

On Chrome 158 on the development Mac, the expanded default run with the pinned upstream adapter completed in **11.423 s**. It recorded **96/96 realm attempts** and **1,936 observations**: 1,616 measured, 272 inapplicable and 48 explicitly unsupported worker-audio cases; no timeout, failed control or execution error. Median executed-probe time was 0.2 ms and p95 was 6.8 ms. The private JSON was 709,719 bytes and its allowlisted summary about 32 KiB.

The subsequent full-production artifact run exposed one baseline cross-frame layout control failure affecting both DOMRect and SVG probes. That run failed qualification. The stricter comparison corrected the stability report, and the calibrated serial fingerprint-only run completed in **19.595 s** with zero failed controls (maximum render precondition 49.5 ms). Its artifact content hash matched the failed run's artifact. Later concurrent evaluation exposed compositor starvation that activation alone did not prevent. With the scheduler controls above, all **96 render-precondition observations passed** under a continuously competing Chrome (maximum 58.1 ms); the run still failed honestly on the 912 ms cold Canvas2D draw under the old 700 ms budget. These observations motivate the separate scheduler and versioned budget changes; a successful serial retry alone is not evidence of contention reliability.

All 21 observed panels repeated across the measured site/reload groups and fresh disposable profiles. Canvas text metrics differed between document and worker realms; no named invariant failed. GPC reached documents, frames and the HTTP receiver; worker GPC remained different. These are one-machine observations. Fresh-profile equality does not establish population uniqueness, false-match rate, entropy or an anonymity set. Additional independent devices and versioned held-out cohorts are needed for those questions.

The separately executed, unmodified CreepJS build at official commit `10aa6724cd33a1015db1574211890518cd04f0cc` produced 11 component observations in both arms, with 10 unchanged; prototype-lie totals were 0 in both arms. Its methods and output remain attributed to upstream. The registry extends the evaluation around it; it is not presented as a fork or replacement execution of upstream code. See [privacy-evaluation.md](privacy-evaluation.md) for the pin and opt-in adapter.

## Source and design basis

Measurement semantics follow the primary [HTML canvas specification](https://html.spec.whatwg.org/multipage/canvas.html), [HTML workers specification](https://html.spec.whatwg.org/multipage/workers.html), [WebGL specification](https://registry.khronos.org/webgl/specs/latest/1.0/), [WebGPU specification](https://gpuweb.github.io/gpuweb/), [Web Audio specification](https://webaudio.github.io/web-audio-api/), [ECMA-402](https://tc39.es/ecma402/), [CSSOM View](https://drafts.csswg.org/cssom-view/), [UA Client Hints](https://wicg.github.io/ua-client-hints/) and [WebIDL attributes](https://webidl.spec.whatwg.org/#es-attributes). Each descriptor cites its own source.

The small registry/measurement/redaction/assessment boundaries apply information hiding from John Ousterhout's [A Philosophy of Software Design](https://web.stanford.edu/~ouster/cgi-bin/book.php). Explicit time/resource budgets and realm/process failure isolation apply the stability patterns described in Michael Nygard's [Release It!, second edition](https://pragprog.com/titles/mnee2/release-it-second-edition/). These are engineering interpretations of the cited material, not claims that the books specify this implementation.

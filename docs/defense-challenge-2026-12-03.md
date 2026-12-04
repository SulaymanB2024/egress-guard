# Encoded collection requests and GPC receivers

The December 3 protection increment closes a reproducible URL-encoding escape and corrects a document GPC receiver mismatch. It adds no browser permission, policy grant, daemon, user-profile change or fingerprint noise.

## Receiver-visible URL protection

The old literal rule stopped `v=2&tid=G-LAB12345`, but a request carrying `%76=2`, `%74id=G-LAB12345` or `v=%32` reached the same first-party receiver. These fields decode identically under the [URL Standard's form parser](https://url.spec.whatwg.org/#concept-urlencoded-parser). The change recognizes single-percent-encoded spellings of the required `v` and `tid` field names and the exact version `2`. Measurement IDs retain the existing literal uppercase-alphanumeric suffix and its 4–16-character bounds.

The compiler keeps the original literal rules and adds eight rules: four disjoint ID-length ranges, each in two required-field orders. Each field's encoded spellings remain compact alternatives inside the rule. This fixed, linear partition avoids expanding every encoding combination and stays within Chrome's [2 KB compiled-regex constraint](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest#rules-that-use-regular-expressions). The complete protocol module emits 37 rules under a 40-rule local budget. Every candidate fixture regex was checked with Chrome's native API: **187 accepted, none rejected**.

Existing field-presence semantics remain: a matching version/measurement pair anywhere among query fields is recognized. This is not an assertion about a server choosing the first or last duplicate key. Double decoding, percent-encoded measurement-ID values, arbitrary renamed fields and opaque bodies remain outside this signature. Other protocol families retain their prior behavior.

The committed [challenge](../tests/browser/fixtures/ga4-encoding-v1.json) and [native runner](../tests/browser/ga4-encoding-native.mjs) use an owned first-party receiver and synthetic requests:

| Arm | Declared tracking requests received | Functional and signed/auth controls delivered unchanged |
| --- | ---: | ---: |
| Raw Chrome, no companion | 16 / 16 | 10 / 10 |
| Existing on-disk companion | 15 / 16 | 10 / 10 |
| Candidate companion | 0 / 16 | 10 / 10 |

These are controlled cases, not an estimate of tracking prevalence. The existing artifact uses its production feeds; the candidate uses fixture feeds. Native match outcomes separately attribute all encoded-case blocking to the new protocol rules, and real receiver delivery verifies the outcome. The existing exact tab/type/path exception still restores an explicitly allowed endpoint. No new automatic exception is introduced. Broader opaque first-party residuals remain in the privacy lab.

```sh
node tests/browser/ga4-encoding-native.mjs \
  --baseline /absolute/previous/chrome \
  --extension /absolute/candidate/chrome \
  --out /absolute/new-ga4-result.json
```

## Genuine Navigator receiver checks

The previous GPC getter returned `true` for arbitrary JavaScript receivers. The replacement delegates receiver validation to a captured native Navigator getter. Chrome's configurable native-false GPC getter supplies that validation when available; otherwise its native `userAgent` getter supplies the brand check. It never infers validity with `instanceof` or a guessed prototype chain, never modifies the original `userAgent` getter, and abstains if no native validator is available.

Actual Chrome tests cover both an enabled native-false GPC API and a disabled/absent native API. A real Navigator from an iframe is accepted; plain objects, `null`, `undefined`, the prototype, forged objects and a Proxy around Navigator are rejected with native `TypeError` behavior. All **12 native checks passed**. Existing true values, locked/throwing accessors and explicit own properties retain their previous treatment.

```sh
node tests/browser/gpc-native.mjs \
  --extension /absolute/candidate/chrome --out /absolute/new-gpc-result.json
```

The [GPC specification](https://w3c.github.io/gpc/) includes both Navigator and WorkerNavigator. Chrome's [script injection API](https://developer.chrome.com/docs/extensions/reference/api/scripting) targets documents/frames; this increment does not wrap worker constructors, rewrite worker scripts or claim worker coverage. Worker values remain native and their mismatch stays exposed in the evaluation.

Pinned local CreepJS was rerun using the previously documented upstream source. It observed 11 components, with 10 unchanged between the raw and protected arms; prototype-lie totals remained **0 → 0**. The narrower receiver probe now passes. This is a correctness improvement, not native stealth or general fingerprint resistance: canvas, audio, WebGL, screen, timezone, hardware and worker signals remain visible.

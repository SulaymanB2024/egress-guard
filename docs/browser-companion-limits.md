# What the Chrome companion cannot close

Three gaps from the tracking lab (`lab/data/findings.json`) were tried in the extension and measured, and they stay open. Each section says why, so nobody retries the same fix, and which lever outside the extension would close it. Measured December 4, 2026, Chrome 158, `node lab/run.mjs --configs chrome,standard,strict --loads 20`.

## #6: ETag and cached-script identifiers come back after cookies are cleared

**Tried.** A static DNR rule removed `ETag` from third-party responses and `If-None-Match` from third-party requests. The lab case `etag:after clearing cookies` stayed tracked ("came back via If-None-Match").

**Why it cannot work.** Chrome's HTTP cache sits below the layer where extension header rules apply:
- The cache stores a response with its original headers before DNR edits them.
- On revalidation, the cache adds `If-None-Match` itself, after DNR has run.

Chrome's webRequest documentation says headers related to caching are invisible to extensions. An every-request cache bypass would refetch third-party scripts and images on regular browsing. A scoped, explicitly confirmed reset uses the browser’s own cache removal API instead.

**Already closed.** Across sites: Chrome partitions its cache by top-level site, so this case is only a same-site respawn. In Strict: third-party scripts are blocked, and the lab shows both cases closed.

**Explicit reset.** The companion offers **Reset site data and cache…** in the page tools. The confirmation identifies the affected site tabs and observed origins, closes the site tabs, clears publisher data and evicts participating HTTP-cache origins. See the [site reset ADR](architecture/site-reset.md). The cookie-only fresh-profile card keeps its original journey.

**Levers outside the extension.**
- *Egress Guard proxy.* It sees each request before Chrome's cache does. For cross-site subresources (`Sec-Fetch-Site: cross-site`) it can drop `ETag` from responses, so nothing stores the validator. It can also drop `If-None-Match` from requests. Applied to hosts no list allows, this closes the ETag case without touching first-party caching. The cached-script case would also need a capped `max-age` on those responses, at some cost to performance.
- *Chrome.* Clearing "Cookies and other site data" leaves the cache. Clearing "Cached images and files" in the same pass removes these identifiers too.
- *DNS.* No lever: the identifier comes from a host that resolves normally.

## #1: The fingerprint links visits across sites and profiles

**Evaluated.** Brave-style farbling: per-site, per-session noise on canvas, WebGL and audio readbacks.

**Why it does not help here.** First, it does not unlink:
- With ideal farbling (all 45 canvas, audio and WebGL-image values made different per site and per profile, and stable on reload), the lab's own scorer still links site A to site B and profile to profile at 65.3 bits.
- The threshold is 22 bits. Identical attributes alone carry far more: UA 8.66, window 8.53, fonts 6.7, layout 6.18, language 5.92, screen 5.89 and GPU strings 5.89.
- Getting under 22 bits would mean also spoofing window size, screen, fonts, language and GPU strings. Each is a lie the lab counts, and a source of breakage.

Second, an extension cannot farble without adding lies:
- Content scripts do not run in workers, so OffscreenCanvas and audio in a worker return real values. The lab's realm check flags the page/worker mismatch.
- Each patched readback has to pass 13 prototype checks.
- A per-session seed has to reach a MAIN-world script synchronously, where the page can read it. This flaw is why noise was removed in 0.3.1 (`retireNoise` in `background-chrome.js`).

Method: take the Standard observations from a lab run, overwrite the 45 farbled values per view (other site, restart, fresh profile), and rescore them with `fingerprintScore` in `lab/lib/score.mjs`.

**What does reduce linking.** In real use, cross-site linking needs the same fingerprinting script on both sites. Two things already ship: blocking listed fingerprinting vendors in every mode, and blocking third-party scripts in Strict. The lab runs one first-party collector on both sites, so it cannot credit either.

**Levers outside the extension.**
- *Browser.* Brave (farbling in the engine, workers included) or Firefox with `privacy.resistFingerprinting` (uniform values and letterboxing). Chrome has no setting for this.
- *DNS and proxy.* Block fingerprinting vendors' hosts (done). A proxy that injects page scripts would carry the same lies as an extension, plus more.

## #8: early and nested-frame meta referrers

**Shipped.** The referrer ruleset removes cross-site `Referer` request headers in Standard, including parser-time
resources and nested frames. `page-hygiene.js` also rewrites leaky meta policies in frames and remains active for
dynamic tags. DNR cannot compute an origin-only replacement, so these requests omit the header altogether.

**Scope.** Same-site requests and the established functional-host exceptions retain their existing referrer behavior.
Explicit Relaxed or repair scopes can restore a referrer. These controls do not change every `document.referrer` value
or remove addresses a page deliberately places inside a request body or URL.

**Validation.** `node tests/browser/chrome-hygiene.mjs` qualifies plain-Chrome leaks, then checks static, dynamic, and
late nested-frame requests at an actual HTTPS receiver. It also checks functional and same-origin controls, a source-scoped
Relaxed setting, first-history cross-site popup names, and redirect cookies with distinct hosts, paths and partitions.

## Popup names and bounce cookies

First-history cross-site `window.open(url, name)` windows have their name cleared before inline page code runs.
Same-site named popups are preserved; frame names are left intact for named form targets.
Bounce cleanup covers cookies set by redirect response headers, matching their full domain, path, store and partition
identity. Existing cookies and typed navigations are preserved. Script-set storage and unrelated first-party identifiers
remain separate evaluation cases.

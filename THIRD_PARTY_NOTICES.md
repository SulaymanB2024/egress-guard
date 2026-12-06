# Third-party notices

The application code is MIT licensed. Downloaded blocking feeds retain their own licenses and are not bundled in source or wheel releases. The Public Suffix List is bundled separately under MPL-2.0. A locally built Chrome browser companion (`dist-browser/chrome`, never committed) contains rulesets, parameter policy and generic/scoped cosmetic data derived from the feeds below; see the browser companion section.

| Component | Role | License/source |
| --- | --- | --- |
| mitmproxy 12.3.1 | Local proxy transport | [MIT](https://github.com/mitmproxy/mitmproxy/blob/main/LICENSE) |
| Public Suffix List | Complete pinned ICANN and PRIVATE suffix data in browser source and generated scope module | [MPL-2.0](https://mozilla.org/MPL/2.0/); [upstream source](https://publicsuffix.org/list/public_suffix_list.dat); original notices in `browser/vendor/` |
| DuckDuckGo autoconsent 18.6.0 | Cookie-consent prompt rules and content script, vendored unmodified in `browser/vendor/autoconsent/` | [MPL-2.0](https://mozilla.org/MPL/2.0/); [npm source](https://registry.npmjs.org/@duckduckgo/autoconsent/-/autoconsent-18.6.0.tgz); integrity, file hashes and `LICENSE` in `browser/vendor/autoconsent/` |
| HaGeZi DNS Blocklists | Ad/tracker, threat-intelligence and encrypted-DNS server data fetched at runtime; compiled into a locally built Chrome companion | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) |
| AdGuard CNAME trackers | Exact alias data fetched at runtime; compiled into a locally built Chrome companion | [MIT](https://github.com/AdguardTeam/cname-trackers/blob/master/LICENSE) |
| URLhaus, via malware-filter `urlhaus-filter` | Malware-distribution hosts and IP addresses fetched at runtime | List: [CC0-1.0 and MIT](https://gitlab.com/malware-filter/urlhaus-filter#license); URLhaus data: [CC0](https://urlhaus.abuse.ch/) (abuse.ch does not endorse the republished list). Its popular-domain exclusions use Tranco (MIT), Cisco Umbrella and Cloudflare Radar rankings. |
| Phishing Army | Phishing domains fetched at runtime | [Usage and licensing](https://phishing.army/license/): no restriction added by Phishing Army; generator code GPL-3.0. The list aggregates [upstream sources](https://phishing.army/sources/) whose own terms continue to apply, which matters for commercial use or redistribution. |
| Thinkst Canarytokens | Optional remote history service | [Project](https://github.com/thinkst/canarytokens), [service terms](https://canarytokens.org/nest/legal) |
| SponsorBlock community timings | Optional, explicit video hash-prefix lookup and local timing export | Data: [CC BY-NC-SA 4.0](https://github.com/ajayyy/SponsorBlock/wiki/Database-and-API-License), [service terms](https://gist.github.com/ajayyy/9e8100f069348e0bc062641f34d6af12) |

## Browser companion builds

`scripts/build-browser.mjs` compiles the proxy's verified HaGeZi (GPL-3.0), AdGuard CNAME (MIT), URLhaus via malware-filter (CC0-1.0 and MIT; host names only) and Phishing Army snapshots into Chrome `declarativeNetRequest` rulesets. HaGeZi, AdGuard and URLhaus licenses permit this. Phishing Army adds no restriction of its own, but its upstream sources' terms continue to apply; check them before passing a build on, especially commercially. The proxy's HaGeZi encrypted-DNS list is not compiled.

The companion's fixed ad-slot selectors (`browser/core/cosmetic.js`) are a first-party list under the project's MIT license. Builds additionally compile a restricted subset of EasyList/EasyPrivacy generic ID/class rules, scoped selectors (including bounded native `:has()` and entity scopes), exact-selector exceptions and cosmetic page exceptions into `core/cosmetic-data.js`; that generated data keeps the upstream source license. The index and selector/compiler code are first-party implementation, not a relicensing of the imported filter data.

The Chrome build also downloads, at build time and into its own cache (`<data>/browser-filters/`, never the proxy's feed cache), and converts into `declarativeNetRequest` rules:

| Component | Role | License/source |
| --- | --- | --- |
| EasyPrivacy | Network (URL) filters, supported generic/scoped cosmetic rules and exceptions | Dual [GPL-3.0 or CC BY-SA 3.0](https://easylist.to/pages/licence.html); used under GPL-3.0 |
| EasyList | Network (URL) filters, supported generic/scoped cosmetic rules and exceptions | Dual [GPL-3.0 or CC BY-SA 3.0](https://easylist.to/pages/licence.html); used under GPL-3.0 |
| AdGuard CNAME trackers, disguised click-throughs | Host names whose cookies are stripped on a redirect hop (never blocked) | [MIT](https://github.com/AdguardTeam/cname-trackers/blob/master/LICENSE) |
| AdGuard/uBO – URL Tracking Protection | Bounded query-parameter removers and conservatively preserved exceptions, compiled into DNR rules and shared runtime policy | [GPL-3.0](https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE); [canonical source](https://github.com/uBlockOrigin/uAssets/blob/master/filters/privacy-removeparam.txt) |
| AdGuard Base filter | Additional network ad filters (includes EasyList; deduplicated at build time) | [GPL-3.0](https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE); [publisher Chromium bundle](https://filters.adtidy.org/extension/chromium/filters/2.txt) |
| AdGuard Tracking Protection filter | Additional network tracking filters, including typed mail-pixel hosts | [GPL-3.0](https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE); [publisher Chromium bundle](https://filters.adtidy.org/extension/chromium/filters/3.txt) |
| AdGuard URL Tracking filter | Supplementary literal parameter removers; existing exception-aware policy remains authoritative | [GPL-3.0](https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE); [publisher Chromium bundle](https://filters.adtidy.org/extension/chromium/filters/17.txt) |
| uBlock filters | Network ad filters (publisher's minified, include-resolved bundle) | [GPL-3.0](https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE); [source](https://ublockorigin.github.io/uAssetsCDN/filters/filters.min.txt) |
| uBlock filters – Privacy | Network privacy filters and supplementary parameter removers | [GPL-3.0](https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE); [source](https://ublockorigin.github.io/uAssetsCDN/filters/privacy.min.txt) |
| uBlock filters – Unbreak | Network compatibility exceptions, badfilter directives and supported surrogate rules | [GPL-3.0](https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE); [source](https://ublockorigin.github.io/uAssetsCDN/filters/unbreak.min.txt) |
| HaGeZi Multi PRO, Adblock format | Additional hosts for web requests; overlaps the proxy's PRO++ feed | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE); [source](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt) |
| Peter Lowe's ad and tracking server list | Additional domain filters downloaded for the owner's local, noncommercial installation only | [Author homepage](https://pgl.yoyo.org/) refers to the [McRae General Public License 4.r53](https://pgl.yoyo.org/license/), whose noncommercial terms are not GPL-compatible. The list's own header gives attribution, not a separate redistribution grant. [Source](https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext). No compiled Peter Lowe data may be redistributed by this project absent express permission. Build with `--redistributable` for archives; the packaging tool refuses builds containing this source. |

Each download is checked for HTTPS origin, size and source identity. EasyList/EasyPrivacy require their `[Adblock Plus]` header, exact title, license line and minimum count. The domain source requires valid host names. URL Tracking Protection has a different exact title/license/homepage check and a minimum parameter-rule count; its raw `%timestamp%` template is never presented as a publication date. New publisher bundles require their own title/license and applicable homepage; AdGuard's normalized publisher checksum is verified, uAssets must have resolved includes, and Peter Lowe's attribution, header count and domain-only records are verified. SHA-256, size, fetch time and available upstream version are recorded in the build's `NOTICE.txt` and coverage metadata.

The built-in tracking-parameter, link-wrapper, cookie-name, surrogate and fingerprinting/session-replay path lists in `browser/core/` and `browser/surrogates/` remain first-party code/data under MIT. Beginning with 0.9, generated parameter rules and `core/param-data.js` also contain data derived from the GPL-3.0 URL Tracking Protection source. The compiler and runtime implementation do not relicense that imported data. Unsupported syntax is excluded or conservatively quarantined, with diagnostics retained in build receipts.

For blocking feeds, the repository holds only compilers and small synthetic fixtures; the separately attributed Public Suffix List is bundled. Each build writes `NOTICE.txt` next to the rulesets with source URLs, licenses, available dates and SHA-256 values. Anyone who redistributes a generated build must retain the upstream notices and satisfy the applicable source and license requirements, including the GPL-3.0 obligations for the HaGeZi-, EasyPrivacy-, EasyList-, AdGuard- and uAssets-derived data. For redistributable builds, omit Peter Lowe's data as described above.

Each user's installation downloads blocking lists directly from their publishers for local filtering. Release archives intentionally omit those caches and all device state. The pinned Public Suffix List is an explicit exception: its complete source and generated representation are shipped with preserved upstream notices. Retain the relevant upstream attribution and licenses when redistributing either data set.

The optional on-device classifier uses Chrome's Prompt API. Model weights are managed by Chrome and are not bundled, relicensed or redistributed in this repository. There is no downloaded third-party executable extension code. The one vendored third-party script, DuckDuckGo autoconsent, is committed in source form, pinned by version and hash, and never fetched at runtime.

SponsorBlock timing data is not bundled. Its noncommercial, attribution and share-alike terms apply separately from this application's MIT code license. Exports retain the provider, license link, retrieval time and description of format changes. Preserve that information when sharing exports; the code license does not relicense community data.

The reference screenshots under `docs/design/references` illustrate AdGuard, Objective-See and Mullvad interfaces for design review. Their copyrights remain with those upstream owners; the application's MIT license does not apply to those images. Sources and uses are listed in [DESIGN_REFERENCES.md](DESIGN_REFERENCES.md).

## Learning loop (local, offline)

The domain learner (`learn/domain_*.py`, see `docs/learning-domain.md`) downloads reference data into the local learning folder at night and uses it only on this machine; none of it is bundled, committed or redistributed, except the small Unicode table below. Its training environment (`learn/env`, managed by uv) is never part of the shipped package.

| Component | Role | License/source |
| --- | --- | --- |
| Unicode confusables (UTS #39, 18.0.0) | Subset vendored in `learn/data/confusables-ascii.json`: single code points whose prototype is ASCII, for look-alike skeletons | [Unicode License v3](https://www.unicode.org/license.txt); [source](https://www.unicode.org/Public/security/latest/confusables.txt) |
| HaGeZi NRD lists (base data Stamus Labs) | Newly registered domains, kept as dated local snapshots for registration age | [GPL-3.0](https://github.com/hagezi/nrd/blob/main/LICENSE) |
| Tranco top 1M | Popularity prior and a never-promote guard for popular registrable domains | [Tranco](https://tranco-list.eu/); its input rankings carry their own terms (CC BY, CC BY-SA, CC BY-NC); local use only |
| iptoasn.com ip2asn | Address-to-ASN table for infrastructure neighbours | [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1.0/) |
| numpy, SciPy, scikit-learn, LightGBM | Training environment only | BSD-3-Clause (numpy, SciPy, scikit-learn), [MIT](https://github.com/microsoft/LightGBM/blob/master/LICENSE) (LightGBM) |

Look-alike permutations are first-party code written from dnstwist's published fuzzer descriptions; no dnstwist code is included.

### Local ad-slot model (`learn/ads/`)

The offline trainer, feature extractor, candidate guard, and feed policy are original Egress Guard code (MIT). The separate uv environment has no third-party Python dependencies; no pretrained weights, public ML dataset, OCR service, or cloud/LLM labeler is included. Locally fitted weights, candidate observations, screenshots and human reviews are not distributed. Weak labels can use the verified cached EasyList cosmetic/host subset already attributed above ([GPL-3.0 or CC BY-SA 3.0](https://easylist.to/pages/licence.html), used under GPL-3.0); each crawl pins the local snapshot and retains its hash. Any derived local corpus remains local and retains that source's license; publisher page images/text remain their respective owners' material. The research papers linked in the ADR inform the original design; no paper figures, source code, datasets or model parameters are copied.

Optional `learn/ads/ocr.swift` calls the installed macOS Vision text-recognition API ([Apple documentation](https://developer.apple.com/documentation/vision/recognizing-text-in-images?changes=lates_7)), which processes images on-device. Vision and its internal weights are proprietary Apple system components, used only on the owner's Mac under its installed macOS/SDK terms; neither framework nor weights are copied or redistributed. The locally compiled CLI and all crop results remain local.

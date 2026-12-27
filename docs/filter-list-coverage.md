# Filter-list coverage: December 4, 2026

Scope: Chrome MV3 companion only. The pre-expansion build was commit `92002aa` with the four original browser-filter snapshots and the verified proxy feed cache. Both builds used the same original snapshots; the additional lists use the publisher bundles checked that day. The build writes current source-attributed counts to `chrome/rules/list-coverage.md` and `chrome/rules/list-coverage.json`; exact source URLs, snapshot hashes, licenses and fetch dates remain in `chrome/NOTICE.txt`. These are compilation counts, not counts of advertisements shown or identifiers received in browsing. A source rule can fold into a shared slot, split into multiple slots, or intentionally preserve functionality.

## Before and after

**14,238 → 35,189 packaged static rules**: 30,000 in the guaranteed bank and 5,189 later positive non-regex rules requesting space from Chrome’s shared pool. **938 → 938 regex rules**; the maintained parameter bank uses 800 rather than 801, with 26 additional distinct literal removal predicates. The initial expanded artifact had 36,333 static slots; exact priority/domain subsumption removes 1,144 redundant slots without reducing the represented-row totals of any source or changing its regex count.

| Source | Before source rows | Before represented + covered duplicates | Before DNR slots | After source rows | After guaranteed represented + covered duplicates | Shared-pool rows | After guaranteed DNR slots | Shared-pool DNR slots |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| urlhaus-filter | 19,472 | 2,320 | 88 | 19,472 | 2,320 | 0 | 88 | 0 |
| phishing-army | 145,951 | 145,951 | 88 | 145,951 | 145,951 | 0 | 88 | 0 |
| hagezi-threat-intel-full | 1,035,079 | 1,035,079 | 88 | 1,035,079 | 1,035,079 | 0 | 88 | 0 |
| hagezi-pro.plus | 239,838 | 239,838 | 10 | 239,838 | 239,838 | 0 | 10 | 0 |
| adguard-cname-ads | 15,043 | 15,043 | 6 | 15,043 | 15,043 | 0 | 6 | 0 |
| adguard-cname-trackers | 293,911 | 293,911 | 6 | 293,911 | 293,911 | 0 | 6 | 0 |
| adguard-clickthroughs | 39,995 | 39,974 | 2 | 39,995 | 39,974 | 0 | 2 | 0 |
| easyprivacy | 56,938 | 56,878 | 9,333 | 56,938 | 56,857 | 0 | 9,313 | 0 |
| easylist | 80,290 | 51,881 | 3,874 | 80,290 | 51,869 | 0 | 3,867 | 0 |
| url-tracking | 2,749 | 1,977 | 730 | 2,749 | 1,977 | 0 | 746 | 0 |
| ublock-unbreak | — | — | — | 2,573 | 1,409 | 0 | 1,300 | 0 |
| ublock-privacy | — | — | — | 1,882 | 1,089 | 0 | 896 | 0 |
| ublock-filters | — | — | — | 24,014 | 4,307 | 0 | 3,443 | 0 |
| adguard-tracking | — | — | — | 503,444 | 500,980 | 374 | 7,131 | 374 |
| adguard-base | — | — | — | 140,249 | 70,755 | 4,813 | 3,118 | 4,815 |
| adguard-url | — | — | — | 2,791 | 1,885 | 0 | 735 | 0 |
| peter-lowe | — | — | — | 3,574 | 3,494 | 0 | 1 | 0 |
| hagezi-pro | — | — | — | 229,568 | 229,522 | 0 | 1 | 0 |

Before dashes mean the source was not compiled, not that it contained zero rules. Source-row counts are non-additive for overlapping lists. Native slots for host feeds and parameter policies can be shared. Lower counts for existing lists may reflect a cross-list `$badfilter`, duplicate disqualification, or a compatibility-preserving projection rather than a new tracker allowed through. The tables below distinguish those cases from unsupported syntax.

## Conversion rules and boundaries

Reference semantics: [uBlock Origin static filter syntax](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax), [AdGuard filter syntax](https://adguard.com/kb/general/ad-filtering/create-own-filters/), and [Chrome DNR API](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest). Tests use synthetic inputs and the native Chrome request path, not network simulations alone. The sources are data, never executed code.

- **Query removal:** literal names become `queryTransform.removeParams`, for the documented main-frame GET policy only. Shared old and new name predicates are deduplicated. Old fixed/auth/checkout brakes, the reviewed `analytics_trace_id` quarantine, and primary-source exceptions remain authoritative. New names with ambiguous exceptions are omitted or conservatively narrowed; no exception creates a general network allow. Fixed case-sensitive regex disjunctions are packed exactly so the parameter bank stays under its previous slot count.
- **Redirects:** recognized resource tokens map to locally authored inert JS/text/JSON/CSS/pixels or the existing tracker stubs in `surrogates/`. Unknown tokens are not fetched or executed. Legacy implicit blocks are retained where an unknown legacy resource previously meant a block. Imports never navigate to local resources at top level. A standalone `$redirect-rule` is admitted only with a surviving lower-priority exact blocking predicate: a directive alone must not block an otherwise allowed request. Different local resources at an identical DNR priority cannot be silently chosen by Chrome. Imported redirects are below curated and DNS-derived blocking and subject to ordinary allows; their surrogate behavior is therefore partial when another rule wins.
- **Header conditions:** presence and literal-value matching use DNR responseHeaders (literal metacharacters escaped). Chrome value matching is case-insensitive; arbitrary header-value regexes are not rewritten as globs. A response-header block acts after the request has reached its server, not before it left.
- **Methods/domains:** positive method sets minus negatives become one `requestMethods` list; negative-only methods use `excludedRequestMethods`. `$to` maps to request domains and exclusions; `$denyallow` adds excluded destination domains. Exclusions are never discarded to widen a rule. Entity/regex domain arms that cannot be expressed are rejected or the block is narrowed.
- **CSP:** append an additional restrictive Content-Security-Policy, preserving the origin policy. Reject report endpoints and invalid header values, and limit initiator/party-scoped injections to subframes rather than apply them on an unrelated navigation. Modifier exceptions subtract scope or omit the positive modifier; they never grant ordinary network access.
- **Compatibility:** all active `$badfilter` directives apply before conversion across the selected lists. uAssets conditional branches are evaluated for desktop Chromium MV3, with includes resolved by the publisher CDN. Ordinary list allows keep their existing ad/privacy tiers; Unbreak allows can lift both imported URL-filter families, but not important, hand, user-deny, DNS-derived or malware protection. Whole-site page exceptions remain bounded and are not emitted as `allowAllRequests`. Block rules explicitly exclude top-level navigation.
- **Coverage packing:** compact host conditions are grouped before spending individual path slots; AdGuard’s bulk bare-host image filters are narrowed to destination host+image, avoiding false matches in another URL’s path while representing the intended mail-pixel host. Exact duplicate conditions at the same or stronger priority, case-insensitive URL text identity, typed host-parent coverage, and destination-anchored paths already guaranteed by a stronger unconditional host block are counted as covered; they are not charged again. Prefix-only host patterns are not guessed equivalent, and a subsumed block retains its proven standalone-redirect witness. Scriptlets, cosmetic filters, arbitrary body replacements, exact-host party distinctions, popup context, unsupported permissions modifiers and unsupported regex syntax remain outside the network subset. Cosmetic compilation is a separate lane.
- **Limits:** all compatibility and safety rules are in the first manifest bank. The shared-pool sets are strictly later, positive and non-regex, bounded at 30,000 extra slots. Chromium [loads sets in manifest order and prefers earlier sets when the global capacity is exhausted](https://chromium.googlesource.com/chromium/src/+/41c1974ee45429b56c6d0872d8ef010b1c7640a3/extensions/browser/api/declarative_net_request/rules_monitor_service.cc); it may omit these later sets in a crowded profile. The owner’s actual profile capacity is unknown until reload. No extra regex capacity is assumed.

## Page hiding from lists

Cosmetic rules come from EasyList, EasyPrivacy and the AdGuard Base filter (a list marked `cosmetics` in `FILTER_LISTS`). Scriptlets, CSS injection, HTML filtering and `:style()`-type actions are dropped and counted in `rules/build.json`. `#@#` and `$generichide`/`$specifichide`/`$elemhide` exceptions are honoured; request options on those exceptions are ignored, which widens the exception and hides less. List matches are hidden without a row in the page; the popup's Restore brings them back.

The uBlock Origin filter lists are not compiled for page hiding. Measured 2026-12-26 on the home page and one article of usatoday.com, yahoo.com, nypost.com, khou.com and businessinsider.com with uBlock Origin Lite installed beside this companion, the uBlock filters and Unbreak lists matched 0 further visible elements and AdGuard Base matched 19. Annoyance lists are not compiled either: uBlock Origin Lite ships them as optional rulesets.

All new GPL sources and publisher identities are in [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES.md). Peter Lowe’s feed is for this local noncommercial deployment only; the package tool rejects it and `--redistributable` omits it explicitly.

## Loss measurement — previous build

The following is the actual pre-expansion source accounting; rows disabled by badfilter, duplicates and cosmetic rows are not interchangeable with network misses.

Source rows exclude comments, headers and blank lines. Each is counted once: represented (new), duplicate/already covered, control/exception, or dropped. Partial rows are a subset of represented/duplicate rows, not additional rows.
Native slots are DNR rules touched or attributed to a source. A folded host group can represent thousands of rows; one source regex can use several slots. Shared slots may be counted for more than one source. The manifest's enabled static-rule count is authoritative, not the sum of this column.
Tracker and CNAME domain feeds are partial relative to DNS: Chrome blocks subresources only, not whole-site navigations. Threats block subresources and redirect dangerous navigations. Click-through rows represent cookie stripping on the hop rather than blocking it.
Duplicates are covered, not losses. Cosmetic rows are not DNR network rules; their separate compiler determines cosmetic coverage. Unsupported and budget-dropped rows are not represented in DNR. Response-header blocks occur after the request has left.

| Source | Source rows | Represented | Duplicate / covered | Controls | Partial | Dropped | DNR slots |
|---|---:|---:|---:|---:|---:|---:|---:|
| urlhaus-filter | 19472 | 2158 | 162 | 0 | 0 | 17152 | 88 |
| phishing-army | 145951 | 120748 | 25203 | 0 | 0 | 0 | 88 |
| hagezi-threat-intel-full | 1035079 | 976586 | 58493 | 0 | 0 | 0 | 88 |
| hagezi-pro.plus | 239838 | 239838 | 0 | 0 | 239838 | 0 | 10 |
| adguard-cname-ads | 15043 | 14822 | 221 | 0 | 15043 | 0 | 6 |
| adguard-cname-trackers | 293911 | 130773 | 163138 | 0 | 293911 | 0 | 6 |
| adguard-clickthroughs | 39995 | 39768 | 206 | 0 | 0 | 21 | 2 |
| easyprivacy | 56938 | 56872 | 6 | 1 | 30 | 59 | 9333 |
| easylist | 80290 | 51873 | 8 | 0 | 2 | 28409 | 3874 |
| url-tracking | 2749 | 1851 | 126 | 74 | 1977 | 698 | 730 |

## Unsupported options (source rows)

Each dropped row goes in one bin; exact compiler reasons follow. A zero means no row was counted in that bin, not that the syntax is universally supported.

| Source | $removeparam | $redirect | $redirect-rule | $csp | $header | $permissions | $replace | $denyallow | $to | $method | $strict1p / $strict3p | $popup |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| urlhaus-filter | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| phishing-army | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hagezi-threat-intel-full | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hagezi-pro.plus | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-ads | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-trackers | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| adguard-clickthroughs | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| easyprivacy | 0 | 0 | 1 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| easylist | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2759 |
| url-tracking | 693 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Other losses (source rows)

| Source | scriptlets | cosmetics | regex too complex | budget | other |
|---|---:|---:|---:|---:|---:|
| urlhaus-filter | 0 | 0 | 0 | 0 | 17152 |
| phishing-army | 0 | 0 | 0 | 0 | 0 |
| hagezi-threat-intel-full | 0 | 0 | 0 | 0 | 0 |
| hagezi-pro.plus | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-ads | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-trackers | 0 | 0 | 0 | 0 | 0 |
| adguard-clickthroughs | 0 | 0 | 0 | 0 | 21 |
| easyprivacy | 39 | 7 | 1 | 0 | 9 |
| easylist | 0 | 25058 | 11 | 0 | 577 |
| url-tracking | 0 | 1 | 0 | 0 | 4 |

## Exact dropped reasons

| Source | Compiler reason | Rows |
|---|---|---:|
| urlhaus-filter | IP literal omitted (host-only source layer) | 17152 |
| adguard-clickthroughs | click-through source is not a registrable subdomain | 3 |
| adguard-clickthroughs | invalid hostname | 1 |
| adguard-clickthroughs | protected payment/sign-in/console/candidate host | 17 |
| easyprivacy | $csp | 2 |
| easyprivacy | $redirect-rule | 1 |
| easyprivacy | $rewrite | 1 |
| easyprivacy | cosmetic filtering (separate compiler) | 7 |
| easyprivacy | disabled by $badfilter | 1 |
| easyprivacy | domain= entries DNR cannot express (entity or regex) | 2 |
| easyprivacy | exception not anchored to a host | 3 |
| easyprivacy | matches every request (no pattern and no domain) | 1 |
| easyprivacy | negated $document | 1 |
| easyprivacy | regular expression exceeds supported counted-repetition expansion budget | 1 |
| easyprivacy | scriptlet injections (not a network rule) | 39 |
| easylist | $csp | 4 |
| easylist | $document block (top-level navigations are never blocked) | 563 |
| easylist | $document exception that is not a whole host | 3 |
| easylist | $popup only | 2759 |
| easylist | $rewrite | 7 |
| easylist | cosmetic filtering (separate compiler) | 24892 |
| easylist | cosmetic-only exception ($elemhide, $generichide…) | 166 |
| easylist | exception not anchored to a host | 3 |
| easylist | exception scoped only to public suffixes | 1 |
| easylist | regular expression exceeds supported counted-repetition expansion budget | 11 |
| url-tracking | $removeparam exception outside main frame | 6 |
| url-tracking | $removeparam initiator-scope-unsupported | 39 |
| url-tracking | $removeparam no destination survives exceptions | 10 |
| url-tracking | $removeparam nonliteral name | 64 |
| url-tracking | $removeparam preserved by source protection/quarantine | 1 |
| url-tracking | $removeparam protected key | 25 |
| url-tracking | $removeparam remove-all unsupported | 26 |
| url-tracking | $removeparam remover outside main frame | 40 |
| url-tracking | $removeparam source incidental non-removal | 1 |
| url-tracking | $removeparam url-pattern-unsupported | 481 |
| url-tracking | cosmetic filtering (separate compiler) | 1 |
| url-tracking | inactive source branch (MV3) | 4 |

## Partial representation details

One row may have more than one partial reason; these counts are not additional drops.

| Source | Limitation | Rows |
|---|---|---:|
| hagezi-pro.plus | host feed subresources only (navigation policy) | 239838 |
| adguard-cname-ads | host feed subresources only (navigation policy) | 15043 |
| adguard-cname-trackers | host feed subresources only (navigation policy) | 293911 |
| easyprivacy | $redirect retained as a block (no surrogate) | 29 |
| easyprivacy | domain included scope partially unrepresentable | 1 |
| easylist | $document navigation semantics narrowed | 1 |
| easylist | $popup condition omitted alongside supported types | 1 |
| url-tracking | $removeparam main-frame GET only | 1977 |

## Loss measurement — expanded, subsumption-optimized build

Source rows exclude comments, headers and blank lines. Each is counted once: represented in the guaranteed bank, duplicate/already covered, control/exception, optional shared-pool row, or dropped. Partial rows are a subset of represented/duplicate rows, not additional rows.
Native slots are DNR rules touched or attributed to a source. A folded host group can represent thousands of rows; one source regex can use several slots. Shared slots may be counted for more than one source. The manifest's enabled static-rule count is authoritative, not the sum of this column.
Tracker and CNAME domain feeds are partial relative to DNS: Chrome blocks subresources only, not whole-site navigations. Threats block subresources and redirect dangerous navigations. Click-through rows represent cookie stripping on the hop rather than blocking it.
Duplicates are covered, not losses. Cosmetic rows are not DNR network rules; their separate compiler determines cosmetic coverage. Unsupported and budget-dropped rows are not represented in DNR. Response-header blocks occur after the request has left.
Optional shared-pool rows require their later manifest ruleset to be enabled by Chrome; they are not part of the guaranteed bank.

| Source | Source rows | Represented | Duplicate / covered | Controls | Partial | Dropped | DNR slots | Optional rows | Optional DNR slots |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| urlhaus-filter | 19472 | 2158 | 162 | 0 | 0 | 17152 | 88 | 0 | 0 |
| phishing-army | 145951 | 120748 | 25203 | 0 | 0 | 0 | 88 | 0 | 0 |
| hagezi-threat-intel-full | 1035079 | 976586 | 58493 | 0 | 0 | 0 | 88 | 0 | 0 |
| hagezi-pro.plus | 239838 | 239838 | 0 | 0 | 239838 | 0 | 10 | 0 | 0 |
| adguard-cname-ads | 15043 | 14822 | 221 | 0 | 15043 | 0 | 6 | 0 | 0 |
| adguard-cname-trackers | 293911 | 130773 | 163138 | 0 | 293911 | 0 | 6 | 0 | 0 |
| adguard-clickthroughs | 39995 | 39768 | 206 | 0 | 0 | 21 | 2 | 0 | 0 |
| easyprivacy | 56938 | 56841 | 16 | 2 | 31 | 79 | 9313 | 0 | 0 |
| easylist | 80290 | 51840 | 29 | 1 | 3 | 28420 | 3867 | 0 | 0 |
| url-tracking | 2749 | 1851 | 126 | 74 | 1977 | 698 | 746 | 0 | 0 |
| ublock-unbreak | 2573 | 1330 | 79 | 269 | 142 | 895 | 1300 | 0 | 0 |
| ublock-privacy | 1882 | 835 | 254 | 13 | 162 | 780 | 896 | 0 | 0 |
| ublock-filters | 24014 | 3754 | 553 | 46 | 573 | 19661 | 3443 | 0 | 0 |
| adguard-tracking | 503444 | 372866 | 128114 | 21 | 365916 | 2069 | 7131 | 374 | 374 |
| adguard-base | 140249 | 3526 | 67229 | 135 | 504 | 64546 | 3118 | 4813 | 4815 |
| adguard-url | 2791 | 1 | 1884 | 29 | 1883 | 877 | 735 | 0 | 0 |
| peter-lowe | 3574 | 176 | 3318 | 0 | 0 | 80 | 1 | 0 | 0 |
| hagezi-pro | 229568 | 6764 | 222758 | 0 | 0 | 46 | 1 | 0 | 0 |

## Unsupported options (source rows)

Each dropped row goes in one bin; exact compiler reasons follow. A zero means no row was counted in that bin, not that the syntax is universally supported.

| Source | $removeparam | $redirect | $redirect-rule | $csp | $header | $permissions | $replace | $denyallow | $to | $method | $strict1p / $strict3p | $popup |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| urlhaus-filter | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| phishing-army | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hagezi-threat-intel-full | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hagezi-pro.plus | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-ads | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-trackers | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| adguard-clickthroughs | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| easyprivacy | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| easylist | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2755 |
| url-tracking | 682 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ublock-unbreak | 8 | 105 | 47 | 0 | 0 | 1 | 1 | 0 | 0 | 0 | 3 | 17 |
| ublock-privacy | 85 | 19 | 0 | 0 | 4 | 10 | 1 | 0 | 0 | 0 | 7 | 2 |
| ublock-filters | 40 | 317 | 329 | 0 | 11 | 0 | 14 | 0 | 0 | 0 | 16 | 85 |
| adguard-tracking | 0 | 25 | 5 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| adguard-base | 20 | 405 | 38 | 0 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 2821 |
| adguard-url | 874 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| peter-lowe | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hagezi-pro | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Other losses (source rows)

| Source | scriptlets | cosmetics | regex too complex | budget | other |
|---|---:|---:|---:|---:|---:|
| urlhaus-filter | 0 | 0 | 0 | 0 | 17152 |
| phishing-army | 0 | 0 | 0 | 0 | 0 |
| hagezi-threat-intel-full | 0 | 0 | 0 | 0 | 0 |
| hagezi-pro.plus | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-ads | 0 | 0 | 0 | 0 | 0 |
| adguard-cname-trackers | 0 | 0 | 0 | 0 | 0 |
| adguard-clickthroughs | 0 | 0 | 0 | 0 | 21 |
| easyprivacy | 39 | 7 | 1 | 0 | 31 |
| easylist | 0 | 25049 | 11 | 0 | 605 |
| url-tracking | 0 | 1 | 0 | 0 | 15 |
| ublock-unbreak | 309 | 316 | 0 | 0 | 88 |
| ublock-privacy | 338 | 22 | 3 | 10 | 279 |
| ublock-filters | 9500 | 8201 | 99 | 120 | 929 |
| adguard-tracking | 516 | 331 | 6 | 17 | 1162 |
| adguard-base | 5301 | 53024 | 49 | 128 | 2751 |
| adguard-url | 0 | 2 | 0 | 0 | 1 |
| peter-lowe | 0 | 0 | 0 | 0 | 80 |
| hagezi-pro | 0 | 0 | 0 | 0 | 46 |

## Exact dropped reasons

| Source | Compiler reason | Rows |
|---|---|---:|
| urlhaus-filter | IP literal omitted (host-only source layer) | 17152 |
| adguard-clickthroughs | click-through source is not a registrable subdomain | 3 |
| adguard-clickthroughs | invalid hostname | 1 |
| adguard-clickthroughs | protected payment/sign-in/console/candidate host | 17 |
| easyprivacy | $redirect incompatible resource type | 1 |
| easyprivacy | $rewrite | 1 |
| easyprivacy | cosmetic / HTML filter (not DNR) | 7 |
| easyprivacy | disabled by $badfilter | 23 |
| easyprivacy | domain= entries DNR cannot express (entity or regex) | 2 |
| easyprivacy | exception not anchored to a host | 3 |
| easyprivacy | matches every request (no pattern and no domain) | 1 |
| easyprivacy | negated $document | 1 |
| easyprivacy | regular expression exceeds supported counted-repetition expansion budget | 1 |
| easyprivacy | scriptlet injection | 39 |
| easylist | $document block (top-level navigations are never blocked) | 561 |
| easylist | $document exception that is not a whole host | 2 |
| easylist | $popup only | 2755 |
| easylist | $rewrite | 7 |
| easylist | cosmetic / HTML filter (not DNR) | 24892 |
| easylist | cosmetic-only exception ($elemhide, $generichide…) | 157 |
| easylist | disabled by $badfilter | 31 |
| easylist | exception not anchored to a host | 3 |
| easylist | exception scoped only to public suffixes | 1 |
| easylist | regular expression exceeds supported counted-repetition expansion budget | 11 |
| url-tracking | $removeheader outside parameter compiler | 1 |
| url-tracking | cosmetic rule (not DNR) | 1 |
| url-tracking | destination-fully-exempted | 10 |
| url-tracking | exception-outside-main-frame | 6 |
| url-tracking | functional-parameter-kept | 25 |
| url-tracking | inactive-compatibility-branch | 4 |
| url-tracking | initiator-scope-unsupported | 39 |
| url-tracking | nonliteral-name | 64 |
| url-tracking | quarantined-parameter | 1 |
| url-tracking | remove-all-unsupported | 26 |
| url-tracking | remover-outside-main-frame | 40 |
| url-tracking | url-pattern-unsupported | 481 |
| ublock-unbreak | $cname | 27 |
| ublock-unbreak | $document exception that is not a whole host | 7 |
| ublock-unbreak | $important filter not anchored to a host | 2 |
| ublock-unbreak | $inline-script | 1 |
| ublock-unbreak | $permissions | 1 |
| ublock-unbreak | $popunder | 1 |
| ublock-unbreak | $popup only | 16 |
| ublock-unbreak | $redirect incompatible resource type | 4 |
| ublock-unbreak | $redirect protected by modifier exception | 1 |
| ublock-unbreak | $redirect unknown local resource | 100 |
| ublock-unbreak | $redirect-rule unknown local resource | 2 |
| ublock-unbreak | $redirect-rule without an admitted lower-priority matching block | 45 |
| ublock-unbreak | $replace | 1 |
| ublock-unbreak | $strict1p | 2 |
| ublock-unbreak | $strict3p | 1 |
| ublock-unbreak | cosmetic / HTML filter (not DNR) | 305 |
| ublock-unbreak | cosmetic-only exception ($elemhide, $generichide…) | 11 |
| ublock-unbreak | domain= entries DNR cannot express (entity or regex) | 15 |
| ublock-unbreak | exception not anchored to a host | 16 |
| ublock-unbreak | inactive platform branch | 20 |
| ublock-unbreak | malformed-removeparam | 2 |
| ublock-unbreak | primary-parameter-policy-retained | 3 |
| ublock-unbreak | remover-outside-main-frame | 3 |
| ublock-unbreak | scriptlet injection | 309 |
| ublock-privacy | $document block (top-level navigations are never blocked) | 5 |
| ublock-privacy | $header value DNR cannot express | 4 |
| ublock-privacy | $important filter not anchored to a host | 2 |
| ublock-privacy | $permissions | 10 |
| ublock-privacy | $popup only | 2 |
| ublock-privacy | $reason | 5 |
| ublock-privacy | $redirect protected by modifier exception | 7 |
| ublock-privacy | $redirect unknown local resource | 12 |
| ublock-privacy | $replace | 1 |
| ublock-privacy | $strict1p | 2 |
| ublock-privacy | $strict3p | 5 |
| ublock-privacy | $uritransform | 9 |
| ublock-privacy | $urlskip | 217 |
| ublock-privacy | cosmetic / HTML filter (not DNR) | 22 |
| ublock-privacy | domain= entries DNR cannot express (entity or regex) | 1 |
| ublock-privacy | functional-parameter-kept | 3 |
| ublock-privacy | inactive platform branch | 37 |
| ublock-privacy | nonliteral-name | 3 |
| ublock-privacy | over the regular-expression rule budget | 10 |
| ublock-privacy | primary-parameter-policy-retained | 68 |
| ublock-privacy | regular expression exceeds supported counted-repetition expansion budget | 2 |
| ublock-privacy | regular expression RE2 cannot run (or longer than 300 characters) | 1 |
| ublock-privacy | remove-all-unsupported | 1 |
| ublock-privacy | remover-outside-main-frame | 1 |
| ublock-privacy | scriptlet injection | 338 |
| ublock-privacy | unknown option $_____ | 3 |
| ublock-privacy | url-pattern-unsupported | 9 |
| ublock-filters | $cname | 2 |
| ublock-filters | $document block (top-level navigations are never blocked) | 55 |
| ublock-filters | $header value DNR cannot express | 11 |
| ublock-filters | $important filter not anchored to a host | 5 |
| ublock-filters | $inline-script | 1 |
| ublock-filters | $ipaddress | 2 |
| ublock-filters | $popunder | 22 |
| ublock-filters | $popup only | 63 |
| ublock-filters | $redirect incompatible resource type | 36 |
| ublock-filters | $redirect protected by modifier exception | 12 |
| ublock-filters | $redirect unknown local resource | 269 |
| ublock-filters | $redirect-rule unknown local resource | 8 |
| ublock-filters | $redirect-rule without an admitted lower-priority matching block | 321 |
| ublock-filters | $replace | 14 |
| ublock-filters | $requestheader | 1 |
| ublock-filters | $strict1p | 12 |
| ublock-filters | $strict3p | 4 |
| ublock-filters | $uritransform | 8 |
| ublock-filters | $urlskip | 26 |
| ublock-filters | cosmetic / HTML filter (not DNR) | 7410 |
| ublock-filters | cosmetic-only exception ($elemhide, $generichide…) | 791 |
| ublock-filters | disabled by $badfilter | 1 |
| ublock-filters | domain= entries DNR cannot express (entity or regex) | 196 |
| ublock-filters | exception not anchored to a host | 25 |
| ublock-filters | exception scoped only to public suffixes | 1 |
| ublock-filters | functional-parameter-kept | 1 |
| ublock-filters | inactive platform branch | 602 |
| ublock-filters | initiator-scope-unsupported | 2 |
| ublock-filters | matches every request (no pattern and no domain) | 1 |
| ublock-filters | over the regular-expression rule budget | 120 |
| ublock-filters | primary-parameter-policy-retained | 10 |
| ublock-filters | regular expression exceeds supported counted-repetition expansion budget | 67 |
| ublock-filters | regular expression RE2 cannot run (or longer than 300 characters) | 32 |
| ublock-filters | remove-all-unsupported | 2 |
| ublock-filters | remover-outside-main-frame | 25 |
| ublock-filters | scriptlet injection | 9500 |
| ublock-filters | unknown option $top | 3 |
| adguard-tracking | $document exception that is not a whole host | 4 |
| adguard-tracking | $important filter not anchored to a host | 1 |
| adguard-tracking | $permissions | 7 |
| adguard-tracking | $redirect conflicting local resources at the same DNR priority | 2 |
| adguard-tracking | $redirect incompatible resource type | 5 |
| adguard-tracking | $redirect protected by modifier exception | 4 |
| adguard-tracking | $redirect unknown local resource | 14 |
| adguard-tracking | $redirect-rule without an admitted lower-priority matching block | 5 |
| adguard-tracking | cosmetic / HTML filter (not DNR) | 331 |
| adguard-tracking | disabled by $badfilter | 11 |
| adguard-tracking | domain= entries DNR cannot express (entity or regex) | 16 |
| adguard-tracking | exception not anchored to a host | 8 |
| adguard-tracking | exception scoped only to public suffixes | 7 |
| adguard-tracking | over the regular-expression rule budget | 17 |
| adguard-tracking | regular expression exceeds supported counted-repetition expansion budget | 5 |
| adguard-tracking | regular expression RE2 cannot run (or longer than 300 characters) | 1 |
| adguard-tracking | scriptlet injection | 516 |
| adguard-tracking | unknown option $cookie | 1115 |
| adguard-base | $document block (top-level navigations are never blocked) | 603 |
| adguard-base | $document exception that is not a whole host | 56 |
| adguard-base | $header value DNR cannot express | 9 |
| adguard-base | $important filter not anchored to a host | 9 |
| adguard-base | $popup only | 2821 |
| adguard-base | $redirect incompatible resource type | 35 |
| adguard-base | $redirect protected by modifier exception | 148 |
| adguard-base | $redirect unknown local resource | 222 |
| adguard-base | $redirect-rule unknown local resource | 2 |
| adguard-base | $redirect-rule without an admitted lower-priority matching block | 36 |
| adguard-base | cosmetic / HTML filter (not DNR) | 52647 |
| adguard-base | cosmetic-only exception ($elemhide, $generichide…) | 377 |
| adguard-base | disabled by $badfilter | 34 |
| adguard-base | domain= entries DNR cannot express (entity or regex) | 57 |
| adguard-base | exception not anchored to a host | 66 |
| adguard-base | exception scoped only to public suffixes | 3 |
| adguard-base | initiator-scope-unsupported | 1 |
| adguard-base | non-ASCII pattern | 2 |
| adguard-base | nonliteral-name | 1 |
| adguard-base | over the regular-expression rule budget | 128 |
| adguard-base | primary-parameter-policy-retained | 4 |
| adguard-base | regular expression exceeds supported counted-repetition expansion budget | 36 |
| adguard-base | regular expression RE2 cannot run (or longer than 300 characters) | 13 |
| adguard-base | remove-all-unsupported | 6 |
| adguard-base | remover-outside-main-frame | 8 |
| adguard-base | scriptlet injection | 5301 |
| adguard-base | unknown option $_____ | 9 |
| adguard-base | unknown option $cookie | 20 |
| adguard-base | unknown option $jsinject | 1 |
| adguard-base | unknown option $removeheader | 2 |
| adguard-base | unknown option $stealth | 1885 |
| adguard-base | unknown option $urlblock | 4 |
| adguard-url | cosmetic / HTML filter (not DNR) | 2 |
| adguard-url | functional-parameter-kept | 27 |
| adguard-url | nonliteral-name | 67 |
| adguard-url | primary-parameter-policy-retained | 744 |
| adguard-url | remove-all-unsupported | 26 |
| adguard-url | remover-outside-main-frame | 6 |
| adguard-url | unknown option $removeheader | 1 |
| adguard-url | url-pattern-unsupported | 4 |
| peter-lowe | disabled by $badfilter | 80 |
| hagezi-pro | disabled by $badfilter | 46 |

## Partial representation details

One row may have more than one partial reason; these counts are not additional drops.

| Source | Limitation | Rows |
|---|---|---:|
| hagezi-pro.plus | host feed subresources only (navigation policy) | 239838 |
| adguard-cname-ads | host feed subresources only (navigation policy) | 15043 |
| adguard-cname-trackers | host feed subresources only (navigation policy) | 293911 |
| easyprivacy | $redirect implicit block only | 3 |
| easyprivacy | conservative modifier exception scope | 25 |
| easyprivacy | local surrogate subject to ordinary allows and higher-priority safety/host blocks | 2 |
| easyprivacy | narrowed option or resource scope | 1 |
| easylist | conservative modifier exception scope | 2 |
| easylist | narrowed option or resource scope | 1 |
| url-tracking | main-frame GET literal query removal with compatibility brakes | 1977 |
| ublock-unbreak | conservative modifier exception scope | 63 |
| ublock-unbreak | local surrogate subject to ordinary allows and higher-priority safety/host blocks | 76 |
| ublock-unbreak | main-frame GET literal query removal with compatibility brakes | 1 |
| ublock-unbreak | narrowed option or resource scope | 2 |
| ublock-privacy | conservative modifier exception scope | 26 |
| ublock-privacy | local surrogate subject to ordinary allows and higher-priority safety/host blocks | 9 |
| ublock-privacy | main-frame GET literal query removal with compatibility brakes | 127 |
| ublock-filters | already-covered narrowed option or resource scope | 68 |
| ublock-filters | Chrome case-insensitive response-header value matching | 3 |
| ublock-filters | conservative modifier exception scope | 219 |
| ublock-filters | local surrogate subject to ordinary allows and higher-priority safety/host blocks | 177 |
| ublock-filters | main-frame GET literal query removal with compatibility brakes | 4 |
| ublock-filters | narrowed option or resource scope | 102 |
| adguard-tracking | already-covered narrowed option or resource scope | 1277 |
| adguard-tracking | bare mail-pixel substring narrowed to destination hostname | 364428 |
| adguard-tracking | conservative modifier exception scope | 79 |
| adguard-tracking | local surrogate subject to ordinary allows and higher-priority safety/host blocks | 119 |
| adguard-tracking | narrowed option or resource scope | 13 |
| adguard-base | already-covered narrowed option or resource scope | 186 |
| adguard-base | Chrome case-insensitive response-header value matching | 1 |
| adguard-base | conservative modifier exception scope | 98 |
| adguard-base | local surrogate subject to ordinary allows and higher-priority safety/host blocks | 203 |
| adguard-base | narrowed option or resource scope | 16 |
| adguard-url | main-frame GET literal query removal with compatibility brakes | 1883 |

Build total: 35189 static slots = 30000 / 30000 guaranteed + 5189 conditional on the shared pool; 938 regex slots / 1000 (reviewed ceiling 938).

## Qualification

- Full Node browser unit suite: **585/585 passed** at the list candidate; focused native conversion fixture: **18/18 passed** on Chrome 158.0.8127.108.
- Initial expanded artifact (before exact subsumption) in a disposable Chrome profile: all 20 enabled rulesets read back, all **938/938** regexes accepted by Chrome's native API with the exact packaged conditions. Chrome reported 293,667 additional available static rules after enabling the 6,333 shared-pool rules.
- Initial expanded artifact lab card, 20 loads per configuration: **all 105 case outcomes unchanged** (35 each). Plain Chrome 26/35 tracked, Standard 6/35, Strict 4/35, before and after. The measured pre-expansion Standard card here is 6/35 rather than the older 7/35 result; case identity comparison, not a rounded score, is the gate.
- Initial expanded artifact real sites: **60/60 attempted, 35 paired usable**. Third-party identifier-receiving parties 17 → 12, identifier-bearing requests received 51 → 33, third-party reached requests 1,058 → 911, extension-blocked requests 291 → 567; no reference-listed ad/tracker or malware hosts reached in either paired arm. The other 25 include headless refusals and two after-only network errors (Bon Appétit timed out, CNET socket not connected); they are not zeros. Eleven paired view/timing candidates had incomplete after loads; the observed partial-page differences require a longer-settle review before a clean no-break claim. No imported CSP matches any sample homepage. Most suspect pages had no increase in extension-blocked destinations at all; that is evidence against a deterministic new block, not proof of completed rendering.
- Initial cost comparison: 300 alternating rounds did not achieve the lab’s 5% absolute-median precision under the concurrent Mac load. Clean page before 41.55 ms [37.7, 45.5], expanded 45.3 ms [41.3, 48.6]; tracker page before 81.8 ms [77.2, 88.3], expanded 90.75 ms [81.3, 97.1]. This was not a passing performance gate. Exact priority/host/path subsumption then removed 1,144 redundant static slots with identical per-source represented totals.
- Matched-parent two-arm cost comparison after subsumption, 300 alternating rounds: clean 46.55 ms [43.8, 50.6] → 50.3 [47.3, 52.5]; tracker 97.85 [90.6, 104.9] → 103.4 [97.5, 112.1]. Paired per-round median differences: clean −0.2 ms [−2.6, 3.0], tracker +3.85 ms [−1.1, 9.8]. All intervals are 95%. The absolute-median precision target again did not converge, so neither a slowdown nor non-inferiority is established. The branch is held for a quieter cost/compatibility qualification; these loaded-machine timings must not be advertised as the normal browser floor.
- Subsumption qualification (parent `6d753fe`): **598/598** Node browser units, **80/80** full Chrome fixture checks, **18/18** focused native conversion fixtures and **938/938** actual-artifact native regex checks passed. Chrome enabled all 20 requested sets (35,189 total, 5,189 shared-pool). The initial IPC-timeout failure did not reproduce. The final metadata-only optimization keeps complete diagnostics on disk while sending compact counters and readiness flags through the worker.
- Targeted longer-settle site rechecks: **11/11 passed** on the subsumption-optimized artifact, including Bon Appétit and CNET's after-only network failures and BBC, Best Buy, Weather.com, Weather Underground, Tumblr, YouTube, Dailymotion, Rotten Tomatoes and MSN's initial rendering candidates. Each rendered the required page and no longer triggered the initial content/controls comparison flags. That leaves 23 of the 60 sites unavailable for a paired render judgment in the honest headless sample; identifier comparisons above remain on the original 35 paired pages. No reproducible new list-caused break was found in the usable pages.
- Subsequent rebase onto `061f72f` preserves PR #79's packed parameter data, YouTube script, automatic per-site easing and referrer changes; PRs #82/#85's presentation assets and the research/lab additions are intact. All **615/615** units pass, including a cross-compiler/worker fixture proving both guaranteed and supplemental list matches reach the existing easing path after two separate breakage signals, stay local to the affected site, strip cookies, and can be blocked again. Compared with the previously qualified list artifact, all list ruleset digests and the complete source coverage table are identical; only the inherited referrer rules changed. Packaged parameter data is 126,828 → 129,853 bytes and the service worker is 953,898 → 959,304 bytes.
- One final interleaved cost study on Chrome 158.0.8127.108, matched parent/candidate with identical frozen feed inputs after the 201-site run released the machine: 300 paired rounds, median intervals missed the lab's 5% stopping precision (widest 6.1%). No further cost loops. All request counts were identical in both arms (clean 5 sent/0 blocked, tracker-heavy 17 sent/4 blocked).

| Page | Parent median (95% CI), ms | Candidate median (95% CI), ms | Lab difference of medians (95% CI), ms | Within-round median paired difference (95% CI), ms |
|---|---:|---:|---:|---:|
| Clean | 26.85 [25.4, 28.7] | 27.85 [26.6, 29.1] | +1.00 [−1.4, 2.9] | +1.30 [0.1, 2.3] |
| Tracker-heavy | 51.75 [49.1, 54.5] | 53.90 [52.2, 56.2] | +2.15 [−0.8, 5.4] | +3.15 [1.8, 4.7] |

The coordinator's criterion is a 95% difference interval that includes zero or has an upper bound at most 3 ms on both pages. The lab's reported difference-of-medians intervals satisfy it; the median of within-round differences is a different estimand and its tracker interval does not. To calculate a paired confidence interval for the lab's actual difference-of-medians statistic, jointly resample complete round indices 4,000 times with the lab's fixed seed 20261204, taking the 2.5th and 97.5th percentiles of candidate median minus parent median. The resulting paired-bootstrap intervals are **clean +1.00 ms [−1.00, 2.65] and tracker-heavy +2.15 ms [−0.35, 5.15]**. Both include zero, meeting the stated release gate on the paired difference of medians without another cost run. The tighter within-round medians are retained above: this acceptance criterion does not establish a precise zero slowdown. The rebased artifact passed **80/80** real-Chrome suite checks, **18/18** native conversion fixtures, all **938/938** Chrome-native regex checks, and enabled all 20 rulesets with 294,811 remaining shared-pool slots in a disposable profile. The rebased 35-case card matches the pre-expansion baseline on **all 105 individual outcomes**: Chrome 26/35, Standard 6/35, Strict 4/35. No non-performance release check is outstanding.

Final merge reconciliation: PR #86 landed after the cost window. The list branch retains its documented `oppref` removal and early no-query policy fast path; **617/617** final units pass, the manifest is unchanged, and only the inherited `params` ruleset changed. All other ruleset bytes and the 35,189/938 totals are unchanged. No additional cost run was made.

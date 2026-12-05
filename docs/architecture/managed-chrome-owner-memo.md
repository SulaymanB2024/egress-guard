# Owner decision · Could normal Chrome block POST trackers before they leave?

**December 5, 2026 — recommendation: stay on the current companion for now.** Normal Chrome on the Mac can officially provide MV3 blocking webRequest when the extension is force-installed under trusted policy. It isn't an unpacked Developer Mode setting. We have verified upstream gates, not the owner's Chrome 158 installation, and have not enrolled or changed anything.

| Choice | Owner action if chosen later | New management data and burden |
|---|---|---|
| Keep DNR (today) | None | No new management account or reporting. Request-stage URL/domain rules remain; DNR cannot match arbitrary POST content. |
| Chrome Enterprise Core | Eligible admin organization account (Core is free), accept terms, generate enrollment token, approve Mac browser enrollment, then force-install and maintain a signed CRX. Keep reporting off and verify the effective policy. | Google gets device ID (Mac hardware serial in Chromium source), machine name, OS details, token, ongoing machine-linked policy sync. Optional inventory/reporting can be disabled; not zero-Google. |
| Local genuine MDM | Approve actual Mac enrollment with an owner-controlled HTTPS MDM service; Apple/vendor-signed APNs push certificate, device certificate workflow, private-key security and yearly renewal. | Apple Account/certificate, APNs routing metadata; inventory and commands to the MDM server. Potential paid membership/hosting and broad Mac management authority. More burden than browser-only management. |
| CWS or isolated Linux | A separately approved Store-published force-installable build, or use isolated Linux Chromium with its local policy. | Store distribution/review obligations, or a second browser environment. Neither qualifies our current off-store Mac install. |
| Preference profile or developer exception alone | **Do not select** | An ordinary profile cannot grant trusted off-store force install; the cited exception is test-oriented, not a supported production route. |

[Google enrollment and data](https://support.google.com/chrome/a/answer/9301891) · [Mac serial source](https://chromium.googlesource.com/chromium/src/+/eca8c67a9805abcf58d8928459ce2e2621d991c2/chrome/browser/policy/browser_dm_token_storage_mac.mm) · [Google reporting](https://support.google.com/chrome/a/answer/9301421) · [Cookie/network API](https://developer.chrome.com/docs/extensions/reference/api/webRequest) · [Apple MDM enrollment](https://support.apple.com/en-mide/guide/deployment/depd1c27dfe6/1/web/1.0) · [Apple APNs](https://support.apple.com/guide/deployment/configure-devices-to-work-with-apns-dep2de55389a/web)

**What it could close:** a known identifier in a bounded, admitted POST body (cancel the whole request before transmission); exact known tracker endpoints previously detectable only at response time; an independent programmatic rule index without DNR's quota. It does not predict unknown response headers, rewrite bodies, cover all cache/socket/privileged browser traffic, or protect non-Chrome apps. No broad list conversion was qualified.

**Evidence now:** 11 new unit tests pass (includes HMAC and 31,001 independent synthetic rules). Real Linux policy-install/receiver and 35-case measurement remain unqualified, as does cost (busy host; no valid CI). No tracker closure on the real card is credited. The prototype cannot listen to real public body endpoints and the normal build is unchanged.

**Call:** Do not enroll yet. Finish the isolated qualification and require paired upper 95% bound ≤ +3 ms, width ≤ 5 ms on both clean and tracker-heavy pages; preserve ≤1 ms proxy-decision p99 and prove no case regressions. If that and broader real-mode compatibility qualify, choose Core over standing up a powerful whole-Mac MDM **only if** you accept the persistent Google device identity. If zero new management reporting/registration is the priority, keep DNR. Removing the TLS CA/listener requires a separate decision after the complete path is proven.

[Technical ADR with sources and remaining tests](managed-chrome-webrequest.md)

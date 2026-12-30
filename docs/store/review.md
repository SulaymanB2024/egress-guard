# Package checked against Google's rules

Checked December 29, 2026 against the
[program policies](https://developer.chrome.com/docs/webstore/program-policies/policies) and the draft package of version 0.12.2.

| Rule | Status | Evidence or what to do |
| --- | --- | --- |
| One narrow purpose | Pass | Blocks ads, trackers and dangerous sites. Cookie prompts and link cleaning serve that purpose |
| Every permission used | Recheck | [permissions.md](../permissions.md) has a feature for each. Check the optional ones again when the new popup is final |
| No remote code | Pass | Extension pages may connect only to the package itself. No `eval`, no downloaded rules |
| Privacy policy | Pass once on main | [privacy-policy.md](privacy-policy.md) |
| Browsing data explained in the listing | Pass | "Your data" in [listing.md](listing.md) |
| Browsing data explained in the extension, with consent | Does not apply | No list of visited sites is kept: the learning code is not in the package, and `scripts/package-store.mjs` refuses one that has it |
| Limited Use statement | Pass once on main | In the privacy policy |
| No misleading claims | Pass in a simulated store install | With the missing Chrome call removed, the popup, welcome page and report show no zero counts and promise no automatic fix. Look once more after the real install |
| At most five brands named | Pass | The listing names none |
| Licence notices | Pass | `licenses/` in the package, with GPL-3.0 and the source links |

## Features a reviewer may ask about

| Feature | In the store copy | Reason |
| --- | --- | --- |
| Mac app connection | Left out | The store cannot review the app |
| Sponsor segment skipping | Not in the extension | Only the command-line tool has it |
| Learning | Left out | It keeps a 30-day list of visited sites, which would need its own disclosure and consent |
| Ad blocking on YouTube | In | It uses packaged scripts, and we found no Google policy against blocking ads. It does not download video or get past a paywall |
| Closing full-page boxes | In, off by default | Not tested enough on real sites to turn on |
| On-device ad review | In, manual | Marked experimental; uses Chrome's own model |

## What a store install cannot show

Chrome tells an extension which rule blocked a request only when it is loaded from a folder. In a store install:

- the toolbar count works, and so does blocking;
- the list of blocked addresses is empty;
- the weekly "blocked" and "dangerous sites" counts stay at zero;
- Flypaper cannot loosen a block by itself when a page breaks, so turning the site off is the fix.

The popup, the privacy report and the screenshots must not show those zeros or promise automatic fixes. This was read in
the code (`browser/worker/match-log.js`, `browser/background-chrome.js`) and seen with the call removed from a test
copy. It has not been seen in a real store install.

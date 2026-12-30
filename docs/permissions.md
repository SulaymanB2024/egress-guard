# Extension permissions

Every permission the browser extension asks for, the feature that needs it, and what goes without it.
`tests/browser/permissions.test.cjs` compares these tables with the manifests: a permission added, moved or removed
without its row here fails the suite. Warnings were read from Chrome 159 with
`chrome.management.getPermissionWarningsByManifest`, not from memory.

The Chrome Web Store copy asks for the same permissions except `nativeMessaging`, because it has no link to the Mac app.

## Chrome: before and after (Dec 29, 2026)

| | 0.12.2 | Now |
| --- | --- | --- |
| Required permissions | 12 | 8 |
| Optional, asked for on first use | 2 | 5 |
| Removed | | `declarativeNetRequestFeedback` |
| Warnings at install | "Read and change all your data on all websites", "Modify data you copy and paste" | "Read and change all your data on all websites" |

## Chrome: required

"Own warning" is what Chrome would say about the permission alone. With site access granted, only the site warning shows.

| Permission | Feature | Calls | Without it | Own warning |
| --- | --- | --- | --- | --- |
| `declarativeNetRequest` | All network blocking: lists, your rules, modes, pauses; naming the rule behind a block | `updateDynamicRules`, `updateSessionRules`, `updateEnabledRulesets`, `testMatchOutcome` | Nothing is blocked | Block content on any page |
| `storage` | Rules, modes and settings; the per-tab log; learning | `storage.local`, `storage.session` | Nothing you set is kept | None |
| `alarms` | Ends pauses and timed exceptions; hourly recovery and learning | `alarms.create`, `alarms.onAlarm` | A pause could outlast its 15 minutes | None |
| `cookies` | Removes tracking cookies as they are set; checks what a cookie prompt saved; bounce cleanup | `cookies.onChanged`, `cookies.remove`, `cookies.getAll` | First-party tracking cookies stay | None |
| `contextMenus` | The "Copy clean link" entry in the link menu | `contextMenus.create`, `contextMenus.onClicked` | The entry cannot exist, so nothing could offer to turn it on | None |
| `scripting` | Cookie prompts, YouTube script defences, your own hiding rules, reading a site's origins before a reset, closing boxes you didn't open | `scripting.executeScript`, `scripting.insertCSS`, `scripting.registerContentScripts` | Those five stop | None |
| `webNavigation` | Prepares a site's rules before its page loads; tells a reload from a visit; places cookie-prompt scripts in the right document | `webNavigation.onBeforeNavigate`, `webNavigation.onCommitted`, `webNavigation.getFrame` | Pages restored from the back/forward cache go unseen; reloads no longer count as breakage | Read your browsing history |
| `webRequest` | Watches, never changes, requests: learning trackers, the blocked log, bounce tracking | `webRequest.onSendHeaders`, `webRequest.onErrorOccurred`, `webRequest.onBeforeRedirect` | No learning and no list of what was blocked | None |
| `http://*/*`, `https://*/*` | Page hiding and script defences; cleaned links; stand-in scripts; header and cookie rules; the warning page | `content_scripts`, and every redirect or header rule | See "Without site access" | Read and change all your data on all websites |

## Chrome: optional

Asked for by the click that needs them (`browser/worker/optional.js`). An install that already held one keeps it after
the update and is not asked again.

| Permission | Feature | Calls | Without it | Own warning |
| --- | --- | --- | --- | --- |
| `browsingData` | Site reset; clearing a site's old workers when you pick Strict or No scripts | `browsingData.remove` | Those two report that they could not clear | None, so Chrome grants it without a prompt |
| `clipboardWrite` | "Copy clean link" writes the clipboard | `execCommand` | Declined: nothing is copied, and the next use asks again | Modify data you copy and paste |
| `offscreen` | The hidden extension page that does the copy, so the site never sees it. A copy made in the page itself fails on `http://` sites and wherever the site forbids it | `offscreen.createDocument` | As above | None |
| `nativeMessaging` | Reads the Mac app's protection state | `runtime.sendNativeMessage` | The extension does not know whether the Mac app is running | Communicate with cooperating native applications |
| `privacy` | Chrome's own privacy settings, on their settings page | `privacy.websites`, `privacy.network` | Those switches are unavailable | Change your privacy-related settings |

## Removed

`declarativeNetRequestFeedback` listed what was blocked on a tab. The worker now sees the block through `webRequest` and
asks `testMatchOutcome` which rule did it (`browser/worker/match-log.js`). Both logs ran side by side in one Chrome with
the full lists: 120 of 124 entries matched on 12 live sites, 37 of 37 on 8 sites in Strict, and nothing extra appeared.
What differs is the log, never the blocking:

- Three of the four were one ad-block recovery script blocked by a header in its reply. The 15 rules that block this
  way are not named in the log.
- The fourth was one link cleaned by two rules in a row. It now counts as one cleaned link, not two.

Chrome offers `testMatchOutcome` to unpacked builds only, as it did the old event. A packed build shows the toolbar count.

## Without site access

Chrome applies block and allow rules without site access. Redirect and header rules need it. Since Chrome 158 a rule
that lacks access is skipped, so a plain block below it still acts. In the full build of Dec 29:

| Works | Lost |
| --- | --- |
| 33,442 of 35,321 packaged rules, including every tracker, disguised-tracker and threat domain; your block and allow rules | 1,879 rules: 804 that clean addresses, 35 that skip link trackers, 932 that answer a request with a stand-in, 36 that show the warning page (the threat is still blocked), 72 that change headers |
| The toolbar count | Page hiding, script defences, cookie removal, cookie prompts, learning, the list of what was blocked |

These figures come from counting the built rules. The effect on live pages has not been measured.

## Firefox

| Permission | Feature |
| --- | --- |
| `webRequest`, `webRequestBlocking` | Cancels matching requests before they are sent |
| `storage` | Rules and exceptions |
| `alarms` | Ends timed rules |
| `http://*/*`, `https://*/*` | Page hiding, and applying rules to pages |

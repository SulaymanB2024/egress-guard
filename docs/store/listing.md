# Chrome Web Store listing

Paste-ready text for each field. Draft until Sulayman approves it.

## Store listing tab

**Name:** Flypaper

**Summary** (from the manifest):

> Blocks ads, trackers and dangerous sites. One click turns it off for a site that breaks. Nothing you do is sent to us.

**Description:**

> Flypaper blocks ads, trackers and dangerous sites.
>
> It works as soon as you install it. There is no account and nothing to set up.
>
> WHAT IT DOES
> • Blocks ads and the empty spaces they leave
> • Blocks companies that follow you from site to site
> • Stops known malware sites and shows a warning first
> • Answers cookie prompts with "reject"
> • Removes tracking codes from links
>
> IF A SITE BREAKS
> Open Flypaper and turn it off for that site. The page reloads, and Flypaper stays off there until you turn it back on. Known malware sites stay blocked.
>
> YOUR DATA
> Flypaper sends nothing about you to us or anyone else. Its block lists come inside the extension.
>
> It keeps no list of the sites you visit. Your settings, and the sites you turned off, stay on your computer.
>
> WHY CHROME ASKS FOR ACCESS TO ALL SITES
> Ads and trackers can be on any site, so Flypaper has to work on every site.
>
> Flypaper is open source: github.com/SulaymanB2024/egress-guard

**Category:** Privacy & Security. **Language:** English.

**Homepage URL:** https://github.com/SulaymanB2024/egress-guard

**Support URL:** https://github.com/SulaymanB2024/egress-guard/issues

**Mature content:** No.

**Images:** icon `docs/store/icons/128.png`; screenshots `images/1-blocks-ads.png`, `images/2-one-click.png` and
`images/3-warns-you.png` (1280x800); small tile `images/tile-440x280.png`. All are made from the packaged extension on
made-up pages by `node scripts/store-shots.mjs PACKAGE.zip`. Run it again when the popup changes.

## Privacy tab

**Single purpose:**

> Flypaper blocks ads, trackers and dangerous sites on the pages you visit.

**Permission reasons:**

| Permission | Reason to paste |
| --- | --- |
| `declarativeNetRequest` | Blocks requests to ads, trackers and dangerous sites using the lists inside the extension and the person's own rules. |
| `storage` | Saves the person's settings, their own rules and the sites they turned off, on their computer. |
| `alarms` | Ends a 15-minute pause and other timed exceptions on time. |
| `cookies` | Removes known tracking cookies and checks that a cookie prompt saved the person's "reject" answer. |
| `contextMenus` | Adds "Copy clean link" to the link menu, which copies a link without its tracking codes. |
| `scripting` | Runs scripts packaged in the extension that answer cookie prompts, hide ad spaces and apply the person's own hiding rules. |
| `webNavigation` | Applies the right settings for a site before its page loads, and tells a reload from a new visit. |
| `webRequest` | Watches requests without changing them, to recognize trackers and redirects through tracking sites. |
| Site access (`http://*/*`, `https://*/*`) | Ads and trackers can be on any site. Access is needed to hide ad spaces, clean links, remove tracking cookies and show the warning page. |
| `browsingData` (optional) | Clears one site's stored data when the person asks to reset that site or picks a stricter mode for it. |
| `clipboardWrite` (optional) | Copies the cleaned link when the person picks "Copy clean link". |
| `offscreen` (optional) | Holds the hidden extension page that copies the cleaned link, so the website cannot see it. |
| `privacy` (optional) | Changes Chrome's own privacy settings when the person chooses them on the extension's settings page. |

**Remote code:** No. Every script and block list is inside the package.

**Data use:** "I do not collect any user data", with no category ticked. Nothing leaves the browser and no list of
visited sites is kept. What stays on the person's computer is their own settings, which the privacy policy lists.
Google's pages do not define "collect" for these boxes, so read the dashboard's own wording before submitting. If it
counts data that never leaves the computer, tick **Web history**, because the settings name sites a person changed.

**Certifications:** the code supports these three. Sulayman ticks them, because they are his statements.

- Data is not sold or transferred to third parties.
- Data is not used for anything unrelated to blocking ads, trackers and dangerous sites.
- Data is not used to judge credit or for lending.

**Privacy policy URL** (works once this branch is on main):
https://github.com/SulaymanB2024/egress-guard/blob/main/docs/store/privacy-policy.md

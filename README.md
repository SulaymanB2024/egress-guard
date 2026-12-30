# Flypaper

Flypaper blocks ads and trackers in Chrome. Open the shield to see what each site tried to load. Blocking and browser learning run on your computer.
It was called Egress Guard until December 2026; the repository and the `egress-guard` command keep that name.

[Install in Chrome](#install-in-chrome) · [Download the Chrome ZIP for v0.12.2](https://github.com/SulaymanB2024/egress-guard/releases/download/v0.12.2/egress-guard-chrome-0.12.2.zip)

- **Blocks ads and trackers** before they load, from well-known public block lists.
- **Says no to cookie prompts** for you, then checks the site kept your answer.
- **Takes tracking out of links**, including the click trackers in marketing email.
- **Learns new trackers** from what sites actually send, on your computer. A new one is watched for a week before
  anything is blocked, and undone if a site breaks.
- **Shows you what it stopped** on each site, in plain words, with one click to pause it if a site misbehaves.

Flypaper is free and open source (MIT). The screenshots below show [v0.12.2](https://github.com/SulaymanB2024/egress-guard/releases/tag/v0.12.2). Changes on the main branch may arrive in a later download.

![Chrome popup and first-run page using a synthetic example](https://raw.githubusercontent.com/SulaymanB2024/egress-guard/v0.12.2/docs/design/review/current/product-overview.png)

[Popup at 390 px](https://github.com/SulaymanB2024/egress-guard/blob/v0.12.2/docs/design/review/current/popup-after-390-light.png) · [Welcome page at 1440 px](https://github.com/SulaymanB2024/egress-guard/blob/v0.12.2/docs/design/review/current/welcome-after-1440.png)

## Install in Chrome

You need Chrome 145 or newer on a Mac, Windows or Linux computer. It takes about two minutes.

1. **Download** `egress-guard-chrome-<version>.zip` from the
   [latest release](https://github.com/SulaymanB2024/egress-guard/releases), then double-click it to unzip.
   Move the folder somewhere it can stay, such as your Documents folder: Chrome runs it from there.
2. **Open** `chrome://extensions` (type it into Chrome's address bar and press Return).
3. **Turn on Developer mode** with the switch in the top-right corner.
4. **Click Load unpacked** and choose the folder you unzipped.

A welcome page checks that the block lists are on and shows how to pin the shield. Protection is ready to use;
optional choices are under **Settings**.

Flypaper is not in the Chrome Web Store, so Chrome loads it this way. Chrome may remind you at startup that a
developer-mode extension is installed; that is expected.

## Using it

Click the shield in Chrome's toolbar on any site:

- **The number** is what was blocked on this page. Below it, what was stopped and why: trackers, ads, cookie
  prompts, tracking links.
- Cards a page labels **Promoted**, **Sponsored**, **Ad**, **Paid content** and similar are hidden and the grid closes
  up. Unlabelled affiliate links and a site's own promotions are left alone. Turning ad hiding off for the site,
  **Restore this page**, pausing or site repair brings the cards back.
- If you see **Fix this site** in Chrome, try it before pausing. **Start site repair** keeps unfamiliar link details
  and reveals items automatically classified as ads. It leaves ad lists, known tracker blocking, fingerprint rules and
  your own hides in place. It won't reload a form. It lasts up to ten minutes on the exact HTTPS origin in this tab.
  Select **End site repair** to undo it sooner. Leaving the origin ends it too. A site refusal or a DNS or proxy block
  needs separate diagnosis. This control is in the source build and may be missing from your installed version.
- **Pause** relaxes protection on the site across tabs for 15 minutes and reloads this page. In builds with site repair,
  look under **Details & settings**. Malware and phishing blocking stays on.
- **Details & settings** opens the protection levels, activity, and learned trackers. Each learned tracker has an **Allow** action.

If a site is dangerous (on a malware or phishing list), Chrome shows Flypaper's warning page instead of loading it.

## Update or remove

- **Update:** download the new zip, replace the files in the same folder, then click the reload arrow on Flypaper
  in `chrome://extensions`. Your settings and learned trackers are kept.
- **Remove:** click **Remove** on Flypaper in `chrome://extensions`. Nothing is left behind.

## What stays private

The block lists ship inside the extension; nothing is looked up online while you browse. What Flypaper counts and
learns stays in your Chrome profile. Optional sharing with the Mac learner uses a separately registered native
messaging host for your exact extension ID, after you connect it in Settings. Aggregates never use the system proxy.
Common path identifiers are redacted before storage; query and cookie values are not included.

Domain learning also runs locally by default. Optional external DNS enrichment requires permission for each exact
hostname, excludes known private destinations and internal namespaces before lookup, and supports your chosen HTTPS
resolver or `--no-enrichment`. Block-list updates download public lists. See the [data flow and setup](docs/privacy-data-flow.md).

Flypaper blocks listed fingerprinting vendors. It does not make a browser anonymous: remaining fingerprint
surfaces can link visits, and some cache identifiers survive cookie clearing. See the [tested limits](docs/browser-companion-limits.md).

## Protect the whole Mac (optional)

Flypaper also includes a local proxy for macOS that filters other apps, with a private control dashboard. It
needs Python and some comfort with the Terminal. See the
[technical overview](docs/technical-overview.md#install-on-macos) for installation, the full feature list, every
block reason and the known limits.

[os/macos](os/macos/README.md) adds two Chrome policies that block third-party cookies and Chrome's reporting to
Google, and change nothing a page can read.

## For developers

- Build the companion from source and choose its block lists: [browser companion](docs/browser-companion.md).
- Package a release build for the steps above: `node scripts/package-companion.mjs` (after
  `node scripts/build-browser.mjs --redistributable`; see [filter-list coverage](docs/filter-list-coverage.md) and the notices).
- Design system and the principles we build by: [docs/design](docs/design/DESIGN.md),
  [principles](docs/design/principles.md).
- Tests: `node --test tests/browser/*.test.{cjs,mjs}` and `node tests/browser/chrome-headless.mjs`.
- [Contributing](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md), [security policy](SECURITY.md),
  [third-party notices](THIRD_PARTY_NOTICES.md). Bugs and ideas go in [issues](https://github.com/SulaymanB2024/egress-guard/issues).

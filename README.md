# Flypaper

Flypaper blocks ads, trackers and dangerous sites in Chrome. Everything runs on your computer. It is free and open
source (MIT).

![The popup before and after turning Flypaper off on one site](docs/store/images/2-one-click.png)

- **Blocks ads and trackers** before they load, from well-known public block lists.
- **Stops known malware and phishing sites** and shows a warning page instead.
- **Answers cookie prompts** with "reject", then checks the site kept your answer.
- **Takes tracking out of links**, including the click trackers in marketing email.
- **Learns new trackers** from what sites send, on your computer. A new one is watched for a week before anything is
  blocked, and undone if a site breaks.

## Install in Chrome

You need Chrome 145 or newer on a Mac, Windows or Linux computer.

1. Download `egress-guard-chrome-<version>.zip` from the
   [latest release](https://github.com/SulaymanB2024/flypaper/releases/latest) and unzip it. Move the folder somewhere
   it can stay: Chrome runs it from there.
2. Open `chrome://extensions` and turn on **Developer mode** in the top-right corner.
3. Click **Load unpacked** and choose the folder.

A welcome page checks that the block lists are on.

**Update:** replace the files in that folder with the new ones, then click the reload arrow on Flypaper in
`chrome://extensions`. Your settings are kept. **Remove:** click **Remove** there.

## Use it

Click Flypaper in Chrome's toolbar. The number on its button counts what was blocked on the page.

- **Turn off on this site** reloads a broken page without blocking, until you turn it back on. **Only 15 minutes** does
  the same for a short time. Known malware and phishing sites stay blocked either way.
- **What was blocked** lists each address and the reason.
- **Options** has the strength for each site, cookie prompts, pop-up boxes, a weekly report and learned trackers.

## Privacy

Block lists ship inside the extension; nothing is looked up online while you browse. What Flypaper counts and learns
stays in your Chrome profile. See the [data flow](docs/privacy-data-flow.md) and the
[permissions](docs/permissions.md).

Flypaper does not make a browser anonymous. Some fingerprinting and cache identifiers remain; the
[limits](docs/browser-companion-limits.md) list what was tested.

## Filter the whole Mac (optional)

A local proxy for macOS filters other apps too, with a private dashboard. It needs Python and the Terminal. Start with
the [technical overview](docs/technical-overview.md#install-on-macos). The command and package are still named
`egress-guard`, Flypaper's earlier name.

## Code

| Folder | What is in it |
| --- | --- |
| [`browser/`](browser) | The Chrome and Firefox extension. `core/` is shared logic, `worker/` the background modules |
| [`src/egress_guard/`](src/egress_guard) | The local proxy, its command line and web dashboard (Python) |
| [`learn/`](learn) | Offline learning: label history, models and backtests |
| [`macos/`](macos) | The Mac dashboard, Chrome policies and the input shaper |
| [`lab/`](lab) | Measures tracking and speed in throwaway browsers |
| [`scripts/`](scripts) | Build, package and audit tools |
| [`tests/`](tests) | Python tests, extension tests in `browser/`, real-browser checks in `browser/native/` |
| [`docs/`](docs) | How each part works |

Build the extension and run its tests (Node 20 or newer):

```sh
node scripts/build-browser.mjs
node --test tests/browser/*.test.{cjs,mjs}
```

More: [architecture](docs/architecture.md) · [building the extension](docs/browser-companion.md) ·
[block lists](docs/filter-list-coverage.md) · [learning](docs/learning-system.md) · [design](docs/design/README.md) ·
[releasing](docs/releasing.md) · [contributing](CONTRIBUTING.md) · [security](SECURITY.md) ·
[third-party notices](THIRD_PARTY_NOTICES.md)

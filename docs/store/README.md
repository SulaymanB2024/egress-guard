# The Chrome Web Store copy

| File | What it is |
| --- | --- |
| [listing.md](listing.md) | Every field of the store page |
| [privacy-policy.md](privacy-policy.md) | The public privacy policy |
| [review.md](review.md) | The package checked against Google's rules |
| `images/` | Screenshots and tile for the store page, made by `scripts/store-shots.mjs` |
| `icons/`, `GPL-3.0.txt` | Copied into the package |

## Build it

The store gives Flypaper its own extension id. The warning page and link cleaning are reached through rules that name
that id, so the final build needs the store's public key.

1. Refresh the block lists into a folder (`FEEDS` below).
2. Build a draft and upload it without submitting it. Its id is a throwaway.
   `node scripts/package-store.mjs --draft --feeds FEEDS --out .cache/store-out`
3. In the Developer Dashboard open Package, then View public key, and save it to a file.
4. Build the real package.
   `node scripts/package-store.mjs --key KEYFILE --feeds FEEDS --out .cache/store-out`
5. Test that exact file, then upload it. The receipt beside the zip holds its SHA-256 and id.
   `node tests/browser/chrome-store.mjs PACKAGE.zip`

The uploaded manifest has no `key`: Google does not say whether one is accepted. The test puts the key back, and
nothing else, so Chrome gives the package its store id.

Each upload needs a higher version number than the last one.

## How it differs from a local build

| Difference | Why |
| --- | --- |
| Peter Lowe's list and Phishing Army are left out | Their terms do not clearly allow us to pass them on |
| No learned addresses from this Mac | They come from one person's browsing |
| No `nativeMessaging`, so no link to the Mac app | The store cannot install or review the app |
| Learning is left out: its files are not in the package | It keeps a list of visited sites |
| Its own description, icons and `licenses/` folder | The store and the list licences require them |

Closing full-page boxes is off by default in both builds.

Settings do not move from a local install to the store install: Chrome treats them as two extensions.

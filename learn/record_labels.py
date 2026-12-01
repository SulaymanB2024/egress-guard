"""Record today's membership of every local label feed into the shared store (learn/store.py).

Run once a day after the feeds refresh: python3 -B -m learn.record_labels [--feeds DIR] [--guard-lists DIR].
The first run of a feed is its baseline; later runs record only the domains added and removed.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from learn import store

DNS_FEEDS = Path("~/Projects/CodexWork/egress-guard-dns/feeds").expanduser()
GUARD_LISTS = Path("~/Library/Application Support/egress-guard/blocklists").expanduser()

# (source, kind, directory key, file name). "mixed" feeds hold both ads and trackers.
SOURCES = (
    ("oisd-big", "mixed", "dns", "oisd-big.domains"),
    ("adguard-dns", "mixed", "dns", "adguard-dns.domains"),
    ("easyprivacy", "tracker", "dns", "easyprivacy.domains"),
    ("hagezi-popupads", "ad", "dns", "hagezi-popupads.domains"),
    ("hagezi-native-amazon", "tracker", "dns", "hagezi-native-amazon.domains"),
    ("hagezi-native-apple", "tracker", "dns", "hagezi-native-apple.domains"),
    ("hagezi-native-samsung", "tracker", "dns", "hagezi-native-samsung.domains"),
    ("hagezi-native-tiktok", "tracker", "dns", "hagezi-native-tiktok.extended.domains"),
    ("hagezi-native-winoffice", "tracker", "dns", "hagezi-native-winoffice.domains"),
    ("hagezi-tif-full", "malware", "dns", "hagezi-tif-full.threat"),
    ("phishing-army", "phishing", "dns", "phishing-army.threat"),
    ("urlhaus", "malware", "dns", "urlhaus-filter.threat"),
    ("hagezi-pro.plus", "mixed", "guard", "hagezi-pro.plus.txt"),
    ("adguard-cname-trackers", "tracker", "guard", "adguard-cname-trackers.exact"),
    ("adguard-cname-ads", "ad", "guard", "adguard-cname-ads.exact"),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--feeds", type=Path, default=DNS_FEEDS)
    parser.add_argument("--guard-lists", type=Path, default=GUARD_LISTS)
    args = parser.parse_args(argv)
    dirs = {"dns": args.feeds, "guard": args.guard_lists}
    db = store.connect()
    missing = 0
    for source, kind, where, name in SOURCES:
        path = dirs[where] / name
        if not path.is_file():
            print(f"missing {path}")
            missing += 1
            continue
        r = store.record_snapshot(db, source, kind, path.read_text(errors="ignore").splitlines())
        print(f"{source:26s} {r['entries']:>9,}  " + ("baseline" if r["baseline"] else f"+{r['added']} -{r['removed']}"))
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())

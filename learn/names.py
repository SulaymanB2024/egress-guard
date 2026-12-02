"""Host name helpers shared by the label history, benign set and backtest: normalising, registrable domains (the
"owner" unit that evaluation groups by) and parsing the list formats the labels come from.

The registrable domain is the public suffix plus one label (example.co.uk for a.b.example.co.uk), computed from the
Public Suffix List the browser companion already ships (browser/vendor/public_suffix_list.dat, MPL-2.0), so no
network and no third-party package is needed. Private suffixes (github.io, cloudfront.net) are included on purpose:
each tenant of a shared platform is its own owner. Override the file with $EGRESS_PSL. Standard library only.
"""
from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path

PSL_FILE = Path(__file__).resolve().parents[1] / "browser" / "vendor" / "public_suffix_list.dat"

_MAX_LABELS = 8  # no rule in the list has more labels than this (checked by the tests)
HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$")
# ||host^ with the options that still mean "block this whole host": $important and, when third_party is allowed,
# $third-party / $3p. Anything else (path, $domain=, resource types) is not a host-wide rule.
_RULE = re.compile(r"^(@@)?\|\|([a-z0-9._-]+)\^(?:\|)?(?:\$([a-z0-9,~=_-]+))?$")
_BLOCK_OPTIONS = {"important", "third-party", "3p", "all"}
_ALLOW_OPTIONS = {"important", "document", "doc", "all", "elemhide", "generichide", "genericblock"}


def normalize(host: str) -> str:
    return host.strip().lower().rstrip(".")


def is_ip(host: str) -> bool:
    return host.replace(".", "").isdigit() or ":" in host


@lru_cache(maxsize=1)
def _rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    path = Path(os.environ["EGRESS_PSL"]) if os.environ.get("EGRESS_PSL") else PSL_FILE
    exact, wild, exceptions = set(), set(), set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("//"):
            continue
        if line.startswith("!"):
            exceptions.add(line[1:])
        elif line.startswith("*."):
            wild.add(line[2:])
        else:
            exact.add(line)
    return frozenset(exact), frozenset(wild), frozenset(exceptions)


def public_suffix(host: str) -> str:
    """The longest public suffix of host (the prevailing rule of the PSL algorithm, "*" when nothing matches)."""
    exact, wild, exceptions = _rules()
    labels = host.split(".")
    n = len(labels)
    best = 1  # the default rule "*": the last label
    for k in range(1, min(n, _MAX_LABELS) + 1):
        candidate = ".".join(labels[-k:])
        if candidate in exceptions:
            return ".".join(labels[-(k - 1):]) if k > 1 else labels[-1]
        if candidate in exact or (k > 1 and ".".join(labels[-(k - 1):]) in wild):
            best = k
    return ".".join(labels[-best:])


def registrable(host: str) -> str:
    """The owner unit: public suffix plus one label. A host that is itself a suffix, an IP address or one label comes
    back unchanged."""
    host = normalize(host)
    if "." not in host or is_ip(host):
        return host
    suffix = public_suffix(host)
    if host == suffix:
        return host
    rest = host[: -len(suffix) - 1] if suffix and host.endswith("." + suffix) else host
    return rest.rsplit(".", 1)[-1] + "." + suffix if suffix else host


def parents(host: str) -> list[str]:
    """host and every ancestor name down to (not including) the bare last label: a.b.c -> [a.b.c, b.c]."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def parse_plain(text: str) -> set[str]:
    """One host per line, '#' comments, optional '*.' prefix, hosts-file lines, no IP addresses."""
    out = set()
    for line in text.splitlines():
        value = line.split("#", 1)[0].strip().lower()
        if " " in value or "\t" in value:  # hosts-file form: "0.0.0.0 host"
            value = value.split()[-1]
        if value.startswith("*."):
            value = value[2:]
        value = value.rstrip(".")
        if HOST.match(value) and not is_ip(value):
            out.add(value)
    return out


def parse_adblock(text: str, *, third_party: bool = True) -> tuple[set[str], set[str]]:
    """Host-wide rules of an Adblock-syntax list: (blocked hosts, excepted hosts).

    ||host^ (and ||host^$important, and with third_party=True ||host^$third-party) block the whole host; @@||host^
    with no options, or only whole-site ones ($document, $important, ...), allow it. Path rules, $domain= and
    resource-type rules are not host-wide and are ignored, so every host returned is something DNS could act on.
    """
    blocks, allows = set(), set()
    allowed_block = _BLOCK_OPTIONS if third_party else {"important"}
    for raw in text.splitlines():
        m = _RULE.match(raw.strip().lower())
        if not m:
            continue
        exception, host, options = m.group(1), m.group(2), m.group(3)
        if not HOST.match(host) or is_ip(host):
            continue
        names = set(options.split(",")) if options else set()
        if exception:
            if names <= _ALLOW_OPTIONS:
                allows.add(host)
        elif names <= allowed_block:
            blocks.add(host)
    return blocks, allows

"""Name-only features for the domain learner: registrable domain, lexical shape, telemetry words, DGA-likeness and
look-alikes of the sites this Mac uses. Standard library only (the nightly job runs on the system Python).

Everything here depends on the name alone, so it is point-in-time by construction.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]
PSL_FILE = ROOT / "browser" / "vendor" / "public_suffix_list.dat"
CONFUSABLES_FILE = Path(__file__).resolve().parent / "data" / "confusables-ascii.json"
HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$")

# Words that name telemetry, measurement or advertising endpoints, matched against whole tokens of a label
# (labels split on "." "-" "_" and digits). Kept short and specific: "log" or "api" alone would match half the web.
TELEMETRY_WORDS = frozenset("""
metric metrics collect collector collectors pixel pixels event events ecs tracing trace traces telemetry beacon beacons
analytics analytic stats stat statistic statistics insight insights measure measurement track tracker tracking trk
logs logging logger logx rum apm crash crashes crashlytics diag diagnostics ping pings counter hit hits sgtm gtm tag
tags tagging tagmanager fingerprint fp identify identity-sync usersync sync cm match matching cookiesync datacollector
monitor monitoring perf performance report reports reporting sentry bugsnag heartbeat clicks click clk impression
impressions imp imps survey feedback optimizely experiment experiments abtest ab segment amplitude mixpanel heap
""".split())
AD_WORDS = frozenset("""
ad ads adv advert adverts advertising adserver adservice adsystem adnxs adx adtech bid bidder bidding rtb ssp dsp
banner banners promo promos sponsor sponsored affiliate affiliates aff partner partners popunder popup pop doubleclick
syndication creative creatives prebid header-bidding vast vpaid preroll ima adtrack admob mopub smartad openx pubmatic
""".split())
TOKEN_SPLIT = re.compile(r"[.\-_0-9]+")
VOWELS = set("aeiouy")


# ---------------------------------------------------------------- registrable domain (Public Suffix List, MPL-2.0)

class PublicSuffixList:
    """eTLD+1 from the PSL file the browser companion already vendors (private section included, so github.io
    sites count as separate owners). IDN rules are matched in their punycode form."""

    def __init__(self, path: Path = PSL_FILE):
        self.rules: set[str] = set()
        self.wild: set[str] = set()
        self.exceptions: set[str] = set()
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip().split()[0] if raw.strip() else ""
            if not line or line.startswith("//"):
                continue
            line = _to_ascii(line.lower())
            if line.startswith("!"):
                self.exceptions.add(line[1:])
            elif line.startswith("*."):
                self.wild.add(line[2:])
            else:
                self.rules.add(line)

    def suffix_len(self, labels: list[str]) -> int:
        """Number of labels in the public suffix of a host split into labels."""
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exceptions:
                return len(labels) - i - 1
            if cand in self.rules:
                return len(labels) - i
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wild:
                return len(labels) - i
        return 1  # unknown TLD: the last label

    def registrable(self, host: str) -> str:
        labels = host.split(".")
        n = self.suffix_len(labels)
        return ".".join(labels[-(n + 1):]) if len(labels) > n else host

    def split(self, host: str) -> tuple[str, str, str]:
        """(subdomain part, registrable label, public suffix); e.g. a.b.example.co.uk -> ("a.b", "example", "co.uk")."""
        labels = host.split(".")
        n = min(self.suffix_len(labels), len(labels) - 1)
        suffix = ".".join(labels[-n:]) if n else ""
        sld = labels[-(n + 1)] if len(labels) > n else ""
        sub = ".".join(labels[:-(n + 1)]) if len(labels) > n + 1 else ""
        return sub, sld, suffix


def _to_ascii(name: str) -> str:
    try:
        return name.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return name


_PSL: PublicSuffixList | None = None


def psl() -> PublicSuffixList:
    global _PSL
    if _PSL is None:
        _PSL = PublicSuffixList()
    return _PSL


def norm_host(host: str | None) -> str:
    """Lowercase, no trailing dot, no port; empty if it is not a plausible DNS name (IP literals included)."""
    h = (host or "").strip().lower()
    if h.startswith("[") or h.count(":") > 1:
        return ""
    h = h.split(":")[0].rstrip(".")
    if not HOST_RE.match(h) or re.fullmatch(r"[0-9.]+", h):
        return ""
    return h


def ancestors(host: str) -> list[str]:
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


# ---------------------------------------------------------------- lexical shape

def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def max_run(s: str, chars: set[str]) -> int:
    best = run = 0
    for ch in s:
        run = run + 1 if ch in chars else 0
        best = max(best, run)
    return best


CONSONANTS = set("bcdfghjklmnpqrstvwxz")
HEX_LABEL = re.compile(r"^[0-9a-f]{8,}$")
UUIDISH = re.compile(r"[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}")


def tokens(label: str) -> list[str]:
    return [t for t in TOKEN_SPLIT.split(label) if t]


def lexical(host: str) -> dict:
    sub, sld, suffix = psl().split(host)
    labels = host.split(".")
    sub_labels = sub.split(".") if sub else []
    body = host.replace(".", "")
    sub_tokens = [t for lab in sub_labels for t in tokens(lab)]
    sld_tokens = tokens(sld)
    all_tokens = sub_tokens + sld_tokens
    tel_sub = sum(t in TELEMETRY_WORDS for t in sub_tokens)
    ad_sub = sum(t in AD_WORDS for t in sub_tokens)
    return {
        "len": len(host),
        "labels": len(labels),
        "sub_depth": len(sub_labels),
        "sld_len": len(sld),
        "sub_len": len(sub),
        "max_label_len": max(len(x) for x in labels),
        "digit_ratio": sum(c.isdigit() for c in body) / max(1, len(body)),
        "hyphen_ratio": body.count("-") / max(1, len(body)),
        "sld_digit_ratio": sum(c.isdigit() for c in sld) / max(1, len(sld)),
        "sld_vowel_ratio": sum(c in VOWELS for c in sld) / max(1, len(sld)),
        "entropy": entropy(body),
        "sld_entropy": entropy(sld),
        "sub_entropy": entropy(sub.replace(".", "")),
        "sld_consonant_run": max_run(sld, CONSONANTS),
        "hex_labels": sum(bool(HEX_LABEL.match(x)) for x in labels),
        "uuid_like": int(bool(UUIDISH.search(host))),
        "numeric_labels": sum(x.isdigit() for x in labels),
        "tel_words": sum(t in TELEMETRY_WORDS for t in all_tokens),
        "ad_words": sum(t in AD_WORDS for t in all_tokens),
        "tel_sub": tel_sub,
        "ad_sub": ad_sub,
        "first_label_tel": int(any(t in TELEMETRY_WORDS for t in tokens(labels[0]))) if sub_labels else 0,
        "first_label_ad": int(any(t in AD_WORDS for t in tokens(labels[0]))) if sub_labels else 0,
        "sld_tel": int(any(t in TELEMETRY_WORDS for t in sld_tokens)),
        "sld_ad": int(any(t in AD_WORDS for t in sld_tokens)),
        "idn": int("xn--" in host),
        "suffix_labels": suffix.count(".") + 1 if suffix else 0,
    }


# ---------------------------------------------------------------- DGA-likeness (weak feature by design)

class BigramModel:
    """Character bigram language model of ordinary registrable labels. Its score (mean log-probability per bigram)
    is low for random-looking names. Research (RAID 2024) shows character models fail on dictionary DGAs, so this is
    one weak feature among many, never a decision on its own."""

    ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-^$"

    def __init__(self, counts: dict | None = None):
        self.counts: dict[str, int] = dict(counts or {})
        self.totals: dict[str, int] = {}
        for bg, n in self.counts.items():
            self.totals[bg[0]] = self.totals.get(bg[0], 0) + n

    @classmethod
    def fit(cls, labels: Iterable[str]) -> "BigramModel":
        counts: Counter = Counter()
        for lab in labels:
            s = "^" + lab + "$"
            counts.update(s[i:i + 2] for i in range(len(s) - 1))
        return cls(dict(counts))

    def score(self, label: str) -> float:
        if not label:
            return 0.0
        s = "^" + label + "$"
        v = len(self.ALPHABET)
        lp = 0.0
        for i in range(len(s) - 1):
            bg = s[i:i + 2]
            lp += math.log((self.counts.get(bg, 0) + 0.5) / (self.totals.get(bg[0], 0) + 0.5 * v))
        return lp / (len(s) - 1)

    def to_json(self) -> str:
        return json.dumps(self.counts, separators=(",", ":"), sort_keys=True)


# ---------------------------------------------------------------- look-alikes

def _load_confusables() -> dict[str, str]:
    try:
        return json.loads(CONFUSABLES_FILE.read_text(encoding="utf-8"))["map"]
    except (OSError, ValueError, KeyError):
        return {}


CONFUSABLES = _load_confusables()
# ASCII look-alikes inside plain names (dnstwist's homoglyph idea): each side reads as the other at a glance.
ASCII_GLYPHS = {"0": "o", "1": "l", "l": "1", "i": "l", "o": "0", "rn": "m", "m": "rn", "vv": "w", "w": "vv", "cl": "d",
                "d": "cl", "nn": "m", "q": "g", "g": "q", "u": "v", "v": "u", "5": "s", "s": "5", "3": "e", "e": "3"}
QWERTY = {
    "1": "2q", "2": "3wq1", "3": "4ew2", "4": "5re3", "5": "6tr4", "6": "7yt5", "7": "8uy6", "8": "9iu7", "9": "0oi8",
    "0": "po9", "q": "12wa", "w": "3esaq2", "e": "4rdsw3", "r": "5tfde4", "t": "6ygfr5", "y": "7uhgt6", "u": "8ijhy7",
    "i": "9okju8", "o": "0plki9", "p": "lo0", "a": "qwsz", "s": "edxzaw", "d": "rfcxse", "f": "tgvcdr", "g": "yhbvft",
    "h": "ujnbgy", "j": "ikmnhu", "k": "olmji", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk"}
LURE_WORDS = frozenset("""login signin sign secure security account accounts verify verification update support help
online app auth wallet pay payment billing service services customer client portal my web mail id confirm unlock
alert alerts notice official bank banking card cards rewards refund claim""".split())


def skeleton(label: str) -> str:
    """UTS #39-style skeleton of a label: punycode decoded, NFKD, confusables mapped to ASCII, marks dropped."""
    if label.startswith("xn--"):
        try:
            label = label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    out = []
    for ch in unicodedata.normalize("NFKD", label):
        if unicodedata.combining(ch):
            continue
        out.append(CONFUSABLES.get(ch, ch.lower()))
    return "".join(out)


def permutations(label: str) -> set[str]:
    """dnstwist-style typo permutations of a registrable label (not its TLD). Written from the dnstwist fuzzer
    descriptions (addition, bitsquatting, homoglyph, hyphenation, insertion, omission, repetition, replacement,
    transposition, vowel swap); no dnstwist code is used."""
    out: set[str] = set()
    n = len(label)
    alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
    for ch in alnum:
        out.add(label + ch)                                              # addition
    for i, ch in enumerate(label):
        for bit in range(8):                                             # bitsquatting
            flipped = chr(ord(ch) ^ (1 << bit))
            if flipped in alnum or flipped == "-":
                out.add(label[:i] + flipped + label[i + 1:])
        for near in QWERTY.get(ch, ""):
            out.add(label[:i] + near + label[i + 1:])                    # replacement
            out.add(label[:i] + near + label[i:])                        # insertion before
            out.add(label[:i + 1] + near + label[i + 1:])                # insertion after
        out.add(label[:i] + label[i + 1:])                               # omission
        out.add(label[:i] + ch + label[i:])                              # repetition
        if 0 < i < n:
            out.add(label[:i] + "-" + label[i:])                         # hyphenation
        if i + 1 < n:
            out.add(label[:i] + label[i + 1] + label[i] + label[i + 2:])  # transposition
        if ch in "aeiou":
            for v in "aeiou":
                out.add(label[:i] + v + label[i + 1:])                   # vowel swap
    for src, dst in ASCII_GLYPHS.items():                                # homoglyph (ASCII)
        start = label.find(src)
        while start != -1:
            out.add(label[:start] + dst + label[start + len(src):])
            start = label.find(src, start + 1)
    out.discard(label)
    return {p for p in out if p and not p.startswith("-") and not p.endswith("-")}


def edit_distance(a: str, b: str, cap: int = 3) -> int:
    """Damerau-Levenshtein (optimal string alignment), stopping early beyond cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


class LookalikeIndex:
    """Protected brands: the registrable domains this Mac uses most and its banks. A candidate is a look-alike when
    its registrable domain differs from the brand's and its label is a typo permutation, a confusable skeleton or a
    combination (brand plus a lure word) of the brand label, or the brand label sits in its subdomain part."""

    MIN_LABEL = 4  # shorter brand labels collide with ordinary words

    def __init__(self, brands: Iterable[str]):
        self.brands: dict[str, str] = {}  # label -> registrable
        for reg in brands:
            sub, sld, _ = psl().split(reg)
            if len(sld) >= self.MIN_LABEL and sld not in self.brands:
                self.brands[sld] = reg
        self.perm: dict[str, str] = {}
        for lab in self.brands:
            for p in permutations(lab):
                self.perm.setdefault(p, lab)
        self.skeletons = {skeleton(lab): lab for lab in self.brands}

    def match(self, host: str) -> dict:
        reg = psl().registrable(host)
        sub, sld, _ = psl().split(host)
        out = {"lookalike": 0, "lookalike_perm": 0, "lookalike_confusable": 0, "lookalike_combo": 0,
               "lookalike_sub": 0, "lookalike_dist": 4, "lookalike_brand": ""}
        if not sld or reg in self.brands.values():
            return out
        brand = None
        if sld in self.perm and sld not in self.brands:
            brand, out["lookalike_perm"] = self.perm[sld], 1
        sk = skeleton(sld)
        if sk != sld and sk in self.skeletons:
            brand, out["lookalike_confusable"] = self.skeletons[sk], 1
        parts = [t for t in re.split(r"[-_]", sld) if t]
        if len(parts) > 1:
            hits = [p for p in parts if p in self.brands]
            if hits and any(p in LURE_WORDS for p in parts):
                brand, out["lookalike_combo"] = hits[0], 1
        if sld in self.brands and reg != self.brands[sld]:
            brand, out["lookalike_combo"] = sld, 1                        # same label, other TLD
        if sub:
            # The brand's whole registrable name inside the subdomain part ("paypal.com.verify.example"), or its
            # label next to a lure word ("paypal-login.cdn.example"); a bare label there is usually a SaaS tenant.
            dotted = "." + sub + "."
            sub_tokens = set(re.split(r"[.\-_]", sub))
            for lab, breg in self.brands.items():
                if f".{breg}." in dotted or (lab in sub_tokens and sub_tokens & LURE_WORDS):
                    brand, out["lookalike_sub"] = lab, 1
                    break
        # Edit distance to the nearest brand is a feature only: on its own it matches ordinary words.
        if brand is None:
            out["lookalike_dist"] = min((edit_distance(sld, lab) for lab in self.brands
                                         if abs(len(lab) - len(sld)) <= 2), default=4) if len(sld) >= self.MIN_LABEL else 4
        else:
            out["lookalike_dist"] = 0 if (out["lookalike_combo"] or out["lookalike_sub"]) else min(
                edit_distance(sld, brand), edit_distance(sk, brand))
        if brand:
            out["lookalike"] = 1
            out["lookalike_brand"] = self.brands.get(brand, brand)
        return out

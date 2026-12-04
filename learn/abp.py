"""Adblock Plus network filters, enough to label request addresses with EasyPrivacy for the offline browser classifier.

Supported: `||domain` anchors, `|` start and end anchors, `^` separators, `*` wildcards, `@@` exceptions, `$third-party`
and `$~third-party` (and their 3p / 1p spellings), `$domain=a|~b` (the page's site). Resource-type options are kept but
not enforced (the telemetry knows a party's request types, not each path's). Skipped: cosmetic filters, regular-expression
filters, and filters whose options change a request instead of blocking it (removeparam, csp, redirect, ...), and page-level
exceptions ($document, $elemhide, ...). Matching uses a token index, as ad blockers do: each filter is filed under its
longest token that must appear whole in a matching address. Standard library only.
"""
from __future__ import annotations

import re
from pathlib import Path

TOKEN = re.compile(r"[a-z0-9%]{3,}")
RUN = re.compile(r"[a-z0-9%]+")
MODIFYING = {"removeparam", "queryprune", "csp", "redirect", "redirect-rule", "rewrite", "replace", "header", "permissions",
             "urltransform", "badfilter", "cname", "denyallow", "to", "method", "uritransform", "urlskip", "jsonprune", "hls",
             "removeheader", "empty", "mp4", "popup", "popunder", "inline-script", "inline-font", "webrtc", "websocket"}
PAGE_LEVEL = {"document", "doc", "elemhide", "ehide", "generichide", "ghide", "genericblock", "specifichide", "shide", "all"}


class Filter:
    __slots__ = ("text", "pattern", "exception", "third_party", "include", "exclude", "types", "_regex")

    def __init__(self, text: str, pattern: str, exception: bool, third_party, include, exclude, types):
        self.text, self.pattern, self.exception = text, pattern, exception
        self.third_party, self.include, self.exclude, self.types = third_party, include, exclude, types
        self._regex = None

    @property
    def regex(self) -> re.Pattern:
        if self._regex is None:
            self._regex = re.compile(to_regex(self.pattern), re.IGNORECASE)
        return self._regex


def to_regex(pattern: str) -> str:
    out = []
    if pattern.startswith("||"):
        out.append(r"^[a-z][a-z0-9+.-]*://(?:[^/?#]*\.)?")
        pattern = pattern[2:]
    elif pattern.startswith("|"):
        out.append("^")
        pattern = pattern[1:]
    end = pattern.endswith("|")
    if end:
        pattern = pattern[:-1]
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "^":
            out.append(r"(?:[^\w.%-]|$)")
        else:
            out.append(re.escape(ch))
    if end:
        out.append("$")
    return "".join(out)


def best_token(pattern: str) -> str | None:
    """The longest alphanumeric run that a matching address must contain whole (bounded by literal separators)."""
    body = pattern.lower()
    anchored = body.startswith("|")
    body = body.lstrip("|")
    best = None
    for m in RUN.finditer(body):
        start, end = m.span()
        token = m.group()
        if len(token) < 3:
            continue
        before = body[start - 1] if start > 0 else None
        after = body[end] if end < len(body) else None
        left_ok = (before is None and anchored) or (before is not None and before != "*")
        right_ok = (after is not None and after != "*") or (after is None and pattern.endswith("|"))
        if left_ok and right_ok and (best is None or len(token) > len(best)):
            best = token
    return best


def parse(line: str) -> Filter | None:
    text = line.strip()
    if not text or text.startswith(("!", "[")) or "##" in text or "#@#" in text or "#?#" in text or "#$#" in text or "#%#" in text:
        return None
    exception = text.startswith("@@")
    body = text[2:] if exception else text
    options = ""
    dollar = body.rfind("$")
    if dollar > 0 and not body.startswith("/"):
        body, options = body[:dollar], body[dollar + 1:]
    if not body or (body.startswith("/") and body.endswith("/") and len(body) > 1):
        return None  # regular-expression filter
    third_party, include, exclude, types = None, [], [], set()
    for raw in filter(None, options.split(",")):
        opt = raw.strip().lower()
        name, _, value = opt.partition("=")
        negated = name.startswith("~")
        name = name.lstrip("~")
        if name in MODIFYING:
            return None
        if name in ("third-party", "3p"):
            third_party = not negated
        elif name in ("first-party", "1p"):
            third_party = negated
        elif name in ("domain", "from"):
            for d in value.split("|"):
                (exclude if d.startswith("~") else include).append(d.lstrip("~"))
        elif name in PAGE_LEVEL:
            return None
        elif name not in ("important", "match-case", "strict1p", "strict3p"):
            types.add(name)
    if body in ("*", "") or len(body.replace("*", "")) < 3:
        return None
    return Filter(text, body, exception, third_party, include, exclude, types)


class Matcher:
    """Index of block and exception filters; `blocked(url, site, third_party)` says whether the list blocks the address."""

    def __init__(self, filters):
        self.block: dict[str | None, list[Filter]] = {}
        self.allow: dict[str | None, list[Filter]] = {}
        self.count = 0
        self.unparsed_exceptions = 0  # exception lines parse() skipped (from_text): they may lift what covering() cannot see
        for f in filters:
            if f is None:
                continue
            (self.allow if f.exception else self.block).setdefault(best_token(f.pattern), []).append(f)
            self.count += 1

    @classmethod
    def from_text(cls, text: str) -> "Matcher":
        lines = text.splitlines()
        matcher = cls(parse(line) for line in lines)
        matcher.unparsed_exceptions = sum(1 for line in lines if line.strip().startswith("@@") and parse(line) is None)
        return matcher

    @classmethod
    def from_file(cls, path: Path) -> "Matcher":
        return cls.from_text(Path(path).read_text(encoding="utf-8", errors="replace"))

    @staticmethod
    def _site_ok(f: Filter, site: str | None) -> bool:
        covers = lambda d: site is not None and (site == d or site.endswith("." + d))  # noqa: E731
        if f.include and not any(covers(d) for d in f.include):
            return False
        return not any(covers(d) for d in f.exclude)

    def _any(self, index: dict, tokens: list[str], url: str, site: str | None, third_party: bool) -> Filter | None:
        for key in [*tokens, None]:
            for f in index.get(key, ()):
                if f.third_party is not None and f.third_party != third_party:
                    continue
                if not self._site_ok(f, site):
                    continue
                if f.regex.search(url):
                    return f
        return None

    def match(self, url: str, site: str | None = None, third_party: bool = True) -> Filter | None:
        """The block filter that matches `url` on a page at `site`, unless an exception lifts it."""
        tokens = list(dict.fromkeys(TOKEN.findall(url.lower())))
        hit = self._any(self.block, tokens, url, site, third_party)
        if hit is None or self._any(self.allow, tokens, url, site, third_party):
            return None
        return hit

    def covering(self, host: str, path: str) -> Filter | None:
        """The list's own `||host+path^` filter, the exact rule browser/core/dnr.js compileLearnedUrl emits for a learned
        address (third-party subresources of every type on every site, the host's subdomains and the path's descendants
        included), when the list holds it with no $domain and no type options and no exception filter could lift any
        request in that scope. Else None. Conservative on purpose: a source filter broader or narrower than the emitted
        one (an end anchor, a full URL, another host), any exception not anchored to an unrelated host, and any exception
        line the parser skipped (regular expressions, page-level options) hold it."""
        want = f"||{host}{path}^".lower()
        hit = next((f for f in self.block.get(best_token(want), ()) if f.pattern.lower() == want and f.third_party is not False
                    and not f.include and not f.exclude and not f.types), None)
        if hit is None or self.unparsed_exceptions or any(self._may_overlap(f, host) for index in self.allow.values() for f in index):
            return None
        return hit

    @staticmethod
    def _may_overlap(f: Filter, host: str) -> bool:
        """Whether exception `f` might apply somewhere under `||host`: unless it is first-party only or anchored to a
        host that is neither `host`, one of its parent domains, nor one of its subdomains, assume it might."""
        if f.third_party is False:
            return False
        m = re.match(r"^(?:\|\||\|https?://)([a-z0-9.-]+)(?=[/^:|?]|$)", f.pattern.lower())
        if not m:
            return True
        anchor = m.group(1)
        return anchor == host or host.endswith("." + anchor) or anchor.endswith("." + host)

    def blocked(self, url: str, site: str | None = None, third_party: bool = True) -> bool:
        return self.match(url, site, third_party) is not None

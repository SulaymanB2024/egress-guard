"""A deliberately simple reference scorer for the backtest: character n-gram naive Bayes on the name.

It learns only what listed names look like (random-looking labels, cheap TLDs) against what popular benign names look like, so
it is the floor for any model that adds features (registration age, infrastructure, behaviour): richer models must beat it at the
same false-positive rate. It also shows the scorer contract: fit(train) once per date D, then score(domain, as_of) with nothing
but the name. Because the name is known the day it is registered, its lead times are upper bounds unless the backtest is given
registration dates (see learn/backtest.py). Standard library only.
"""
from __future__ import annotations

import math
import zlib
from collections import Counter

from learn import names


def grams(domain: str, n: int = 3) -> list[str]:
    suffix = names.public_suffix(domain)
    stem = domain[: -len(suffix) - 1] if domain.endswith("." + suffix) else domain
    text = f"^{stem}$"
    out = [text[i:i + n] for i in range(max(1, len(text) - n + 1))]
    out.append("tld:" + suffix)
    return out


class LexicalNB:
    name = "lexical_nb"

    def __init__(self, n: int = 3, max_positives: int = 150_000, alpha: float = 0.5):
        self.n, self.max_positives, self.alpha = n, max_positives, alpha
        self.pos: Counter[str] = Counter()
        self.neg: Counter[str] = Counter()
        self.pos_total = self.neg_total = self.vocab = 0

    def fit(self, train) -> None:
        positives = sorted(train.positives, key=lambda d: zlib.crc32(d.encode()))[: self.max_positives]
        self.pos, self.neg = Counter(), Counter()
        for domain in positives:
            self.pos.update(grams(domain, self.n))
        for domain in train.benign:
            self.neg.update(grams(domain, self.n))
        self.pos_total, self.neg_total = sum(self.pos.values()), sum(self.neg.values())
        self.vocab = len(set(self.pos) | set(self.neg))

    def __call__(self, domain: str, as_of: str) -> float:
        a, v = self.alpha, max(self.vocab, 1)
        parts = grams(domain, self.n)
        llr = sum(math.log((self.pos[g] + a) / (self.pos_total + a * v)) - math.log((self.neg[g] + a) / (self.neg_total + a * v)) for g in parts)
        return llr / len(parts)

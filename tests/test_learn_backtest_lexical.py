"""Reference lexical scorer: learns that random-looking names are listed and word-like names are not."""
import unittest

from learn_support import LearnCase
from learn import backtest, backtest_lexical, labels


class LexicalTest(LearnCase):
    def test_grams_drop_the_public_suffix_and_keep_it_as_a_feature(self):
        self.assertEqual(backtest_lexical.grams("abcd.co.uk", 3), ["^ab", "abc", "bcd", "cd$", "tld:co.uk"])
        g = backtest_lexical.grams("ab.xyz", 3)
        self.assertIn("tld:xyz", g)
        self.assertIn("^ab", g)
        self.assertNotIn("yz$", g)

    def test_gibberish_scores_above_words_after_fit(self):
        gibberish = [f"{c}{i}q{c}z{i}x7.cfd" for i in range(300) for c in "kqxz"]
        words = [f"{w}{s}.com" for w in ("shop", "news", "mail", "travel", "market", "garden", "music", "health") for s in ("", "online", "world", "hub", "daily")]
        train = backtest.Train("2026-01-01", frozenset(gibberish), words * 5, {}, labels.Labels(self.db))
        model = backtest_lexical.LexicalNB()
        model.fit(train)
        self.assertGreater(model("k9qkz9x7.cfd", "2026-02-01"), model("travelmarket.com", "2026-02-01"))
        self.assertGreater(model("z3qzz3x7.cfd", "2026-02-01"), 0)
        self.assertLess(model("musicdaily.com", "2026-02-01"), 0)

    def test_it_plugs_into_the_backtest(self):
        self.build_history()
        result = backtest.run({"lexical_nb": backtest_lexical.LexicalNB()}, ["2026-01-01"], target=["t1"], horizon=90)
        self.assertIn("lexical_nb", result["pooled"])
        self.assertEqual(result["pooled"]["lexical_nb"]["test"], 3)


if __name__ == "__main__":
    unittest.main()

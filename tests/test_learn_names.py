"""Host name helpers: registrable domains and the list parsers."""
import unittest

from learn_support import LearnCase  # noqa: F401  (puts the repository on sys.path)
from learn import names


class NamesTest(unittest.TestCase):
    def test_registrable_uses_the_public_suffix_list(self):
        cases = {"a.b.example.co.uk": "example.co.uk", "www.example.com": "example.com", "example.com": "example.com",
                 "x.y.github.io": "y.github.io", "tracker.cloudfront.net": "tracker.cloudfront.net", "co.uk": "co.uk",
                 "localhost": "localhost", "1.2.3.4": "1.2.3.4", "ads.example.test": "example.test", "A.Example.COM.": "example.com",
                 "foo.www.ck": "www.ck", "foo.bar.ck": "foo.bar.ck"}
        for host, expected in cases.items():
            self.assertEqual(names.registrable(host), expected, host)

    def test_rule_label_limit_covers_every_rule(self):
        exact, wild, exceptions = names._rules()
        longest = max(r.count(".") + 1 for r in exact | exceptions | {w + ".x" for w in wild})
        self.assertLessEqual(longest, names._MAX_LABELS)

    def test_parents(self):
        self.assertEqual(names.parents("a.b.example.com"), ["a.b.example.com", "b.example.com", "example.com"])
        self.assertEqual(names.parents("example.com"), ["example.com"])

    def test_parse_plain_handles_wildcards_hosts_files_and_ips(self):
        text = "# header\n*.Wild.example\nplain.example # note\n0.0.0.0 hosts.example\n10.0.0.1\nnot a host\nbad_.example.\n"
        self.assertEqual(names.parse_plain(text), {"wild.example", "plain.example", "hosts.example", "bad_.example"})

    def test_parse_adblock_keeps_only_host_wide_rules(self):
        text = "\n".join(["||ads.example^", "||tp.example^$third-party", "||path.example/ad.js", "||scoped.example^$script,domain=a.com",
                          "||imp.example^$important", "@@||allowed.example^", "@@||doc.example^$document", "@@||scoped2.example^$domain=a.com",
                          "||1.2.3.4^", "example.com##.ad"])
        blocks, allows = names.parse_adblock(text)
        self.assertEqual(blocks, {"ads.example", "tp.example", "imp.example"})
        self.assertEqual(allows, {"allowed.example", "doc.example"})
        blocks, _ = names.parse_adblock(text, third_party=False)
        self.assertEqual(blocks, {"ads.example", "imp.example"})


if __name__ == "__main__":
    unittest.main()

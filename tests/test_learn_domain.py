"""Domain learner (learn/domain_*.py): name features, inputs, infrastructure, feature rows, promotion policy."""
import gzip
import io
import json
import math
import os
import sqlite3
import struct
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn import domain_features, domain_infra, domain_names, domain_nightly, domain_policy, domain_sources, store  # noqa: E402


class TempStore(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.tmp = Path(self.dir.name)
        env = patch.dict(os.environ, {"EGRESS_LEARN_DB": str(self.tmp / "learn" / "learn.sqlite3")})
        env.start()
        self.addCleanup(env.stop)
        self.db = store.connect()
        self.addCleanup(self.db.close)
        self.side = domain_sources.side_connect()
        self.addCleanup(self.side.close)

    def snapshot(self, source, kind, names):
        store.record_snapshot(self.db, source, kind, names, date="2026-11-01")


class NameTests(unittest.TestCase):
    def test_registrable_uses_the_public_suffix_list(self):
        p = domain_names.psl()
        self.assertEqual(p.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(p.registrable("metrics.site.github.io"), "site.github.io")  # private suffixes are owners
        self.assertEqual(p.split("x.y.example.com"), ("x.y", "example", "com"))

    def test_norm_host_rejects_ips_and_junk(self):
        self.assertEqual(domain_names.norm_host("Example.COM.:443"), "example.com")
        for bad in ("1.2.3.4", "[::1]", "localhost", "a b.com", ""):
            self.assertEqual(domain_names.norm_host(bad), "")

    def test_lexical_counts_telemetry_and_ad_words(self):
        f = domain_names.lexical("metrics-collect.ads.example.com")
        self.assertEqual(f["sub_depth"], 2)
        self.assertGreaterEqual(f["tel_sub"], 2)
        self.assertEqual(f["ad_sub"], 1)
        self.assertEqual(f["first_label_tel"], 1)
        self.assertEqual(domain_names.lexical("www.example.com")["tel_words"], 0)

    def test_bigram_model_scores_random_labels_lower(self):
        model = domain_names.BigramModel.fit(["google", "facebook", "amazon", "wikipedia", "weather", "people", "garden",
                                              "kitchen", "market", "travel"] * 5)
        self.assertLess(model.score("xqzkvjwpt"), model.score("gardenmarket"))

    def test_permutations_cover_common_typos(self):
        perms = domain_names.permutations("paypal")
        for typo in ("paypa1", "paypall", "pypal", "papyal", "pay-pal", "paypol"):
            self.assertIn(typo, perms)
        self.assertNotIn("paypal", perms)

    def test_skeleton_maps_confusables(self):
        self.assertEqual(domain_names.skeleton("xn--pypal-4ve"), "paypal")  # Cyrillic а
        self.assertEqual(domain_names.skeleton("plain"), "plain")

    def test_lookalikes_of_protected_brands(self):
        idx = domain_names.LookalikeIndex(["paypal.com", "examplebank.com", "abc.com"])
        self.assertEqual(idx.match("paypa1.com")["lookalike_perm"], 1)
        self.assertEqual(idx.match("xn--pypal-4ve.com")["lookalike_confusable"], 1)
        self.assertEqual(idx.match("examplebank-login.net")["lookalike_combo"], 1)
        self.assertEqual(idx.match("paypal.com.verify-now.top")["lookalike_sub"], 1)
        self.assertEqual(idx.match("www.paypal.com")["lookalike"], 0)       # the brand itself
        self.assertEqual(idx.match("abd.com")["lookalike"], 0)              # short labels are not protected
        self.assertEqual(idx.match("weather.com")["lookalike"], 0)

    def test_edit_distance(self):
        self.assertEqual(domain_names.edit_distance("paypal", "paypla"), 1)  # transposition
        self.assertEqual(domain_names.edit_distance("a", "abcdefgh"), 4)     # capped


def make_ledger(path):
    db = sqlite3.connect(path)
    db.executescript("""
    CREATE TABLE destinations(process TEXT, host TEXT, first_ts REAL, last_ts REAL, count INTEGER, reviewed INTEGER DEFAULT 0,
      PRIMARY KEY(process, host));
    CREATE TABLE blocks(day TEXT, process TEXT, host TEXT, layer TEXT, count INTEGER, PRIMARY KEY(day, process, host, layer));
    CREATE TABLE domain_windows(id INTEGER PRIMARY KEY, started_at REAL NOT NULL, ended_at REAL NOT NULL, pid INTEGER NOT NULL,
      guard_started_at REAL NOT NULL, recorded INTEGER NOT NULL, overflow INTEGER NOT NULL, detail_rows INTEGER NOT NULL);
    CREATE TABLE domain_counts(window_id INTEGER NOT NULL, host TEXT NOT NULL, event TEXT NOT NULL, decision TEXT NOT NULL,
      count INTEGER NOT NULL);
    CREATE TABLE requests(ts REAL, process TEXT, method TEXT, scheme TEXT, host TEXT, path TEXT, status INTEGER,
      req_bytes INTEGER, resp_bytes INTEGER, decision TEXT, note TEXT);
    """)
    t = 1_793_000_000.0
    db.execute("INSERT INTO destinations VALUES('Google Chrome Helper','www.example.com',?,?,5,0)", (t, t + 86400))
    db.execute("INSERT INTO destinations VALUES('curl','1.2.3.4',?,?,1,0)", (t, t))
    db.execute("INSERT INTO blocks VALUES('2026-10-30','Safari','ads.tracker.example','dns',2)")
    db.execute("INSERT INTO domain_windows VALUES(1,?,?,1,0,1,0,1)", (t - 3600, t))
    db.execute("INSERT INTO domain_counts VALUES(1,'www.example.com','tls_handshake','passed',3)")
    for i in range(4):
        db.execute("INSERT INTO requests VALUES(?, 'app', 'POST', 'http', 'beacon.example.net', '/v1/collect?x=1', 204, 10, 0, 'allowed', '')",
                   (t + i,))
    db.commit()
    db.close()


class SourceTests(TempStore):
    def test_ledger_copy_and_hosts(self):
        live = self.tmp / "ledger.sqlite3"
        make_ledger(live)
        copy = domain_sources.backup_sqlite(live, self.tmp / "copy.sqlite3")
        log = self.tmp / "blocked-names.log"
        log.write_text("[2026-11-25 23:54:44]\t127.0.0.1\tdoubleclick.net\t*.doubleclick.net\nnoise\n")
        gz = self.tmp / "blocked-names-old.log.gz"
        gz.write_bytes(gzip.compress(b"[2026-11-20 10:00:00]\t::1\tdoubleclick.net\t*.doubleclick.net\n"))
        hosts = domain_sources.collect_hosts(copy, [log, gz], self.db, self.side)
        self.assertEqual(set(hosts), {"www.example.com", "ads.tracker.example", "beacon.example.net", "doubleclick.net"})
        self.assertEqual(hosts["www.example.com"]["count"], 8)
        self.assertEqual(len(hosts["www.example.com"]["days"]), 2)
        self.assertEqual(hosts["doubleclick.net"]["count"], 2)
        ev = domain_features.behaviour_evidence(hosts["beacon.example.net"])
        self.assertEqual(ev["http_n"], 4)
        self.assertGreater(ev["http_beacon"], 0.6)
        # first sightings persist beyond the ledger's own retention
        self.assertEqual(self.side.execute("SELECT count(*) FROM hosts").fetchone()[0], 4)
        again = domain_sources.collect_hosts(None, [], None, self.side)
        self.assertEqual(again["www.example.com"]["first_seen"], hosts["www.example.com"]["first_seen"])

    def test_store_observations_count_sites_and_beacons(self):
        store.add_observations(self.db, [
            {"day": "2026-12-01", "layer": "browser", "actor": f"site{i}.example", "host": "t.newnet.example", "count": 4,
             "features": {"types": {"ping": 3, "script": 1}}} for i in range(3)])
        hosts = domain_sources.collect_hosts(None, [], self.db)
        ev = domain_features.behaviour_evidence(hosts["t.newnet.example"])
        self.assertEqual(ev["sites"], 3)
        self.assertEqual(ev["obs_beacon"], 0.75)

    def test_list_index_suffix_exact_and_history(self):
        self.snapshot("pro", "mixed", ["tracker.example", "malw.example"])
        self.snapshot("alias", "tracker", ["cloak.site.example"])
        self.snapshot("tif", "malware", ["malw.example"])
        sources = {"pro": "mixed", "alias": "tracker", "tif": "malware"}
        hosts = ["a.tracker.example", "x.cloak.site.example", "cloak.site.example", "sub.malw.example", "ok.example"]
        with patch.object(domain_sources, "EXACT_SOURCES", frozenset({"alias"})):
            idx = domain_sources.ListIndex(sources, hosts)
            self.assertEqual(idx.heads("a.tracker.example")["tracker"], 1)
            self.assertEqual(idx.listed_by("x.cloak.site.example"), set())        # alias lists match exactly
            self.assertEqual(idx.listed_by("cloak.site.example"), {"alias"})
            self.assertEqual(idx.heads("sub.malw.example"), {"tracker": 1, "malware": 1, "sources": ["pro", "tif"]})
        store.record_snapshot(self.db, "pro", "mixed", ["tracker.example", "malw.example", "ok.example"], date="2026-11-10")
        past = domain_sources.ListIndex({"pro": "mixed"}, hosts, as_of="2026-11-05", db=self.db)
        now = domain_sources.ListIndex({"pro": "mixed"}, hosts, as_of="2026-11-10", db=self.db)
        self.assertEqual(past.listed_by("ok.example"), set())
        self.assertEqual(now.listed_by("ok.example"), {"pro"})
        # backfilled history is kept as dated files and read through learn/labels.py
        store.record_history(self.db, "hist:ep", "tracker", ["old.example"], date="2026-10-01")
        store.record_history(self.db, "hist:ep", "tracker", ["old.example", "ok.example"], date="2026-11-08")
        hist = {"hist:ep": "tracker"}
        self.assertEqual(domain_sources.ListIndex(hist, hosts, as_of="2026-11-05", db=self.db).listed_by("ok.example"), set())
        self.assertEqual(domain_sources.ListIndex(hist, hosts, db=self.db).listed_by("ok.example"), {"hist:ep"})
        self.assertEqual(domain_sources.history_membership(self.db, "hist:ep", {"ok.example"}, ["2026-09-01", "2026-11-09"]),
                         {"2026-09-01": set(), "2026-11-09": {"ok.example"}})

    def test_compiled_list_syntax(self):
        path = self.tmp / "blocked-names.txt"
        path.write_text("# header\nsgtm.*\nblocked.example\n=exact.other.example\n")
        cl = domain_sources.CompiledList(path, ["a.blocked.example", "exact.other.example", "x.exact.other.example",
                                                "sgtm.shop.example", "fine.example"])
        self.assertTrue(cl.match("a.blocked.example"))
        self.assertTrue(cl.match("exact.other.example"))
        self.assertFalse(cl.match("x.exact.other.example"))
        self.assertTrue(cl.match("sgtm.shop.example"))
        self.assertFalse(cl.match("fine.example"))
        self.assertFalse(domain_sources.CompiledList(self.tmp / "missing", ["a.example"]).loaded)

    def test_fetch_keeps_last_good_copy(self):
        dest = self.tmp / "ref.txt"

        class Resp(io.BytesIO):
            headers = {"ETag": "v1"}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        calls = []

        def ok(req, timeout):
            calls.append(req.headers)
            return Resp(b"data")

        def fail(req, timeout):
            raise urllib.error.URLError("down")

        self.assertEqual(domain_sources.fetch("https://x", dest, 3600, now=1000, opener=ok), (dest, True))
        self.assertEqual(domain_sources.fetch("https://x", dest, 3600, now=2000, opener=ok), (dest, False))  # fresh
        self.assertEqual(len(calls), 1)
        self.assertEqual(domain_sources.fetch("https://x", dest, 3600, now=9000, opener=fail), (dest, False))
        self.assertEqual(dest.read_text(), "data")

    def test_nrd_snapshots_seed_then_daily_delta(self):
        lists = {
            "nrd7": ["new1.example", "new2.example"], "nrd14-8": ["mid.example"], "nrd21-15": [], "nrd28-22": [],
            "nrd35-29": ["old.example"], "dga7": ["new2.example"]}

        def fetcher(url, dest, max_age, now=None):
            name = url.rsplit("/", 1)[1][:-4]
            dest.write_text("# Last modified: 01 Dec 2026 06:59 UTC\n" + "\n".join(lists[name]) + "\n")
            return dest, True

        now = time.mktime(time.strptime("2026-12-01 12:00", "%Y-%m-%d %H:%M"))
        r = domain_sources.refresh_nrd(now, fetcher=fetcher)
        self.assertTrue(r["seed"])
        self.assertEqual(r["written"], {"nrd7": 2, "nrd14-8": 1, "nrd21-15": 0, "nrd28-22": 0, "nrd35-29": 1})
        self.assertEqual(domain_sources.nrd_coverage_start(), "2026-10-27")
        lists["nrd7"] = ["new1.example", "new2.example", "fresh.example"]
        r = domain_sources.refresh_nrd(now + 86400, fetcher=fetcher)
        self.assertEqual(r["written"], {"nrd7": 1})
        n = domain_sources.match_registration(self.side, ["fresh.example", "new2.example", "old.example", "none.example"])
        self.assertEqual(n, 3)
        est = {r[0]: r[1:] for r in self.side.execute("SELECT registrable, reg_lo, reg_hi, dga FROM reg_estimate")}
        self.assertEqual(est["new2.example"], ("2026-11-24", "2026-11-30", 1))
        self.assertEqual(est["old.example"], ("2026-10-27", "2026-11-02", 0))
        self.assertEqual(est["fresh.example"][1], "2026-11-30")

    def test_sample_listed_is_deterministic(self):
        self.snapshot("tif", "malware", [f"m{i}.example" for i in range(50)])
        self.snapshot("pro", "mixed", ["t.example"])
        a = domain_sources.sample_listed({"tif": "malware", "pro": "mixed"}, ("malware",), 10, seed=1,
                                         exclude={"m1.example"})
        self.assertEqual(len(a), 10)
        self.assertNotIn("m1.example", a)
        self.assertNotIn("t.example", a)
        self.assertEqual(a, domain_sources.sample_listed({"tif": "malware"}, ("malware",), 10, seed=1, exclude={"m1.example"}))


def dns_response(name, cname, ip, rcode=0):
    """A DNS answer with a CNAME and an A record, using name compression like real servers."""
    q = domain_infra.build_query(name, qid=7)
    header = struct.pack("!HHHHHH", 7, 0x8180 | rcode, 1, 2, 0, 0)
    body = q[12:]
    target = b"".join(bytes([len(p)]) + p.encode() for p in cname.split(".")) + b"\0"
    ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(target)) + target
    target_off = 12 + len(body) + 12  # pointer to the CNAME target inside answer 1
    ans2 = struct.pack("!H", 0xC000 | target_off) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes(map(int, ip.split(".")))
    return header + body + ans1 + ans2


class InfraTests(TempStore):
    def test_parse_response_with_compression(self):
        r = domain_infra.parse_response(dns_response("www.shop.example", "shop.edge.cdn.example", "192.0.2.7"))
        self.assertEqual(r, {"rcode": 0, "cnames": ["shop.edge.cdn.example"], "ips": ["192.0.2.7"]})
        self.assertEqual(domain_infra.parse_response(dns_response("x.example", "y.example", "1.1.1.1", 3))["rcode"], 3)
        with self.assertRaises(ValueError):
            domain_infra.parse_response(b"\0" * 5)

    def test_resolve_batch_caches_and_survives_errors(self):
        def lookup(h):
            if h == "bad.example.com":
                raise OSError("timeout")
            return {"rcode": 0, "cnames": [], "ips": ["1.1.1.1"]}

        hosts = ["a.example.com", "bad.example.com", "b.example.com"]
        policy = domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=hosts)
        r = domain_infra.resolve_batch(self.side, hosts, policy=policy, per_second=1000, lookup=lookup, log=None)
        self.assertEqual((r["asked"], r["errors"]), (3, 1))
        r = domain_infra.resolve_batch(self.side, hosts, policy=policy, per_second=1000, lookup=lookup, log=None)
        self.assertEqual((r["asked"], r["cached"]), (1, 2))  # only the failed name is asked again
        self.assertEqual(domain_infra.load_infra(self.side)["a.example.com"]["ips"], ["1.1.1.1"])

    def test_asn_lookup(self):
        path = self.tmp / "ip2asn.tsv.gz"
        path.write_bytes(gzip.compress(b"192.0.2.0\t192.0.2.255\t64500\tZZ\tTEST-NET\n"
                                       b"2001:db8::\t2001:db8::ffff\t64501\tZZ\tDOC6\n"))
        asn = domain_infra.AsnDb(path)
        self.assertEqual(asn.lookup("192.0.2.9"), (64500, "TEST-NET"))
        self.assertEqual(asn.lookup("2001:db8::1")[0], 64501)
        self.assertEqual(asn.lookup("198.51.100.1"), (0, ""))
        self.assertEqual(domain_infra.AsnDb(None).lookup("192.0.2.9"), (0, ""))

    def test_neighbour_shares_leave_out_own_registrable(self):
        infra = {
            "cand.newnet.example": {"rcode": 0, "cnames": [], "ips": ["192.0.2.1"]},
            "t1.tracker-a.example": {"rcode": 0, "cnames": [], "ips": ["192.0.2.1"]},
            "t2.tracker-b.example": {"rcode": 0, "cnames": [], "ips": ["192.0.2.1"]},
            "www.newnet.example": {"rcode": 0, "cnames": [], "ips": ["192.0.2.1"]},
            "ok.site.example": {"rcode": 0, "cnames": ["edge.tracker-a.example"], "ips": ["198.51.100.1"]},
            "sink.example": {"rcode": 0, "cnames": [], "ips": ["0.0.0.0"]},
        }
        labels = {h: {"tracker": int("tracker" in h), "malware": 0} for h in infra}
        reg = domain_names.psl().registrable
        f = domain_infra.neighbour_features(list(infra) + ["unresolved.example"], infra, domain_infra.AsnDb(None), reg,
                                            labels, lambda h: {"tracker": int(h == "ok.site.example"), "malware": 0})
        self.assertEqual(f["cand.newnet.example"]["ip_listed_tracker"], 1.0)  # www.newnet.example not counted
        self.assertEqual(f["cand.newnet.example"]["ip_peers"], 2)
        self.assertEqual(f["ok.site.example"]["cname_cross"], 1)
        self.assertEqual(f["ok.site.example"]["cname_hop_listed_tracker"], 1)
        self.assertTrue(math.isnan(f["ok.site.example"]["ip_listed_tracker"]))
        self.assertEqual(f["sink.example"]["sinkholed"], 1)
        self.assertEqual(f["unresolved.example"], {"resolved": 0})


class FeatureTests(TempStore):
    def test_siblings_ignore_a_listed_parent(self):
        self.snapshot("pro", "mixed", ["metrics.shop.example", "bad.example"])
        hosts = ["www.shop.example", "metrics.shop.example", "a.bad.example", "b.bad.example"]
        idx = domain_sources.ListIndex({"pro": "mixed"}, hosts)
        sib = domain_features.sibling_features(hosts, idx)
        self.assertEqual(sib["www.shop.example"]["sib_any_tracker"], 1)   # a listed sibling, not a parent
        self.assertEqual(sib["a.bad.example"]["sib_any_tracker"], 0)      # the listed parent covers both
        self.assertEqual(sib["metrics.shop.example"]["sib_any_tracker"], 0)

    def test_rows_are_labelled_and_point_in_time(self):
        self.snapshot("pro", "mixed", ["tracker.example"])
        self.snapshot("tif", "malware", ["evil.example"])
        now = time.time()
        rec = lambda first: {**domain_sources.new_record("x"), "first_seen": first, "last_seen": first,  # noqa: E731
                             "days": {"2026-11-30"}}
        hosts = {"px.tracker.example": rec(now - 86400), "www.fine.example": rec(now - 86400),
                 "login.paypa1.example": rec(now - 86400), "late.example": rec(now - 10 * 86400)}
        nrd = domain_sources.domain_dir() / "nrd"
        nrd.mkdir(parents=True, exist_ok=True)
        day = time.strftime("%Y-%m-%d", time.localtime(now - 5 * 86400))
        with gzip.open(nrd / f"{time.strftime('%Y-%m-%d')}.txt.gz", "wt") as out:
            out.write(f"# reg_lo={day} reg_hi={day}\npaypa1.example\nlate.example\n")
        compiled = self.tmp / "blocked.txt"
        compiled.write_text("tracker.example\n")
        allowed = self.tmp / "allowed.txt"
        allowed.write_text("")
        rows = domain_features.build_rows(hosts, ["evil.example"], db=self.db, side=self.side, tranco={"fine.example": 5000},
                                          asn=domain_infra.AsnDb(None), now=now, compiled=compiled, allowed=allowed,
                                          brands=["paypal.example"])
        by = {r["host"]: r for r in rows}
        self.assertEqual(by["px.tracker.example"]["y_tracker"], 1)
        self.assertEqual(by["px.tracker.example"]["enforced"], 1)
        self.assertEqual(by["evil.example"]["y_malware"], 1)
        self.assertTrue(by["evil.example"]["sample"])
        fine = by["www.fine.example"]
        self.assertEqual((fine["y_tracker"], fine["enforced"], fine["f"]["nrd_young"]), (0, 0, 0))
        self.assertAlmostEqual(fine["f"]["tranco_log_rank"], math.log10(5000))
        lure = by["login.paypa1.example"]
        self.assertEqual(lure["f"]["nrd_young"], 1)  # registered 5 days ago, first seen yesterday
        self.assertEqual(lure["f"]["lookalike"], 1)
        self.assertTrue(lure["ev"]["nrd_young"] and lure["ev"]["lookalike"])
        self.assertEqual(by["late.example"]["f"]["nrd_young"], 0)  # seen before that registration: not young then
        for row in rows:  # nothing a layer's blocking changes may be a model feature
            self.assertFalse({"days", "processes", "sites", "http_n", "blocked"} & set(row["f"]))


def row(host, **kw):
    ev = {"sites": 0, "http_n": 0, "http_beacon": 0.0, "obs_requests": 0, "obs_beacon": 0.0, "cname_hop_tracker": 0,
          "cname_hop_malware": 0, "ip_listed_tracker": None, "ip_listed_malware": None, "ip_peers": 0, "nrd_young": False,
          "lookalike": False, "brand": "", "tranco_rank": 0}
    ev.update(kw.pop("ev", {}))
    base = {"host": host, "reg": domain_names.psl().registrable(host), "sample": False, "sources": [], "enforced": 0,
            "allowed": 0, "ev": ev, "f": {}}
    base.update(kw)
    return base


REPORT = {"heads": {"tracker": {"threshold": {"score": 0.9}}, "malware": {"threshold": None}}}


class PolicyTests(TempStore):
    def decide(self, rows, scores, **kw):
        args = dict(brands=set(), allow=set(), feedback=set(), demoted=set(), promoted=set())
        args.update(kw)
        return domain_policy.decide(rows, scores, REPORT, **args)

    def test_needs_threshold_and_second_signal(self):
        rows = [row("px.newnet.example", ev={"sites": 4}), row("lonely.newnet2.example"),
                row("low.newnet3.example", ev={"sites": 5}), row("m.evilnew.example", ev={"nrd_young": True, "lookalike": True})]
        scores = {"px.newnet.example": {"tracker": {"p": 0.95}}, "lonely.newnet2.example": {"tracker": {"p": 0.99}},
                  "low.newnet3.example": {"tracker": {"p": 0.5}}, "m.evilnew.example": {"malware": {"p": 0.99}}}
        d = self.decide(rows, scores)
        self.assertEqual([e["host"] for e in d["new"]], ["px.newnet.example"])
        self.assertEqual(d["held"]["lonely.newnet2.example"], "no second signal")
        self.assertNotIn("m.evilnew.example", d["held"])  # the malware head has no threshold: no promotion
        self.assertEqual({s[1] for s in d["shadow"]}, {"px.newnet.example", "lonely.newnet2.example",
                                                       "low.newnet3.example", "m.evilnew.example"})

    def test_safety_rules(self):
        strong = {"sites": 9}
        rows = [row("login.newnet.example", ev=strong), row("pay.newnet.example", ev=strong),
                row("ocsp.newca.example", ev=strong), row("t.mybank.example", ev=strong),
                row("t.popular.example", ev={**strong, "tranco_rank": 500}), row("t.allowed.example", ev=strong),
                row("t.feedback.example", ev=strong), row("t.demoted.example", ev=strong),
                row("listed.example", ev=strong, sources=["pro"]), row("threatmetrix.example", ev=strong),
                row("gone.newnet.example", ev={**strong, "rcode": 3})]
        scores = {r["host"]: {"tracker": {"p": 0.99}} for r in rows}
        d = self.decide(rows, scores, brands={"mybank.example"}, allow={"allowed.example"},
                        feedback={"t.feedback.example"}, demoted={"t.demoted.example"})
        self.assertEqual(d["new"], [])
        self.assertNotIn("listed.example", d["held"])  # not a candidate at all
        self.assertIn("sign-in", d["held"]["login.newnet.example"])
        self.assertIn("sign-in", d["held"]["pay.newnet.example"])
        self.assertIn("sign-in", d["held"]["ocsp.newca.example"])
        self.assertIn("sign-in", d["held"]["threatmetrix.example"])
        self.assertEqual(d["held"]["t.mybank.example"], "first-party infrastructure of a site this Mac uses")
        self.assertEqual(d["held"]["t.popular.example"], "popular registrable domain")
        self.assertEqual(d["held"]["t.allowed.example"], "allowed")
        self.assertEqual(d["held"]["t.feedback.example"], "user feedback")
        self.assertEqual(d["held"]["t.demoted.example"], "demoted before")
        self.assertTrue(d["held"]["gone.newnet.example"].startswith("no longer resolves"))

    def test_hysteresis_and_drops(self):
        rows = [row("kept.newnet.example", ev={"sites": 3}), row("gone.newnet.example", ev={"sites": 3}),
                row("nowlisted.newnet.example", ev={"sites": 3}, sources=["pro"])]
        scores = {"kept.newnet.example": {"tracker": {"p": 0.75}}, "gone.newnet.example": {"tracker": {"p": 0.2}},
                  "nowlisted.newnet.example": {"tracker": {"p": 0.99}}}
        promoted = {r["host"] for r in rows}
        d = self.decide(rows, scores, promoted=promoted)
        self.assertEqual([e["host"] for e in d["keep"]], ["kept.newnet.example"])  # 0.75 >= 0.8 * 0.9
        self.assertTrue(d["held"]["gone.newnet.example"].startswith("dropped"))
        self.assertTrue(d["held"]["nowlisted.newnet.example"].startswith("dropped"))

    def test_first_promotion_waits_for_review_then_publishes(self):
        rows = [row("px.newnet.example", ev={"sites": 4})]
        scores = {"px.newnet.example": {"tracker": {"p": 0.95, "why": "tel_sub+1.0"}}}
        d = self.decide(rows, scores)
        r = domain_policy.apply(self.db, d, version="2026-12-01", approve=False)
        self.assertTrue(r["waiting_for_review"])
        self.assertEqual(store.read_feed("dns", "T3"), set())
        self.assertEqual(self.db.execute("SELECT tier FROM predictions").fetchall(), [("T0",)])
        r = domain_policy.apply(self.db, d, version="2026-12-01", approve=True)
        self.assertEqual(store.read_feed("dns", "T3"), {"px.newnet.example"})
        self.assertEqual(domain_policy.promoted_hosts(self.db), {"px.newnet.example"})
        # later runs promote without review; a dropped host is demoted and leaves the feed
        d2 = self.decide([row("px.newnet.example", ev={"sites": 4}, sources=["pro"])], scores,
                         promoted={"px.newnet.example"})
        domain_policy.apply(self.db, d2, version="2026-12-02", approve=False)
        self.assertEqual(store.read_feed("dns", "T3"), set())
        self.assertEqual(domain_policy.demoted_hosts(self.db), {"px.newnet.example"})
        # the kill switch empties what every consumer reads
        domain_policy.apply(self.db, d, version="2026-12-03", approve=True)
        (store.feeds_dir() / "OFF").write_text("")
        self.assertEqual(store.read_feed("dns", "T3"), set())

    def test_lead_times_from_label_history(self):
        self.db.execute("INSERT INTO predictions VALUES('domain-tracker','2026-11-01','px.newnet.example',0.95,'T0','',0)")
        self.db.execute("INSERT INTO predictions VALUES('domain-tracker','2026-11-03','px.newnet.example',0.97,'T0','',0)")
        self.db.execute("INSERT INTO predictions VALUES('domain-tracker','2026-11-01','other.example',0.5,'T0','',0)")
        self.db.execute("INSERT INTO list_changes VALUES('2026-11-11','pro','newnet.example','add')")
        self.db.commit()
        lt = domain_nightly.lead_times(self.db, REPORT)
        self.assertEqual(lt["tracker"], {"flagged": 1, "later_listed": 1, "median_lead_days": 10.0, "p10_lead_days": 10.0})


if __name__ == "__main__":
    unittest.main()

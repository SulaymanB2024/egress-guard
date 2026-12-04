"""DNS enrichment must decide whether disclosure is permitted before any lookup."""
import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from learn import domain_infra, domain_nightly, domain_sources, store


class EnrichmentPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        env = patch.dict(os.environ, {"EGRESS_LEARN_DB": str(self.root / "learn.sqlite3")})
        env.start()
        self.addCleanup(env.stop)
        self.side = domain_sources.side_connect()
        self.addCleanup(self.side.close)
        self.db = store.connect()
        self.addCleanup(self.db.close)

    def resolve(self, hosts, policy=None, **kwargs):
        lookup = Mock(return_value={"rcode": 0, "cnames": [], "ips": ["1.1.1.1"]})
        result = domain_infra.resolve_batch(self.side, hosts, policy=policy, lookup=lookup,
                                           per_second=10000, log=None, **kwargs)
        return result, lookup

    def test_default_and_explicit_disable_make_zero_lookups(self):
        with patch.object(domain_infra, "_connection") as connect, patch.object(domain_infra.socket, "getaddrinfo") as dns:
            for policy in (None, domain_infra.EnrichmentPolicy(enabled=False, allow_hosts=["public.vendor.com"])):
                result, lookup = self.resolve(["public.vendor.com", "payroll.company.com"], policy)
                self.assertTrue(result["disabled"])
                self.assertEqual(result["asked"], 0)
                lookup.assert_not_called()
            connect.assert_not_called()
            dns.assert_not_called()

    def test_public_suffix_and_public_cached_answer_do_not_grant_permission(self):
        self.side.execute("INSERT INTO infra VALUES(?, 1, 0, '[]', ?, 'legacy')",
                          ("payroll.company.com", json.dumps(["1.1.1.1"])))
        policy = domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=["public.vendor.com"])
        result, lookup = self.resolve(["payroll.company.com", "child.public.vendor.com", "public.vendor.com"], policy)
        self.assertEqual((result["asked"], result["excluded"]), (1, 2))
        lookup.assert_called_once_with("public.vendor.com")

    def test_private_namespaces_and_enterprise_suffixes_override_exact_consent(self):
        denied = ["printer.local", "service.internal", "payroll.intranet.company.com", "api.corp.company.com",
                  "mail.company.com", "company.com", "host.home.arpa", "a.test", "a.invalid", "a.onion", "a.example"]
        safe = "safecompany.com"
        policy = domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=denied + [safe], exclude_suffixes=["company.com"])
        result, lookup = self.resolve(denied + [safe, "single", "127.0.0.1", "[::1]", "bad_name.com"], policy)
        self.assertEqual(result["asked"], 1)
        lookup.assert_called_once_with(safe)

    def test_non_public_cached_destinations_are_excluded_before_refresh(self):
        addresses = ["10.0.0.4", "172.16.1.4", "192.168.1.4", "100.64.0.1", "127.0.0.1", "169.254.1.2",
                     "::1", "fc00::4", "fe80::4", "::ffff:10.0.0.4", "224.0.0.1"]
        hosts = [f"host{i}.company.com" for i in range(len(addresses))]
        self.side.executemany("INSERT INTO infra VALUES(?, 1, 0, '[]', ?, 'legacy')",
                              [(host, json.dumps([ip])) for host, ip in zip(hosts, addresses)])
        policy = domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=hosts)
        result, lookup = self.resolve(hosts, policy)
        self.assertEqual((result["asked"], result["excluded"]), (0, len(hosts)))
        lookup.assert_not_called()

    def test_cached_private_cname_prevents_query_of_public_alias(self):
        host = "public.vendor.com"
        self.side.execute("INSERT INTO infra VALUES(?, 1, 0, ?, '[]', 'legacy')",
                          (host, json.dumps(["api.internal.company.com"])))
        result, lookup = self.resolve([host], domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=[host]))
        self.assertEqual(result["asked"], 0)
        lookup.assert_not_called()

    def test_local_observation_private_destination_survives_pruning(self):
        host = "payroll.company.com"
        store.add_observations(self.db, [{"day": "2026-12-04", "layer": "proxy", "actor": "app", "host": host,
                                          "count": 1, "features": {"resolved_ips": ["1.1.1.1", "10.0.0.4"]}}])
        hosts = domain_sources.collect_hosts(None, [], self.db, self.side)
        self.assertTrue(hosts[host]["private_destination"])
        policy = domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=[host])
        result, lookup = self.resolve([host], policy, local_hosts=hosts)
        self.assertEqual(result["asked"], 0)
        lookup.assert_not_called()
        self.db.execute("DELETE FROM observations")
        again = domain_sources.collect_hosts(None, [], self.db, self.side)
        self.assertTrue(again[host]["private_destination"])
        result, lookup = self.resolve([host], policy)  # also protects callers without this run's records
        self.assertEqual(result["asked"], 0)
        lookup.assert_not_called()

    def test_optional_ledger_address_columns_supply_only_local_denial_evidence(self):
        path = self.root / "ledger.sqlite3"
        with sqlite3.connect(path) as ledger:
            ledger.execute("CREATE TABLE destinations(process, host, first_ts, last_ts, count, destination_ip)")
            ledger.executemany("INSERT INTO destinations VALUES('app', ?, 1000, 1001, 1, ?)",
                               [("split.company.com", "fc00::1"), ("public.vendor.com", "1.1.1.1")])
        hosts = domain_sources.collect_hosts(path, [], None, self.side)
        self.assertTrue(hosts["split.company.com"]["private_destination"])
        self.assertFalse(hosts["public.vendor.com"]["private_destination"])
        result, lookup = self.resolve(hosts, domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=list(hosts)),
                                      local_hosts=hosts)
        self.assertEqual(result["asked"], 1)
        lookup.assert_called_once_with("public.vendor.com")

    def test_config_defaults_off_and_validates_exact_permissions(self):
        path = self.root / "enrichment.json"
        self.assertFalse(domain_infra.load_enrichment_policy(path).enabled)
        path.write_text(json.dumps({"enabled": True, "allow_hosts": ["Public.Vendor.COM."],
                                    "exclude_suffixes": ["company.com", "corp"],
                                    "resolver_url": "https://resolver.company.com:8443/private-dns?format=wire"}))
        policy = domain_infra.load_enrichment_policy(path)
        self.assertTrue(policy.enabled)
        self.assertEqual(policy.allow_hosts, frozenset({"public.vendor.com"}))
        self.assertEqual(policy.exclude_suffixes, frozenset({"company.com", "corp"}))
        for value in ({"enabled": "true"}, {"enabled": True, "allow_hosts": "public.vendor.com"},
                      {"allow_hosts": ["*.vendor.com"]}, {"allow_hosts": ["127.0.0.1"]}, {"unknown": True},
                      {"resolver_url": "http://resolver.company.com/query"},
                      {"resolver_url": "https://name:secret@resolver.company.com/query"},
                      {"resolver_url": "https://resolver.company.com/query#fragment"}):
            path.write_text(json.dumps(value))
            with self.subTest(value=value), self.assertRaises(ValueError):
                domain_infra.load_enrichment_policy(path)
        path.write_text("[" * 2000 + "]" * 2000)
        with self.assertRaises(ValueError):
            domain_infra.load_enrichment_policy(path)

    def test_custom_resolver_selected_without_public_fallback(self):
        host = "public.vendor.com"
        resolver = "https://resolver.company.com:8443/private-dns?format=wire"
        policy = domain_infra.EnrichmentPolicy(enabled=True, allow_hosts=[host], resolver_url=resolver)
        with patch.object(domain_infra, "doh_lookup", side_effect=OSError("offline")) as lookup:
            result = domain_infra.resolve_batch(self.side, [host], policy=policy, log=None)
        self.assertEqual(result["errors"], 1)
        lookup.assert_called_once_with(host, url=resolver)

    def test_doh_preserves_custom_resolver_path_query_and_connection_identity(self):
        response = Mock(status=200)
        response.read.return_value = b"reply"
        connections = [Mock(), Mock()]
        for connection in connections:
            connection.getresponse.return_value = response
        with patch.object(domain_infra, "_local") as local, patch.object(domain_infra.urllib.request, "getproxies", return_value={}), \
                patch.object(domain_infra.http.client, "HTTPSConnection", side_effect=connections) as connect, \
                patch.object(domain_infra, "parse_response", return_value={"rcode": 0}):
            local.conn = None
            domain_infra.doh_lookup("public.vendor.com", url="https://first.company.com/dns-query")
            domain_infra.doh_lookup("public.vendor.com", url="https://second.company.com:8443/private-dns?format=wire")
            self.assertEqual(connect.call_args.args[:2], ("second.company.com", 8443))
            self.assertEqual(connections[1].request.call_args.args[:2], ("POST", "/private-dns?format=wire"))
            connections[0].close.assert_called_once()

    def test_nightly_keeps_local_features_when_disabled_invalid_or_offline(self):
        work = domain_sources.domain_dir()
        host = "public.vendor.com"
        record = domain_sources.new_record(host)
        record.update(first_seen=1000, last_seen=1001)
        valid = {"enabled": True, "allow_hosts": [host]}
        for flags, config, expected_calls in (([], None, 0), (["--no-enrichment"], valid, 0),
                                               (["--no-network"], valid, 0), ([], {"enabled": "true"}, 0),
                                               ([], valid, 1)):
            path = work / "enrichment.json"
            if config is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(json.dumps(config))
            with self.subTest(flags=flags, config=config), contextlib.ExitStack() as stack:
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                stack.enter_context(patch.object(domain_sources, "backup_sqlite", side_effect=OSError))
                stack.enter_context(patch.object(domain_sources, "collect_hosts", return_value={host: record}))
                stack.enter_context(patch.object(domain_nightly, "malware_sample", return_value=[]))
                for method in ("refresh_nrd", "refresh_tranco", "refresh_ip2asn"):
                    refresh = Mock(return_value={"cached": True})
                    refresh.__name__ = method
                    stack.enter_context(patch.object(domain_sources, method, refresh))
                build = stack.enter_context(patch.object(domain_nightly.domain_features, "build_rows", return_value=[]))
                lookup = stack.enter_context(patch.object(domain_infra, "doh_lookup", return_value={"rcode": 0, "cnames": [], "ips": ["1.1.1.1"]}))
                self.assertEqual(domain_nightly.main(["--skip-model", *flags]), 0)
                build.assert_called_once()
                self.assertEqual(lookup.call_count, expected_calls)


if __name__ == "__main__":
    unittest.main()

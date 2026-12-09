import unittest
from unittest.mock import AsyncMock, patch

from iis2bleed_radar.asset_discovery import DNSResult
from iis2bleed_radar.asset_models import Target
from iis2bleed_radar.discovery import (
    COMMON_NAMES, _candidate_name, discover_endpoints, parse_inputs,
)


class DiscoveryTests(unittest.TestCase):
    def test_candidate_scope_and_php_target_parser(self):
        self.assertEqual(_candidate_name("portal.owned.example", "owned.example"),
                         "portal.owned.example")
        self.assertIsNone(_candidate_name("portal.other.example", "owned.example"))
        self.assertIsNone(_candidate_name("owned.example.evil.test", "owned.example"))
        self.assertEqual(parse_inputs("# comment\nowned.example\nhttps://portal.owned.example/a"),
                         ["owned.example", "https://portal.owned.example/a"])

    def test_uses_php_wordlist_and_no_previous_ten_input_limit(self):
        self.assertEqual(len(COMMON_NAMES), 100)
        self.assertIn("www", COMMON_NAMES)
        self.assertIn("api", COMMON_NAMES)
        self.assertEqual(len(parse_inputs("\n".join(
            f"site-{index}.example" for index in range(11)))), 11)

    def test_php_discovery_hosts_expand_to_both_default_web_ports(self):
        hosts = [
            {"target": Target("owned.example"), "source": {"input"},
             "scope_roots": {"owned.example"}, "ips": set(),
             "dns": DNSResult().document()},
            {"target": Target("portal.owned.example"), "source": {"Cert Spotter"},
             "scope_roots": {"owned.example"}, "ips": {"192.0.2.1"},
             "dns": DNSResult({"192.0.2.1"}, {"A": "OK"}).document()},
            {"target": Target("stale.owned.example"), "source": {"crt.sh"},
             "scope_roots": {"owned.example"}, "ips": set(),
             "dns": DNSResult(statuses={"A": "NXDOMAIN"}).document()},
        ]
        with patch("iis2bleed_radar.discovery.discover",
                   new=AsyncMock(return_value=hosts)):
            found = discover_endpoints(["owned.example"], use_public=True,
                                       use_common=False, use_tls_names=False,
                                       extra_ports=(8080,))
        self.assertEqual([item.url for item in found], [
            "https://owned.example/", "http://owned.example/",
            "http://owned.example:8080/", "https://owned.example:8080/",
            "https://portal.owned.example/", "http://portal.owned.example/",
            "http://portal.owned.example:8080/",
            "https://portal.owned.example:8080/",
        ])
        self.assertEqual(found[4].source, ("Cert Spotter",))
        self.assertEqual(found[4].scope_roots, ("owned.example",))
        self.assertEqual(found[4].ips, ("192.0.2.1",))
        self.assertIsNone(found[4].connect_ip)

    def test_every_ip_expands_one_endpoint_per_resolved_address(self):
        hosts = [{"target": Target("owned.example"), "source": {"input"},
                  "scope_roots": {"owned.example"}, "ips": {"192.0.2.1", "192.0.2.2"},
                  "dns": DNSResult({"192.0.2.1", "192.0.2.2"}, {"A": "OK"}).document()}]
        with patch("iis2bleed_radar.discovery.discover",
                   new=AsyncMock(return_value=hosts)):
            found = discover_endpoints(["owned.example"], use_public=False,
                                       use_common=False, use_tls_names=False,
                                       all_addresses=True)
        self.assertEqual(len(found), 4)
        self.assertEqual({item.connect_ip for item in found},
                         {"192.0.2.1", "192.0.2.2"})

    def test_entered_root_is_resolved_before_web_checks(self):
        hosts = [{"target": Target("owned.example"), "source": {"input"},
                  "scope_roots": {"owned.example"}, "ips": set()}]
        resolved = DNSResult({"192.0.2.7"}, {"A": "OK"})
        with patch("iis2bleed_radar.discovery.discover",
                   new=AsyncMock(return_value=hosts)), patch(
                       "iis2bleed_radar.discovery.resolve_details",
                       new=AsyncMock(return_value=resolved)):
            found = discover_endpoints(["owned.example"], use_public=False,
                                       use_common=False, use_tls_names=False)
        self.assertEqual(found[0].ips, ("192.0.2.7",))
        self.assertEqual(found[0].dns["statuses"], {"A": "OK"})

    def test_php_options_are_forwarded_without_candidate_cap(self):
        received = []

        async def fake_discover(options, network, control, emit):
            received.append(options)
            return []

        with patch("iis2bleed_radar.discovery.discover", new=fake_discover):
            discover_endpoints(["owned.example"], use_public=True,
                               use_common=True, common_names=("api", "portal"),
                               use_tls_names=True, recursive_dns=True,
                               workers=4, timeout=9)
        options = received[0]
        self.assertTrue(options.passive_dns)
        self.assertTrue(options.active_dns)
        self.assertTrue(options.tls_names)
        self.assertTrue(options.recursive_dns)
        self.assertEqual(options.words, ["api", "portal"])
        self.assertEqual(options.concurrency, 4)
        self.assertEqual(options.timeout, 9)


if __name__ == "__main__":
    unittest.main()

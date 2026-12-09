import unittest

from iis2bleed_radar.discovery import wildcard_page_match
from iis2bleed_radar.gui import MainWindow
from iis2bleed_radar.site_identity import group_site_results


def result(url, digest="same", *, status=200, tier=1, iis=True):
    return {"url": url, "http_status": status, "tier": tier, "iis": iis,
            "web_forms": False, "aspnet_framework": False,
            "origin_ambiguous": False, "content_sha256": digest,
            "site_identity": {"captured_chars": 1024, "prefix_sha256": digest},
            "label": "IIS detected"}


class SiteGroupingTests(unittest.TestCase):
    def test_equivalent_http_https_and_www_variants_are_one_site(self):
        observations = [
            result("http://owned.example/"),
            result("https://owned.example/", tier=2),
            result("https://www.owned.example/"),
            result("https://api.owned.example/", digest="different"),
        ]
        groups = group_site_results(observations)
        self.assertEqual(len(groups), 2)
        merged = next(item for item in groups if item["tier"] == 2)
        self.assertEqual(len(merged["variants"]), 3)

    def test_distinct_pages_on_same_host_are_not_merged(self):
        groups = group_site_results([
            result("http://owned.example/", digest="a"),
            result("https://owned.example/", digest="b"),
        ])
        self.assertEqual(len(groups), 2)

    def test_group_keeps_strongest_nemesiis_observation(self):
        h2 = result("https://owned.example/", tier=2)
        h2.update(nemesiis_tier=1, nemesiis_label="Possible risk — ASP.NET", evidence=[],
                  protocols_verified=["H2"], h3_advertised=False)
        framework = result("http://owned.example/")
        framework.update(nemesiis_tier=3, nemesiis_label="High risk — ASP.NET",
                         aspnet_framework=True, aspnet_version="4.0.30319",
                         evidence=[{"signal": "aspnet_framework", "strength": "medium",
                                    "detail": "ASP.NET cookie observed"}])
        grouped = group_site_results([h2, framework])
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["tier"], 2)
        self.assertEqual(grouped[0]["nemesiis_label"], "High risk — ASP.NET")
        self.assertEqual(grouped[0]["nemesiis_evidence_url"], "http://owned.example/")
        self.assertEqual(MainWindow._row_values(None, grouped[0])[4], "Framework (4.0.30319)")

    def test_wildcard_page_requires_matching_content_and_technology(self):
        baseline = result("https://random.owned.example/")
        self.assertTrue(wildcard_page_match(result("https://api.owned.example/"), baseline))
        self.assertFalse(wildcard_page_match(result("https://api.owned.example/", iis=False), baseline))
        self.assertFalse(wildcard_page_match(result("https://api.owned.example/", digest="other"), baseline))


if __name__ == "__main__":
    unittest.main()

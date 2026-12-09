import unittest

from iis2bleed_radar import assess_response
from iis2bleed_radar.gui import MainWindow


class DetectionTests(unittest.TestCase):
    def test_large_local_fixture_set_classifies_all(self):
        fixtures = []
        for index in range(100):
            fixture = {
                "url": f"https://site-{index}.example.test/",
                "status": 200,
                "headers": {"Server": "Microsoft-IIS/10.0"},
                "http_version": "2" if index % 5 else "1.1",
            }
            if index % 7 == 0:
                fixture["html"] = '<input type="hidden" name="__VIEWSTATE" value="">'
            fixtures.append(fixture)
        results = [assess_response(fixture) for fixture in fixtures]
        self.assertEqual(len(results), 100)
        self.assertEqual(sum(item["tier"] == 4 for item in results), 12)
        self.assertEqual(sum(item["tier"] == 2 for item in results), 68)
        self.assertEqual(sum(item["tier"] == 1 for item in results), 20)

    def test_web_forms_is_highest_priority(self):
        result = assess_response({
            "url": "https://owned.example/Default.aspx",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "2",
            "html": '<form><input type="hidden" name="__VIEWSTATE" value="masked"></form>',
        })
        self.assertEqual(result["tier"], 4)
        self.assertTrue(result["web_forms"])
        self.assertNotIn("masked", str(result))

    def test_framework_without_web_forms(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319"},
            "http_version": "HTTP/2",
        })
        self.assertEqual(result["tier"], 3)
        self.assertEqual(result["aspnet_version"], "4.0.30319")
        self.assertEqual(MainWindow._row_values(None, result)[4], "Framework (4.0.30319)")
        self.assertIn("4.0.30319", result["evidence"][2]["detail"])
        self.assertEqual(result["nemesiis_label"], "High risk — ASP.NET")
        self.assertEqual(MainWindow._row_values(None, result)[-1], "High risk — ASP.NET")

    def test_framework_auth_cookies_from_normal_response(self):
        for cookie in (".ASPXAUTH", ".ASPXANONYMOUS", "__AntiXsrfToken"):
            with self.subTest(cookie=cookie):
                result = assess_response({
                    "url": "https://owned.example/",
                    "headers": {"Server": "Microsoft-IIS/10.0",
                                "Set-Cookie": f"session=other; Path=/, {cookie}=opaque; Path=/"},
                    "http_version": "1.1",
                })
                self.assertTrue(result["aspnet_framework"])
                self.assertEqual(result["nemesiis_label"], "High risk — ASP.NET")
                self.assertEqual(MainWindow._row_values(None, result)[4], "Framework")
                self.assertEqual(result["tier"], 1)

    def test_unrelated_cookie_does_not_confirm_framework(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ASP.NET",
                        "Set-Cookie": "OtherAuth=opaque; Path=/"},
            "http_version": "2",
        })
        self.assertFalse(result["aspnet_framework"])
        self.assertEqual(result["nemesiis_label"], "Possible risk — ASP.NET")
        self.assertEqual(MainWindow._row_values(None, result)[4], "Possible")

    def test_classic_error_page_clarifies_nemesiis_without_a_version_header(self):
        result = assess_response({
            "url": "https://owned.example/",
            "status": 500,
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "2",
            "html": "<title>Server Error in '/' Application.</title>",
        })
        self.assertEqual(result["nemesiis_label"], "High risk — ASP.NET")
        self.assertTrue(result["nemesiis_classic"])
        self.assertEqual(result["aspnet_version"], "")
        self.assertEqual(result["tier"], 2)
        self.assertEqual(MainWindow._row_values(None, result)[4], "Framework")
        self.assertTrue(any(item["signal"] == "nemesiis_classic"
                            for item in result["evidence"]))

    def test_one_error_phrase_is_a_weak_clue(self):
        observation = {
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "html": "<p>invalid webresource request</p>",
        }
        error = assess_response({**observation, "status": 404})
        article = assess_response({**observation, "status": 200})
        hidden = assess_response({**observation, "status": 404, "read_page": False})
        titled_article = assess_response({**observation, "status": 200,
                                          "html": "<title>Server Error in '/' Application explained</title>"})
        self.assertEqual(error["nemesiis_label"], "Possible risk — ASP.NET")
        self.assertEqual(article["nemesiis_label"], "IIS detected")
        self.assertEqual(hidden["nemesiis_label"], "IIS detected")
        self.assertEqual(titled_article["nemesiis_label"], "IIS detected")

    def test_two_error_markers_confirm_classic_aspnet(self):
        result = assess_response({
            "url": "https://owned.example/",
            "status": 404,
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "html": "<p>invalid webresource request</p><p>System.Web.HttpException</p>",
        })
        self.assertEqual(result["nemesiis_label"], "High risk — ASP.NET")
        self.assertTrue(result["nemesiis_classic"])

    def test_error_title_on_successful_article_is_not_framework(self):
        result = assess_response({
            "url": "https://owned.example/article",
            "status": 200,
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "html": "<title>Server Error in '/' Application.</title>",
        })
        self.assertEqual(result["nemesiis_label"], "IIS detected")

    def test_handler_path_and_redirect_are_weak_clues(self):
        for extra in ({"url": "https://owned.example/login.aspx"},
                      {"headers": {"Server": "Microsoft-IIS/10.0",
                                   "Location": "/login.aspx"}}):
            with self.subTest(extra=extra):
                result = assess_response({
                    "url": "https://owned.example/",
                    "headers": {"Server": "Microsoft-IIS/10.0"},
                    **extra,
                })
                self.assertEqual(result["nemesiis_label"], "Possible risk — ASP.NET")
                self.assertFalse(result["nemesiis_classic"])

    def test_framework_header_without_iis_needs_origin_review(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"X-AspNet-Version": "4.0.30319"},
            "http_version": "2",
        })
        self.assertEqual(result["nemesiis_label"], "Potential risk — IIS unconfirmed")

    def test_mvc_version_is_shown_separately_from_aspnet_version(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319",
                        "X-AspNetMvc-Version": "5.2.9"},
            "http_version": "2",
            "html": '<input type="hidden" name="__VIEWSTATE">',
        })
        self.assertEqual(result["aspnet_mvc_version"], "5.2.9")
        self.assertEqual(MainWindow._row_values(None, result)[4],
                         "Web Forms (4.0.30319; MVC 5.2.9)")

    def test_untrusted_version_value_is_not_displayed(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"X-AspNet-Version": "4.0\nInjected: value"},
            "http_version": "1.1",
        })
        self.assertTrue(result["aspnet_framework"])
        self.assertEqual(result["aspnet_version"], "")
        self.assertNotIn("Injected", str(result))

    def test_iis_and_h3_without_aspnet(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "3",
        })
        self.assertEqual(result["tier"], 2)
        self.assertEqual(result["protocols_verified"], ["H3"])

    def test_advertisement_is_not_verification(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0", "Alt-Svc": 'h3=":443"'},
            "http_version": "1.1",
        })
        self.assertEqual(result["tier"], 1)
        self.assertEqual(result["protocols_verified"], [])
        self.assertTrue(result["h3_advertised"])

    def test_aspnet_header_does_not_prove_web_forms_or_iis(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"X-Powered-By": "ASP.NET"},
            "http_version": "2",
        })
        self.assertEqual(result["tier"], 0)
        self.assertFalse(result["web_forms"])

    def test_edge_h2_does_not_establish_origin_h2(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "2",
            "origin_ambiguous": True,
        })
        self.assertEqual(result["tier"], 0)

    def test_aspx_path_alone_does_not_prove_web_forms(self):
        result = assess_response({
            "url": "https://owned.example/Default.aspx",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "2",
        })
        self.assertEqual(result["tier"], 2)
        self.assertFalse(result["web_forms"])

    def test_viewstate_as_article_text_is_not_web_forms_evidence(self):
        result = assess_response({
            "url": "https://owned.example/article",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "2",
            "html": "<p>Documentation about __VIEWSTATE</p>",
        })
        self.assertEqual(result["tier"], 2)

    def test_dnn_generator_raises_web_forms_priority(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "2",
            "html": '<meta name="generator" content="DotNetNuke">',
        })
        self.assertEqual(result["tier"], 4)
        self.assertTrue(result["web_forms"])

    def test_web_forms_without_verified_h2_or_h3_is_not_high_risk(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0"},
            "http_version": "1.1",
            "html": '<input type="hidden" name="__VIEWSTATE">',
        })
        self.assertEqual(result["tier"], 1)

    def test_generic_aspnet_header_does_not_raise_to_framework_tier(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ASP.NET"},
            "http_version": "2",
        })
        self.assertEqual(result["tier"], 2)

    def test_httpapi_does_not_prove_iis(self):
        result = assess_response({
            "url": "https://owned.example/",
            "headers": {"Server": "Microsoft-HTTPAPI/2.0"},
            "http_version": "2",
        })
        self.assertTrue(result["http_sys"])
        self.assertFalse(result["iis"])
        self.assertEqual(result["tier"], 0)


if __name__ == "__main__":
    unittest.main()

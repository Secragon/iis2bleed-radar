import unittest
from urllib.parse import urlsplit

import httpx

from iis2bleed_radar.collector import _candidate_urls, collect_site


class CollectorTests(unittest.TestCase):
    def test_normal_get_and_alpn_support_web_forms_tier(self):
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(
                200,
                headers={"Server": "Microsoft-IIS/10.0", "Alt-Svc": 'h3=":443"'},
                text='<input type="hidden" name="__VIEWSTATE" value="secret">',
                request=request,
            )

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: True,
                                  h3_probe=lambda url, port: False)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].method, "GET")
        self.assertNotIn("Range", requests[0].headers)
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["protocols_verified"], ["H2"])
        self.assertTrue(result["h3_advertised"])
        self.assertEqual(result["tier"], 4)
        self.assertNotIn("secret", str(result))

    def test_quic_confirmation_is_separate_from_advertisement(self):
        calls = []

        def respond(request):
            return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0",
                                                "Alt-Svc": 'h3=":443"; ma=3600'},
                                  request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            verified = collect_site("https://owned.example/", client=client,
                                    alpn_probe=lambda url: False,
                                    h3_probe=lambda url, port: calls.append((url, port)) or True)
            advertised = collect_site("https://owned.example/", client=client,
                                      alpn_probe=lambda url: False,
                                      h3_probe=lambda url, port: self.fail("H3 probe ran while disabled"),
                                      check_h3=False)
        self.assertEqual(calls, [("https://owned.example/", 443)])
        self.assertEqual(verified["protocols_verified"], ["H3"])
        self.assertEqual(verified["tier"], 2)
        self.assertEqual(advertised["protocols_verified"], [])
        self.assertTrue(advertised["h3_advertised"])
        self.assertEqual(advertised["tier"], 1)

    def test_https_failure_falls_back_to_http(self):
        visited = []

        def respond(request):
            visited.append(str(request.url))
            if request.url.scheme == "https":
                raise httpx.ConnectError("connection failed", request=request)
            return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0"},
                                  text="<html></html>", request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("owned.example", client=client,
                                  alpn_probe=lambda url: False)
        self.assertEqual(visited, ["https://owned.example/", "http://owned.example/"])
        self.assertEqual(result["tier"], 1)
        self.assertEqual(result["http_status"], 200)

    def test_edge_makes_origin_protocol_uncertain(self):
        def respond(request):
            return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0",
                                                "X-Amz-Cf-Id": "example"}, request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: True)
        self.assertTrue(result["origin_ambiguous"])
        self.assertEqual(result["tier"], 0)
        self.assertEqual(result["protocols_verified"], ["H2"])

    def test_failed_checks_are_not_reported_as_negative_detection(self):
        def fail(request):
            raise httpx.ConnectError("connection failed", request=request)

        with httpx.Client(transport=httpx.MockTransport(fail)) as client:
            result = collect_site("owned.example", client=client,
                                  alpn_probe=lambda url: False)
        self.assertEqual(result["label"], "Check failed")
        self.assertIsNone(result["http_status"])
        self.assertTrue(result["error"])

    def test_explicit_url_keeps_path_and_ipv6_host_is_bracketed(self):
        self.assertEqual(_candidate_urls("https://owned.example/Default.aspx"),
                         ["https://owned.example/Default.aspx"])
        self.assertEqual(_candidate_urls("::1"), ["https://[::1]/", "http://[::1]/"])

    def test_redirect_outside_input_scope_is_not_requested(self):
        visited = []

        def respond(request):
            visited.append(str(request.url))
            return httpx.Response(302, headers={"Location": "https://outside.example/"},
                                  request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: False)
        self.assertEqual(visited, ["https://owned.example/"])
        self.assertEqual(result["tier"], 0)
        self.assertEqual(result["error"], "Redirect outside input scope")

    def test_in_scope_redirect_is_followed(self):
        visited = []

        def respond(request):
            visited.append(str(request.url))
            if request.url.host == "owned.example":
                return httpx.Response(302, headers={"Location": "https://www.owned.example/"},
                                      request=request)
            return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0"},
                                  text="<html>site</html>", request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: False)
        self.assertEqual(len(visited), 2)
        self.assertEqual(result["url"], "https://www.owned.example/")
        self.assertEqual(result["tier"], 1)

    def test_in_scope_redirect_keeps_aspnet_header_clues(self):
        visited = []

        def respond(request):
            visited.append(str(request.url))
            if request.url.path == "/":
                return httpx.Response(302, headers={
                    "Server": "Microsoft-IIS/10.0", "Location": "/login",
                    "Set-Cookie": ".ASPXAUTH=opaque; Path=/",
                    "X-AspNet-Version": "4.0.30319",
                }, request=request)
            return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0",
                                                "X-Powered-By": "ASP.NET"}, request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: False)
        self.assertEqual(visited, ["https://owned.example/", "https://owned.example/login"])
        self.assertTrue(result["aspnet_framework"])
        self.assertEqual(result["aspnet_version"], "4.0.30319")
        self.assertEqual(result["nemesiis_label"], "High risk — ASP.NET")
        self.assertTrue(any("on redirect" in item["detail"] for item in result["evidence"]))
        self.assertNotIn("opaque", str(result))

    def test_pinned_ip_keeps_original_host_header_and_site_name(self):
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0"},
                                  text="<html>site</html>", request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  connect_ip="192.0.2.10", alpn_probe=lambda url: False)
        self.assertEqual(requests[0].url.host, "192.0.2.10")
        self.assertEqual(requests[0].headers["host"], "owned.example")
        self.assertEqual(result["url"], "https://owned.example/")
        self.assertEqual(result["connect_ip"], "192.0.2.10")

    def test_optional_page_markers_and_alpn_checks_change_assessment(self):
        calls = []

        def respond(request):
            return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0"},
                                  text='<input type="hidden" name="__VIEWSTATE">',
                                  request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            basic = collect_site("https://owned.example/", client=client,
                                 alpn_probe=lambda url: calls.append(url) or True,
                                 check_h2=False, read_page=False)
            full = collect_site("https://owned.example/", client=client,
                                alpn_probe=lambda url: True)
        self.assertEqual(calls, [])
        self.assertEqual(basic["tier"], 1)
        self.assertFalse(basic["web_forms"])
        self.assertEqual(full["tier"], 4)

    def test_optional_page_crawl_finds_web_forms_on_same_site(self):
        requested = []

        def respond(request):
            requested.append(str(request.url))
            if request.url.path == "/":
                return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0",
                                                   "Content-Type": "text/html"},
                                      text=('<a href="/form.aspx">Form</a>'
                                            '<a href="https://outside.example/">Outside</a>'),
                                      request=request)
            if request.url.path == "/form.aspx":
                return httpx.Response(200, headers={"Content-Type": "text/html"},
                                      text='<input type="hidden" name="__VIEWSTATE">',
                                      request=request)
            return httpx.Response(404, request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: True, crawl=True,
                                  max_pages=4)
        self.assertEqual(result["tier"], 4)
        self.assertEqual(result["pages_checked"], 4)
        self.assertTrue(all("outside.example" not in url for url in requested))
        self.assertTrue(all(urlsplit(url).hostname == "owned.example" for url in requested))

    def test_crawl_keeps_reported_version_from_later_page(self):
        def respond(request):
            if request.url.path == "/":
                return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0",
                                                    "Set-Cookie": "ASP.NET_SessionId=test",
                                                    "Content-Type": "text/html"},
                                      text='<a href="/app.aspx">App</a>', request=request)
            if request.url.path == "/app.aspx":
                return httpx.Response(200, headers={"X-AspNet-Version": "4.0.30319"},
                                      text="App", request=request)
            return httpx.Response(404, request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: True, crawl=True, max_pages=4)
        self.assertEqual(result["tier"], 3)
        self.assertEqual(result["aspnet_version"], "4.0.30319")

    def test_crawl_keeps_stronger_nemesiis_clue_from_error_page(self):
        def respond(request):
            if request.url.path == "/":
                return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0"},
                                      text='<a href="/error.aspx">Error</a>', request=request)
            if request.url.path == "/error.aspx":
                return httpx.Response(404, headers={"Content-Type": "text/html"},
                                      text="<title>Server Error in '/' Application.</title>",
                                      request=request)
            return httpx.Response(404, request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: True, crawl=True, max_pages=4)
        self.assertEqual(result["url"], "https://owned.example/")
        self.assertEqual(result["tier"], 2)
        self.assertEqual(result["nemesiis_label"], "High risk — ASP.NET")
        self.assertEqual(result["nemesiis_evidence_url"], "https://owned.example/error.aspx")
        self.assertTrue(result["nemesiis_classic"])

    def test_crawl_keeps_version_from_linked_error_on_h1_site(self):
        def respond(request):
            if request.url.path == "/":
                return httpx.Response(200, headers={"Server": "Microsoft-IIS/10.0"},
                                      text='<a href="/error.aspx">Error</a>', request=request)
            if request.url.path == "/error.aspx":
                return httpx.Response(404, headers={"X-AspNet-Version": "4.0.30319"},
                                      request=request)
            return httpx.Response(404, request=request)

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            result = collect_site("https://owned.example/", client=client,
                                  alpn_probe=lambda url: False, crawl=True, max_pages=4)
        self.assertEqual(result["tier"], 1)
        self.assertEqual(result["nemesiis_label"], "High risk — ASP.NET")
        self.assertEqual(result["aspnet_version"], "4.0.30319")
        self.assertEqual(result["nemesiis_evidence_url"], "https://owned.example/error.aspx")


if __name__ == "__main__":
    unittest.main()

# Detection and result meanings

IIS2Bleed Radar ranks public web assets for **CVE-2026-145705** review and displays a separate classic ASP.NET platform cue for **NemesIIS (CVE-2026-142748)**. It does not send vulnerability triggers and never labels a site "vulnerable" or "patched" from web evidence.

## Asset discovery

The discovery implementation is adapted from PHP2Shell Radar. It accepts domains, IP addresses and URLs, collects candidate hostnames from public certificate and host indexes, reads TLS certificate names and homepage links, resolves DNS, and tries ordinary web requests. The editable common-name list contains 100 DNS labels. Deeper DNS names, additional ports and each resolved IP are opt-in. Wildcard DNS and placeholder page checks reduce false asset counts. Equivalent addresses are grouped only when the observed responses support the same site identity.

Public sources can be incomplete or rate-limited; they do not prove a complete inventory. A domain entered as input is still reported when DNS or HTTP fails, with the failure visible in its result.

## Signals

| Signal | Evidence used | Limit |
| --- | --- | --- |
| IIS | `Server: Microsoft-IIS` on the observed response | A proxy can remove or replace this header. `Microsoft-HTTPAPI` identifies HTTP.sys but does not by itself establish IIS. |
| HTTP/2 | The normal page response used H2, or a standard TLS ALPN handshake selected `h2` | A CDN's client-facing H2 says nothing certain about the connection to the IIS origin. |
| HTTP/3 | A same-host QUIC handshake selected ALPN `h3` | `Alt-Svc: h3` alone is displayed as **H3 advertised**, not verified support. Alternate hostnames outside the observed host are not probed. |
| Classic ASP.NET | Framework or MVC version headers, `ASP.NET_SessionId`, `.ASPXAUTH`, `.ASPXANONYMOUS` or `__AntiXsrfToken` cookie, Web Forms evidence, or a distinctive error page already reached during normal page reading | `X-Powered-By: ASP.NET` or one isolated error phrase is weak and does not establish classic ASP.NET. |
| Web Forms | Rendered `__VIEWSTATE` or `__EVENTVALIDATION` field, postback script, or DNN generator clue | A page without these markers may still use Web Forms elsewhere. Values of hidden fields are not saved as evidence. |

Numeric values from `X-AspNet-Version` and `X-AspNetMvc-Version` are shown separately in the ASP.NET column, details and exports when a response supplies them. The displayed values are server-reported application framework clues; they are not the `HTTP.sys` or `System.Web.dll` file version and cannot prove that the IIS2Bleed or NemesIIS security update is installed. An absent version header leaves the version unknown.

The optional same-site crawl reads bounded ordinary pages, `robots.txt` and `sitemap.xml`, with a limit of 12 pages per endpoint. It does not submit forms or follow redirects outside the entered scope. Error-page text is classified only when an ordinary requested page returns an error. Unlike the [NemesIIS exposure checker](https://github.com/offseq/nemesiis-check/blob/main/nemesiis_exposure.py), Radar does not request diagnostic paths for ASP.NET fingerprinting. A signal seen by that checker on a different path may therefore be absent from Radar's observation.

H3 verification only runs after a same-host `Alt-Svc` advertisement. It uses the advertised UDP port and the requested hostname for certificate validation; the **Check every IP address** option retains the pinned address. The handshake sends no HTTP request. A timeout, blocked UDP path or certificate error leaves H3 as advertised, without treating it as verified.

## IIS2Bleed tiers

The highest three tiers require IIS and verified H2/H3 on the observed endpoint, without an ambiguous proxy origin. Web Forms gives **High risk**, classic ASP.NET gives **Elevated risk**, and IIS without those stronger clues gives **At risk**. IIS without verified H2/H3 gives **IIS detected**. Other responses are **Unconfirmed**. A failed request is **Check failed**.

These are prioritization labels. Public HTTP, DNS and TLS responses cannot establish the Windows security update, `HTTP.sys` file version, private `web.config` contents, or whether the origin is exploitable. Confirm and remediate exposure through an authorized host-side patch and configuration review. See the [researchers' advisory](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/) and the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/) for current guidance.

## NemesIIS column

The NemesIIS column is independent of the verified HTTP protocol. **High risk — ASP.NET** requires both an IIS header and a classic ASP.NET signal in observed site responses. **Potential risk — IIS unconfirmed** has a classic ASP.NET signal but no IIS header. **Possible risk — ASP.NET** has IIS and only weak ASP.NET evidence, such as a generic `X-Powered-By` header. **IIS detected** and **Unconfirmed** report the absence of stronger clues in the pages checked. If grouped address variants have different evidence, the column uses the strongest observed NemesIIS cue and the details show its source URL. These are review priorities, not patch verdicts.

No public `X-AspNet-Version` value establishes the installed `System.Web.dll` build. All NemesIIS labels require host-side patch verification before a vulnerability or safety conclusion.

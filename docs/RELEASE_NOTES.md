IIS2Bleed Radar 1.0.2 keeps the existing ASP.NET labels and appends server-reported versions in parentheses, for example **Framework (4.0.30319)** or **Web Forms (4.0.30319)**. Values come from `X-AspNet-Version` and `X-AspNetMvc-Version` on ordinary pages already read during a scan. They also appear in site details, CSV exports and JSON results. A same-site page can supply a version even when the entry page omits it. Missing headers leave the version unknown; these values do not establish Windows or NemesIIS patch status.

IIS2Bleed Radar is a passive desktop asset discovery and exposure triage tool for CVE-2026-145705.

Enter domains, IP addresses or URLs to find responding web assets. The results table reports HTTP status, IIS evidence, verified HTTP/2 and same-host HTTP/3 ALPN, ASP.NET and Web Forms clues, and a review priority. An H3 advertisement without successful QUIC negotiation is labeled separately. Public-source, DNS, certificate and ordinary page discovery follows the PHP2Shell Radar model. The interface includes grouped addresses, search, history, CSV/JSON export, a full-height Journal drawer and More options.

The app does not send a vulnerability trigger. Results do not prove that a host is vulnerable, patched or safe. Review Windows updates and origin configuration on the host for confirmation.

The release contains portable Windows and Linux packages with `SHA256SUMS`. See the [README](https://github.com/Secragon/iis2bleed-radar#readme) for installation, result meanings and limitations.

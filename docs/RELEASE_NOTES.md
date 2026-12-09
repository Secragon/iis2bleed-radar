IIS2Bleed Radar 1.1.2 replaces the NemesIIS evidence-only labels with risk-priority messages: **High risk — ASP.NET**, **Potential risk — IIS unconfirmed**, **Possible risk — ASP.NET**, **IIS detected**, **Unconfirmed** and **Check failed**. These levels rank observed platform signals; they do not prove patch status.

IIS2Bleed Radar 1.1.1 recognizes classic ASP.NET error templates on pages it already reads and retains the strongest NemesIIS evidence found during an optional same-site crawl. A single phrase in a 4xx/5xx response remains a weak clue; a distinctive error title or two independent error markers can promote the platform review status. Versions from linked error pages remain visible in the ASP.NET column. No diagnostic paths are added to the scan.

IIS2Bleed Radar 1.1.0 adds a separate **NemesIIS** platform review column alongside the renamed **IIS2Bleed** result. The NemesIIS cue is based on IIS and classic ASP.NET evidence already collected from ordinary site responses; HTTP/2 or HTTP/3 is not required for this column. The ASP.NET classifier now recognizes `.ASPXAUTH`, `.ASPXANONYMOUS` and `__AntiXsrfToken` cookies in addition to the previously supported session cookie and version headers. It also retains ASP.NET header clues from redirects already followed within the entered scope. Grouped address variants retain the strongest NemesIIS cue and identify its source in details. CSV and JSON exports include the new result.

The NemesIIS column does not test the vulnerability or determine patch status. `X-AspNet-Version` is not the installed `System.Web.dll` build. A separate checker may find more ASP.NET signals by requesting other paths; Radar does not issue those diagnostic requests. Confirm the patch on the server.

IIS2Bleed Radar is a passive desktop asset discovery and exposure triage tool for CVE-2026-145705.

Enter domains, IP addresses or URLs to find responding web assets. The results table reports HTTP status, IIS evidence, verified HTTP/2 and same-host HTTP/3 ALPN, ASP.NET and Web Forms clues, and a review priority. An H3 advertisement without successful QUIC negotiation is labeled separately. Public-source, DNS, certificate and ordinary page discovery follows the PHP2Shell Radar model. The interface includes grouped addresses, search, history, CSV/JSON export, a full-height Journal drawer and More options.

The app does not send a vulnerability trigger. Results do not prove that a host is vulnerable, patched or safe. Review Windows updates and origin configuration on the host for confirmation.

The release contains portable Windows and Linux packages with `SHA256SUMS`. See the [README](https://github.com/Secragon/iis2bleed-radar#readme) for installation, result meanings and limitations.

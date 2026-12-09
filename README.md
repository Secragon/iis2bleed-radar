<div align="center">
  <img src="iis2bleed_radar/app-icon.png" alt="IIS2Bleed Radar icon" width="112">
  <h1>IIS2Bleed Radar</h1>
  <p>Find IIS websites and prioritize exposure to IIS2Bleed and NemesIIS.</p>
  <p><a href="https://github.com/Secragon/iis2bleed-radar/releases/latest">Download for Windows or Linux</a> · <a href="docs/TECHNICAL.md">How detection works</a> · <a href="docs/VALIDATION.md">Validation</a></p>
</div>

IIS2Bleed Radar is a desktop asset discovery and exposure triage tool for **IIS2Bleed (CVE-2026-145705)** and **NemesIIS (CVE-2026-142748)** platform review. Enter a domain, IP address or URL and review the websites it finds. The scanner uses ordinary web responses, DNS and TLS signals to identify IIS, HTTP/2 or HTTP/3, ASP.NET and Web Forms. It does **not** send a vulnerability trigger or claim to prove patch status.

**NemesIIS detection:** Radar identifies public signs of IIS and classic ASP.NET, then assigns a risk priority in a dedicated **NemesIIS** column. This assessment is independent of HTTP/2 and HTTP/3. It flags assets for patch verification; public responses cannot establish whether the vulnerability is exploitable or the host is patched.

![Illustrative scan of example.test in IIS2Bleed Radar](assets/app-preview.png)

*Illustrative interface preview using invented `example.test` results. It is not a scan of a real organization.*

## Download and run

| Platform | Download | Run |
| --- | --- | --- |
| Windows 10/11, x64 | [`IIS2Bleed-Radar-windows-x64.exe`](https://github.com/Secragon/iis2bleed-radar/releases/latest) | Double-click the single EXE. No installer, Python or console window. |
| Linux, x64 | [`IIS2Bleed-Radar-linux-x86_64.tar.gz`](https://github.com/Secragon/iis2bleed-radar/releases/latest) | Extract and run `./IIS2Bleed-Radar` in a desktop session. No Python installation. |

Download from the [latest release](https://github.com/Secragon/iis2bleed-radar/releases/latest). Each release includes `SHA256SUMS` for checking both packages. The Linux archive is built on Ubuntu 22.04 and needs standard desktop graphics libraries. Sessions stay in the current user's application data directory; you choose where to save CSV or JSON exports.

## What happens during a scan

1. **Enter a domain, IP address or URL.** A bare domain checks its normal web ports. A full URL retains its protocol, port, path and query.
2. **Find websites.** Public host indexes, certificate transparency, TLS certificate names, homepage links and DNS names supply candidates. DNS and ordinary HTTP requests establish which candidates respond. Additional ports, deeper DNS discovery and checking every resolved IP are separate options.
3. **Read public signals.** Radar recognizes the `Microsoft-IIS` server header, negotiates HTTP/2 with standard TLS ALPN, and reads bounded page markup for ASP.NET and Web Forms clues. When `Alt-Svc` advertises H3 on the same host, a standard QUIC handshake can confirm `h3` without an HTTP request. Otherwise the column says **H3 advertised**.
4. **Review the result.** The table shows **Address | HTTP | IIS | Protocols | ASP.NET | IIS2Bleed | NemesIIS**. When the response reports `X-AspNet-Version` or `X-AspNetMvc-Version`, the ASP.NET column, details and exports include the reported version. Double-click a row to see its evidence and limitations. Related HTTP/HTTPS and apex/`www` views are grouped when the observed pages support one website identity.
5. **Filter and export.** Search results, show or hide other sites, review the separate **Journal** drawer, and save CSV or JSON results. **More options** controls discovery depth, H2/H3 negotiation, TLS checks, same-site page reads, concurrency and request pacing.

| IIS2Bleed | Meaning |
| --- | --- |
| **High risk — Web Forms** | IIS, verified H2/H3 and Web Forms clues were seen on the observed path. Prioritize host-side patch review. |
| **Elevated risk — ASP.NET** | IIS, verified H2/H3 and classic ASP.NET clues were seen. Review the Windows patch and application configuration. |
| **At risk — IIS** | IIS and verified H2/H3 were seen, without stronger ASP.NET evidence on the checked pages. |
| **IIS detected** | An IIS response was seen, but the affected protocol was not verified on that endpoint. |
| **Unconfirmed** | The public response did not establish IIS exposure; it does not prove that the origin is unaffected. |

The **NemesIIS** column is independent of HTTP/2 and HTTP/3. **High risk — ASP.NET** means IIS and classic ASP.NET were both observed, such as through a framework version header, an ASP.NET authentication/session cookie, or Web Forms markup. **Potential risk — IIS unconfirmed** means classic ASP.NET was observed but the IIS origin was not established. **Possible risk — ASP.NET** means IIS was observed with only a weak ASP.NET hint. **IIS detected** means no classic ASP.NET clue appeared on the checked pages. **Unconfirmed** and **Check failed** retain their usual meanings. These are review priorities based on public signals, not NemesIIS vulnerability or patch verdicts.

These are **review priorities, not vulnerability verdicts**. A proxy or CDN can hide the origin server and its protocol. Missing headers or page markers can produce an unconfirmed result, and a patched server can still display IIS, HTTP/2 and ASP.NET. A reported ASP.NET version is not the Windows or `System.Web.dll` patch version, so it cannot establish NemesIIS patch status. The scanner cannot read Windows update state or private configuration from a public website. The [NemesIIS checker](https://github.com/offseq/nemesiis-check) may find additional signals because it sends several ordinary GET requests to distinct paths; Radar does not make those extra detection requests. See [the technical guide](docs/TECHNICAL.md) for precise rules.

## Build from source

Python 3.11+ is required. On Windows:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[build]"
.venv\Scripts\python.exe -m iis2bleed_radar
.venv\Scripts\python.exe scripts\build_windows.py
```

On Linux:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[build]'
.venv/bin/python -m iis2bleed_radar
.venv/bin/python scripts/build_linux.py
```

Run the offline suite with `python -m unittest discover -s tests -v`. Tagged versions build and smoke-test both packages in [GitHub Actions](.github/workflows/release.yml). See [validation](docs/VALIDATION.md) for the test scope.

## Privacy and responsible use

Scan only assets you own or are authorized to assess. The app does not upload results to Secragon. Discovery may query public third-party services with the entered domain, while DNS, TLS, QUIC and ordinary page requests can appear in the assessed site's logs. Sessions and exports may contain hostnames and infrastructure metadata; local storage is unencrypted, so avoid secrets in URL queries. Redirects outside the entered domain scope are not followed during site checks.

Discovery code is adapted from [PHP2Shell Radar](https://github.com/Secragon/php2shell-radar) under Apache 2.0. Report suspected flaws in Radar through [the security policy](SECURITY.md). Licensed under [Apache 2.0](LICENSE). Copyright © 2026 Secragon.

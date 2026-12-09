"""Classify already-collected HTTP evidence without triggering CVE-2026-145705."""

from html.parser import HTMLParser
import re
from urllib.parse import urlsplit


class PageSignals(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hidden_names: set[str] = set()
        self.resource_paths: set[str] = set()
        self.generators: set[str] = set()
        self.script_text: list[str] = []
        self._in_script = False
        self.title_text: list[str] = []
        self._in_title = False

    def handle_starttag(self, tag: str, attributes: list[tuple[str, str | None]]) -> None:
        attrs = {name.lower(): (value or "") for name, value in attributes}
        if tag == "input" and attrs.get("type", "").lower() == "hidden":
            self.hidden_names.add(attrs.get("name", "").upper())
        if tag == "script":
            self._in_script = True
        if tag == "title":
            self._in_title = True
        if tag in ("script", "link", "img"):
            path = attrs.get("src") or attrs.get("href")
            if path:
                self.resource_paths.add(urlsplit(path).path.lower())
        if tag == "meta" and attrs.get("name", "").lower() == "generator":
            self.generators.add(attrs.get("content", "").lower())

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.script_text.append(data[:100_000])
        if self._in_title:
            self.title_text.append(data[:1_000])


def _headers(values: dict) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in values.items()}


def _reported_version(value: str) -> str:
    """Keep only a short numeric version from an untrusted response header."""
    version = value.strip()
    return version if re.fullmatch(r"\d{1,5}(?:\.\d{1,5}){1,3}", version) else ""


FRAMEWORK_COOKIE = re.compile(
    r"(?:^|[\s,])(ASP\.NET_SessionId|\.ASPXAUTH|\.ASPXANONYMOUS|__AntiXsrfToken)=",
    re.IGNORECASE,
)

# Diagnostic text adapted from Cytadel-Cyber/nemesiis-checker. Only responses
# Radar already collected are inspected; no diagnostic paths are requested.
CLASSIC_ERROR_TITLE = re.compile(r"Server Error in '[^']*' Application\.?", re.IGNORECASE)
CLASSIC_ERROR_BODY = (
    (re.compile(r"potentially dangerous Request\.Path", re.IGNORECASE),
     "ASP.NET request validation error"),
    (re.compile(r"invalid (?:webresource|script resource) request", re.IGNORECASE),
     "ASP.NET resource handler error"),
    (re.compile(r"Trace Error|trace\.axd.{0,80}(?:disabled|not enabled)",
                re.IGNORECASE | re.DOTALL), "ASP.NET trace handler error"),
    (re.compile(r"System\.Web\.Http(?:Exception|Runtime)", re.IGNORECASE),
     "System.Web type in an error response"),
    (re.compile(r"ASP\.NET\s+Version:\s*\d+(?:\.\d+){2,3}", re.IGNORECASE),
     "ASP.NET error footer"),
)
HANDLER_PATH = re.compile(r"\.(?:aspx|ashx|asmx|axd|svc)$", re.IGNORECASE)


def assess_response(observation: dict) -> dict:
    """Return an exposure tier from a previously captured HTTP response.

    ``http_version`` must be the protocol of the actual response. An Alt-Svc
    advertisement alone is never treated as verified HTTP/3 support.
    ``origin_ambiguous`` should be true when the visible endpoint is an edge
    proxy and the protocol toward the origin is unknown.
    """
    url = str(observation.get("url") or "")
    headers = _headers(observation.get("headers") or {})
    page = PageSignals()
    read_page = bool(observation.get("read_page", True))
    if read_page:
        page.feed(str(observation.get("html") or "")[:524_288])

    evidence: list[dict[str, str]] = []

    def add(signal: str, strength: str, detail: str) -> None:
        evidence.append({"signal": signal, "strength": strength, "detail": detail})

    server = headers.get("server", "")
    iis = "microsoft-iis" in server.lower()
    http_sys = iis or "microsoft-httpapi" in server.lower()
    if iis:
        add("iis", "strong", "Server header reports Microsoft-IIS")
    elif http_sys:
        add("http_sys", "strong", "Server header reports Microsoft-HTTPAPI")

    response_version = str(observation.get("http_version") or "").upper()
    version = response_version.replace("HTTP/", "")
    protocols: list[str] = []
    if version in ("2", "2.0"):
        protocols.append("H2")
        add("protocol", "strong", "Normal page response used HTTP/2")
    elif observation.get("http2_verified"):
        protocols.append("H2")
        add("protocol", "strong", "Endpoint selected h2 in a standard TLS ALPN handshake")
    if version in ("3", "3.0"):
        protocols.append("H3")
        add("protocol", "strong", "Normal page response used HTTP/3")
    if observation.get("http3_verified") and "H3" not in protocols:
        protocols.append("H3")
        add("protocol", "strong", "Endpoint HTTP/3 negotiation was independently verified")
    if "h3" in headers.get("alt-svc", "").lower() and "H3" not in protocols:
        add("h3_advertised", "weak", "Alt-Svc advertises H3; negotiation was not verified")

    framework = False
    header_sources = [(headers, "")]
    header_sources.extend((_headers(value), " on redirect")
                          for value in observation.get("redirect_headers", ())[:3])
    aspnet_version = ""
    aspnet_mvc_version = ""
    seen_cookies = set()
    generic_aspnet = False
    for source, suffix in header_sources:
        version_value = source.get("x-aspnet-version", "")
        mvc_value = source.get("x-aspnetmvc-version", "")
        if version_value:
            framework = True
            reported = _reported_version(version_value)
            aspnet_version = aspnet_version or reported
            detail = "X-AspNet-Version reports classic ASP.NET" + suffix
            add("aspnet_framework", "strong", f"{detail} {reported}" if reported else detail)
        if mvc_value:
            framework = True
            reported = _reported_version(mvc_value)
            aspnet_mvc_version = aspnet_mvc_version or reported
            detail = "X-AspNetMvc-Version reports ASP.NET MVC" + suffix
            add("aspnet_framework", "strong", f"{detail} {reported}" if reported else detail)
        for match in FRAMEWORK_COOKIE.finditer(source.get("set-cookie", "")):
            cookie = match.group(1).lower()
            if cookie not in seen_cookies:
                seen_cookies.add(cookie)
                framework = True
                add("aspnet_framework", "medium", f"ASP.NET cookie observed{suffix}: {cookie}")
        if "asp.net" in source.get("x-powered-by", "").lower() and not generic_aspnet:
            generic_aspnet = True
            add("aspnet_generic", "weak", "X-Powered-By reports ASP.NET" + suffix)

    viewstate = "__VIEWSTATE" in page.hidden_names
    eventvalidation = "__EVENTVALIDATION" in page.hidden_names
    postback = any("__doPostBack" in script for script in page.script_text)
    webforms = viewstate or eventvalidation or postback
    if viewstate:
        add("web_forms", "strong", "Rendered page contains a __VIEWSTATE field")
    if eventvalidation:
        add("web_forms", "strong", "Rendered page contains a __EVENTVALIDATION field")
    if postback:
        add("web_forms", "strong", "Rendered page contains a __doPostBack script")
    if webforms:
        framework = True

    path = urlsplit(url).path.lower()
    if path.endswith(".aspx"):
        add("aspx", "medium", "The observed page has an .aspx path")
    if any(path.endswith(("/webresource.axd", "/scriptresource.axd"))
           for path in page.resource_paths):
        add("aspnet_resources", "medium", "Page references ASP.NET resource handlers")
    dnn = any("dnn" in generator or "dotnetnuke" in generator for generator in page.generators)
    if dnn:
        add("dnn", "medium", "Generator metadata identifies DNN")
        webforms = True
        framework = True

    nemesiis_classic = framework
    if not aspnet_version and not aspnet_mvc_version and not framework:
        title = " ".join(page.title_text).strip()
        html = str(observation.get("html") or "")[:524_288] if read_page else ""
        error_status = isinstance(observation.get("status"), int) and 400 <= observation["status"] < 600
        if error_status and CLASSIC_ERROR_TITLE.fullmatch(title):
            nemesiis_classic = True
            add("nemesiis_classic", "strong", "Classic ASP.NET error page title observed")
        elif error_status:
            matches = [detail for pattern, detail in CLASSIC_ERROR_BODY if pattern.search(html)]
            if len(matches) >= 2:
                nemesiis_classic = True
                for detail in matches:
                    add("nemesiis_classic", "strong", detail)
            elif matches:
                generic_aspnet = True
                add("aspnet_generic", "weak", matches[0] + " in an error response")
        if not nemesiis_classic:
            if HANDLER_PATH.search(path):
                generic_aspnet = True
                add("aspnet_generic", "weak", "Observed page uses an ASP.NET handler path")
            if any(resource.endswith(("/webresource.axd", "/scriptresource.axd"))
                   for resource in page.resource_paths):
                generic_aspnet = True
                add("aspnet_generic", "weak", "Page links to ASP.NET resource handlers")
            for source, suffix in header_sources:
                location = source.get("location", "")
                try:
                    location_path = urlsplit(location).path
                except ValueError:
                    continue
                if HANDLER_PATH.search(location_path):
                    generic_aspnet = True
                    add("aspnet_generic", "weak", "Redirect points to an ASP.NET handler" + suffix)

    origin_ambiguous = bool(observation.get("origin_ambiguous"))
    if origin_ambiguous:
        add("origin_ambiguous", "caveat", "Protocol from edge to IIS origin is unknown")

    if observation.get("error"):
        tier, label = 0, "Check failed"
    elif iis and protocols and not origin_ambiguous:
        if webforms:
            tier, label = 4, "High risk — Web Forms"
        elif framework:
            tier, label = 3, "Elevated risk — ASP.NET"
        else:
            tier, label = 2, "At risk — IIS"
    elif iis and not origin_ambiguous:
        tier, label = 1, "IIS detected"
    else:
        tier, label = 0, "Unconfirmed"

    if observation.get("error"):
        nemesiis_tier, nemesiis_label = 0, "Check failed"
    elif iis and nemesiis_classic:
        nemesiis_tier, nemesiis_label = 3, "High risk — ASP.NET"
    elif nemesiis_classic:
        nemesiis_tier, nemesiis_label = 2, "Potential risk — IIS unconfirmed"
    elif iis and generic_aspnet:
        nemesiis_tier, nemesiis_label = 1, "Possible risk — ASP.NET"
    elif iis:
        nemesiis_tier, nemesiis_label = 0, "IIS detected"
    else:
        nemesiis_tier, nemesiis_label = 0, "Unconfirmed"

    return {
        "url": url,
        "http_status": observation.get("status"),
        "http_version": response_version,
        "error": observation.get("error") or "",
        "tier": tier,
        "label": label,
        "nemesiis_tier": nemesiis_tier,
        "nemesiis_label": nemesiis_label,
        "iis": iis,
        "http_sys": http_sys,
        "protocols_verified": protocols,
        "h3_advertised": any(item["signal"] == "h3_advertised" for item in evidence),
        "aspnet_framework": framework,
        "nemesiis_classic": nemesiis_classic,
        "aspnet_version": aspnet_version,
        "aspnet_mvc_version": aspnet_mvc_version,
        "web_forms": webforms,
        "origin_ambiguous": origin_ambiguous,
        "evidence": evidence,
        "limitation": ("Public signals do not establish patch status or prove that the vulnerability applies."
                       + (" Page markers were not checked." if not read_page else "")),
    }

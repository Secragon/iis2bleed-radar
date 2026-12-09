"""Bounded normal-page collection for user-entered sites.

No malformed ranges, short-name requests, POSTs or exploit probes are used.
"""

import ipaddress
from hashlib import sha256
import re
import socket
import ssl
from threading import Lock
import time
from types import SimpleNamespace
from urllib.parse import urljoin, urlsplit

import httpx

from .detection import assess_response
from .crawl import page_links
from .h3 import advertised_h3_port, negotiate_h3
from .site_identity import describe_site


MAX_BODY = 262_144
USER_AGENT = "IIS2Bleed-Radar/1.1.2 (passive technology review)"


class RequestPacer:
    """Share the selected per-host request interval across scan workers."""

    def __init__(self, interval: float):
        self.interval = interval
        self.guard = Lock()
        self.locks: dict[str, Lock] = {}
        self.last_request: dict[str, float] = {}

    def wait(self, url: str) -> None:
        host = (urlsplit(url).hostname or "").lower()
        with self.guard:
            lock = self.locks.setdefault(host, Lock())
        with lock:
            delay = self.interval - (time.monotonic() - self.last_request.get(host, 0))
            if delay > 0:
                time.sleep(delay)
            self.last_request[host] = time.monotonic()


def _candidate_urls(raw: str) -> list[str]:
    raw = raw.strip()
    if not raw or any(char.isspace() for char in raw):
        raise ValueError("Enter one domain, IP address or URL per line")
    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Only HTTP and HTTPS URLs are supported")
        if parsed.username or parsed.password:
            raise ValueError("URLs containing credentials are not supported")
        return [raw]
    if "/" in raw or "?" in raw or "#" in raw:
        raise ValueError("Include https:// when entering a path")
    try:
        if ipaddress.ip_address(raw).version == 6:
            raw = f"[{raw}]"
    except ValueError:
        pass
    return [f"https://{raw}/", f"http://{raw}/"]


def _within_roots(host: str | None, roots: tuple[str, ...]) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == root or host.endswith("." + root) or
               (root.startswith("www.") and host == root[4:]) for root in roots)


def _normal_page(client: httpx.Client, url: str,
                 scope_roots: tuple[str, ...], connect_ip: str | None = None,
                 pacer: RequestPacer | None = None) -> dict:
    redirects = []
    redirect_headers = []
    for hop in range(4):
      if pacer:
          pacer.wait(url)
      logical = httpx.URL(url)
      request_url = str(logical.copy_with(host=connect_ip)) if connect_ip else url
      pinned = {"headers": {"Host": logical.netloc.decode("ascii")},
                "extensions": {"sni_hostname": logical.host}} if connect_ip else {}
      with client.stream("GET", request_url, follow_redirects=False, **pinned) as response:
        blocked_redirect = False
        if response.is_redirect and response.headers.get("location"):
            next_url = logical.join(response.headers["location"])
            redirects.append(str(next_url))
            if (not connect_ip and hop < 3 and next_url.scheme in ("http", "https") and
                    _within_roots(next_url.host, scope_roots)):
                redirect_headers.append(dict(response.headers))
                url = str(next_url)
                continue
            blocked_redirect = not _within_roots(next_url.host, scope_roots)
        body = bytearray()
        for chunk in response.iter_bytes(chunk_size=16_384):
            body.extend(chunk[:max(0, MAX_BODY - len(body))])
            if len(body) >= MAX_BODY:
                break
        encoding = response.encoding or "utf-8"
        html = body.decode(encoding, errors="replace")
        headers = dict(response.headers)
        server = headers.get("server", "").lower()
        edge = bool(headers.get("via") or headers.get("cf-ray") or
                    headers.get("x-served-by") or headers.get("x-amz-cf-id") or
                    headers.get("x-azure-ref") or headers.get("x-vercel-id") or
                    any(name in server for name in
                        ("cloudflare", "cloudfront", "akamai", "fastly", "varnish")))
        observation = {
            "url": url if connect_ip else str(response.url),
            "status": response.status_code,
            "headers": headers,
            "html": html,
            "http_version": response.http_version,
            "origin_ambiguous": edge,
            "redirects": redirects,
            "redirect_headers": redirect_headers,
            "redirect_outside_scope": blocked_redirect,
        }
        truncated = len(body) >= MAX_BODY
        observation["content_sha256"] = sha256(html.encode("utf-8")).hexdigest() if not truncated else None
        hostname = (urlsplit(observation["url"]).hostname or "").lower()
        observation["host_neutral_sha256"] = None
        if hostname and not truncated:
            template = re.sub(re.escape(hostname), "{requested-host}", html,
                              flags=re.IGNORECASE)
            if template != html:
                observation["host_neutral_sha256"] = sha256(template.encode("utf-8")).hexdigest()
        observation["site_identity"] = describe_site(SimpleNamespace(
            url=observation["url"], status=response.status_code,
            headers=headers, text=html, truncated=truncated,
        ))
        return observation
    raise RuntimeError("Redirect limit reached")


def negotiate_h2(url: str, timeout: float = 6.0, verify_tls: bool = True,
                 connect_ip: str | None = None) -> bool:
    """Check whether the HTTPS endpoint selects h2 in a standard TLS handshake."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    context = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
    context.set_alpn_protocols(["h2", "http/1.1"])
    try:
        port = parsed.port or 443
        with socket.create_connection((connect_ip or parsed.hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=parsed.hostname) as tls:
                return tls.selected_alpn_protocol() == "h2"
    except (OSError, ssl.SSLError, TimeoutError, ValueError):
        return False


def _assessed(observation: dict, connect_ip: str | None) -> dict:
    result = assess_response(observation)
    for field in ("redirects", "content_sha256", "host_neutral_sha256", "site_identity"):
        result[field] = observation.get(field)
    result["connect_ip"] = connect_ip
    return result


def _linked_pages(client: httpx.Client, first: dict, best: dict,
                  scope_roots: tuple[str, ...], connect_ip: str | None,
                  pacer: RequestPacer | None, read_page: bool,
                  max_pages: int, proceed) -> dict:
    origin = first["url"]
    nemesiis_source = best
    first_page = SimpleNamespace(url=origin, headers=first["headers"], text=first["html"])
    try:
        pending = list(dict.fromkeys(
            [urljoin(origin, "/robots.txt"), urljoin(origin, "/sitemap.xml")]
            + page_links(first_page, origin)))
    except ValueError:
        pending = [urljoin(origin, "/robots.txt"), urljoin(origin, "/sitemap.xml")]
    seen = {origin}
    while pending and len(seen) < max_pages and proceed():
        url = pending.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            observed = _normal_page(client, url, scope_roots, connect_ip, pacer)
        except (httpx.HTTPError, OSError, UnicodeError, ValueError):
            continue
        if observed["redirect_outside_scope"]:
            continue
        if urlsplit(observed["url"]).netloc != urlsplit(origin).netloc:
            continue
        combined = observed.copy()
        combined["headers"] = {**first["headers"], **observed["headers"]}
        combined["origin_ambiguous"] = (first["origin_ambiguous"] or
                                        observed["origin_ambiguous"])
        combined["http2_verified"] = (
            first["http2_verified"] if urlsplit(observed["url"]).netloc ==
            urlsplit(origin).netloc else False)
        combined["http3_verified"] = (
            first["http3_verified"] if urlsplit(observed["url"]).netloc ==
            urlsplit(origin).netloc else False)
        combined["read_page"] = read_page
        candidate = _assessed(combined, connect_ip)
        if (candidate["nemesiis_tier"], bool(candidate["aspnet_version"]),
                bool(candidate["aspnet_mvc_version"])) > (
                nemesiis_source["nemesiis_tier"], bool(nemesiis_source["aspnet_version"]),
                bool(nemesiis_source["aspnet_mvc_version"])):
            nemesiis_source = candidate
        version_count = sum(bool(candidate[field]) for field in
                            ("aspnet_version", "aspnet_mvc_version"))
        best_version_count = sum(bool(best[field]) for field in
                                 ("aspnet_version", "aspnet_mvc_version"))
        if (candidate["tier"] > best["tier"] or
                (candidate["tier"] == best["tier"] and observed["status"] == 200 and
                 version_count > best_version_count)):
            best = candidate
        if observed["status"] == 429:
            break
        if observed["status"] == 200 and len(pending) < max_pages * 10:
            try:
                pending.extend(page_links(SimpleNamespace(
                    url=observed["url"], headers=observed["headers"],
                    text=observed["html"]), origin))
            except ValueError:
                pass
    best["nemesiis_tier"] = nemesiis_source["nemesiis_tier"]
    best["nemesiis_label"] = nemesiis_source["nemesiis_label"]
    best["nemesiis_classic"] = nemesiis_source["nemesiis_classic"]
    best["aspnet_version"] = best["aspnet_version"] or nemesiis_source["aspnet_version"]
    best["aspnet_mvc_version"] = (best["aspnet_mvc_version"] or
                                  nemesiis_source["aspnet_mvc_version"])
    best["aspnet_framework"] = best["aspnet_framework"] or nemesiis_source["aspnet_framework"]
    best["web_forms"] = best["web_forms"] or nemesiis_source["web_forms"]
    if nemesiis_source is not best:
        best["nemesiis_evidence_url"] = nemesiis_source["url"]
        best["nemesiis_evidence"] = [
            item for item in nemesiis_source["evidence"]
            if item["signal"] in ("aspnet_framework", "aspnet_generic", "web_forms",
                                  "aspnet_resources", "nemesiis_classic")
        ]
    best["entry_url"] = origin
    best["pages_checked"] = len(seen)
    best["crawl_partial"] = bool(set(pending) - seen)
    return best


def collect_site(raw: str, *, client: httpx.Client | None = None,
                 alpn_probe=None, h3_probe=None, timeout: float = 7.0,
                 verify_tls: bool = True,
                 scope_roots: tuple[str, ...] | None = None,
                 connect_ip: str | None = None,
                 check_h2: bool = True, check_h3: bool = True,
                 read_page: bool = True,
                 crawl: bool = False, max_pages: int = 12,
                 pacer: RequestPacer | None = None,
                 proceed=lambda: True) -> dict:
    """Read one entered site's normal page and return a bounded assessment."""
    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=timeout, max_redirects=4, verify=verify_tls,
                              headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
                              trust_env=False)
    assert client is not None
    if scope_roots is None:
        scope_roots = ((urlsplit(_candidate_urls(raw)[0]).hostname or "").lower(),)
    errors = []
    try:
        for url in _candidate_urls(raw):
            try:
                observation = _normal_page(client, url, scope_roots, connect_ip, pacer)
                if observation["redirect_outside_scope"]:
                    observation["error"] = "Redirect outside input scope"
                observation["http2_verified"] = (check_h2 and (
                    alpn_probe(observation["url"]) if alpn_probe is not None else
                    negotiate_h2(observation["url"], timeout=min(timeout, 6.0),
                                 verify_tls=verify_tls, connect_ip=connect_ip)))
                alt_svc = next((str(value) for name, value in observation["headers"].items()
                                if name.lower() == "alt-svc"), "")
                h3_port = advertised_h3_port(observation["url"], alt_svc)
                observation["http3_verified"] = bool(
                    check_h3 and h3_port is not None and (
                        h3_probe(observation["url"], h3_port) if h3_probe is not None else
                        negotiate_h3(observation["url"], h3_port,
                                     timeout=min(timeout, 4.0), verify_tls=verify_tls,
                                     connect_ip=connect_ip)))
                observation["read_page"] = read_page
                result = _assessed(observation, connect_ip)
                if (crawl and read_page and observation["status"] == 200 and
                        not observation["redirect_outside_scope"]):
                    result = _linked_pages(client, observation, result, scope_roots,
                                           connect_ip, pacer, read_page,
                                           max_pages, proceed)
                return result
            except (httpx.HTTPError, OSError, UnicodeError) as exc:
                errors.append(f"{url}: {type(exc).__name__}")
        return assess_response({"url": _candidate_urls(raw)[0], "error": "; ".join(errors)})
    finally:
        if own_client:
            client.close()

from dataclasses import asdict, dataclass, field
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

WEB_PORTS = (80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 8081, 9000)


@dataclass(frozen=True)
class Target:
    host: str
    url: str | None = None


def parse_targets(text: str) -> list[Target]:
    targets = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        explicit = "://" in line
        parsed = urlsplit(line if explicit else "//" + line)
        if explicit and parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported protocol: {line}")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URLs with credentials are not supported.")
        if not parsed.hostname:
            raise ValueError(f"Missing hostname: {line}")
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in host.split(".")):
                raise ValueError(f"Invalid hostname: {host}")
        port = parsed.port  # validates range
        if not explicit and (parsed.path not in ("", "/") or parsed.query):
            raise ValueError(f"Include http:// or https:// for a path: {line}")
        url = None
        if explicit or port:
            scheme = parsed.scheme if explicit else ("https" if port in (443, 8443) else "http")
            authority = f"[{host}]" if ":" in host else host
            if port:
                authority += f":{port}"
            url = urlunsplit((scheme, authority, parsed.path or "/", parsed.query, ""))
        target = Target(host, url)
        targets[(host, url)] = target
    if not targets:
        raise ValueError("Enter at least one domain or URL.")
    return list(targets.values())


@dataclass
class ScanOptions:
    targets: list[Target]
    passive_dns: bool = False
    active_dns: bool = False
    extra_ports: bool = False
    ports: list[int] = field(default_factory=lambda: list(WEB_PORTS))
    words: list[str] = field(default_factory=list)
    active_check: bool = False
    collect_patch_evidence: bool = False
    concurrency: int = 8
    timeout: float = 7.0
    interval: float = 0.35
    verify_tls: bool = True
    crawl: bool = False
    max_pages: int = 12
    recursive_dns: bool = False
    ct_pages: int = 50
    tls_names: bool = False
    all_addresses: bool = False

    def to_dict(self):
        return asdict(self)


def endpoints(target: Target, options: ScanOptions) -> list[str]:
    host = f"[{target.host}]" if ":" in target.host else target.host
    result = [target.url] if target.url else [f"https://{host}/", f"http://{host}/"]
    if options.extra_ports:
        for port in options.ports:
            schemes = ("https",) if port == 443 else ("http",) if port == 80 else ("http", "https")
            result.extend(f"{scheme}://{host}:{port}/" for scheme in schemes)
    normalized = {}
    for url in result:
        p = urlsplit(url)
        port = p.port or (443 if p.scheme == "https" else 80)
        normalized[(p.scheme, p.hostname, port, p.path, p.query)] = url
    return list(normalized.values())




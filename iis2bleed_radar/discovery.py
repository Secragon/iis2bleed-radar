"""PHP2Shell Radar's asset discovery pipeline, adapted for IIS2Bleed Radar.

The provider, DNS, TLS and candidate algorithms live in ``asset_discovery``.
This module supplies the existing desktop UI with their web endpoints.
"""

import asyncio
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .asset_discovery import candidate_name, discover, resolve_details
from .asset_models import ScanOptions, endpoints, parse_targets
from .network import Network, Stopped
from .site_identity import equivalent_pages


COMMON_NAMES = tuple(
    line.strip() for line in Path(__file__).with_name("subdomains.txt").read_text(
        encoding="utf-8"
    ).splitlines() if line.strip() and not line.startswith("#")
)


@dataclass(frozen=True)
class DiscoveredEndpoint:
    url: str
    host: str
    source: tuple[str, ...]
    scope_roots: tuple[str, ...]
    ips: tuple[str, ...]
    connect_ip: str | None
    dns: dict
    wildcard_ambiguous: bool = False
    wildcard_probe: str | None = None
    wildcard_root: str | None = None


def parse_inputs(text: str) -> list[str]:
    """Use the same URL, domain, IP and IDN parser as PHP2Shell Radar."""
    return [target.url or target.host for target in parse_targets(text)]


def _candidate_name(raw: str, root: str) -> str | None:
    return candidate_name(raw, root)


def wildcard_page_match(item: dict, baseline: dict | None) -> bool:
    """Apply PHP2Shell's content comparison to a random wildcard hostname."""
    if (not baseline or not isinstance(item.get("http_status"), int) or
            item["http_status"] != baseline.get("http_status")):
        return False
    if any(item.get(field) != baseline.get(field)
           for field in ("iis", "web_forms", "aspnet_framework", "origin_ambiguous")):
        return False
    digest = item.get("content_sha256")
    if digest and digest == baseline.get("content_sha256"):
        return True
    neutral = item.get("host_neutral_sha256")
    if neutral and neutral == baseline.get("host_neutral_sha256"):
        return True
    if item["http_status"] == 200:
        return equivalent_pages(item, baseline)
    return False


class _Control:
    def __init__(self, proceed):
        self.proceed = proceed

    async def checkpoint(self):
        if not self.proceed():
            raise Stopped()


async def _discover_endpoints(options: ScanOptions, proceed, log) -> list[DiscoveredEndpoint]:
    control = _Control(proceed)
    network = Network(options, control)
    try:
        def emit(event):
            if event.get("type") == "log":
                log(event["message"])

        hosts = await discover(options, network, control, emit)
        found: dict[tuple[str, str | None], DiscoveredEndpoint] = {}
        for item in hosts:
            await control.checkpoint()
            target = item["target"]
            if "dns" not in item:
                details = await resolve_details(target.host, options.timeout)
                item["dns"], item["ips"] = details.document(), details.ips
            # PHP2Shell retains unresolved candidates in its journal but does
            # not send web requests to them. The entered target remains visible.
            if not item.get("ips") and "input" not in item["source"]:
                log(f"DNS unresolved: {target.host} ({item['dns'].get('statuses', {})})")
                continue
            for url in endpoints(target, options):
                addresses = sorted(item.get("ips", ())) if options.all_addresses and item.get("ips") else [None]
                for address in addresses:
                    host = (urlsplit(url).hostname or target.host).lower()
                    found.setdefault((url, address), DiscoveredEndpoint(
                        url=url,
                        host=host,
                        source=tuple(sorted(item["source"])),
                        scope_roots=tuple(sorted(item.get("scope_roots", ()))),
                        ips=tuple(sorted(item.get("ips", ()))),
                        connect_ip=address,
                        dns=item.get("dns", {}),
                        wildcard_ambiguous=bool(item.get("wildcard")),
                        wildcard_probe=item.get("wildcard_probe"),
                        wildcard_root=item.get("wildcard_root"),
                    ))
        log(f"Discovery: {len(hosts)} host candidates, {len(found)} web endpoints.")
        return list(found.values())
    finally:
        await network.close()


def discover_endpoints(inputs: list[str], *, use_public: bool = True,
                       use_common: bool = True,
                       common_names: tuple[str, ...] = COMMON_NAMES,
                       use_tls_names: bool = True,
                       extra_ports: tuple[int, ...] = (),
                       recursive_dns: bool = False,
                       all_addresses: bool = False,
                       ct_pages: int = 50,
                       workers: int = 8,
                       timeout: float = 7.0,
                       interval: float = 0.35,
                       verify_tls: bool = True,
                       proceed=lambda: True,
                       log=lambda message: None) -> list[DiscoveredEndpoint]:
    """Run the same discovery algorithms and default web-port expansion."""
    options = ScanOptions(
        targets=parse_targets("\n".join(inputs)),
        passive_dns=use_public,
        active_dns=use_common,
        extra_ports=bool(extra_ports),
        ports=list(extra_ports),
        words=list(common_names),
        concurrency=workers,
        timeout=timeout,
        interval=interval,
        verify_tls=verify_tls,
        recursive_dns=recursive_dns,
        ct_pages=ct_pages,
        tls_names=use_tls_names,
        all_addresses=all_addresses,
    )
    return asyncio.run(_discover_endpoints(options, proceed, log))

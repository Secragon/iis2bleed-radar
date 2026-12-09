"""Verify advertised HTTP/3 through an ordinary QUIC ALPN handshake."""

import asyncio
import re
import ssl
from urllib.parse import urlsplit

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted


_H3_SERVICE = re.compile(r'(?:^|,)\s*h3\s*=\s*"(?P<authority>[^"]+)"', re.I)


def advertised_h3_port(url: str, alt_svc: str) -> int | None:
    """Accept only an H3 alternative on the same host, never an outside host."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    for match in _H3_SERVICE.finditer(alt_svc):
        authority = match.group("authority")
        if authority.startswith(":"):
            port_text = authority[1:]
        else:
            host, separator, port_text = authority.rpartition(":")
            if not separator or host.lower().rstrip(".") != parsed.hostname.lower().rstrip("."):
                continue
        if port_text.isdecimal() and 1 <= int(port_text) <= 65535:
            return int(port_text)
    return None


class _AlpnProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.negotiated_alpn: str | None = None

    def quic_event_received(self, event) -> None:
        if isinstance(event, HandshakeCompleted):
            self.negotiated_alpn = event.alpn_protocol
        super().quic_event_received(event)


async def _handshake(host: str, address: str, port: int,
                     verify_tls: bool) -> bool:
    configuration = QuicConfiguration(
        is_client=True, alpn_protocols=H3_ALPN,
        server_name=host,
        verify_mode=ssl.CERT_REQUIRED if verify_tls else ssl.CERT_NONE,
    )
    async with connect(address, port, configuration=configuration,
                       create_protocol=_AlpnProtocol) as protocol:
        return protocol.negotiated_alpn == "h3"


def negotiate_h3(url: str, port: int, *, timeout: float = 4.0,
                 verify_tls: bool = True, connect_ip: str | None = None) -> bool:
    """Return true only when the endpoint selects h3; send no HTTP request."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or not 1 <= port <= 65535:
        return False
    try:
        return asyncio.run(asyncio.wait_for(
            _handshake(parsed.hostname, connect_ip or parsed.hostname, port,
                       verify_tls), timeout=timeout))
    except (OSError, TimeoutError, ConnectionError, ValueError):
        return False

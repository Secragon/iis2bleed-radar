"""Exercise the normal H3 handshake against a local QUIC server."""

import asyncio
from datetime import datetime, timedelta, timezone
import socket
import ssl
import unittest

from aioquic.asyncio import serve
from aioquic.h3.connection import H3_ALPN
from aioquic.quic.configuration import QuicConfiguration
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from iis2bleed_radar.h3 import advertised_h3_port, negotiate_h3


class H3Tests(unittest.TestCase):
    def test_only_same_host_advertisement_is_probed(self):
        self.assertEqual(advertised_h3_port("https://owned.example/",
                         'h3=":443"; ma=3600'), 443)
        self.assertEqual(advertised_h3_port("https://owned.example/",
                         'h3="owned.example:8443"'), 8443)
        self.assertIsNone(advertised_h3_port("https://owned.example/",
                          'h3="outside.example:443"'))
        self.assertIsNone(advertised_h3_port("http://owned.example/",
                          'h3=":443"'))
        self.assertIsNone(advertised_h3_port("https://owned.example/",
                          'h3=":99999"'))

    def test_real_local_quic_handshake_selects_h3(self):
        now = datetime.now(timezone.utc)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        certificate = (x509.CertificateBuilder()
                       .subject_name(name).issuer_name(name).public_key(key.public_key())
                       .serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(days=1))
                       .not_valid_after(now + timedelta(days=1))
                       .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
                       .sign(key, hashes.SHA256()))

        async def run_server():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            configuration = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
            configuration.certificate = certificate
            configuration.private_key = key
            server = await serve("127.0.0.1", port, configuration=configuration)
            try:
                self.assertTrue(await asyncio.to_thread(
                    negotiate_h3, "https://localhost/", port, timeout=3.0,
                    verify_tls=False, connect_ip="127.0.0.1"))
            finally:
                server.close()

        asyncio.run(run_server())


if __name__ == "__main__":
    unittest.main()

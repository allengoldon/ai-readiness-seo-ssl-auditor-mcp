"""Offline unit tests for HTTPS-only enforcement, SSRF defense, and redirect validation."""

from __future__ import annotations

import gzip
import sys
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.fetcher import (
    SSRFBlockedError,
    SafeHttpsFetcher,
    ValidatedTarget,
    _read_bounded_body,
    is_public_ip,
    validate_public_https_url,
)


class _DummyHTTPResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._pos = 0

    def read(self, amt: int = -1) -> bytes:
        if self._pos >= len(self._payload):
            return b""
        if amt < 0:
            chunk = self._payload[self._pos :]
            self._pos = len(self._payload)
            return chunk
        chunk = self._payload[self._pos : self._pos + amt]
        self._pos += len(chunk)
        return chunk


class TestSsrfDefense(unittest.TestCase):
    def test_is_public_ip_blocks_private_loopback_metadata_cgnat_and_mapped(self) -> None:
        blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.100",
            "169.254.169.254",        # AWS/GCP/Azure IMDS
            "100.64.0.1",             # CGNAT
            "100.127.255.254",        # CGNAT upper bound
            "0.0.0.0",
            "224.0.0.1",              # Multicast
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",          # AWS IPv6 IMDS
            "::ffff:127.0.0.1",       # IPv4-mapped loopback
            "::ffff:169.254.169.254", # IPv4-mapped metadata
            "::ffff:10.0.0.8",        # IPv4-mapped RFC1918
            "::ffff:100.64.1.2",      # IPv4-mapped CGNAT
        ]
        for ip_str in blocked:
            with self.subTest(ip=ip_str):
                self.assertFalse(is_public_ip(ip_str))

        allowed = ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"]
        for ip_str in allowed:
            with self.subTest(ip=ip_str):
                self.assertTrue(is_public_ip(ip_str))

    def test_scheme_hostname_port_and_obfuscation_blocked(self) -> None:
        bad_urls = [
            "http://example.com/",
            "file:///etc/passwd",
            "ftp://example.com/resource",
            "gopher://example.com/",
            "https://user:pass@example.com/",
            "https://localhost/",
            "https://api.localhost/",
            "https://service.internal/",
            "https://printer.local/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.10/",
            "https://[::1]/",
            "https://[::ffff:169.254.169.254]/",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://0177.0.0.1/",
            "https://example.com:6379/",
            "https://example.com:80/",
        ]
        stub_dns = lambda host, port: ["93.184.216.34"]
        for bad in bad_urls:
            with self.subTest(url=bad):
                with self.assertRaises(SSRFBlockedError):
                    validate_public_https_url(bad, dns_resolver=stub_dns)

    def test_mixed_dns_resolution_with_any_private_ip_is_blocked(self) -> None:
        def mixed_dns(host: str, port: int) -> List[str]:
            return ["93.184.216.34", "10.0.0.5"]

        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url("https://dual.example.com/", dns_resolver=mixed_dns)

    def test_single_label_and_fake_ip_proxy_guard(self) -> None:
        fake_dns = lambda host, port: ["198.18.1.110"]
        # Blocked by default (Apify cloud / non-proxy mode)
        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url("https://docs.python.org/", dns_resolver=fake_dns)

        # Raw 198.18.x.x IP literal is ALWAYS blocked even when proxy Fake-IP mode is enabled
        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url(
                "https://198.18.1.110/",
                dns_resolver=fake_dns,
                allow_fake_ip_for_proxy=True,
            )

        # Single-label internal hostnames are ALWAYS blocked
        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url(
                "https://intranet/",
                dns_resolver=lambda host, port: ["93.184.216.34"],
                allow_fake_ip_for_proxy=True,
            )

        # Private/loopback/metadata/CGNAT stay strictly blocked even in proxy Fake-IP mode
        for dangerous_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1"):
            with self.subTest(dangerous_ip=dangerous_ip):
                with self.assertRaises(SSRFBlockedError):
                    validate_public_https_url(
                        "https://evil.example.com/",
                        dns_resolver=lambda host, port, ip=dangerous_ip: [ip],
                        allow_fake_ip_for_proxy=True,
                    )

        # Multi-label public domain resolving to TUN Fake-IP is permitted only when proxy mode enabled
        target = validate_public_https_url(
            "https://docs.python.org/",
            dns_resolver=fake_dns,
            allow_fake_ip_for_proxy=True,
        )
        self.assertEqual(target.hostname, "docs.python.org")

    def test_redirect_ssrf_to_metadata_or_http_is_blocked(self) -> None:
        dns_map: Dict[str, List[str]] = {
            "public.example": ["93.184.216.34"],
            "evil-internal.example": ["10.20.30.40"],
            "final.example": ["93.184.216.35"],
        }

        def resolver(host: str, port: int) -> List[str]:
            return dns_map[host]

        def make_transport(location: str):
            def _transport(
                target: ValidatedTarget, max_bytes: int, timeout: float, ua: str
            ) -> Tuple[int, Dict[str, str], bytes, bool]:
                if target.hostname == "public.example":
                    return 302, {"location": location}, b"", False
                return 200, {"content-type": "text/html"}, b"<html>OK</html>", False

            return _transport

        # 1. Redirect to AWS metadata IP
        fetcher_meta = SafeHttpsFetcher(
            dns_resolver=resolver,
            transport=make_transport("https://169.254.169.254/latest/meta-data/"),
        )
        with self.assertRaises(SSRFBlockedError):
            fetcher_meta.fetch("https://public.example/")

        # 2. Redirect downgrade to plaintext HTTP
        fetcher_http = SafeHttpsFetcher(
            dns_resolver=resolver,
            transport=make_transport("http://final.example/"),
        )
        with self.assertRaises(SSRFBlockedError):
            fetcher_http.fetch("https://public.example/")

        # 3. Redirect to hostname resolving to RFC1918 private IP
        fetcher_priv = SafeHttpsFetcher(
            dns_resolver=resolver,
            transport=make_transport("https://evil-internal.example/secret"),
        )
        with self.assertRaises(SSRFBlockedError):
            fetcher_priv.fetch("https://public.example/")

        # 4. Valid HTTPS redirect to another public host succeeds
        fetcher_ok = SafeHttpsFetcher(
            dns_resolver=resolver,
            transport=make_transport("https://final.example/home"),
        )
        resp = fetcher_ok.fetch("https://public.example/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.final_url, "https://final.example/home")
        self.assertEqual(resp.redirect_chain, ["https://public.example/"])

    def test_bounded_read_and_gzip_bomb_truncation(self) -> None:
        huge = b"A" * 100_000
        compressed = gzip.compress(huge)
        body, truncated = _read_bounded_body(
            _DummyHTTPResponse(compressed),  # type: ignore[arg-type]
            max_bytes=1024,
            content_encoding="gzip",
        )
        self.assertEqual(len(body), 1024)
        self.assertTrue(truncated)


if __name__ == "__main__":
    unittest.main()

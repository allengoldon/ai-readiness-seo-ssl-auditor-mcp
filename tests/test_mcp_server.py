"""Offline unit tests for the JSON-RPC 2.0 stdio MCP Server."""

from __future__ import annotations

import io
import json
import sys
import unittest
from pathlib import Path
from typing import Dict, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.fetcher import SafeHttpsFetcher, ValidatedTarget
from src.mcp_server import McpServer
from src.models import TlsInfo


class _FakeFetcher(SafeHttpsFetcher):
    def __init__(self) -> None:
        super().__init__(
            dns_resolver=lambda host, port: ["93.184.216.34"],
            transport=self._fake_transport,
        )

    @staticmethod
    def _fake_transport(
        target: ValidatedTarget, max_bytes: int, timeout: float, ua: str
    ) -> Tuple[int, Dict[str, str], bytes, bool]:
        headers = {
            "content-type": "text/html; charset=utf-8",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
        }
        if target.path_and_query == "/llms.txt":
            return 200, {"content-type": "text/plain"}, b"# Example Docs\n", False
        if target.path_and_query == "/llms-full.txt":
            return 404, {"content-type": "text/plain"}, b"Not found", False
        if target.path_and_query == "/robots.txt":
            return 200, {"content-type": "text/plain"}, b"User-agent: *\nAllow: /\n", False
        if target.path_and_query == "/sitemap.xml":
            return (
                200,
                {"content-type": "application/xml"},
                b"<urlset><url><loc>https://example.com/</loc></url></urlset>",
                False,
            )
        html = (
            '<html lang="en"><head>'
            "<title>Example Enterprise Platform - Cloud Security & AI</title>"
            '<meta name="description" content="Enterprise cloud platform providing secure API tooling, technical documentation, and AI workflow readiness.">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<link rel="canonical" href="https://example.com/">'
            '<meta property="og:title" content="Example">'
            '<meta property="og:description" content="Enterprise cloud platform.">'
            '<meta property="og:image" content="https://example.com/og.png">'
            '<meta name="twitter:card" content="summary_large_image">'
            '<script type="application/ld+json">{"@type":"Organization"}</script>'
            "</head><body><main><h1>Example Platform</h1></main></body></html>"
        ).encode("utf-8")
        return 200, headers, html, False

    def inspect_tls(self, hostname: str, port: int = 443, now_utc: Optional[object] = None) -> TlsInfo:
        return TlsInfo(
            checked=True,
            hostname=hostname,
            port=port,
            protocol="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            subject_cn=hostname,
            issuer="Let's Encrypt (E6)",
            days_until_expiry=72,
            san_count=2,
            san_sample=[hostname, f"www.{hostname}"],
            status="valid",
        )


class TestMcpServer(unittest.TestCase):
    def test_mcp_protocol_lifecycle_and_tool_calls(self) -> None:
        server = McpServer(fetcher=_FakeFetcher())

        # initialize
        init_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            }
        )
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "ai-readiness-seo-ssl-auditor-mcp")

        # notification returns None
        self.assertIsNone(
            server.handle_message(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
        )

        # ping
        ping_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping_resp is not None
        self.assertEqual(ping_resp["result"], {})

        # tools/list
        list_resp = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert list_resp is not None
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(tool_names, ["audit_websites", "check_tls_certificate"])

        # tools/call audit_websites
        call_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "audit_websites",
                    "arguments": {"urls": ["https://example.com/"]},
                },
            }
        )
        assert call_resp is not None
        self.assertFalse(call_resp["result"]["isError"])
        structured = call_resp["result"]["structuredContent"]
        self.assertEqual(len(structured["items"]), 1)
        item = structured["items"][0]
        self.assertEqual(item["seoScore"], 100)
        self.assertEqual(item["securityScore"], 100)
        self.assertEqual(item["aiReadinessScore"], 90)  # missing llms-full.txt only

        # tools/call check_tls_certificate
        tls_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "check_tls_certificate",
                    "arguments": {"url": "https://example.com/"},
                },
            }
        )
        assert tls_resp is not None
        self.assertFalse(tls_resp["result"]["isError"])
        self.assertEqual(tls_resp["result"]["structuredContent"]["daysUntilExpiry"], 72)

        # SSRF blocked in check_tls_certificate
        ssrf_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "check_tls_certificate",
                    "arguments": {"url": "https://169.254.169.254/"},
                },
            }
        )
        assert ssrf_resp is not None
        self.assertTrue(ssrf_resp["result"]["isError"])

    def test_stdio_stream_roundtrip_and_errors(self) -> None:
        server = McpServer(fetcher=_FakeFetcher())
        in_buf = io.StringIO(
            "\n".join(
                [
                    "not valid json",
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json.dumps({"jsonrpc": "2.0", "id": 10, "method": "unknown/method"}),
                    json.dumps({"jsonrpc": "2.0", "id": 11, "method": "ping"}),
                ]
            )
            + "\n"
        )
        out_buf = io.StringIO()
        server.serve_stdio(in_buf, out_buf)

        lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["error"]["code"], -32601)
        self.assertEqual(lines[2]["id"], 11)
        self.assertEqual(lines[2]["result"], {})


if __name__ == "__main__":
    unittest.main()

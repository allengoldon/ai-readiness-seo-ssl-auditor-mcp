"""Offline end-to-end tests for orchestration engine, async runner, and CLI."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Dict, Optional, Tuple
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.billing import BillingLedger
from src.engine import run_audit_async, run_audit_sync
from src.fetcher import SafeHttpsFetcher, ValidatedTarget
from src.main import run_cli
from src.models import AuditConfig, TlsInfo


class _MultiSiteMockFetcher(SafeHttpsFetcher):
    def __init__(self) -> None:
        super().__init__(
            dns_resolver=lambda host, port: ["93.184.216.34"],
            transport=self._transport_fn,
        )

    @staticmethod
    def _transport_fn(
        target: ValidatedTarget, max_bytes: int, timeout: float, ua: str
    ) -> Tuple[int, Dict[str, str], bytes, bool]:
        if target.hostname == "healthy.example":
            if target.path_and_query == "/llms.txt":
                return 200, {"content-type": "text/plain"}, b"# Healthy\n", False
            if target.path_and_query == "/llms-full.txt":
                return 200, {"content-type": "text/plain"}, b"# Healthy Full\n", False
            if target.path_and_query == "/robots.txt":
                return (
                    200,
                    {"content-type": "text/plain"},
                    b"User-agent: *\nAllow: /\nSitemap: https://healthy.example/custom-map.xml\n",
                    False,
                )
            if target.path_and_query == "/sitemap.xml":
                return 404, {"content-type": "text/plain"}, b"missing", False
            if target.path_and_query == "/custom-map.xml":
                return (
                    200,
                    {"content-type": "application/xml"},
                    b"<urlset><url><loc>https://healthy.example/</loc></url></urlset>",
                    False,
                )
            html = (
                '<html lang="en"><head>'
                "<title>Healthy Enterprise Cloud Documentation Portal</title>"
                '<meta name="description" content="Complete technical documentation, security references, and developer quickstarts for Healthy Enterprise Cloud.">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<link rel="canonical" href="https://healthy.example/">'
                '<meta property="og:title" content="Healthy">'
                '<meta property="og:description" content="Docs">'
                '<meta property="og:image" content="https://healthy.example/og.png">'
                '<meta name="twitter:card" content="summary_large_image">'
                '<script type="application/ld+json">{"@type":"WebSite"}</script>'
                "</head><body><main><h1>Healthy Cloud Docs</h1></main></body></html>"
            ).encode("utf-8")
            headers = {
                "content-type": "text/html; charset=utf-8",
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=()",
            }
            return 200, headers, html, False

        if target.hostname == "expiring.example":
            if target.path_and_query == "/":
                return (
                    200,
                    {"content-type": "text/html"},
                    b"<html><head><title>Short</title></head><body>Hi</body></html>",
                    False,
                )
            return 404, {"content-type": "text/plain"}, b"not found", False

        return 404, {"content-type": "text/plain"}, b"not found", False

    def inspect_tls(self, hostname: str, port: int = 443, now_utc: Optional[object] = None) -> TlsInfo:
        if hostname == "expiring.example":
            return TlsInfo(
                checked=True,
                hostname=hostname,
                port=port,
                protocol="TLSv1.2",
                issuer="Test CA",
                not_after="2026-12-15T00:00:00+00:00",
                days_until_expiry=5,
                status="critical_expiry",
            )
        return TlsInfo(
            checked=True,
            hostname=hostname,
            port=port,
            protocol="TLSv1.3",
            issuer="Let's Encrypt",
            not_after="2027-03-01T00:00:00+00:00",
            days_until_expiry=82,
            status="valid",
        )


class TestEngineAndCli(unittest.TestCase):
    def test_sync_engine_mixed_domains_and_billing(self) -> None:
        config = AuditConfig(
            urls=[
                "https://healthy.example/",
                "https://expiring.example/",
                "https://127.0.0.1/internal",
            ],
            max_total_charge_usd=float("inf"),
        )
        output = run_audit_sync(config, fetcher=_MultiSiteMockFetcher())
        self.assertEqual(len(output.items), 3)

        healthy, expiring, blocked = output.items
        self.assertEqual(healthy["overallScore"], 100)
        self.assertEqual(healthy["grade"], "A+")
        self.assertTrue(healthy["sitemapPresent"])  # discovered via robots.txt Sitemap fallback!

        self.assertEqual(expiring["status"], "ok")
        self.assertEqual(expiring["criticalIssueCount"], 1)
        self.assertEqual(expiring["tlsDaysUntilExpiry"], 5)

        self.assertEqual(blocked["status"], "blocked_ssrf")

        bill = output.summary["billing"]
        # start ($0.005) + 2 valid domains ($0.030) + 1 critical ($0.002) = $0.037 (SSRF blocked not charged)
        self.assertEqual(bill["events"]["apify-actor-start"], 1)
        self.assertEqual(bill["events"]["domain-audited"], 2)
        self.assertEqual(bill["events"]["critical-issue-flagged"], 1)
        self.assertEqual(bill["totalChargedUsd"], 0.037)
        self.assertIn("Executive Scorecard", output.report_markdown)
        self.assertIn("healthy.example", output.report_markdown)

    def test_finite_budget_skips_remaining_domains_cleanly(self) -> None:
        config = AuditConfig(
            urls=["https://healthy.example/", "https://expiring.example/"],
            max_total_charge_usd=0.020,  # start ($0.005) + 1 domain ($0.015) only
        )
        output = run_audit_sync(config, fetcher=_MultiSiteMockFetcher())
        self.assertEqual(len(output.items), 1)
        self.assertEqual(output.skipped_urls, ["https://expiring.example/"])
        self.assertTrue(output.summary["billing"]["budgetExhausted"])

    def test_async_engine_with_callback(self) -> None:
        async def _run() -> None:
            charged = []

            async def cb(event_name: str, count: int) -> None:
                charged.append((event_name, count))

            config = AuditConfig(urls=["https://healthy.example/"])
            output = await run_audit_async(
                config,
                fetcher=_MultiSiteMockFetcher(),
                billing=BillingLedger(max_total_charge_usd=float("inf")),
                charge_callback=cb,
            )
            self.assertEqual(len(output.items), 1)
            self.assertEqual(charged, [("apify-actor-start", 1), ("domain-audited", 1)])

        asyncio.run(_run())

    def test_cli_end_to_end_offline_with_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "artifacts"
            stdout_buf = io.StringIO()
            with patch("src.engine.SafeHttpsFetcher", return_value=_MultiSiteMockFetcher()):
                with redirect_stdout(stdout_buf):
                    code = run_cli(
                        [
                            "--urls",
                            "https://healthy.example/,https://expiring.example/",
                            "--output-dir",
                            str(out_dir),
                            "--max-budget-usd",
                            "inf",
                            "--json",
                        ]
                    )
            self.assertEqual(code, 0)
            payload = json.loads(stdout_buf.getvalue())
            self.assertEqual(len(payload["items"]), 2)
            self.assertTrue((out_dir / "dataset.json").exists())
            self.assertTrue((out_dir / "SUMMARY.json").exists())
            self.assertTrue((out_dir / "REPORT.md").exists())


if __name__ == "__main__":
    unittest.main()

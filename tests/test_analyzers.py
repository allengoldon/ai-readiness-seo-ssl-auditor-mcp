"""Offline unit tests for HTML/SEO, robots.txt AI-bot, AI-Readiness, and Security/TLS analyzers."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.analyzers import (
    analyze_ai_readiness,
    analyze_security_tls,
    analyze_seo,
    compute_overall_score,
    is_valid_sitemap_response,
    is_valid_text_metadata_response,
    parse_html_signals,
    parse_robots_txt,
    score_to_grade,
)
from src.models import HttpResponse, TlsInfo


def _make_resp(
    body: str,
    status: int = 200,
    content_type: str = "text/plain; charset=utf-8",
    url: str = "https://example.com/",
) -> HttpResponse:
    return HttpResponse(
        url=url,
        final_url=url,
        status_code=status,
        headers={"content-type": content_type},
        body=body.encode("utf-8"),
        content_type=content_type,
    )


class TestHtmlAndSeoAnalyzer(unittest.TestCase):
    def test_optimal_html_and_json_ld_parsing(self) -> None:
        html = """<!doctype html>
        <html lang="en-US">
          <head>
            <title>Acme Cloud Platform - Developer Documentation Hub</title>
            <meta name="description" content="Explore Acme Cloud Platform guides, API references, security best practices, and production quickstarts for engineering teams.">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <link rel="canonical alternate" href="https://example.com/">
            <meta property="og:title" content="Acme Cloud Platform">
            <meta property="og:description" content="Developer documentation hub.">
            <meta property="og:image" content="https://example.com/og.png">
            <meta name="twitter:card" content="summary_large_image">
            <meta name="twitter:title" content="Acme Cloud Platform">
            <script type="application/ld+json; charset=utf-8">
              {"@context": "https://schema.org", "@graph": [
                {"@type": "Organization", "name": "Acme"},
                {"@type": ["WebSite", "TechArticle"], "name": "Docs"}
              ]}
            </script>
            <script type="application/ld+json">{invalid json should not crash}</script>
          </head>
          <body>
            <svg><title>Brand Logo SVG Title</title></svg>
            <main>
              <h1><span>Acme</span> Developer Docs</h1>
            </main>
          </body>
        </html>
        """
        signals = parse_html_signals(html)
        self.assertEqual(signals.html_lang, "en-US")
        self.assertEqual(
            signals.title, "Acme Cloud Platform - Developer Documentation Hub"
        )
        self.assertEqual(signals.canonical_url, "https://example.com/")
        self.assertEqual(signals.h1_texts, ["Acme Developer Docs"])
        self.assertEqual(signals.json_ld_count, 1)
        self.assertEqual(
            signals.json_ld_types, ["Organization", "WebSite", "TechArticle"]
        )
        self.assertTrue(signals.semantic_landmarks_present)

        seo_res, recs = analyze_seo(signals)
        self.assertEqual(seo_res.score, 100)
        self.assertEqual(seo_res.title_status, "optimal")
        self.assertEqual(seo_res.meta_description_status, "optimal")
        self.assertTrue(seo_res.canonical_present)
        self.assertTrue(seo_res.open_graph_complete)
        self.assertTrue(seo_res.twitter_card_present)
        self.assertFalse(seo_res.noindex_detected)
        self.assertEqual(recs, [])

    def test_missing_seo_and_noindex_penalty(self) -> None:
        html = """<html><head><meta name="robots" content="noindex, nofollow"></head><body><p>Hello</p></body></html>"""
        signals = parse_html_signals(html)
        seo_res, recs = analyze_seo(signals)
        self.assertEqual(seo_res.score, 0)
        self.assertTrue(seo_res.noindex_detected)
        rec_ids = {r.id for r in recs}
        self.assertIn("SEO_MISSING_TITLE", rec_ids)
        self.assertIn("SEO_MISSING_META_DESCRIPTION", rec_ids)
        self.assertIn("SEO_MISSING_CANONICAL", rec_ids)
        self.assertIn("SEO_MISSING_H1", rec_ids)
        self.assertIn("SEO_NOINDEX_DETECTED", rec_ids)


class TestRobotsAndAiReadiness(unittest.TestCase):
    def test_robots_ai_bot_policies_rfc9309(self) -> None:
        robots = """
        # Global rules
        User-agent: *
        Disallow: /admin/

        User-agent: GPTBot
        Disallow: /

        User-agent: ClaudeBot
        Disallow: /
        Allow: /

        User-agent: PerplexityBot
        Disallow:

        Sitemap: https://example.com/sitemap.xml
        Sitemap: https://example.com/blog-sitemap.xml
        """
        policies, sitemaps = parse_robots_txt(robots)
        self.assertEqual(policies["GPTBot"], "disallowed")
        # RFC 9309: Allow wins tie of equal length against Disallow
        self.assertEqual(policies["ClaudeBot"], "allowed")
        self.assertEqual(policies["PerplexityBot"], "allowed")
        # Inherited from wildcard '*'
        self.assertEqual(policies["Google-Extended"], "partial")
        self.assertEqual(policies["OAI-SearchBot"], "partial")
        self.assertEqual(
            sitemaps,
            ["https://example.com/sitemap.xml", "https://example.com/blog-sitemap.xml"],
        )

    def test_soft_404_html_rejected_for_metadata_files(self) -> None:
        html_200 = _make_resp(
            "<!DOCTYPE html><html><body>Not found SPA shell</body></html>",
            status=200,
            content_type="text/html; charset=utf-8",
        )
        self.assertFalse(is_valid_text_metadata_response(html_200))
        valid_sm, count = is_valid_sitemap_response(html_200)
        self.assertFalse(valid_sm)
        self.assertEqual(count, 0)

    def test_perfect_ai_readiness_score(self) -> None:
        signals = parse_html_signals(
            '<html lang="en"><head><script type="application/ld+json">{"@type":"WebSite"}</script></head><main><h1>Docs</h1></main></html>'
        )
        llms = _make_resp("# Docs\n> Overview", url="https://example.com/llms.txt")
        llms_full = _make_resp("# Full Corpus\nDetails", url="https://example.com/llms-full.txt")
        robots = _make_resp(
            "User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n",
            url="https://example.com/robots.txt",
        )
        sitemap = _make_resp(
            '<?xml version="1.0"?><urlset><url><loc>https://example.com/</loc></url><url><loc>https://example.com/docs</loc></url></urlset>',
            content_type="application/xml",
            url="https://example.com/sitemap.xml",
        )
        ai_res, recs = analyze_ai_readiness(signals, llms, llms_full, robots, sitemap)
        self.assertEqual(ai_res.score, 100)
        self.assertTrue(ai_res.llms_txt_present)
        self.assertTrue(ai_res.llms_full_txt_present)
        self.assertTrue(ai_res.robots_txt_present)
        self.assertTrue(ai_res.sitemap_present)
        self.assertEqual(ai_res.sitemap_url_count_estimate, 2)
        self.assertEqual(recs, [])

    def test_all_ai_bots_blocked_flags_high(self) -> None:
        signals = parse_html_signals("<html><body>Hello</body></html>")
        robots = _make_resp("User-agent: *\nDisallow: /\n")
        ai_res, recs = analyze_ai_readiness(signals, None, None, robots, None)
        rec_map = {r.id: r.severity for r in recs}
        self.assertEqual(rec_map.get("AI_ALL_BOTS_BLOCKED"), "HIGH")
        self.assertEqual(ai_res.score, 15)


class TestSecurityAndTlsAnalyzer(unittest.TestCase):
    def _full_headers(self) -> dict:
        return {
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=(), microphone=(), geolocation=()",
        }

    def test_perfect_security_and_tls_score(self) -> None:
        tls = TlsInfo(
            checked=True,
            hostname="example.com",
            protocol="TLSv1.3",
            issuer="Let's Encrypt (E6)",
            days_until_expiry=65,
            status="valid",
        )
        sec_res, recs = analyze_security_tls(self._full_headers(), tls)
        self.assertEqual(sec_res.score, 100)
        self.assertEqual(sec_res.present_header_count, 6)
        self.assertEqual(sec_res.hsts_max_age, 31536000)
        self.assertEqual(recs, [])

    def test_tls_expiring_under_14_days_is_critical(self) -> None:
        tls = TlsInfo(
            checked=True,
            hostname="example.com",
            protocol="TLSv1.3",
            issuer="Example CA",
            not_after="2026-12-20T00:00:00+00:00",
            days_until_expiry=10,
            status="critical_expiry",
        )
        sec_res, recs = analyze_security_tls(self._full_headers(), tls)
        rec_map = {r.id: r.severity for r in recs}
        self.assertEqual(rec_map.get("TLS_CERT_EXPIRING_CRITICAL"), "CRITICAL")
        self.assertEqual(sec_res.score, 80)

    def test_tls_expiring_under_30_days_is_high(self) -> None:
        tls = TlsInfo(
            checked=True,
            hostname="example.com",
            protocol="TLSv1.2",
            issuer="Example CA",
            not_after="2027-01-01T00:00:00+00:00",
            days_until_expiry=22,
            status="expiring_soon",
        )
        sec_res, recs = analyze_security_tls(self._full_headers(), tls)
        rec_map = {r.id: r.severity for r in recs}
        self.assertEqual(rec_map.get("TLS_CERT_EXPIRING_HIGH"), "HIGH")
        self.assertEqual(sec_res.score, 87)

    def test_tls_expired_and_missing_headers(self) -> None:
        tls = TlsInfo(
            checked=True,
            hostname="example.com",
            protocol="TLSv1.1",
            days_until_expiry=-3,
            is_expired=True,
            status="expired",
        )
        sec_res, recs = analyze_security_tls({}, tls)
        self.assertEqual(sec_res.score, 0)
        rec_map = {r.id: r.severity for r in recs}
        self.assertEqual(rec_map.get("TLS_DEPRECATED_PROTOCOL"), "CRITICAL")
        self.assertEqual(rec_map.get("TLS_CERT_EXPIRED"), "CRITICAL")
        self.assertEqual(rec_map.get("SEC_MISSING_HSTS"), "HIGH")
        self.assertEqual(rec_map.get("SEC_MISSING_CSP"), "HIGH")

    def test_csp_frame_ancestors_satisfies_clickjacking_check(self) -> None:
        headers = self._full_headers()
        del headers["x-frame-options"]
        tls = TlsInfo(
            checked=True,
            hostname="example.com",
            protocol="TLSv1.3",
            days_until_expiry=80,
            status="valid",
        )
        sec_res, recs = analyze_security_tls(headers, tls)
        self.assertEqual(sec_res.score, 100)
        self.assertEqual(recs, [])
        self.assertFalse(sec_res.headers["x-frame-options"].present)

    def test_overall_score_and_grades(self) -> None:
        self.assertEqual(compute_overall_score(100, 100, 100), 100)
        self.assertEqual(score_to_grade(95), "A+")
        self.assertEqual(score_to_grade(88), "A")
        self.assertEqual(score_to_grade(78), "B")
        self.assertEqual(score_to_grade(68), "C")
        self.assertEqual(score_to_grade(55), "D")
        self.assertEqual(score_to_grade(40), "F")


if __name__ == "__main__":
    unittest.main()

"""Pure standard-library HTML/SEO, robots.txt AI-bot, Security Headers & TLS analyzers."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

from src.models import (
    AI_BOT_NAMES,
    SECURITY_HEADER_NAMES,
    AiReadinessResult,
    HttpResponse,
    Recommendation,
    SecurityHeaderStatus,
    SecurityTlsResult,
    SeoResult,
    TlsInfo,
)

_WHITESPACE_RE = re.compile(r"\s+")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_SITEMAP_LOC_RE = re.compile(r"<loc\b[^>]*>", re.IGNORECASE)


def _collapse_ws(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text).strip()


def _extract_json_ld_types(node: Any, out: List[str]) -> None:
    if isinstance(node, dict):
        raw_type = node.get("@type")
        if isinstance(raw_type, str):
            cleaned = raw_type.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
        elif isinstance(raw_type, list):
            for entry in raw_type:
                if isinstance(entry, str) and entry.strip() and entry.strip() not in out:
                    out.append(entry.strip())
        if "@graph" in node:
            _extract_json_ld_types(node["@graph"], out)
        for key, value in node.items():
            if key not in ("@type", "@graph") and isinstance(value, (dict, list)):
                _extract_json_ld_types(value, out)
    elif isinstance(node, list):
        for item in node:
            _extract_json_ld_types(item, out)


@dataclass
class HtmlSignals:
    """Structured metadata extracted from an HTML homepage."""

    html_lang: Optional[str] = None
    title: Optional[str] = None
    meta_description: Optional[str] = None
    canonical_url: Optional[str] = None
    robots_meta: Optional[str] = None
    viewport_present: bool = False
    open_graph: Dict[str, Optional[str]] = field(
        default_factory=lambda: {
            "og:title": None,
            "og:description": None,
            "og:image": None,
            "og:type": None,
            "og:url": None,
        }
    )
    twitter_card: Dict[str, Optional[str]] = field(
        default_factory=lambda: {
            "twitter:card": None,
            "twitter:title": None,
            "twitter:description": None,
            "twitter:image": None,
        }
    )
    h1_texts: List[str] = field(default_factory=list)
    json_ld_count: int = 0
    json_ld_types: List[str] = field(default_factory=list)
    semantic_landmarks_present: bool = False


class _HtmlSeoParser(HTMLParser):
    """Single-pass stdlib HTML parser for SEO, OpenGraph, Twitter Card, and JSON-LD."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.signals = HtmlSignals()
        self._in_svg_depth = 0
        self._in_title = False
        self._title_chunks: List[str] = []
        self._in_h1_depth = 0
        self._h1_chunks: List[str] = []
        self._in_json_ld = False
        self._json_ld_chunks: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_low = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs if k}

        if tag_low == "svg":
            self._in_svg_depth += 1
            return

        if tag_low == "html" and self.signals.html_lang is None:
            lang = attr_map.get("lang", "").strip()
            if lang:
                self.signals.html_lang = lang

        elif tag_low in ("main", "article"):
            self.signals.semantic_landmarks_present = True

        elif tag_low == "title" and self._in_svg_depth == 0 and self.signals.title is None:
            self._in_title = True
            self._title_chunks = []

        elif tag_low == "h1":
            if self._in_h1_depth == 0:
                self._h1_chunks = []
            self._in_h1_depth += 1

        elif tag_low == "meta":
            name_key = attr_map.get("name", "").strip().lower()
            prop_key = attr_map.get("property", "").strip().lower()
            content = _collapse_ws(attr_map.get("content", ""))

            if name_key == "description" and content and self.signals.meta_description is None:
                self.signals.meta_description = content
            elif name_key == "robots" and content:
                if self.signals.robots_meta:
                    self.signals.robots_meta = f"{self.signals.robots_meta}, {content}"
                else:
                    self.signals.robots_meta = content
            elif name_key == "viewport" and content:
                self.signals.viewport_present = True

            for key_candidate in (prop_key, name_key):
                if key_candidate in self.signals.open_graph and content:
                    if self.signals.open_graph[key_candidate] is None:
                        self.signals.open_graph[key_candidate] = content
                if key_candidate in self.signals.twitter_card and content:
                    if self.signals.twitter_card[key_candidate] is None:
                        self.signals.twitter_card[key_candidate] = content

        elif tag_low == "link":
            rel_tokens = {
                tok.strip().lower()
                for tok in attr_map.get("rel", "").split()
                if tok.strip()
            }
            href = attr_map.get("href", "").strip()
            if "canonical" in rel_tokens and href and self.signals.canonical_url is None:
                self.signals.canonical_url = href

        elif tag_low == "script":
            script_type = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            if script_type == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_chunks = []

    def handle_endtag(self, tag: str) -> None:
        tag_low = tag.lower()
        if tag_low == "svg" and self._in_svg_depth > 0:
            self._in_svg_depth -= 1
            return

        if tag_low == "title" and self._in_title:
            self._in_title = False
            title_text = _collapse_ws("".join(self._title_chunks))
            if title_text:
                self.signals.title = title_text

        elif tag_low == "h1" and self._in_h1_depth > 0:
            self._in_h1_depth -= 1
            if self._in_h1_depth == 0:
                h1_text = _collapse_ws("".join(self._h1_chunks))
                if h1_text:
                    self.signals.h1_texts.append(h1_text[:160])

        elif tag_low == "script" and self._in_json_ld:
            self._in_json_ld = False
            raw_json = "".join(self._json_ld_chunks).strip()
            if raw_json:
                try:
                    parsed = json.loads(raw_json)
                except ValueError:
                    return
                self.signals.json_ld_count += 1
                _extract_json_ld_types(parsed, self.signals.json_ld_types)

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_chunks.append(data)
        if self._in_h1_depth > 0:
            self._h1_chunks.append(data)
        if self._in_json_ld:
            self._json_ld_chunks.append(data)


def parse_html_signals(html_text: str) -> HtmlSignals:
    """Parse HTML string into structured SEO and AI-readiness signals."""
    parser = _HtmlSeoParser()
    parser.feed(html_text)
    parser.close()
    return parser.signals


def _looks_like_html(body: bytes, content_type: str) -> bool:
    ct_low = (content_type or "").lower()
    if "text/html" in ct_low or "application/xhtml" in ct_low:
        return True
    head = body[:256].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html", b"<head"))


def is_valid_text_metadata_response(resp: Optional[HttpResponse]) -> bool:
    """Return True if response is a real 2xx non-empty non-HTML text file."""
    if resp is None or resp.error is not None:
        return False
    if not (200 <= resp.status_code < 300):
        return False
    if not resp.body or not resp.body.strip():
        return False
    if _looks_like_html(resp.body, resp.content_type):
        return False
    return True


def is_valid_sitemap_response(resp: Optional[HttpResponse]) -> Tuple[bool, int]:
    """Check whether response is a valid XML or plain-text sitemap and estimate URL entries."""
    if resp is None or resp.error is not None:
        return False, 0
    if not (200 <= resp.status_code < 300):
        return False, 0
    if not resp.body or not resp.body.strip():
        return False, 0
    if _looks_like_html(resp.body, resp.content_type):
        return False, 0

    text = resp.text()
    low = text.lower()
    if "<urlset" in low or "<sitemapindex" in low:
        loc_count = len(_SITEMAP_LOC_RE.findall(text))
        return True, loc_count

    ct_low = (resp.content_type or "").lower()
    if "text/plain" in ct_low:
        url_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith(("https://", "http://"))
        ]
        if url_lines:
            return True, len(url_lines)

    return False, 0


def parse_robots_txt(robots_text: str) -> Tuple[Dict[str, str], List[str]]:
    """Parse RFC 9309 robots.txt rules for key AI crawlers and extract Sitemap URLs.

    Returns:
        (ai_bot_policies, sitemap_urls)
        Each bot policy is one of: "allowed", "partial", "disallowed", "not_specified".
    """
    groups: List[Tuple[List[str], List[Tuple[str, str]]]] = []
    current_agents: List[str] = []
    current_rules: List[Tuple[str, str]] = []
    sitemaps: List[str] = []

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key_raw, val_raw = line.split(":", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip()

        if key == "sitemap":
            if val and val not in sitemaps:
                sitemaps.append(val)
            continue

        if key == "user-agent":
            if current_agents and current_rules:
                groups.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
            if val:
                current_agents.append(val.lower())
        elif key in ("allow", "disallow"):
            if current_agents:
                current_rules.append((key, val))

    if current_agents:
        groups.append((current_agents, current_rules))

    policies: Dict[str, str] = {}
    for bot in AI_BOT_NAMES:
        bot_low = bot.lower()
        matched_rules: List[Tuple[str, str]] = []
        matched_explicit = False

        for agents, rules in groups:
            if bot_low in agents:
                matched_rules.extend(rules)
                matched_explicit = True

        if not matched_explicit:
            for agents, rules in groups:
                if "*" in agents:
                    matched_rules.extend(rules)
                    matched_explicit = True

        if not matched_explicit:
            policies[bot] = "not_specified"
            continue

        # RFC 9309 longest-match check for root path "/" (Allow wins ties)
        best_len = -1
        best_action: Optional[str] = None
        has_subpath_disallow = False

        for action, pattern in matched_rules:
            if not pattern:
                continue
            matches_root = pattern in ("/", "/*", "*")
            if action == "disallow" and not matches_root:
                has_subpath_disallow = True
            if matches_root:
                plen = len(pattern)
                if plen > best_len or (plen == best_len and action == "allow"):
                    best_len = plen
                    best_action = action

        if best_action == "disallow":
            policies[bot] = "disallowed"
        elif has_subpath_disallow:
            policies[bot] = "partial"
        else:
            policies[bot] = "allowed"

    return policies, sitemaps


def analyze_ai_readiness(
    signals: HtmlSignals,
    llms_resp: Optional[HttpResponse],
    llms_full_resp: Optional[HttpResponse],
    robots_resp: Optional[HttpResponse],
    sitemap_resp: Optional[HttpResponse],
    robots_policies: Optional[Dict[str, str]] = None,
    robots_sitemaps: Optional[List[str]] = None,
) -> Tuple[AiReadinessResult, List[Recommendation]]:
    """Compute deterministic 0-100 AI-Readiness score and remediation items."""
    recs: List[Recommendation] = []
    score = 0

    llms_present = is_valid_text_metadata_response(llms_resp)
    llms_bytes = len(llms_resp.body) if llms_present and llms_resp else 0
    if llms_present:
        score += 25
    else:
        recs.append(
            Recommendation(
                id="AI_MISSING_LLMS_TXT",
                category="ai_readiness",
                severity="MEDIUM",
                title="Missing /llms.txt AI discovery index",
                detail="No valid public /llms.txt Markdown index was detected at the domain root.",
                remediation="Publish a concise /llms.txt file listing core documentation, product overview, and canonical Markdown links for LLM agents.",
            )
        )

    llms_full_present = is_valid_text_metadata_response(llms_full_resp)
    llms_full_bytes = len(llms_full_resp.body) if llms_full_present and llms_full_resp else 0
    if llms_full_present:
        score += 10
    else:
        recs.append(
            Recommendation(
                id="AI_MISSING_LLMS_FULL_TXT",
                category="ai_readiness",
                severity="LOW",
                title="Missing /llms-full.txt complete AI corpus",
                detail="Optional /llms-full.txt file was not found at the domain root.",
                remediation="Consider publishing /llms-full.txt so AI coding and search agents can ingest authoritative documentation in a single request.",
            )
        )

    robots_present = is_valid_text_metadata_response(robots_resp)
    if robots_policies is None or robots_sitemaps is None:
        if robots_present and robots_resp is not None:
            policies, sitemaps = parse_robots_txt(robots_resp.text())
        else:
            policies = {bot: "not_specified" for bot in AI_BOT_NAMES}
            sitemaps = []
    else:
        policies = dict(robots_policies)
        sitemaps = list(robots_sitemaps)

    if robots_present:
        score += 15
    else:
        recs.append(
            Recommendation(
                id="AI_MISSING_ROBOTS_TXT",
                category="ai_readiness",
                severity="MEDIUM",
                title="Missing /robots.txt crawler policy",
                detail="No valid public /robots.txt file was returned by the domain root.",
                remediation="Publish a valid /robots.txt explicitly declaring crawler access policies and your Sitemap URL.",
            )
        )

    disallowed_bots: List[str] = []
    for bot in AI_BOT_NAMES:
        pol = policies.get(bot, "not_specified")
        if pol in ("allowed", "not_specified"):
            score += 4
        elif pol == "partial":
            score += 3
        elif pol == "disallowed":
            disallowed_bots.append(bot)

    if len(disallowed_bots) == len(AI_BOT_NAMES):
        recs.append(
            Recommendation(
                id="AI_ALL_BOTS_BLOCKED",
                category="ai_readiness",
                severity="HIGH",
                title="All major AI crawlers are blocked in /robots.txt",
                detail=f"Root access is disallowed for: {', '.join(disallowed_bots)}.",
                remediation="If AI search visibility is desired, allow retrieval crawlers (such as OAI-SearchBot and PerplexityBot) while keeping private paths disallowed.",
            )
        )
    elif disallowed_bots:
        recs.append(
            Recommendation(
                id="AI_SOME_BOTS_BLOCKED",
                category="ai_readiness",
                severity="MEDIUM",
                title="Selected AI crawlers are disallowed in /robots.txt",
                detail=f"Root access is disallowed for: {', '.join(disallowed_bots)}.",
                remediation="Review whether blocking these AI user agents matches your AI discovery and citation strategy.",
            )
        )

    sitemap_present, sitemap_count = is_valid_sitemap_response(sitemap_resp)
    if sitemap_present:
        score += 15
    else:
        recs.append(
            Recommendation(
                id="AI_MISSING_SITEMAP",
                category="ai_readiness",
                severity="MEDIUM",
                title="Missing or invalid /sitemap.xml",
                detail="No valid XML or text sitemap was discovered at /sitemap.xml or robots.txt Sitemap directives.",
                remediation="Serve a valid XML sitemap at /sitemap.xml and reference it via a Sitemap directive in /robots.txt.",
            )
        )

    if signals.json_ld_count > 0:
        score += 10
    else:
        recs.append(
            Recommendation(
                id="AI_MISSING_JSON_LD",
                category="ai_readiness",
                severity="MEDIUM",
                title="No JSON-LD structured data detected",
                detail="No valid <script type=\"application/ld+json\"> blocks were found on the homepage.",
                remediation="Add Schema.org JSON-LD (for example Organization, WebSite, SoftwareApplication, or FAQPage) to improve machine comprehension.",
            )
        )

    if signals.semantic_landmarks_present:
        score += 5
    else:
        recs.append(
            Recommendation(
                id="AI_MISSING_SEMANTIC_LANDMARKS",
                category="ai_readiness",
                severity="LOW",
                title="No <main> or <article> semantic landmarks found",
                detail="The homepage HTML lacks <main> or <article> landmark elements.",
                remediation="Wrap primary page content in <main> or <article> tags to assist clean content extraction by AI agents and screen readers.",
            )
        )

    result = AiReadinessResult(
        score=max(0, min(100, score)),
        llms_txt_present=llms_present,
        llms_txt_status=llms_resp.status_code if llms_resp else None,
        llms_txt_bytes=llms_bytes,
        llms_txt_url=llms_resp.final_url if llms_present and llms_resp else None,
        llms_full_txt_present=llms_full_present,
        llms_full_txt_status=llms_full_resp.status_code if llms_full_resp else None,
        llms_full_txt_bytes=llms_full_bytes,
        robots_txt_present=robots_present,
        robots_txt_status=robots_resp.status_code if robots_resp else None,
        robots_ai_bot_policies=policies,
        robots_sitemaps=sitemaps,
        sitemap_present=sitemap_present,
        sitemap_status=sitemap_resp.status_code if sitemap_resp else None,
        sitemap_url=sitemap_resp.final_url if sitemap_present and sitemap_resp else None,
        sitemap_url_count_estimate=sitemap_count,
        json_ld_count=signals.json_ld_count,
        json_ld_types=list(signals.json_ld_types),
        semantic_landmarks_present=signals.semantic_landmarks_present,
    )
    return result, recs


def analyze_seo(signals: HtmlSignals) -> Tuple[SeoResult, List[Recommendation]]:
    """Compute deterministic 0-100 Technical SEO score and remediation items."""
    recs: List[Recommendation] = []
    score = 0

    title = signals.title
    title_len = len(title) if title else 0
    if not title:
        title_status = "missing"
        recs.append(
            Recommendation(
                id="SEO_MISSING_TITLE",
                category="seo",
                severity="HIGH",
                title="Missing <title> tag",
                detail="The homepage does not define a non-empty HTML <title> element.",
                remediation="Add a descriptive, unique <title> between 30 and 65 characters.",
            )
        )
    elif 30 <= title_len <= 65:
        title_status = "optimal"
        score += 20
    elif title_len < 30:
        title_status = "short"
        score += 12
        recs.append(
            Recommendation(
                id="SEO_TITLE_LENGTH",
                category="seo",
                severity="LOW",
                title="Homepage <title> is shorter than recommended",
                detail=f"Current <title> length is {title_len} characters (recommended: 30-65).",
                remediation="Expand the <title> to clearly state the brand and core value proposition within 30-65 characters.",
            )
        )
    else:
        title_status = "long"
        score += 12
        recs.append(
            Recommendation(
                id="SEO_TITLE_LENGTH",
                category="seo",
                severity="LOW",
                title="Homepage <title> exceeds recommended display length",
                detail=f"Current <title> length is {title_len} characters (recommended: 30-65).",
                remediation="Trim the <title> below 65 characters to avoid search engine snippet truncation.",
            )
        )

    desc = signals.meta_description
    desc_len = len(desc) if desc else 0
    if not desc:
        desc_status = "missing"
        recs.append(
            Recommendation(
                id="SEO_MISSING_META_DESCRIPTION",
                category="seo",
                severity="MEDIUM",
                title="Missing meta description",
                detail="No <meta name=\"description\"> tag was found on the homepage.",
                remediation="Add a compelling meta description between 70 and 165 characters summarizing the page.",
            )
        )
    elif 70 <= desc_len <= 165:
        desc_status = "optimal"
        score += 18
    elif desc_len < 70:
        desc_status = "short"
        score += 11
        recs.append(
            Recommendation(
                id="SEO_META_DESCRIPTION_LENGTH",
                category="seo",
                severity="LOW",
                title="Meta description is shorter than recommended",
                detail=f"Current meta description length is {desc_len} characters (recommended: 70-165).",
                remediation="Provide a fuller 70-165 character summary to improve click-through rates.",
            )
        )
    else:
        desc_status = "long"
        score += 11
        recs.append(
            Recommendation(
                id="SEO_META_DESCRIPTION_LENGTH",
                category="seo",
                severity="LOW",
                title="Meta description exceeds recommended snippet length",
                detail=f"Current meta description length is {desc_len} characters (recommended: 70-165).",
                remediation="Tighten the meta description to 70-165 characters so key messaging is not truncated.",
            )
        )

    canonical_present = bool(signals.canonical_url)
    if canonical_present:
        score += 14
    else:
        recs.append(
            Recommendation(
                id="SEO_MISSING_CANONICAL",
                category="seo",
                severity="MEDIUM",
                title="Missing canonical link tag",
                detail="No <link rel=\"canonical\"> element was detected on the homepage.",
                remediation="Declare an absolute HTTPS <link rel=\"canonical\" href=\"...\"> URL to consolidate ranking signals.",
            )
        )

    og_required = ("og:title", "og:description", "og:image")
    missing_og = [k for k in og_required if not signals.open_graph.get(k)]
    score += (len(og_required) - len(missing_og)) * 5
    og_complete = len(missing_og) == 0
    if not og_complete:
        recs.append(
            Recommendation(
                id="SEO_INCOMPLETE_OPEN_GRAPH",
                category="seo",
                severity="LOW",
                title="Incomplete OpenGraph metadata",
                detail=f"Missing OpenGraph tags: {', '.join(missing_og)}.",
                remediation="Add og:title, og:description, and og:image tags for consistent social and AI preview cards.",
            )
        )

    tw_card = signals.twitter_card.get("twitter:card")
    twitter_present = bool(tw_card)
    if twitter_present:
        score += 5
        if (
            signals.twitter_card.get("twitter:title")
            or signals.twitter_card.get("twitter:description")
            or signals.twitter_card.get("twitter:image")
            or og_complete
        ):
            score += 3
    else:
        recs.append(
            Recommendation(
                id="SEO_MISSING_TWITTER_CARD",
                category="seo",
                severity="LOW",
                title="Missing Twitter Card metadata",
                detail="No <meta name=\"twitter:card\"> tag was detected.",
                remediation="Add <meta name=\"twitter:card\" content=\"summary_large_image\"> along with title, description, and image tags.",
            )
        )

    h1_count = len(signals.h1_texts)
    if h1_count == 1:
        score += 12
    elif h1_count > 1:
        score += 7
        recs.append(
            Recommendation(
                id="SEO_MULTIPLE_H1",
                category="seo",
                severity="LOW",
                title="Multiple <h1> headings detected",
                detail=f"Found {h1_count} <h1> elements on the homepage; a single primary <h1> is preferred.",
                remediation="Keep one primary <h1> describing the main topic and demote secondary headings to <h2>/<h3>.",
            )
        )
    else:
        recs.append(
            Recommendation(
                id="SEO_MISSING_H1",
                category="seo",
                severity="MEDIUM",
                title="Missing primary <h1> heading",
                detail="No non-empty <h1> element was found in the static HTML response.",
                remediation="Ensure the primary headline is rendered inside an <h1> element in initial HTML.",
            )
        )

    if signals.html_lang:
        score += 8
    else:
        recs.append(
            Recommendation(
                id="SEO_MISSING_HTML_LANG",
                category="seo",
                severity="LOW",
                title="Missing lang attribute on <html>",
                detail="The root <html> tag does not declare a language attribute.",
                remediation="Set a valid BCP-47 language tag such as <html lang=\"en\">.",
            )
        )

    if signals.viewport_present:
        score += 5
    else:
        recs.append(
            Recommendation(
                id="SEO_MISSING_VIEWPORT",
                category="seo",
                severity="LOW",
                title="Missing responsive viewport meta tag",
                detail="No <meta name=\"viewport\"> tag was detected.",
                remediation="Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">.",
            )
        )

    noindex = "noindex" in (signals.robots_meta or "").lower()
    if noindex:
        score = max(0, score - 15)
        recs.append(
            Recommendation(
                id="SEO_NOINDEX_DETECTED",
                category="seo",
                severity="HIGH",
                title="Homepage contains a noindex directive",
                detail=f"Meta robots content includes noindex ({signals.robots_meta!r}).",
                remediation="Remove 'noindex' from public production pages unless intentional de-indexing is required.",
            )
        )

    result = SeoResult(
        score=max(0, min(100, score)),
        title=title,
        title_length=title_len,
        title_status=title_status,
        meta_description=desc,
        meta_description_length=desc_len,
        meta_description_status=desc_status,
        canonical_url=signals.canonical_url,
        canonical_present=canonical_present,
        robots_meta=signals.robots_meta,
        noindex_detected=noindex,
        html_lang=signals.html_lang,
        h1_count=h1_count,
        h1_texts=signals.h1_texts[:3],
        open_graph=dict(signals.open_graph),
        open_graph_complete=og_complete,
        twitter_card=dict(signals.twitter_card),
        twitter_card_present=twitter_present,
        viewport_present=signals.viewport_present,
    )
    return result, recs


def analyze_security_tls(
    headers: Dict[str, str],
    tls_info: TlsInfo,
) -> Tuple[SecurityTlsResult, List[Recommendation]]:
    """Compute deterministic 0-100 Security Headers & TLS/SSL score and findings."""
    recs: List[Recommendation] = []
    norm_headers = {k.lower(): v for k, v in headers.items()}

    # --- TLS / SSL pillar (40 points when checked) ---
    tls_score = 0
    if tls_info.checked:
        if tls_info.status == "error" and not tls_info.is_expired:
            recs.append(
                Recommendation(
                    id="TLS_HANDSHAKE_FAILED",
                    category="security_tls",
                    severity="CRITICAL",
                    title="TLS handshake or certificate verification failed",
                    detail=tls_info.error or "Unable to verify TLS certificate chain.",
                    remediation="Ensure a valid, trusted CA certificate chain with matching SANs is served over port 443.",
                )
            )
        else:
            proto = (tls_info.protocol or "").upper()
            if proto == "TLSV1.3":
                tls_score += 15
            elif proto == "TLSV1.2":
                tls_score += 12
            elif proto:
                recs.append(
                    Recommendation(
                        id="TLS_DEPRECATED_PROTOCOL",
                        category="security_tls",
                        severity="CRITICAL",
                        title=f"Deprecated TLS protocol negotiated ({tls_info.protocol})",
                        detail="The server negotiated an obsolete SSL/TLS protocol version.",
                        remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enable TLS 1.3 and TLS 1.2 with AEAD ciphers.",
                    )
                )

            days = tls_info.days_until_expiry
            if tls_info.is_expired or (days is not None and days < 0):
                recs.append(
                    Recommendation(
                        id="TLS_CERT_EXPIRED",
                        category="security_tls",
                        severity="CRITICAL",
                        title="TLS/SSL certificate has expired",
                        detail=f"Certificate expired ({days} days remaining; notAfter={tls_info.not_after}).",
                        remediation="Renew and deploy a valid TLS certificate immediately and configure automated ACME renewal.",
                    )
                )
            elif days is not None and days < 14:
                tls_score += 5
                recs.append(
                    Recommendation(
                        id="TLS_CERT_EXPIRING_CRITICAL",
                        category="security_tls",
                        severity="CRITICAL",
                        title=f"TLS certificate expires in {days} days (< 14 days)",
                        detail=f"Certificate for {tls_info.hostname} expires on {tls_info.not_after}.",
                        remediation="Renew the certificate urgently and verify automated renewal cron/ACME jobs before service outage.",
                    )
                )
            elif days is not None and days < 30:
                tls_score += 15
                recs.append(
                    Recommendation(
                        id="TLS_CERT_EXPIRING_HIGH",
                        category="security_tls",
                        severity="HIGH",
                        title=f"TLS certificate expires in {days} days (< 30 days)",
                        detail=f"Certificate for {tls_info.hostname} expires on {tls_info.not_after}.",
                        remediation="Verify automated certificate renewal is scheduled and succeeds ahead of expiry.",
                    )
                )
            elif days is not None:
                tls_score += 25

    # --- HTTP Security Headers pillar (60 points) ---
    header_statuses: Dict[str, SecurityHeaderStatus] = {}
    header_score = 0
    hsts_max_age: Optional[int] = None

    # 1. Strict-Transport-Security (15 pts)
    hsts_val = norm_headers.get("strict-transport-security")
    if hsts_val:
        match = _HSTS_MAX_AGE_RE.search(hsts_val)
        if match:
            hsts_max_age = int(match.group(1))
        if hsts_max_age is not None and hsts_max_age >= 15_552_000:
            header_score += 15
            header_statuses["strict-transport-security"] = SecurityHeaderStatus(
                True, hsts_val, "strong"
            )
        else:
            header_score += 8
            header_statuses["strict-transport-security"] = SecurityHeaderStatus(
                True, hsts_val, "weak"
            )
            recs.append(
                Recommendation(
                    id="SEC_WEAK_HSTS",
                    category="security_tls",
                    severity="MEDIUM",
                    title="Weak Strict-Transport-Security max-age",
                    detail=f"HSTS header is present ({hsts_val!r}) but max-age is below 15552000 seconds (180 days).",
                    remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                )
            )
    else:
        header_statuses["strict-transport-security"] = SecurityHeaderStatus(
            False, None, "missing"
        )
        recs.append(
            Recommendation(
                id="SEC_MISSING_HSTS",
                category="security_tls",
                severity="HIGH",
                title="Missing Strict-Transport-Security (HSTS) header",
                detail="HTTPS responses do not instruct browsers to enforce HTTPS-only connections.",
                remediation="Add header 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
            )
        )

    # 2. Content-Security-Policy (15 pts)
    csp_val = norm_headers.get("content-security-policy")
    csp_has_frame_ancestors = bool(csp_val and "frame-ancestors" in csp_val.lower())
    if csp_val:
        csp_low = csp_val.lower()
        if "'unsafe-eval'" in csp_low or "default-src *" in csp_low:
            header_score += 10
            header_statuses["content-security-policy"] = SecurityHeaderStatus(
                True, csp_val, "weak"
            )
            recs.append(
                Recommendation(
                    id="SEC_WEAK_CSP",
                    category="security_tls",
                    severity="LOW",
                    title="Permissive Content-Security-Policy directives",
                    detail="CSP header is set but contains broad directives such as 'unsafe-eval' or 'default-src *'.",
                    remediation="Tighten script-src and default-src using nonces or explicit origin allowlists.",
                )
            )
        else:
            header_score += 15
            header_statuses["content-security-policy"] = SecurityHeaderStatus(
                True, csp_val, "strong"
            )
    else:
        header_statuses["content-security-policy"] = SecurityHeaderStatus(
            False, None, "missing"
        )
        recs.append(
            Recommendation(
                id="SEC_MISSING_CSP",
                category="security_tls",
                severity="HIGH",
                title="Missing Content-Security-Policy (CSP) header",
                detail="No Content-Security-Policy header was returned to mitigate XSS and unauthorized script injection.",
                remediation="Deploy a baseline Content-Security-Policy header (starting in report-only mode if needed) restricting script and frame origins.",
            )
        )

    # 3. X-Frame-Options (8 pts; CSP frame-ancestors also satisfies clickjacking protection)
    xfo_val = norm_headers.get("x-frame-options")
    if xfo_val:
        xfo_up = xfo_val.strip().upper()
        if xfo_up in ("DENY", "SAMEORIGIN"):
            header_score += 8
            header_statuses["x-frame-options"] = SecurityHeaderStatus(True, xfo_val, "strong")
        else:
            header_score += 4
            header_statuses["x-frame-options"] = SecurityHeaderStatus(True, xfo_val, "weak")
    else:
        header_statuses["x-frame-options"] = SecurityHeaderStatus(False, None, "missing")
        if csp_has_frame_ancestors:
            header_score += 8
        else:
            recs.append(
                Recommendation(
                    id="SEC_MISSING_CLICKJACKING_PROTECTION",
                    category="security_tls",
                    severity="MEDIUM",
                    title="Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
                    detail="Neither X-Frame-Options nor CSP frame-ancestors was present on the homepage response.",
                    remediation="Add 'X-Frame-Options: DENY' (or SAMEORIGIN) and CSP 'frame-ancestors' directive.",
                )
            )

    # 4. X-Content-Type-Options (8 pts)
    xcto_val = norm_headers.get("x-content-type-options")
    if xcto_val:
        if "nosniff" in xcto_val.lower():
            header_score += 8
            header_statuses["x-content-type-options"] = SecurityHeaderStatus(
                True, xcto_val, "strong"
            )
        else:
            header_score += 3
            header_statuses["x-content-type-options"] = SecurityHeaderStatus(
                True, xcto_val, "weak"
            )
    else:
        header_statuses["x-content-type-options"] = SecurityHeaderStatus(
            False, None, "missing"
        )
        recs.append(
            Recommendation(
                id="SEC_MISSING_XCTO",
                category="security_tls",
                severity="MEDIUM",
                title="Missing X-Content-Type-Options header",
                detail="Browsers may MIME-sniff responses without 'X-Content-Type-Options: nosniff'.",
                remediation="Add header 'X-Content-Type-Options: nosniff' to all responses.",
            )
        )

    # 5. Referrer-Policy (7 pts)
    rp_val = norm_headers.get("referrer-policy")
    if rp_val:
        header_score += 7
        header_statuses["referrer-policy"] = SecurityHeaderStatus(True, rp_val, "strong")
    else:
        header_statuses["referrer-policy"] = SecurityHeaderStatus(False, None, "missing")
        recs.append(
            Recommendation(
                id="SEC_MISSING_REFERRER_POLICY",
                category="security_tls",
                severity="LOW",
                title="Missing Referrer-Policy header",
                detail="No Referrer-Policy header was detected on the homepage response.",
                remediation="Add header 'Referrer-Policy: strict-origin-when-cross-origin'.",
            )
        )

    # 6. Permissions-Policy (7 pts)
    pp_val = norm_headers.get("permissions-policy")
    if pp_val:
        header_score += 7
        header_statuses["permissions-policy"] = SecurityHeaderStatus(True, pp_val, "strong")
    else:
        header_statuses["permissions-policy"] = SecurityHeaderStatus(False, None, "missing")
        recs.append(
            Recommendation(
                id="SEC_MISSING_PERMISSIONS_POLICY",
                category="security_tls",
                severity="LOW",
                title="Missing Permissions-Policy header",
                detail="No Permissions-Policy header restricts powerful browser APIs (camera, microphone, geolocation).",
                remediation="Add a Permissions-Policy header disabling unused browser features.",
            )
        )

    present_count = sum(1 for st in header_statuses.values() if st.present)
    server_header = norm_headers.get("server", "")
    server_exposed = bool(re.search(r"\d+\.\d+", server_header))

    if tls_info.checked:
        total_score = tls_score + header_score
    else:
        total_score = round((header_score / 60.0) * 100.0)

    result = SecurityTlsResult(
        score=max(0, min(100, total_score)),
        tls=tls_info,
        headers=header_statuses,
        present_header_count=present_count,
        total_header_count=len(SECURITY_HEADER_NAMES),
        hsts_max_age=hsts_max_age,
        server_header_exposed=server_exposed,
    )
    return result, recs


def compute_overall_score(ai_score: int, seo_score: int, security_score: int) -> int:
    """Weighted overall health score (0-100)."""
    weighted = 0.35 * ai_score + 0.30 * seo_score + 0.35 * security_score
    return max(0, min(100, int(round(weighted))))


def score_to_grade(score: int) -> str:
    """Map numeric 0-100 score to letter grade."""
    if score >= 93:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"

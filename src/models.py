"""Data models and constants for the Website AI-Readiness, SEO & Security Auditor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

AI_BOT_NAMES: Tuple[str, ...] = (
    "GPTBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "OAI-SearchBot",
)

SECURITY_HEADER_NAMES: Tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

DEFAULT_USER_AGENT = (
    "AIReadinessAuditorBot/1.0 (+https://apify.com/store; read-only technical audit)"
)


@dataclass
class AuditConfig:
    """Configuration for a website technical audit run."""

    urls: List[str]
    timeout_seconds: float = 12.0
    max_html_bytes: int = 1_500_000
    max_meta_bytes: int = 512_000
    max_redirects: int = 5
    check_tls: bool = True
    check_llms_txt: bool = True
    check_robots_txt: bool = True
    check_sitemap: bool = True
    include_raw_headers: bool = False
    max_total_charge_usd: Optional[float] = None
    user_agent: str = DEFAULT_USER_AGENT


@dataclass
class HttpResponse:
    """Normalized HTTP response returned by the read-only HTTPS fetcher."""

    url: str
    final_url: str
    status_code: int
    headers: Dict[str, str]
    body: bytes
    content_type: str = ""
    truncated: bool = False
    elapsed_ms: int = 0
    redirect_chain: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def text(self, default_encoding: str = "utf-8") -> str:
        """Decode body safely without raising UnicodeDecodeError."""
        encoding = default_encoding
        if "charset=" in self.content_type.lower():
            part = self.content_type.lower().split("charset=", 1)[1]
            candidate = part.split(";", 1)[0].strip().strip("\"'")
            if candidate:
                encoding = candidate
        try:
            return self.body.decode(encoding, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


@dataclass
class TlsInfo:
    """TLS/SSL certificate and protocol inspection details."""

    checked: bool
    hostname: str
    port: int = 443
    protocol: Optional[str] = None
    cipher_name: Optional[str] = None
    subject_cn: Optional[str] = None
    issuer: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_until_expiry: Optional[int] = None
    san_count: int = 0
    san_sample: List[str] = field(default_factory=list)
    is_expired: bool = False
    status: str = "unknown"
    error: Optional[str] = None

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "checked": self.checked,
            "hostname": self.hostname,
            "port": self.port,
            "protocol": self.protocol,
            "cipherName": self.cipher_name,
            "subjectCn": self.subject_cn,
            "issuer": self.issuer,
            "notBefore": self.not_before,
            "notAfter": self.not_after,
            "daysUntilExpiry": self.days_until_expiry,
            "sanCount": self.san_count,
            "sanSample": list(self.san_sample),
            "isExpired": self.is_expired,
            "status": self.status,
            "error": self.error,
        }


@dataclass
class Recommendation:
    """Actionable remediation item produced by deterministic rules."""

    id: str
    category: str
    severity: str
    title: str
    detail: str
    remediation: str

    def to_camel_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AiReadinessResult:
    """AI-Readiness audit result for a domain."""

    score: int
    llms_txt_present: bool
    llms_txt_status: Optional[int]
    llms_txt_bytes: int
    llms_txt_url: Optional[str]
    llms_full_txt_present: bool
    llms_full_txt_status: Optional[int]
    llms_full_txt_bytes: int
    robots_txt_present: bool
    robots_txt_status: Optional[int]
    robots_ai_bot_policies: Dict[str, str]
    robots_sitemaps: List[str]
    sitemap_present: bool
    sitemap_status: Optional[int]
    sitemap_url: Optional[str]
    sitemap_url_count_estimate: int
    json_ld_count: int
    json_ld_types: List[str]
    semantic_landmarks_present: bool

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "llmsTxtPresent": self.llms_txt_present,
            "llmsTxtStatus": self.llms_txt_status,
            "llmsTxtBytes": self.llms_txt_bytes,
            "llmsTxtUrl": self.llms_txt_url,
            "llmsFullTxtPresent": self.llms_full_txt_present,
            "llmsFullTxtStatus": self.llms_full_txt_status,
            "llmsFullTxtBytes": self.llms_full_txt_bytes,
            "robotsTxtPresent": self.robots_txt_present,
            "robotsTxtStatus": self.robots_txt_status,
            "robotsAiBotPolicies": dict(self.robots_ai_bot_policies),
            "robotsSitemaps": list(self.robots_sitemaps),
            "sitemapPresent": self.sitemap_present,
            "sitemapStatus": self.sitemap_status,
            "sitemapUrl": self.sitemap_url,
            "sitemapUrlCountEstimate": self.sitemap_url_count_estimate,
            "jsonLdCount": self.json_ld_count,
            "jsonLdTypes": list(self.json_ld_types),
            "semanticLandmarksPresent": self.semantic_landmarks_present,
        }


@dataclass
class SeoResult:
    """Technical SEO audit result for a domain homepage."""

    score: int
    title: Optional[str]
    title_length: int
    title_status: str
    meta_description: Optional[str]
    meta_description_length: int
    meta_description_status: str
    canonical_url: Optional[str]
    canonical_present: bool
    robots_meta: Optional[str]
    noindex_detected: bool
    html_lang: Optional[str]
    h1_count: int
    h1_texts: List[str]
    open_graph: Dict[str, Optional[str]]
    open_graph_complete: bool
    twitter_card: Dict[str, Optional[str]]
    twitter_card_present: bool
    viewport_present: bool

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "title": self.title,
            "titleLength": self.title_length,
            "titleStatus": self.title_status,
            "metaDescription": self.meta_description,
            "metaDescriptionLength": self.meta_description_length,
            "metaDescriptionStatus": self.meta_description_status,
            "canonicalUrl": self.canonical_url,
            "canonicalPresent": self.canonical_present,
            "robotsMeta": self.robots_meta,
            "noindexDetected": self.noindex_detected,
            "htmlLang": self.html_lang,
            "h1Count": self.h1_count,
            "h1Texts": list(self.h1_texts),
            "openGraph": dict(self.open_graph),
            "openGraphComplete": self.open_graph_complete,
            "twitterCard": dict(self.twitter_card),
            "twitterCardPresent": self.twitter_card_present,
            "viewportPresent": self.viewport_present,
        }


@dataclass
class SecurityHeaderStatus:
    """Assessment of a single HTTP security response header."""

    present: bool
    value: Optional[str]
    assessment: str

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "present": self.present,
            "value": self.value,
            "assessment": self.assessment,
        }


@dataclass
class SecurityTlsResult:
    """HTTP security headers and TLS/SSL inspection result."""

    score: int
    tls: TlsInfo
    headers: Dict[str, SecurityHeaderStatus]
    present_header_count: int
    total_header_count: int
    hsts_max_age: Optional[int]
    server_header_exposed: bool

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "tls": self.tls.to_camel_dict(),
            "headers": {k: v.to_camel_dict() for k, v in self.headers.items()},
            "presentHeaderCount": self.present_header_count,
            "totalHeaderCount": self.total_header_count,
            "hstsMaxAge": self.hsts_max_age,
            "serverHeaderExposed": self.server_header_exposed,
        }


@dataclass
class DomainAuditReport:
    """Complete per-domain audit report and dataset serializer."""

    input_url: str
    final_url: str
    hostname: str
    audited_at: str
    status: str
    http_status: Optional[int]
    response_time_ms: int
    overall_score: int
    grade: str
    ai_readiness_score: int
    seo_score: int
    security_score: int
    critical_issue_count: int
    high_issue_count: int
    medium_issue_count: int
    low_issue_count: int
    ai_readiness: Optional[AiReadinessResult] = None
    seo: Optional[SeoResult] = None
    security_tls: Optional[SecurityTlsResult] = None
    recommendations: List[Recommendation] = field(default_factory=list)
    raw_headers: Optional[Dict[str, str]] = None
    error: Optional[str] = None

    def to_dataset_item(self) -> Dict[str, Any]:
        tls = self.security_tls.tls if self.security_tls else None
        ai = self.ai_readiness
        item: Dict[str, Any] = {
            "inputUrl": self.input_url,
            "finalUrl": self.final_url,
            "hostname": self.hostname,
            "status": self.status,
            "httpStatus": self.http_status,
            "responseTimeMs": self.response_time_ms,
            "auditedAt": self.audited_at,
            "overallScore": self.overall_score,
            "grade": self.grade,
            "aiReadinessScore": self.ai_readiness_score,
            "seoScore": self.seo_score,
            "securityScore": self.security_score,
            "criticalIssueCount": self.critical_issue_count,
            "highIssueCount": self.high_issue_count,
            "mediumIssueCount": self.medium_issue_count,
            "lowIssueCount": self.low_issue_count,
            "tlsProtocol": tls.protocol if tls else None,
            "tlsIssuer": tls.issuer if tls else None,
            "tlsDaysUntilExpiry": tls.days_until_expiry if tls else None,
            "llmsTxtPresent": ai.llms_txt_present if ai else False,
            "robotsTxtPresent": ai.robots_txt_present if ai else False,
            "sitemapPresent": ai.sitemap_present if ai else False,
            "jsonLdTypes": list(ai.json_ld_types) if ai else [],
            "aiReadiness": ai.to_camel_dict() if ai else None,
            "seo": self.seo.to_camel_dict() if self.seo else None,
            "securityTls": self.security_tls.to_camel_dict() if self.security_tls else None,
            "recommendations": [rec.to_camel_dict() for rec in self.recommendations],
            "error": self.error,
        }
        if self.raw_headers is not None:
            item["rawHeaders"] = dict(self.raw_headers)
        return item

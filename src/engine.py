"""Multi-domain audit orchestration, summary aggregation, and Markdown reporting."""

from __future__ import annotations

import datetime
import urllib.parse
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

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
from src.billing import AsyncChargeCallback, BillingLedger
from src.fetcher import SSRFBlockedError, SafeHttpsFetcher
from src.models import (
    AI_BOT_NAMES,
    AuditConfig,
    DomainAuditReport,
    HttpResponse,
    Recommendation,
    TlsInfo,
)


@dataclass
class AuditRunOutput:
    """Complete artifacts produced by an audit run."""

    reports: List[DomainAuditReport]
    items: List[Dict[str, Any]]
    summary: Dict[str, Any]
    report_markdown: str
    skipped_urls: List[str]


def _dedupe_urls(urls: List[str]) -> List[str]:
    seen = set()
    cleaned: List[str] = []
    for raw in urls:
        if not isinstance(raw, str):
            continue
        candidate = raw.strip()
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        cleaned.append(candidate)
    return cleaned


def _origin_from_url(url: str) -> Tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port if parsed.port is not None else 443
    netloc = host if port == 443 else f"{host}:{port}"
    return f"https://{netloc}", host, port


def _safe_fetch_optional(
    fetcher: SafeHttpsFetcher,
    url: str,
    max_bytes: int,
) -> Optional[HttpResponse]:
    try:
        return fetcher.fetch(url, max_bytes=max_bytes)
    except SSRFBlockedError:
        return None


def _sort_recommendations(recs: List[Recommendation]) -> List[Recommendation]:
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    return sorted(recs, key=lambda r: (rank.get(r.severity, 9), r.category, r.id))


def audit_single_url(
    url: str,
    config: AuditConfig,
    fetcher: SafeHttpsFetcher,
    now_utc: Optional[datetime.datetime] = None,
) -> DomainAuditReport:
    """Audit a single public HTTPS URL across AI-Readiness, SEO, Security Headers, and TLS."""
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    audited_at = now.isoformat()

    try:
        validated = fetcher.validate_url(url)
    except SSRFBlockedError as exc:
        parsed_host = (urllib.parse.urlsplit(url.strip()).hostname or "").lower()
        return DomainAuditReport(
            input_url=url,
            final_url=url,
            hostname=parsed_host,
            audited_at=audited_at,
            status="blocked_ssrf",
            http_status=None,
            response_time_ms=0,
            overall_score=0,
            grade="F",
            ai_readiness_score=0,
            seo_score=0,
            security_score=0,
            critical_issue_count=0,
            high_issue_count=0,
            medium_issue_count=0,
            low_issue_count=0,
            error=str(exc),
        )

    try:
        homepage = fetcher.fetch(validated.url, max_bytes=config.max_html_bytes)
    except SSRFBlockedError as exc:
        return DomainAuditReport(
            input_url=url,
            final_url=validated.url,
            hostname=validated.hostname,
            audited_at=audited_at,
            status="blocked_ssrf",
            http_status=None,
            response_time_ms=0,
            overall_score=0,
            grade="F",
            ai_readiness_score=0,
            seo_score=0,
            security_score=0,
            critical_issue_count=0,
            high_issue_count=0,
            medium_issue_count=0,
            low_issue_count=0,
            error=str(exc),
        )

    final_url = homepage.final_url or validated.url
    origin, final_host, final_port = _origin_from_url(final_url)

    # TLS inspection runs against the validated final origin even if HTML fetch errored
    if config.check_tls:
        try:
            tls_info = fetcher.inspect_tls(final_host, port=final_port, now_utc=now)
        except SSRFBlockedError as exc:
            tls_info = TlsInfo(
                checked=True,
                hostname=final_host,
                port=final_port,
                status="error",
                error=str(exc),
            )
    else:
        tls_info = TlsInfo(
            checked=False,
            hostname=final_host,
            port=final_port,
            status="skipped",
        )

    if homepage.error is not None or homepage.status_code == 0:
        sec_res, sec_recs = analyze_security_tls({}, tls_info)
        ordered = _sort_recommendations(sec_recs)
        counts = Counter(r.severity for r in ordered)
        return DomainAuditReport(
            input_url=url,
            final_url=final_url,
            hostname=final_host,
            audited_at=audited_at,
            status="error",
            http_status=homepage.status_code or None,
            response_time_ms=homepage.elapsed_ms,
            overall_score=0,
            grade="F",
            ai_readiness_score=0,
            seo_score=0,
            security_score=sec_res.score,
            critical_issue_count=counts.get("CRITICAL", 0),
            high_issue_count=counts.get("HIGH", 0),
            medium_issue_count=counts.get("MEDIUM", 0),
            low_issue_count=counts.get("LOW", 0),
            security_tls=sec_res,
            recommendations=ordered,
            error=homepage.error or "Failed to fetch homepage.",
        )

    html_signals = parse_html_signals(homepage.text())

    llms_resp: Optional[HttpResponse] = None
    llms_full_resp: Optional[HttpResponse] = None
    if config.check_llms_txt:
        llms_resp = _safe_fetch_optional(fetcher, f"{origin}/llms.txt", config.max_meta_bytes)
        llms_full_resp = _safe_fetch_optional(
            fetcher, f"{origin}/llms-full.txt", config.max_meta_bytes
        )

    robots_resp: Optional[HttpResponse] = None
    robots_policies: Dict[str, str] = {bot: "not_specified" for bot in AI_BOT_NAMES}
    robots_sitemaps: List[str] = []
    if config.check_robots_txt:
        robots_resp = _safe_fetch_optional(
            fetcher, f"{origin}/robots.txt", config.max_meta_bytes
        )
        if is_valid_text_metadata_response(robots_resp) and robots_resp is not None:
            robots_policies, robots_sitemaps = parse_robots_txt(robots_resp.text())

    sitemap_resp: Optional[HttpResponse] = None
    if config.check_sitemap:
        sitemap_resp = _safe_fetch_optional(
            fetcher, f"{origin}/sitemap.xml", config.max_meta_bytes
        )
        valid_sm, _ = is_valid_sitemap_response(sitemap_resp)
        if not valid_sm and robots_sitemaps:
            for candidate_sm in robots_sitemaps:
                parsed_sm = urllib.parse.urlsplit(candidate_sm)
                if (
                    parsed_sm.scheme.lower() == "https"
                    and (parsed_sm.hostname or "").lower().rstrip(".") == final_host
                ):
                    alt_resp = _safe_fetch_optional(fetcher, candidate_sm, config.max_meta_bytes)
                    alt_valid, _ = is_valid_sitemap_response(alt_resp)
                    if alt_valid:
                        sitemap_resp = alt_resp
                        break

    ai_res, ai_recs = analyze_ai_readiness(
        signals=html_signals,
        llms_resp=llms_resp,
        llms_full_resp=llms_full_resp,
        robots_resp=robots_resp,
        sitemap_resp=sitemap_resp,
        robots_policies=robots_policies,
        robots_sitemaps=robots_sitemaps,
    )
    seo_res, seo_recs = analyze_seo(html_signals)
    sec_res, sec_recs = analyze_security_tls(homepage.headers, tls_info)

    overall = compute_overall_score(ai_res.score, seo_res.score, sec_res.score)
    grade = score_to_grade(overall)

    all_recs = _sort_recommendations(sec_recs + seo_recs + ai_recs)
    sev_counts = Counter(r.severity for r in all_recs)

    status = "ok" if 200 <= homepage.status_code < 400 else "partial"

    return DomainAuditReport(
        input_url=url,
        final_url=final_url,
        hostname=final_host,
        audited_at=audited_at,
        status=status,
        http_status=homepage.status_code,
        response_time_ms=homepage.elapsed_ms,
        overall_score=overall,
        grade=grade,
        ai_readiness_score=ai_res.score,
        seo_score=seo_res.score,
        security_score=sec_res.score,
        critical_issue_count=sev_counts.get("CRITICAL", 0),
        high_issue_count=sev_counts.get("HIGH", 0),
        medium_issue_count=sev_counts.get("MEDIUM", 0),
        low_issue_count=sev_counts.get("LOW", 0),
        ai_readiness=ai_res,
        seo=seo_res,
        security_tls=sec_res,
        recommendations=all_recs,
        raw_headers=dict(homepage.headers) if config.include_raw_headers else None,
        error=None if status == "ok" else f"Homepage returned HTTP {homepage.status_code}.",
    )


def build_summary_and_markdown(
    reports: List[DomainAuditReport],
    billing: BillingLedger,
    skipped_urls: List[str],
    generated_at: Optional[datetime.datetime] = None,
) -> Tuple[Dict[str, Any], str]:
    """Generate run-level SUMMARY dict and executive REPORT.md Markdown."""
    now = generated_at or datetime.datetime.now(datetime.timezone.utc)
    completed = [r for r in reports if r.status in ("ok", "partial")]
    blocked = [r for r in reports if r.status == "blocked_ssrf"]
    errored = [r for r in reports if r.status == "error"]

    def _avg(values: List[int]) -> Optional[float]:
        return round(sum(values) / len(values), 1) if values else None

    issue_counter: Counter = Counter()
    grade_counter: Counter = Counter()
    for rep in reports:
        grade_counter[rep.grade] += 1
        for rec in rep.recommendations:
            issue_counter[rec.id] += 1

    summary: Dict[str, Any] = {
        "generatedAt": now.isoformat(),
        "totalSubmitted": len(reports) + len(skipped_urls),
        "totalProcessed": len(reports),
        "totalSucceeded": len(completed),
        "totalBlockedSsrf": len(blocked),
        "totalErrored": len(errored),
        "skippedUrlsCount": len(skipped_urls),
        "skippedUrls": list(skipped_urls),
        "averages": {
            "overallScore": _avg([r.overall_score for r in completed]),
            "aiReadinessScore": _avg([r.ai_readiness_score for r in completed]),
            "seoScore": _avg([r.seo_score for r in completed]),
            "securityScore": _avg([r.security_score for r in completed]),
        },
        "totals": {
            "criticalIssues": sum(r.critical_issue_count for r in reports),
            "highIssues": sum(r.high_issue_count for r in reports),
            "mediumIssues": sum(r.medium_issue_count for r in reports),
            "lowIssues": sum(r.low_issue_count for r in reports),
            "domainsWithLlmsTxt": sum(
                1 for r in completed if r.ai_readiness and r.ai_readiness.llms_txt_present
            ),
            "domainsWithRobotsTxt": sum(
                1 for r in completed if r.ai_readiness and r.ai_readiness.robots_txt_present
            ),
            "domainsWithSitemap": sum(
                1 for r in completed if r.ai_readiness and r.ai_readiness.sitemap_present
            ),
        },
        "gradeDistribution": dict(sorted(grade_counter.items())),
        "topRecurringIssues": [
            {"id": issue_id, "count": count}
            for issue_id, count in issue_counter.most_common(10)
        ],
        "billing": billing.summary(),
    }

    lines: List[str] = [
        "# Website AI-Readiness, SEO, Security Headers & TLS/SSL Audit Report",
        "",
        f"- **Generated (UTC):** `{summary['generatedAt']}`",
        f"- **Domains Audited:** `{summary['totalSucceeded']}` succeeded / `{summary['totalSubmitted']}` submitted",
        f"- **Average Scores:** Overall `{summary['averages']['overallScore']}` | AI-Readiness `{summary['averages']['aiReadinessScore']}` | SEO `{summary['averages']['seoScore']}` | Security & TLS `{summary['averages']['securityScore']}`",
        f"- **Issues Found:** Critical `{summary['totals']['criticalIssues']}` | High `{summary['totals']['highIssues']}` | Medium `{summary['totals']['mediumIssues']}` | Low `{summary['totals']['lowIssues']}`",
        "",
        "## Executive Scorecard",
        "",
        "| Domain | Status | Overall | Grade | AI-Readiness | SEO | Security & TLS | TLS Days Left | `/llms.txt` | Critical / High |",
        "|---|---|---:|:---:|---:|---:|---:|---:|:---:|:---:|",
    ]

    for rep in reports:
        tls_days = (
            str(rep.security_tls.tls.days_until_expiry)
            if rep.security_tls and rep.security_tls.tls.days_until_expiry is not None
            else "N/A"
        )
        llms_flag = (
            "Yes"
            if rep.ai_readiness and rep.ai_readiness.llms_txt_present
            else "No"
        )
        lines.append(
            f"| `{rep.hostname or rep.input_url}` | `{rep.status}` | **{rep.overall_score}** | `{rep.grade}` | {rep.ai_readiness_score} | {rep.seo_score} | {rep.security_score} | {tls_days} | {llms_flag} | {rep.critical_issue_count} / {rep.high_issue_count} |"
        )

    lines.append("")
    lines.append("## Per-Domain Findings")
    lines.append("")

    for rep in reports:
        lines.append(f"### {rep.hostname or rep.input_url} (`{rep.grade}` - {rep.overall_score}/100)")
        lines.append("")
        lines.append(f"- **Final URL:** {rep.final_url}")
        lines.append(f"- **HTTP Status:** `{rep.http_status}` ({rep.response_time_ms} ms)")
        if rep.error:
            lines.append(f"- **Error:** `{rep.error}`")
        if rep.ai_readiness:
            ai = rep.ai_readiness
            bot_summary = ", ".join(
                f"{bot}={pol}" for bot, pol in ai.robots_ai_bot_policies.items()
            )
            lines.append(
                f"- **AI-Readiness ({ai.score}/100):** `/llms.txt`={'present (' + str(ai.llms_txt_bytes) + ' B)' if ai.llms_txt_present else 'missing'}, "
                f"`/llms-full.txt`={'present (' + str(ai.llms_full_txt_bytes) + ' B)' if ai.llms_full_txt_present else 'missing'}, "
                f"`/robots.txt`={'present' if ai.robots_txt_present else 'missing'}, "
                f"`/sitemap.xml`={'present (~' + str(ai.sitemap_url_count_estimate) + ' URLs)' if ai.sitemap_present else 'missing'}, "
                f"JSON-LD={ai.json_ld_types or ['none']}"
            )
            lines.append(f"- **AI Bot Policies:** {bot_summary}")
        if rep.seo:
            seo = rep.seo
            lines.append(
                f"- **SEO ({seo.score}/100):** title={seo.title_length} chars (`{seo.title_status}`), "
                f"description={seo.meta_description_length} chars (`{seo.meta_description_status}`), "
                f"canonical={'yes' if seo.canonical_present else 'no'}, "
                f"OG={'complete' if seo.open_graph_complete else 'incomplete'}, "
                f"Twitter={'yes' if seo.twitter_card_present else 'no'}, "
                f"H1 count={seo.h1_count}, lang=`{seo.html_lang or 'missing'}`"
            )
        if rep.security_tls:
            sec = rep.security_tls
            tls = sec.tls
            lines.append(
                f"- **Security & TLS ({sec.score}/100):** TLS=`{tls.protocol or 'N/A'}`, "
                f"issuer=`{tls.issuer or 'N/A'}`, daysUntilExpiry=`{tls.days_until_expiry}`, "
                f"headers={sec.present_header_count}/{sec.total_header_count}"
            )
        if rep.recommendations:
            lines.append("- **Top Recommendations:**")
            for rec in rep.recommendations[:6]:
                lines.append(f"  - `[{rec.severity}]` **{rec.title}** (`{rec.id}`): {rec.remediation}")
        lines.append("")

    bill = summary["billing"]
    budget_mode_str = (
        "Unlimited"
        if bill["budgetUnlimited"]
        else f"Cap ${bill['maxBudgetUsd']:.6f}"
    )
    lines.extend(
        [
            "## Pay-Per-Event Billing Summary",
            "",
            f"- **Total Charged (USD):** `${bill['totalChargedUsd']:.6f}`",
            f"- **Budget Mode:** `{budget_mode_str}`",
            f"- **Event Counts:** `{bill['events']}`",
            "",
        ]
    )

    return summary, "\n".join(lines)


def run_audit_sync(
    config: AuditConfig,
    fetcher: Optional[SafeHttpsFetcher] = None,
    billing: Optional[BillingLedger] = None,
    now_utc: Optional[datetime.datetime] = None,
) -> AuditRunOutput:
    """Execute a full multi-domain audit synchronously (for CLI, MCP, and offline tests)."""
    active_fetcher = fetcher or SafeHttpsFetcher(
        timeout_seconds=config.timeout_seconds,
        max_redirects=config.max_redirects,
        user_agent=config.user_agent,
    )
    active_billing = billing or BillingLedger(
        max_total_charge_usd=config.max_total_charge_usd
    )
    urls = _dedupe_urls(config.urls)
    reports: List[DomainAuditReport] = []
    skipped_urls: List[str] = []

    start_charge = active_billing.charge_sync("apify-actor-start", 1)
    if start_charge.charged_count == 0:
        skipped_urls = list(urls)
    else:
        for idx, url in enumerate(urls):
            if not active_billing.can_afford("domain-audited", 1):
                skipped_urls.extend(urls[idx:])
                active_billing.budget_exhausted = True
                break
            report = audit_single_url(url, config, active_fetcher, now_utc=now_utc)
            reports.append(report)
            if report.status != "blocked_ssrf":
                active_billing.charge_sync("domain-audited", 1)
                if report.critical_issue_count > 0:
                    active_billing.charge_sync(
                        "critical-issue-flagged", report.critical_issue_count
                    )

    summary, report_md = build_summary_and_markdown(
        reports, active_billing, skipped_urls, generated_at=now_utc
    )
    items = [r.to_dataset_item() for r in reports]
    return AuditRunOutput(
        reports=reports,
        items=items,
        summary=summary,
        report_markdown=report_md,
        skipped_urls=skipped_urls,
    )


async def run_audit_async(
    config: AuditConfig,
    fetcher: Optional[SafeHttpsFetcher] = None,
    billing: Optional[BillingLedger] = None,
    charge_callback: Optional[AsyncChargeCallback] = None,
    now_utc: Optional[datetime.datetime] = None,
) -> AuditRunOutput:
    """Execute a full multi-domain audit asynchronously with optional Apify Actor.charge callback."""
    active_fetcher = fetcher or SafeHttpsFetcher(
        timeout_seconds=config.timeout_seconds,
        max_redirects=config.max_redirects,
        user_agent=config.user_agent,
    )
    active_billing = billing or BillingLedger(
        max_total_charge_usd=config.max_total_charge_usd
    )
    urls = _dedupe_urls(config.urls)
    reports: List[DomainAuditReport] = []
    skipped_urls: List[str] = []

    start_charge = await active_billing.charge_async(
        "apify-actor-start", 1, charge_callback=charge_callback
    )
    if start_charge.charged_count == 0:
        skipped_urls = list(urls)
    else:
        for idx, url in enumerate(urls):
            if not active_billing.can_afford("domain-audited", 1):
                skipped_urls.extend(urls[idx:])
                active_billing.budget_exhausted = True
                break
            report = audit_single_url(url, config, active_fetcher, now_utc=now_utc)
            reports.append(report)
            if report.status != "blocked_ssrf":
                domain_charge = await active_billing.charge_async(
                    "domain-audited", 1, charge_callback=charge_callback
                )
                if report.critical_issue_count > 0 and not domain_charge.limit_reached:
                    await active_billing.charge_async(
                        "critical-issue-flagged",
                        report.critical_issue_count,
                        charge_callback=charge_callback,
                    )
                if active_billing.budget_exhausted and idx + 1 < len(urls):
                    skipped_urls.extend(urls[idx + 1 :])
                    break

    summary, report_md = build_summary_and_markdown(
        reports, active_billing, skipped_urls, generated_at=now_utc
    )
    items = [r.to_dataset_item() for r in reports]
    return AuditRunOutput(
        reports=reports,
        items=items,
        summary=summary,
        report_markdown=report_md,
        skipped_urls=skipped_urls,
    )

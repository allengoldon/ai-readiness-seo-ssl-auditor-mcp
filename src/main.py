"""Unified Apify Actor and local CLI entrypoint for Website AI-Readiness & Security Auditor."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from src.billing import BillingLedger
from src.engine import AuditRunOutput, run_audit_async, run_audit_sync
from src.mcp_server import McpServer
from src.models import AuditConfig

DEFAULT_PREFILL_URLS: List[str] = [
    "https://docs.python.org/",
    "https://apify.com/",
]


def config_from_input_dict(
    raw_input: Dict[str, Any],
    env_max_charge: Optional[str] = None,
) -> AuditConfig:
    """Build AuditConfig from Apify Actor input dict or JSON file payload."""
    urls_raw = raw_input.get("urls")
    if isinstance(urls_raw, str):
        urls = [u.strip() for u in urls_raw.split(",") if u.strip()]
    elif isinstance(urls_raw, list):
        urls = [str(u).strip() for u in urls_raw if isinstance(u, str) and u.strip()]
    else:
        urls = list(DEFAULT_PREFILL_URLS)

    if not urls:
        urls = list(DEFAULT_PREFILL_URLS)

    raw_budget = raw_input.get("maxTotalChargeUsd", env_max_charge)
    budget_val: Optional[float] = None
    if raw_budget is not None and raw_budget != "":
        # Preserve string/float for BillingLedger.parse_max_total_charge_micro_usd safety
        try:
            budget_val = float(raw_budget)
        except (TypeError, ValueError):
            budget_val = None

    return AuditConfig(
        urls=urls,
        timeout_seconds=max(3.0, min(30.0, float(raw_input.get("timeoutSeconds", 12)))),
        max_html_bytes=max(65_536, min(5_000_000, int(raw_input.get("maxHtmlBytes", 1_500_000)))),
        max_redirects=max(0, min(10, int(raw_input.get("maxRedirects", 5)))),
        check_tls=bool(raw_input.get("checkTls", True)),
        check_llms_txt=bool(raw_input.get("checkLlmsTxt", True)),
        check_robots_txt=bool(raw_input.get("checkRobotsTxt", True)),
        check_sitemap=bool(raw_input.get("checkSitemap", True)),
        include_raw_headers=bool(raw_input.get("includeRawHeaders", False)),
        max_total_charge_usd=budget_val,
    )


def _format_cli_summary(output: AuditRunOutput) -> str:
    lines: List[str] = [
        "=== Website AI-Readiness, SEO, Security Headers & TLS/SSL Auditor ===",
    ]
    for item in output.items:
        ai = item.get("aiReadiness") or {}
        bot_policies = ai.get("robotsAiBotPolicies") or {}
        bots_compact = ", ".join(f"{k}:{v}" for k, v in bot_policies.items())
        lines.append(
            f"- {item['hostname'] or item['inputUrl']} [{item['status']}] "
            f"Overall={item['overallScore']} ({item['grade']}) | "
            f"AI={item['aiReadinessScore']} | SEO={item['seoScore']} | Security={item['securityScore']}"
        )
        lines.append(
            f"  TLS={item.get('tlsProtocol')} | Issuer={item.get('tlsIssuer')} | "
            f"DaysLeft={item.get('tlsDaysUntilExpiry')} | "
            f"llms.txt={item.get('llmsTxtPresent')} | robots.txt={item.get('robotsTxtPresent')} | "
            f"sitemap={item.get('sitemapPresent')} | "
            f"Issues(C/H/M/L)={item['criticalIssueCount']}/{item['highIssueCount']}/{item['mediumIssueCount']}/{item['lowIssueCount']}"
        )
        if bots_compact:
            lines.append(f"  AI Bots: {bots_compact}")
        if item.get("error"):
            lines.append(f"  Note: {item['error']}")

    bill = output.summary["billing"]
    lines.append(
        f"Billing: ${bill['totalChargedUsd']:.6f} USD | Events={bill['events']}"
    )
    return "\n".join(lines)


def _write_local_outputs(output: AuditRunOutput, output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "dataset.json").write_text(
        json.dumps(output.items, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "SUMMARY.json").write_text(
        json.dumps(output.summary, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "REPORT.md").write_text(output.report_markdown, encoding="utf-8")


async def run_apify_actor() -> None:
    """Run inside the Apify Actor runtime using the official Apify Python SDK."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        raw_input = await Actor.get_input() or {}
        env_budget = os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD")
        config = config_from_input_dict(raw_input, env_max_charge=env_budget)
        billing = BillingLedger(
            max_total_charge_usd=raw_input.get("maxTotalChargeUsd", env_budget)
        )

        async def _actor_charge(event_name: str, count: int) -> Any:
            return await Actor.charge(event_name=event_name, count=count)

        output = await run_audit_async(
            config=config,
            billing=billing,
            charge_callback=_actor_charge,
        )

        if output.items:
            await Actor.push_data(output.items)

        await Actor.set_value("SUMMARY", output.summary)
        await Actor.set_value(
            "REPORT.md",
            output.report_markdown,
            content_type="text/markdown; charset=utf-8",
        )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-readiness-seo-ssl-auditor-mcp",
        description="Audit public HTTPS websites for AI-Readiness, SEO, Security Headers & TLS/SSL.",
    )
    parser.add_argument(
        "--urls",
        type=str,
        default="",
        help="Comma-separated list of public HTTPS URLs to audit.",
    )
    parser.add_argument(
        "--url",
        action="append",
        default=[],
        help="Single public HTTPS URL to audit (repeatable).",
    )
    parser.add_argument(
        "--input-file",
        type=str,
        default="",
        help="Path to a JSON input file following .actor/input_schema.json.",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="",
        help="Optional directory to save dataset.json, SUMMARY.json, and REPORT.md.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=12.0,
        help="Network and TLS timeout in seconds (default: 12).",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=str,
        default=None,
        help="Optional max PPE budget cap in USD (supports finite numbers or 'inf').",
    )
    parser.add_argument("--no-tls", action="store_true", help="Skip TLS certificate check.")
    parser.add_argument("--no-llms", action="store_true", help="Skip /llms.txt checks.")
    parser.add_argument("--no-robots", action="store_true", help="Skip /robots.txt checks.")
    parser.add_argument("--no-sitemap", action="store_true", help="Skip /sitemap.xml checks.")
    parser.add_argument(
        "--include-raw-headers",
        action="store_true",
        help="Include normalized raw HTTP response headers in output.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full JSON output (items + summary) to stdout.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Start JSON-RPC 2.0 stdio MCP Server mode.",
    )
    return parser


def run_cli(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        McpServer().serve_stdio()
        return 0

    raw_input: Dict[str, Any] = {}
    if args.input_file:
        input_path = Path(args.input_file).resolve()
        raw_input = json.loads(input_path.read_text(encoding="utf-8"))

    cli_urls: List[str] = []
    if args.urls:
        cli_urls.extend([u.strip() for u in args.urls.split(",") if u.strip()])
    if args.url:
        cli_urls.extend([u.strip() for u in args.url if u.strip()])
    if cli_urls:
        raw_input["urls"] = cli_urls

    raw_input.setdefault("timeoutSeconds", args.timeout)
    if args.no_tls:
        raw_input["checkTls"] = False
    if args.no_llms:
        raw_input["checkLlmsTxt"] = False
    if args.no_robots:
        raw_input["checkRobotsTxt"] = False
    if args.no_sitemap:
        raw_input["checkSitemap"] = False
    if args.include_raw_headers:
        raw_input["includeRawHeaders"] = True
    if args.max_budget_usd is not None:
        raw_input["maxTotalChargeUsd"] = args.max_budget_usd

    config = config_from_input_dict(
        raw_input,
        env_max_charge=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
    )
    billing = BillingLedger(
        max_total_charge_usd=raw_input.get(
            "maxTotalChargeUsd", os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD")
        )
    )
    output = run_audit_sync(config, billing=billing)

    if args.output_dir:
        _write_local_outputs(output, Path(args.output_dir).resolve())

    if args.json:
        print(json.dumps({"summary": output.summary, "items": output.items}, indent=2))
    else:
        print(_format_cli_summary(output))
    return 0


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME") or os.environ.get("APIFY_CONTAINER_PORT"):
        return True
    try:
        import apify  # type: ignore[import-not-found]  # noqa: F401

        return True
    except ImportError:
        return False


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())

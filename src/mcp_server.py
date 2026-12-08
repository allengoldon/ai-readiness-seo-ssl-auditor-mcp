"""Standards-compliant JSON-RPC 2.0 stdio MCP Server for Website AI-Readiness & Security Audits."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, IO, List, Optional

from src import __version__
from src.engine import run_audit_sync
from src.fetcher import SSRFBlockedError, SafeHttpsFetcher
from src.models import AuditConfig

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "ai-readiness-seo-ssl-auditor-mcp"

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "audit_websites",
        "description": (
            "Run a read-only technical audit of one or more public HTTPS websites covering "
            "AI-Readiness (/llms.txt, /llms-full.txt, /robots.txt AI bot policies, /sitemap.xml, "
            "JSON-LD), SEO metadata, HTTP security headers, and TLS/SSL certificate expiry."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Public HTTPS URLs to audit (HTTPS-only; private and internal addresses are blocked).",
                },
                "checkTls": {
                    "type": "boolean",
                    "default": True,
                    "description": "Inspect TLS protocol version, issuer, SANs, and days until expiry.",
                },
                "checkLlmsTxt": {
                    "type": "boolean",
                    "default": True,
                    "description": "Check /llms.txt and /llms-full.txt presence and byte sizes.",
                },
                "checkRobotsTxt": {
                    "type": "boolean",
                    "default": True,
                    "description": "Parse /robots.txt for GPTBot, ClaudeBot, PerplexityBot, Google-Extended, and OAI-SearchBot.",
                },
                "checkSitemap": {
                    "type": "boolean",
                    "default": True,
                    "description": "Verify /sitemap.xml availability and estimate indexed URLs.",
                },
                "includeRawHeaders": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include normalized raw HTTP response headers in output.",
                },
                "timeoutSeconds": {
                    "type": "number",
                    "default": 12,
                    "description": "Per-request socket/TLS timeout in seconds (3 to 30).",
                },
            },
            "required": ["urls"],
        },
    },
    {
        "name": "check_tls_certificate",
        "description": (
            "Inspect TLS protocol version, cipher suite, certificate issuer, SANs, and "
            "days remaining until expiration for a single public HTTPS website."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Public HTTPS URL (e.g. https://docs.python.org/).",
                },
                "timeoutSeconds": {
                    "type": "number",
                    "default": 12,
                    "description": "TLS handshake timeout in seconds (3 to 30).",
                },
            },
            "required": ["url"],
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class McpServer:
    """JSON-RPC 2.0 stdio Model Context Protocol server."""

    def __init__(self, fetcher: Optional[SafeHttpsFetcher] = None) -> None:
        self._fetcher = fetcher

    def _get_fetcher(self, timeout_seconds: float) -> SafeHttpsFetcher:
        if self._fetcher is not None:
            return self._fetcher
        clamped = max(3.0, min(30.0, float(timeout_seconds)))
        return SafeHttpsFetcher(timeout_seconds=clamped)

    def _call_audit_websites(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        raw_urls = arguments.get("urls")
        if not isinstance(raw_urls, list) or not raw_urls or not all(
            isinstance(u, str) for u in raw_urls
        ):
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {"error": "Parameter 'urls' must be a non-empty array of HTTPS URL strings."}
                        ),
                    }
                ],
            }

        timeout = float(arguments.get("timeoutSeconds", 12))
        config = AuditConfig(
            urls=list(raw_urls),
            timeout_seconds=max(3.0, min(30.0, timeout)),
            check_tls=bool(arguments.get("checkTls", True)),
            check_llms_txt=bool(arguments.get("checkLlmsTxt", True)),
            check_robots_txt=bool(arguments.get("checkRobotsTxt", True)),
            check_sitemap=bool(arguments.get("checkSitemap", True)),
            include_raw_headers=bool(arguments.get("includeRawHeaders", False)),
        )
        fetcher = self._get_fetcher(config.timeout_seconds)
        output = run_audit_sync(config, fetcher=fetcher)
        payload = {
            "summary": output.summary,
            "items": output.items,
            "reportMarkdown": output.report_markdown,
        }
        return {
            "isError": False,
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "structuredContent": payload,
        }

    def _call_check_tls_certificate(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        raw_url = arguments.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"error": "Parameter 'url' must be a non-empty HTTPS URL string."}),
                    }
                ],
            }

        timeout = float(arguments.get("timeoutSeconds", 12))
        fetcher = self._get_fetcher(timeout)
        try:
            target = fetcher.validate_url(raw_url)
            tls_info = fetcher.inspect_tls(target.hostname, port=target.port)
        except SSRFBlockedError as exc:
            return {
                "isError": True,
                "content": [
                    {"type": "text", "text": json.dumps({"error": str(exc), "blockedSsrf": True})}
                ],
            }

        payload = tls_info.to_camel_dict()
        return {
            "isError": False,
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "structuredContent": payload,
        }

    def handle_message(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single parsed JSON-RPC 2.0 message and return response or None for notifications."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

        has_id = "id" in message
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}

        if not isinstance(method, str):
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method string.")

        # Notifications carry no id and expect no response
        if not has_id:
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion") if isinstance(params, dict) else None
            negotiated = (
                client_version
                if isinstance(client_version, str) and client_version.strip()
                else MCP_PROTOCOL_VERSION
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            if not isinstance(params, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object.")
            if tool_name == "audit_websites":
                return _jsonrpc_result(req_id, self._call_audit_websites(arguments))
            if tool_name == "check_tls_certificate":
                return _jsonrpc_result(req_id, self._call_check_tls_certificate(arguments))
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method!r}")

    def serve_stdio(
        self,
        in_stream: Optional[IO[str]] = None,
        out_stream: Optional[IO[str]] = None,
    ) -> None:
        """Run line-delimited JSON-RPC 2.0 loop over stdin/stdout."""
        reader = in_stream or sys.stdin
        writer = out_stream or sys.stdout

        for raw_line in reader:
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except ValueError as exc:
                err_resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
                writer.write(json.dumps(err_resp) + "\n")
                writer.flush()
                continue

            response = self.handle_message(parsed)
            if response is not None:
                writer.write(json.dumps(response) + "\n")
                writer.flush()


def main() -> None:
    server = McpServer()
    server.serve_stdio()


if __name__ == "__main__":
    main()

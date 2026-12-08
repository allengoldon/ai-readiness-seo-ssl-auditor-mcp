# Website AI-Readiness, SEO, Security Headers & TLS/SSL Auditor (Apify Actor + MCP Server)

A polite, read-only technical website auditor built for engineering teams, SEO specialists, DevSecOps engineers, and AI agents. Given one or more public HTTPS URLs, it evaluates **AI-Readiness**, **Technical SEO**, **HTTP Security Response Headers**, and **TLS/SSL Certificate Health**, producing deterministic **0–100 scores**, structured dataset records, a run-level JSON `SUMMARY`, and an executive `REPORT.md` brief.

## Key Capabilities

### 1. AI-Readiness Audit (`aiReadinessScore`: 0–100)
- **LLM Discovery Indexes**: Checks `/llms.txt` and `/llms-full.txt` existence, HTTP status, and byte size (with HTML soft-404 filtering).
- **AI Crawler Policy Parsing**: Parses `/robots.txt` per RFC 9309 to determine exact access policies (`allowed`, `partial`, `disallowed`, `not_specified`) for:
  - `GPTBot`
  - `ClaudeBot`
  - `PerplexityBot`
  - `Google-Extended`
  - `OAI-SearchBot`
- **Sitemap & Structured Data**: Verifies `/sitemap.xml` (and `Sitemap:` directives in `/robots.txt`), estimates indexed URL counts, extracts Schema.org **JSON-LD** `@type` entities, and checks semantic HTML landmarks (`<main>`, `<article>`).

### 2. Technical SEO Audit (`seoScore`: 0–100)
- Evaluates `<title>` presence and optimal display length (30–65 chars), `<meta name="description">` length (70–165 chars), `<link rel="canonical">`, `<html lang="...">`, `<h1>` structure, `<meta name="viewport">`, and accidental `noindex` directives.
- Checks social preview completeness across **OpenGraph** (`og:title`, `og:description`, `og:image`) and **Twitter Card** (`twitter:card`, title, description, image).

### 3. Security Headers & TLS/SSL Audit (`securityScore`: 0–100)
- **TLS/SSL Inspection**: Inspects negotiated protocol (`TLSv1.3` / `TLSv1.2`), cipher suite, certificate issuer, SANs, and exact days remaining until expiry:
  - `< 14` days remaining (or expired / invalid chain): flagged as **`CRITICAL`**
  - `< 30` days remaining: flagged as **`HIGH`**
- **HTTP Security Headers**: Audits `Strict-Transport-Security` (including `max-age` strength), `Content-Security-Policy`, `X-Frame-Options` (with CSP `frame-ancestors` awareness), `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.

### 4. Built-in Security & Compliance
- **100% Read-Only & Polite**: Inspects only user-submitted public HTTPS pages and standard public metadata files. Zero authentication bypass, zero anti-bot circumvention, zero PII harvesting.
- **Strict HTTPS-Only SSRF Defense**: Blocks non-HTTPS schemes, embedded credentials, non-standard ports, private RFC 1918 ranges, loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 bypasses, DNS rebinding via IP-pinned SNI sockets, and redirect-hop SSRF.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Unit Price (USD) | Trigger |
|---|---:|---|
| `apify-actor-start` | `$0.005` | Charged once per audit run start |
| `domain-audited` | `$0.015` | Charged once per valid public HTTPS domain audited |
| `critical-issue-flagged` | `$0.002` | Charged per `CRITICAL` TLS/security finding surfaced |

Budget caps (including Apify's unlimited `inf` default) are enforced using an exact integer micro-USD ledger with `math.isfinite()` guards.

---

## Input Example (Apify Console / API)

```json
{
  "urls": [
    "https://docs.python.org/",
    "https://apify.com/"
  ],
  "checkTls": true,
  "checkLlmsTxt": true,
  "checkRobotsTxt": true,
  "checkSitemap": true,
  "includeRawHeaders": false,
  "timeoutSeconds": 12
}
```

## Outputs
1. **Default Dataset**: One structured JSON item per submitted URL (`overallScore`, `grade`, `aiReadinessScore`, `seoScore`, `securityScore`, `tlsDaysUntilExpiry`, `aiReadiness`, `seo`, `securityTls`, and prioritized `recommendations`).
2. **Key-Value Store `SUMMARY`**: Aggregate scores, issue distribution, top recurring gaps, and PPE billing breakdown.
3. **Key-Value Store `REPORT.md`**: Executive Markdown scorecard ready for Slack, PRs, or leadership reviews.

---

## Local CLI Usage (Zero Third-Party Dependencies)

Compatible with Python 3.9+ standard library:

```bash
python3 -B -m src.main --urls "https://docs.python.org/,https://apify.com/"
```

Save full JSON + Markdown artifacts locally:

```bash
python3 -B -m src.main \
  --urls "https://docs.python.org/,https://apify.com/" \
  --output-dir ./audit_output
```

---

## MCP Server Mode (JSON-RPC 2.0 over stdio)

Start the Model Context Protocol server directly for AI coding agents and desktop MCP clients:

```bash
python3 -B -m src.mcp_server
```

Or via the unified CLI flag:

```bash
python3 -B -m src.main --mcp
```

### Exposed MCP Tools
- `audit_websites`: Full multi-domain AI-Readiness, SEO, Security Headers, and TLS/SSL audit.
- `check_tls_certificate`: Fast targeted TLS protocol, issuer, SAN, and certificate expiry inspection for a single public HTTPS URL.

---

## Running Offline Unit Tests

```bash
python3 -B -m unittest discover -s tests -v
```

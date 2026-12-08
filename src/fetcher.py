"""HTTPS-only read-only network fetcher with strict SSRF protection and TLS inspection."""

from __future__ import annotations

import datetime
import gzip
import http.client
import ipaddress
import os
import socket
import ssl
import time
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from src.models import DEFAULT_USER_AGENT, HttpResponse, TlsInfo

ALLOWED_HTTPS_PORTS = frozenset({443, 8443})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_FAKE_IP_PROXY_NET = ipaddress.ip_network("198.18.0.0/15")

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: Tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
)

# Explicit blocked CIDRs to guarantee consistent defense across Python 3.9 - 3.12
BLOCKED_IP_NETWORKS: Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...] = (
    # IPv4 non-public / private / loopback / link-local / CGNAT / metadata / docs / multicast
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local & Cloud IMDS (169.254.169.254)
    ipaddress.ip_network("172.16.0.0/12"),      # RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved / broadcast
    # IPv6 non-public / loopback / ULA / link-local / AWS IMDSv2 / multicast / docs
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),           # Unique local addresses
    ipaddress.ip_network("fe80::/10"),          # Link-local
    ipaddress.ip_network("ff00::/8"),           # Multicast
    ipaddress.ip_network("2001:db8::/32"),      # Documentation
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
)

DnsResolver = Callable[[str, int], Sequence[str]]


class SSRFBlockedError(ValueError):
    """Raised when a target URL or redirect violates HTTPS-only or SSRF rules."""


@dataclass(frozen=True)
class ValidatedTarget:
    """A URL verified to be public HTTPS with pinned public IP addresses."""

    url: str
    hostname: str
    port: int
    path_and_query: str
    resolved_ips: Tuple[str, ...]


def is_public_ip(ip_str: str) -> bool:
    """Return True if and only if ip_str is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1 or ::ffff:169.254.169.254
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if not is_public_ip(str(ip_obj.ipv4_mapped)):
            return False

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return False

    for network in BLOCKED_IP_NETWORKS:
        if ip_obj.version == network.version and ip_obj in network:
            return False
    return True


def default_dns_resolver(hostname: str, port: int) -> List[str]:
    """Resolve hostname to unique IP strings, preferring IPv4 then IPv6."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ipv4: List[str] = []
    ipv6: List[str] = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if family == socket.AF_INET:
            if ip_str not in ipv4:
                ipv4.append(ip_str)
        elif family == socket.AF_INET6:
            if ip_str not in ipv6:
                ipv6.append(ip_str)
    return ipv4 + ipv6


def _is_obfuscated_ip_host(hostname: str) -> bool:
    """Reject numeric/octal/hex single-integer IPv4 obfuscations like 2130706433 or 0x7f000001."""
    if hostname.isdigit():
        return True
    if hostname.startswith("0x") or hostname.startswith("0X"):
        try:
            int(hostname, 16)
            return True
        except ValueError:
            return False
    parts = hostname.split(".")
    if 1 <= len(parts) <= 4 and all(p != "" for p in parts):
        numeric_like = True
        has_non_decimal = False
        for part in parts:
            if part.startswith(("0x", "0X")):
                try:
                    int(part, 16)
                    has_non_decimal = True
                    continue
                except ValueError:
                    numeric_like = False
                    break
            if part.isdigit():
                if len(part) > 1 and part.startswith("0"):
                    has_non_decimal = True
                continue
            numeric_like = False
            break
        if numeric_like and (has_non_decimal or len(parts) < 4):
            return True
    return False


def _is_fake_ip_proxy_address(ip_str: str) -> bool:
    """Return True if ip_str belongs to RFC 2544 (198.18.0.0/15) used by desktop TUN proxies."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip_obj.version == 4 and ip_obj in _FAKE_IP_PROXY_NET


def _detect_system_https_proxy() -> Optional[Tuple[str, int]]:
    """Detect an explicit HTTP/HTTPS proxy from environment or OS settings (disabled on Apify Cloud)."""
    if os.environ.get("APIFY_IS_AT_HOME"):
        return None
    proxies = urllib.request.getproxies()
    raw_proxy = proxies.get("https") or proxies.get("HTTPS")
    if not raw_proxy:
        return None
    if "://" not in raw_proxy:
        raw_proxy = f"http://{raw_proxy}"
    parsed = urllib.parse.urlsplit(raw_proxy)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return None
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return parsed.hostname, port


def validate_public_https_url(
    raw_url: str,
    dns_resolver: Optional[DnsResolver] = None,
    allow_fake_ip_for_proxy: bool = False,
) -> ValidatedTarget:
    """Validate that raw_url is public HTTPS and resolves solely to public IP addresses."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SSRFBlockedError("Target URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise SSRFBlockedError("Target URL contains illegal whitespace or control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        raise SSRFBlockedError(
            f"Only HTTPS URLs are permitted (received scheme: {scheme or 'none'!r})."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Embedded URL credentials are not permitted.")

    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        raise SSRFBlockedError("Target URL is missing a valid hostname.")

    if raw_host in BLOCKED_HOSTNAMES or any(
        raw_host.endswith(suffix) for suffix in BLOCKED_HOSTNAME_SUFFIXES
    ):
        raise SSRFBlockedError(f"Blocked internal or reserved hostname: {raw_host!r}.")

    if _is_obfuscated_ip_host(raw_host):
        raise SSRFBlockedError(f"Obfuscated IP literal hostnames are blocked: {raw_host!r}.")

    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in URL: {raw_url!r}.") from exc

    if port not in ALLOWED_HTTPS_PORTS:
        raise SSRFBlockedError(
            f"Port {port} is not permitted; allowed HTTPS ports: {sorted(ALLOWED_HTTPS_PORTS)}."
        )

    # Check direct IP literal before DNS resolution
    try:
        ipaddress.ip_address(raw_host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if not is_public_ip(raw_host):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {raw_host!r}.")
        resolved_ips = [raw_host]
    else:
        if "." not in raw_host:
            raise SSRFBlockedError(f"Single-label internal hostnames are blocked: {raw_host!r}.")
        resolver = dns_resolver or default_dns_resolver
        try:
            resolved_ips = list(resolver(raw_host, port))
        except OSError as exc:
            raise SSRFBlockedError(f"DNS resolution failed for {raw_host!r}: {exc}") from exc

        if not resolved_ips:
            raise SSRFBlockedError(f"DNS resolution returned no addresses for {raw_host!r}.")

        for ip_str in resolved_ips:
            if is_public_ip(ip_str):
                continue
            if allow_fake_ip_for_proxy and _is_fake_ip_proxy_address(ip_str):
                continue
            raise SSRFBlockedError(
                f"SSRF blocked: {raw_host!r} resolved to non-public IP {ip_str!r}."
            )

    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    canonical_netloc = raw_host if port == 443 else f"{raw_host}:{port}"
    canonical_url = urllib.parse.urlunsplit(("https", canonical_netloc, path, parsed.query, ""))

    return ValidatedTarget(
        url=canonical_url,
        hostname=raw_host,
        port=port,
        path_and_query=path_and_query,
        resolved_ips=tuple(resolved_ips),
    )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a validated IP while preserving TLS SNI and Host header."""

    def __init__(
        self,
        resolved_ip: str,
        sni_hostname: str,
        port: int = 443,
        timeout: float = 12.0,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(sni_hostname, port=port, timeout=timeout, context=context)
        self._resolved_ip = resolved_ip
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._resolved_ip, self.port), self.timeout, self.source_address
        )
        try:
            self.sock = self._context.wrap_socket(
                raw_sock, server_hostname=self._sni_hostname
            )
        except Exception:
            raw_sock.close()
            raise


def _read_bounded_body(
    response: http.client.HTTPResponse,
    max_bytes: int,
    content_encoding: str,
) -> Tuple[bytes, bool]:
    """Read response stream up to max_bytes and safely decompress gzip/deflate within limits."""
    chunks: List[bytes] = []
    total = 0
    truncated = False
    raw_cap = max_bytes

    while True:
        chunk = response.read(min(16_384, raw_cap - total + 1))
        if not chunk:
            break
        if total + len(chunk) > raw_cap:
            remaining = raw_cap - total
            if remaining > 0:
                chunks.append(chunk[:remaining])
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)

    raw_bytes = b"".join(chunks)
    encoding = content_encoding.strip().lower()
    if not raw_bytes or encoding in ("", "identity"):
        return raw_bytes, truncated

    if encoding == "gzip":
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            data = decomp.decompress(raw_bytes, max_bytes + 1)
            if len(data) > max_bytes or decomp.unconsumed_tail:
                return data[:max_bytes], True
            tail = decomp.flush(max_bytes - len(data) + 1)
            combined = data + tail
            if len(combined) > max_bytes:
                return combined[:max_bytes], True
            return combined, truncated
        except zlib.error:
            try:
                data = gzip.decompress(raw_bytes)
                if len(data) > max_bytes:
                    return data[:max_bytes], True
                return data, truncated
            except OSError:
                return raw_bytes[:max_bytes], truncated

    if encoding == "deflate":
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decomp = zlib.decompressobj(wbits)
                data = decomp.decompress(raw_bytes, max_bytes + 1)
                if len(data) > max_bytes or decomp.unconsumed_tail:
                    return data[:max_bytes], True
                combined = data + decomp.flush(max_bytes - len(data) + 1)
                if len(combined) > max_bytes:
                    return combined[:max_bytes], True
                return combined, truncated
            except zlib.error:
                continue

    return raw_bytes[:max_bytes], truncated


def _parse_cert_name(rdn_tuples: Sequence[Sequence[Tuple[str, str]]]) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for rdn in rdn_tuples:
        for key, value in rdn:
            fields[key] = value
    return fields


def _format_issuer(issuer_fields: Dict[str, str]) -> Optional[str]:
    org = issuer_fields.get("organizationName")
    cn = issuer_fields.get("commonName")
    if org and cn and org != cn:
        return f"{org} ({cn})"
    return org or cn


TransportCallable = Callable[
    [ValidatedTarget, int, float, str], Tuple[int, Dict[str, str], bytes, bool]
]


def _open_proxy_connect_tunnel(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float,
) -> socket.socket:
    """Establish an HTTP CONNECT tunnel socket through a local/OS HTTPS proxy."""
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        req = (
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n"
            f"Proxy-Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        header_buf = bytearray()
        while b"\r\n\r\n" not in header_buf and len(header_buf) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            header_buf.extend(chunk)
        status_line = header_buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = status_line.split()
        if len(parts) < 2 or not parts[1].startswith("2"):
            raise OSError(f"HTTPS proxy CONNECT rejected: {status_line!r}")
        return sock
    except Exception:
        sock.close()
        raise


class SafeHttpsFetcher:
    """Polite read-only HTTPS fetcher with SSRF defense, redirect validation, and TLS inspection."""

    def __init__(
        self,
        timeout_seconds: float = 12.0,
        max_redirects: int = 5,
        user_agent: str = DEFAULT_USER_AGENT,
        dns_resolver: Optional[DnsResolver] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        transport: Optional[TransportCallable] = None,
        https_proxy: Optional[Tuple[str, int]] = None,
        allow_system_proxy: Optional[bool] = None,
    ) -> None:
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.max_redirects = max(0, int(max_redirects))
        self.user_agent = user_agent
        self.dns_resolver = dns_resolver or default_dns_resolver
        self.ssl_context = ssl_context or ssl.create_default_context()
        self._transport = transport
        if https_proxy is not None:
            self._https_proxy: Optional[Tuple[str, int]] = https_proxy
        else:
            use_sys = (
                allow_system_proxy
                if allow_system_proxy is not None
                else (dns_resolver is None and transport is None)
            )
            self._https_proxy = _detect_system_https_proxy() if use_sys else None

    @property
    def uses_https_proxy(self) -> bool:
        return self._https_proxy is not None

    def validate_url(self, raw_url: str) -> ValidatedTarget:
        return validate_public_https_url(
            raw_url,
            dns_resolver=self.dns_resolver,
            allow_fake_ip_for_proxy=self.uses_https_proxy,
        )

    def _single_https_get(
        self,
        target: ValidatedTarget,
        max_bytes: int,
    ) -> Tuple[int, Dict[str, str], bytes, bool]:
        if self._transport is not None:
            return self._transport(target, max_bytes, self.timeout_seconds, self.user_agent)

        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }

        if self._https_proxy is not None:
            proxy_host, proxy_port = self._https_proxy
            conn = http.client.HTTPSConnection(
                proxy_host,
                port=proxy_port,
                timeout=self.timeout_seconds,
                context=self.ssl_context,
            )
            conn.set_tunnel(target.hostname, target.port)
            try:
                conn.request("GET", target.path_and_query, headers=headers)
                resp = conn.getresponse()
                normalized_headers: Dict[str, str] = {}
                for key, val in resp.getheaders():
                    k_low = key.lower()
                    if k_low in normalized_headers:
                        normalized_headers[k_low] = f"{normalized_headers[k_low]}, {val}"
                    else:
                        normalized_headers[k_low] = val
                body, truncated = _read_bounded_body(
                    resp, max_bytes, normalized_headers.get("content-encoding", "")
                )
                return resp.status, normalized_headers, body, truncated
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        last_exc: Optional[Exception] = None
        for resolved_ip in target.resolved_ips:
            conn = _PinnedHTTPSConnection(
                resolved_ip=resolved_ip,
                sni_hostname=target.hostname,
                port=target.port,
                timeout=self.timeout_seconds,
                context=self.ssl_context,
            )
            try:
                conn.request("GET", target.path_and_query, headers=headers)
                resp = conn.getresponse()
                normalized_headers = {}
                for key, val in resp.getheaders():
                    k_low = key.lower()
                    if k_low in normalized_headers:
                        normalized_headers[k_low] = f"{normalized_headers[k_low]}, {val}"
                    else:
                        normalized_headers[k_low] = val
                body, truncated = _read_bounded_body(
                    resp, max_bytes, normalized_headers.get("content-encoding", "")
                )
                return resp.status, normalized_headers, body, truncated
            except (socket.timeout, OSError, http.client.HTTPException) as exc:
                last_exc = exc
                # Do not retry other IPs if the failure was TLS verification
                if isinstance(exc, ssl.SSLError):
                    raise
                continue
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        assert last_exc is not None
        raise last_exc

    def fetch(self, url: str, max_bytes: int = 1_500_000) -> HttpResponse:
        """Fetch a public HTTPS URL with per-hop SSRF validation on every redirect."""
        started = time.monotonic()
        current_url = url
        redirect_chain: List[str] = []

        for hop in range(self.max_redirects + 1):
            target = self.validate_url(current_url)
            try:
                status, headers, body, truncated = self._single_https_get(target, max_bytes)
            except SSRFBlockedError:
                raise
            except Exception as exc:
                elapsed_ms = int((time.monotonic() - started) * 1000)
                return HttpResponse(
                    url=url,
                    final_url=target.url,
                    status_code=0,
                    headers={},
                    body=b"",
                    content_type="",
                    truncated=False,
                    elapsed_ms=elapsed_ms,
                    redirect_chain=redirect_chain,
                    error=f"{type(exc).__name__}: {exc}",
                )

            location = headers.get("location")
            if status in REDIRECT_STATUS_CODES and location:
                if hop >= self.max_redirects:
                    elapsed_ms = int((time.monotonic() - started) * 1000)
                    return HttpResponse(
                        url=url,
                        final_url=target.url,
                        status_code=status,
                        headers=headers,
                        body=b"",
                        content_type=headers.get("content-type", ""),
                        truncated=False,
                        elapsed_ms=elapsed_ms,
                        redirect_chain=redirect_chain,
                        error=f"Exceeded maximum redirects ({self.max_redirects}).",
                    )
                next_url = urllib.parse.urljoin(target.url, location.strip())
                # Validate next redirect hop immediately to block redirect-based SSRF
                self.validate_url(next_url)
                redirect_chain.append(target.url)
                current_url = next_url
                continue

            elapsed_ms = int((time.monotonic() - started) * 1000)
            return HttpResponse(
                url=url,
                final_url=target.url,
                status_code=status,
                headers=headers,
                body=body,
                content_type=headers.get("content-type", ""),
                truncated=truncated,
                elapsed_ms=elapsed_ms,
                redirect_chain=redirect_chain,
                error=None,
            )

        elapsed_ms = int((time.monotonic() - started) * 1000)
        return HttpResponse(
            url=url,
            final_url=current_url,
            status_code=0,
            headers={},
            body=b"",
            elapsed_ms=elapsed_ms,
            redirect_chain=redirect_chain,
            error="Redirect resolution terminated unexpectedly.",
        )

    def inspect_tls(
        self,
        hostname: str,
        port: int = 443,
        now_utc: Optional[datetime.datetime] = None,
    ) -> TlsInfo:
        """Inspect TLS protocol version, cipher suite, issuer, SANs, and certificate expiry."""
        target = self.validate_url(
            f"https://{hostname}" if port == 443 else f"https://{hostname}:{port}"
        )
        now = now_utc or datetime.datetime.now(datetime.timezone.utc)
        last_exc: Optional[Exception] = None

        candidates: Sequence[Optional[str]] = (
            (None,) if self._https_proxy is not None else target.resolved_ips
        )

        for resolved_ip in candidates:
            raw_sock: Optional[socket.socket] = None
            try:
                if self._https_proxy is not None:
                    proxy_host, proxy_port = self._https_proxy
                    raw_sock = _open_proxy_connect_tunnel(
                        proxy_host,
                        proxy_port,
                        target.hostname,
                        target.port,
                        self.timeout_seconds,
                    )
                else:
                    assert resolved_ip is not None
                    raw_sock = socket.create_connection(
                        (resolved_ip, target.port), timeout=self.timeout_seconds
                    )
                with self.ssl_context.wrap_socket(
                    raw_sock, server_hostname=target.hostname
                ) as ssock:
                    protocol = ssock.version()
                    cipher = ssock.cipher()
                    cipher_name = cipher[0] if cipher else None
                    cert = ssock.getpeercert() or {}

                    subject_fields = _parse_cert_name(cert.get("subject", ()))
                    issuer_fields = _parse_cert_name(cert.get("issuer", ()))

                    not_before_iso: Optional[str] = None
                    not_after_iso: Optional[str] = None
                    days_until_expiry: Optional[int] = None
                    is_expired = False

                    if cert.get("notBefore"):
                        nb_ts = ssl.cert_time_to_seconds(cert["notBefore"])
                        not_before_iso = datetime.datetime.fromtimestamp(
                            nb_ts, tz=datetime.timezone.utc
                        ).isoformat()

                    if cert.get("notAfter"):
                        na_ts = ssl.cert_time_to_seconds(cert["notAfter"])
                        na_dt = datetime.datetime.fromtimestamp(
                            na_ts, tz=datetime.timezone.utc
                        )
                        not_after_iso = na_dt.isoformat()
                        delta_seconds = (na_dt - now).total_seconds()
                        days_until_expiry = int(delta_seconds // 86400)
                        is_expired = delta_seconds < 0

                    sans = [
                        val
                        for kind, val in cert.get("subjectAltName", ())
                        if kind == "DNS"
                    ]

                    if is_expired:
                        cert_status = "expired"
                    elif days_until_expiry is not None and days_until_expiry < 14:
                        cert_status = "critical_expiry"
                    elif days_until_expiry is not None and days_until_expiry < 30:
                        cert_status = "expiring_soon"
                    else:
                        cert_status = "valid"

                    return TlsInfo(
                        checked=True,
                        hostname=target.hostname,
                        port=target.port,
                        protocol=protocol,
                        cipher_name=cipher_name,
                        subject_cn=subject_fields.get("commonName"),
                        issuer=_format_issuer(issuer_fields),
                        not_before=not_before_iso,
                        not_after=not_after_iso,
                        days_until_expiry=days_until_expiry,
                        san_count=len(sans),
                        san_sample=sans[:10],
                        is_expired=is_expired,
                        status=cert_status,
                        error=None,
                    )
            except ssl.SSLCertVerificationError as exc:
                err_text = str(exc)
                expired = "expired" in err_text.lower()
                return TlsInfo(
                    checked=True,
                    hostname=target.hostname,
                    port=target.port,
                    is_expired=expired,
                    status="expired" if expired else "error",
                    error=f"SSLCertVerificationError: {err_text}",
                )
            except ssl.SSLError as exc:
                return TlsInfo(
                    checked=True,
                    hostname=target.hostname,
                    port=target.port,
                    status="error",
                    error=f"SSLError: {exc}",
                )
            except OSError as exc:
                last_exc = exc
                continue
            finally:
                if raw_sock is not None:
                    try:
                        raw_sock.close()
                    except Exception:
                        pass

        return TlsInfo(
            checked=True,
            hostname=target.hostname,
            port=target.port,
            status="error",
            error=f"{type(last_exc).__name__}: {last_exc}" if last_exc else "TLS connection failed.",
        )

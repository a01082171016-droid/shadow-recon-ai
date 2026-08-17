"""
Async Network & Vulnerability Scanner Engine.
"""

import asyncio
import re
import socket
import time
from typing import List, Dict, Tuple, Optional
import aiohttp
from .models import Finding, EndpointProbe, Severity, VulnerabilityType


COMMON_SUBDOMAINS = [
    "api", "dev", "staging", "admin", "auth", "vpn", "mail", "test",
    "portal", "app", "internal", "corp", "beta", "docs", "cdn", "status"
]

COMMON_PATHS = [
    "/api/v1/health", "/api/v1/users", "/.env", "/actuator/health",
    "/swagger-ui.html", "/openapi.json", "/debug/vars", "/graphql",
    "/admin", "/metrics", "/version", "/server-status", "/robots.txt"
]

SQLI_PATTERNS = [
    r"you have an error in your sql syntax",
    r"warning: mysql_",
    r"unclosed quotation mark after the character string",
    r"pg_query\(\): query failed:",
    r"sqlite3::sqlexception",
    r"ora-00933: sql command not properly ended"
]


class AsyncReconScanner:
    def __init__(self, target: str, concurrency: int = 15, timeout: int = 6):
        self.target = target.strip().lower().replace("https://", "").replace("http://", "").rstrip("/")
        self.concurrency = concurrency
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.semaphore = asyncio.Semaphore(concurrency)
        self.findings: List[Finding] = []
        self.probes: List[EndpointProbe] = []
        self.discovered_subdomains: List[str] = []

    async def resolve_subdomain(self, subdomain: str) -> Optional[str]:
        fqdn = f"{subdomain}.{self.target}"
        loop = asyncio.get_event_loop()
        try:
            addr_info = await loop.getaddrinfo(fqdn, None, family=socket.AF_INET)
            if addr_info:
                ip = addr_info[0][4][0]
                return fqdn
        except (socket.gaierror, socket.herror, TimeoutError):
            pass
        return None

    async def discover_subdomains(self) -> List[str]:
        tasks = [self.resolve_subdomain(sub) for sub in COMMON_SUBDOMAINS]
        results = await asyncio.gather(*tasks)
        found = [r for r in results if r]
        # Always include target domain
        if self.target not in found:
            found.insert(0, self.target)
        self.discovered_subdomains = found
        return found

    async def probe_endpoint(self, session: aiohttp.ClientSession, url: str) -> Optional[EndpointProbe]:
        async with self.semaphore:
            t0 = time.perf_counter()
            try:
                async with session.get(url, timeout=self.timeout, allow_redirects=True, ssl=False) as resp:
                    latency = (time.perf_counter() - t0) * 1000
                    body = await resp.text(errors="ignore")
                    headers = dict(resp.headers)

                    # Extract title
                    title_match = re.search(r'<title>(.*?)</title>', body, re.IGNORECASE)
                    title = title_match.group(1).strip() if title_match else None

                    # Detect basic tech stack
                    technologies = []
                    server = headers.get("Server", "")
                    powered_by = headers.get("X-Powered-By", "")
                    if "nginx" in server.lower(): technologies.append("Nginx")
                    if "apache" in server.lower(): technologies.append("Apache")
                    if "cloudflare" in server.lower(): technologies.append("Cloudflare")
                    if "express" in powered_by.lower(): technologies.append("Node.js/Express")
                    if "php" in powered_by.lower(): technologies.append("PHP")
                    if "FastAPI" in body or "Swagger UI" in body: technologies.append("FastAPI/Swagger")
                    if "react" in body.lower(): technologies.append("React")

                    probe = EndpointProbe(
                        url=url,
                        status_code=resp.status,
                        content_length=len(body),
                        title=title,
                        server_header=server or None,
                        technologies=technologies,
                        response_time_ms=round(latency, 2),
                        headers={k.lower(): v for k, v in headers.items()}
                    )
                    self.probes.append(probe)

                    # Run inline vulnerability checks
                    self._check_security_headers(url, headers)
                    self._check_cors_headers(url, headers)
                    self._check_sensitive_endpoint(url, resp.status, body)
                    self._check_error_leaks(url, body)

                    return probe
            except Exception:
                return None

    def _check_security_headers(self, url: str, headers: Dict[str, str]):
        h_lower = {k.lower(): v for k, v in headers.items()}
        missing = []
        if "content-security-policy" not in h_lower:
            missing.append("Content-Security-Policy")
        if "x-frame-options" not in h_lower:
            missing.append("X-Frame-Options")
        if "x-content-type-options" not in h_lower:
            missing.append("X-Content-Type-Options")
        if "strict-transport-security" not in h_lower and url.startswith("https://"):
            missing.append("Strict-Transport-Security")

        if missing:
            self.findings.append(Finding(
                id=f"HDR-{len(self.findings)+1}",
                vuln_type=VulnerabilityType.SECURITY_HEADERS_MISSING,
                severity=Severity.LOW,
                url=url,
                description=f"Target is missing security hardening headers: {', '.join(missing)}.",
                remediation="Configure web server or proxy to send CSP, X-Frame-Options, and HSTS headers."
            ))

    def _check_cors_headers(self, url: str, headers: Dict[str, str]):
        h_lower = {k.lower(): v for k, v in headers.items()}
        acao = h_lower.get("access-control-allow-origin")
        acac = h_lower.get("access-control-allow-credentials")

        if acao == "*" and acac == "true":
            self.findings.append(Finding(
                id=f"CORS-{len(self.findings)+1}",
                vuln_type=VulnerabilityType.CORS_MISCONFIGURATION,
                severity=Severity.HIGH,
                url=url,
                description="Overly permissive CORS configuration detected: wildcard origin with credentials allowed.",
                remediation="Do not reflect arbitrary Origin headers when Access-Control-Allow-Credentials is true."
            ))

    def _check_sensitive_endpoint(self, url: str, status: int, body: str):
        if status == 200:
            if "/.env" in url and ("DB_PASSWORD" in body or "SECRET_KEY" in body or "API_KEY" in body):
                self.findings.append(Finding(
                    id=f"EXP-{len(self.findings)+1}",
                    vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                    severity=Severity.CRITICAL,
                    url=url,
                    description="Exposed .env configuration file with sensitive credentials.",
                    evidence=body[:150],
                    remediation="Restrict access to hidden dotfiles via web server configuration."
                ))
            elif any(dbg in url for dbg in ["/actuator/health", "/swagger-ui.html", "/openapi.json", "/debug/vars"]):
                self.findings.append(Finding(
                    id=f"EXP-{len(self.findings)+1}",
                    vuln_type=VulnerabilityType.EXPOSED_DEBUG_ENDPOINT,
                    severity=Severity.MEDIUM,
                    url=url,
                    description=f"Potentially exposed debug/API documentation endpoint ({url}).",
                    remediation="Ensure administrative or debugging endpoints require authentication."
                ))

    def _check_error_leaks(self, url: str, body: str):
        for pattern in SQLI_PATTERNS:
            if re.search(pattern, body, re.IGNORECASE):
                self.findings.append(Finding(
                    id=f"ERR-{len(self.findings)+1}",
                    vuln_type=VulnerabilityType.SQLI_ERROR_LEAK,
                    severity=Severity.HIGH,
                    url=url,
                    description="Database error traceback disclosed in HTTP response.",
                    evidence=re.search(pattern, body, re.IGNORECASE).group(0),
                    remediation="Disable verbose server debug error messages in production and use parameterized SQL queries."
                ))
                break

    async def run(self) -> Tuple[List[str], List[EndpointProbe], List[Finding]]:
        await self.discover_subdomains()
        urls_to_probe = []

        for host in self.discovered_subdomains:
            for scheme in ["https", "http"]:
                urls_to_probe.append(f"{scheme}://{host}")
                for p in COMMON_PATHS:
                    urls_to_probe.append(f"{scheme}://{host}{p}")

        connector = aiohttp.TCPConnector(ssl=False, limit=self.concurrency)
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = [self.probe_endpoint(session, u) for u in urls_to_probe]
            await asyncio.gather(*tasks)

        return self.discovered_subdomains, self.probes, self.findings

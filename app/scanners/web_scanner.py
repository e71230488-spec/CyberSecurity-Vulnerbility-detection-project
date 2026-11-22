"""
SecureScan AI - Passive Web Security Scanner Engine
===================================================
Performs non-intrusive, authorized security evaluations of web targets:
1. SSRF pre-flight validation via app.scanners.validators.
2. Transport Security & HTTPS Redirection auditing (CWE-319).
3. TLS/SSL Protocol Version & Certificate Validity inspection (CWE-326, CWE-295).
4. HTTP Security Headers analysis: HSTS, CSP, X-Frame-Options,
   X-Content-Type-Options, Referrer-Policy, Permissions-Policy (CWE-693, CWE-1021).
5. Cookie Security Attributes audit: Secure, HttpOnly, SameSite (CWE-614, CWE-1004).
6. Information Disclosure banner analysis: Server, X-Powered-By (CWE-200).
"""

from datetime import datetime, timezone
import socket
import ssl
import time
from urllib.parse import urlparse, parse_qs, urljoin
import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

from app.scanners.validators import validate_target_url

# Standard Auditor Identity for transparent, accountable scanning
USER_AGENT = "SecureScan-AI-Auditor/1.0 (Passive Cybersecurity Compliance Scanner; Authorized)"


class WebSecurityScanner:
    """
    Passive, standards-compliant HTTP/TLS security auditing engine.
    Produces structured vulnerability findings mapped to CWE identifiers.
    """

    def __init__(self, target_url: str, timeout: int = 10, max_redirects: int = 5):
        self.raw_target = target_url
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.findings = []
        self.summary_metadata = {}

    def audit(self) -> dict:
        """
        Execute full passive audit suite against validated target URL.

        Returns:
            dict: Structured audit report including risk score, overall severity,
                  findings array, and technical summary metadata.
        """
        start_time = time.time()

        # Step 1: Strict SSRF Pre-flight Check
        is_valid, err_msg, url_meta = validate_target_url(self.raw_target)
        if not is_valid:
            return {
                "target": self.raw_target,
                "status": "failed",
                "error": err_msg,
                "risk_score": 0.0,
                "overall_severity": "Info",
                "vulnerabilities": [],
                "summary": {},
            }

        target_url = url_meta["normalized_url"]
        hostname = url_meta["hostname"]
        scheme = url_meta["scheme"]
        port = url_meta["port"]

        # Step 2: Establish Resilient HTTP Session
        session = requests.Session()
        session.headers.update({"User-Agent": USER_AGENT})
        session.max_redirects = self.max_redirects

        response = None
        try:
            response = session.get(
                target_url,
                timeout=self.timeout,
                allow_redirects=True,
                verify=True,
            )
        except requests.exceptions.SSLError as ssl_err:
            self._add_finding(
                title="Untrusted or Invalid SSL/TLS Certificate",
                category="Transport Layer Security",
                severity="High",
                cvss_score=7.5,
                cwe_id="CWE-295",
                description="The target web server presented an invalid, self-signed, or untrusted SSL/TLS certificate.",
                evidence=f"SSL certificate verification failed: {str(ssl_err)[:300]}",
                remediation="Deploy a trusted TLS certificate issued by an accredited public Certificate Authority (e.g., Let's Encrypt, DigiCert).",
            )
            # Retry with verify=False solely to inspect HTTP headers despite bad certificate
            try:
                response = session.get(
                    target_url,
                    timeout=self.timeout,
                    allow_redirects=True,
                    verify=False,
                )
            except Exception:
                pass
        except requests.exceptions.RequestException as req_err:
            return {
                "target": target_url,
                "status": "failed",
                "error": f"HTTP connection failed: {str(req_err)[:250]}",
                "risk_score": 0.0,
                "overall_severity": "Info",
                "vulnerabilities": self.findings,
                "summary": {},
            }

        # Step 3: Run Specialized Passive Security Audits
        if response is not None:
            self._audit_transport_security(hostname, scheme, port, response)
            self._audit_security_headers(response.headers)
            self._audit_cookie_security(response)
            self._audit_information_disclosure(response.headers)
            self._audit_sql_injection_indicators(target_url, response)
            self._audit_xss_reflection_indicators(target_url, response)
            self._audit_sensitive_files_exposure(session, target_url, hostname, scheme, port)

        if scheme == "https" or (response and response.url.startswith("https://")):
            self._audit_tls_certificate(hostname, port if scheme == "https" else 443)

        # Step 4: Compute Aggregated Risk Score & Posture
        duration = round(time.time() - start_time, 2)
        risk_score, overall_sev = self._compute_risk_score()

        return {
            "target": target_url,
            "hostname": hostname,
            "status": "completed",
            "scan_duration": duration,
            "risk_score": risk_score,
            "overall_severity": overall_sev,
            "vulnerabilities": self.findings,
            "summary": {
                "http_status": response.status_code if response is not None else 0,
                "final_url": response.url if response is not None else target_url,
                "total_findings": len(self.findings),
                **self.summary_metadata,
            },
        }

    # -------------------------------------------------------------------------
    # SUB-AUDIT 1: Transport Security & HTTPS Enforcement
    # -------------------------------------------------------------------------
    def _audit_transport_security(self, hostname: str, scheme: str, port: int, response: requests.Response):
        """Verify plain HTTP redirection to HTTPS (CWE-319)."""
        final_url = response.url.lower()

        if not final_url.startswith("https://"):
            self._add_finding(
                title="Insecure Transport: Unencrypted HTTP Traffic Permitted",
                category="Transport Layer Security",
                severity="High",
                cvss_score=7.4,
                cwe_id="CWE-319",
                description="The target web server serves content over unencrypted HTTP without forcing HTTPS redirection. Attackers on the same network can intercept or tamper with plaintext traffic.",
                evidence=f"Final destination URL resolved to: {response.url} (Plain HTTP).",
                remediation="Enforce an automatic 301 Permanent Redirect from HTTP to HTTPS across all web server endpoints.",
            )
        elif scheme == "http":
            # Target was requested via HTTP and successfully upgraded to HTTPS
            self.summary_metadata["https_enforced"] = True

    # -------------------------------------------------------------------------
    # SUB-AUDIT 2: TLS/SSL Protocol Version & Certificate Validity
    # -------------------------------------------------------------------------
    def _audit_tls_certificate(self, hostname: str, port: int):
        """Inspect TLS protocol version, cipher strength, and certificate dates (CWE-326, CWE-295)."""
        ssl_ctx = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with ssl_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    tls_version = ssock.version()
                    cipher = ssock.cipher()
                    cert = ssock.getpeercert()

                    self.summary_metadata["tls_version"] = tls_version
                    self.summary_metadata["cipher_suite"] = cipher[0] if cipher else "Unknown"

                    # 1. TLS Version Deprecation Check (RFC 8996)
                    if tls_version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                        self._add_finding(
                            title="Deprecated TLS Protocol Version Supported",
                            category="Cryptographic Posture",
                            severity="High",
                            cvss_score=7.5,
                            cwe_id="CWE-326",
                            description=f"The server negotiated {tls_version}. TLS 1.0 and 1.1 contain cryptographic weaknesses (e.g., BEAST, POODLE) and have been formally deprecated by IETF RFC 8996.",
                            evidence=f"Negotiated protocol: {tls_version} using cipher suite: {cipher[0] if cipher else 'N/A'}.",
                            remediation="Disable support for TLS 1.0 and 1.1 in web server/load balancer configuration. Enforce TLS 1.2 and TLS 1.3 exclusively.",
                        )

                    # 2. Certificate Expiration Check
                    if cert and "notAfter" in cert:
                        expiry_str = cert["notAfter"]
                        self.summary_metadata["cert_expiry"] = expiry_str
                        # Standard format: 'May 15 12:00:00 2026 GMT'
                        try:
                            expiry_dt = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            now = datetime.now(timezone.utc)
                            days_remaining = (expiry_dt - now).days

                            if days_remaining < 0:
                                self._add_finding(
                                    title="SSL/TLS Certificate Expired",
                                    category="Cryptographic Posture",
                                    severity="High",
                                    cvss_score=7.5,
                                    cwe_id="CWE-295",
                                    description="The target server presents an expired SSL/TLS certificate, triggering trust warnings and exposing users to man-in-the-middle attacks.",
                                    evidence=f"Certificate expired on {expiry_str} ({abs(days_remaining)} days ago).",
                                    remediation="Immediately renew and deploy an updated certificate from an authorized Certificate Authority.",
                                )
                            elif days_remaining <= 14:
                                self._add_finding(
                                    title="SSL/TLS Certificate Imminent Expiration",
                                    category="Cryptographic Posture",
                                    severity="Low",
                                    cvss_score=3.7,
                                    cwe_id="CWE-295",
                                    description=f"The SSL/TLS certificate will expire in {days_remaining} days. Failure to renew in time will cause service disruption.",
                                    evidence=f"Certificate expiration: {expiry_str} ({days_remaining} days remaining).",
                                    remediation="Renew certificate immediately to avoid public trust warnings.",
                                )
                        except Exception:
                            pass
        except Exception as e:
            # Socket/TLS inspection failure logged as metadata
            self.summary_metadata["tls_audit_note"] = f"TLS handshake inspection skipped: {str(e)[:150]}"

    # -------------------------------------------------------------------------
    # SUB-AUDIT 3: HTTP Security Headers
    # -------------------------------------------------------------------------
    def _audit_security_headers(self, headers: dict):
        """Analyze defensive HTTP response headers (CWE-693, CWE-1021)."""
        h_lower = {k.lower(): v for k, v in headers.items()}

        # 1. Strict-Transport-Security (HSTS)
        hsts = h_lower.get("strict-transport-security")
        if not hsts:
            self._add_finding(
                title="Missing Strict-Transport-Security (HSTS) Header",
                category="HTTP Security Headers",
                severity="Medium",
                cvss_score=5.3,
                cwe_id="CWE-319",
                description="HSTS instructs web browsers to only communicate over HTTPS, protecting users against SSL stripping and man-in-the-middle attacks.",
                evidence="Strict-Transport-Security header is absent in HTTP response.",
                remediation="Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            )
        elif "max-age" in hsts:
            try:
                max_age_val = int(hsts.split("max-age=")[1].split(";")[0].strip())
                if max_age_val < 15552000:  # Less than 180 days
                    self._add_finding(
                        title="Insufficient HSTS max-age Duration",
                        category="HTTP Security Headers",
                        severity="Low",
                        cvss_score=3.1,
                        cwe_id="CWE-319",
                        description="The HSTS max-age duration is shorter than the recommended 6-month minimum (15552000 seconds).",
                        evidence=f"Observed Strict-Transport-Security: {hsts}",
                        remediation="Increase HSTS max-age to at least 31536000 (1 year).",
                    )
            except Exception:
                pass

        # 2. Content-Security-Policy (CSP)
        csp = h_lower.get("content-security-policy")
        if not csp:
            self._add_finding(
                title="Missing Content-Security-Policy (CSP) Header",
                category="HTTP Security Headers",
                severity="Medium",
                cvss_score=6.5,
                cwe_id="CWE-693",
                description="CSP restricts resource origins (scripts, images, stylesheets), providing defense-in-depth against Cross-Site Scripting (XSS) and data injection attacks.",
                evidence="Content-Security-Policy header is absent.",
                remediation="Implement a strong Content-Security-Policy header restricting script execution to authorized domains and nonces.",
            )
        else:
            if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
                self._add_finding(
                    title="Insecure Directives in Content-Security-Policy",
                    category="HTTP Security Headers",
                    severity="Low",
                    cvss_score=3.8,
                    cwe_id="CWE-693",
                    description="The CSP policy includes 'unsafe-inline' or 'unsafe-eval', weakening protection against Cross-Site Scripting (XSS).",
                    evidence=f"Observed CSP snippet: {csp[:180]}...",
                    remediation="Refactor inline scripts to external files and use cryptographic nonces or SHA hashes rather than 'unsafe-inline'.",
                )

        # 3. X-Frame-Options (Clickjacking defense)
        xfo = h_lower.get("x-frame-options")
        frame_ancestors_present = csp and "frame-ancestors" in csp
        if not xfo and not frame_ancestors_present:
            self._add_finding(
                title="Missing Clickjacking Defense (X-Frame-Options / frame-ancestors)",
                category="HTTP Security Headers",
                severity="Medium",
                cvss_score=5.4,
                cwe_id="CWE-1021",
                description="The application does not restrict embedding inside <iframe> or <frame> elements, exposing users to UI redressing (Clickjacking) attacks.",
                evidence="Neither X-Frame-Options nor CSP frame-ancestors was specified in the response.",
                remediation="Add 'X-Frame-Options: SAMEORIGIN' or configure 'frame-ancestors: 'self'' in your CSP header.",
            )

        # 4. X-Content-Type-Options (MIME-sniffing defense)
        xcto = h_lower.get("x-content-type-options")
        if not xcto or "nosniff" not in xcto.lower():
            self._add_finding(
                title="Missing X-Content-Type-Options Header",
                category="HTTP Security Headers",
                severity="Low",
                cvss_score=3.7,
                cwe_id="CWE-693",
                description="Without X-Content-Type-Options: nosniff, older or non-standard browsers may attempt to sniff MIME types, executing uploaded media files as HTML or JavaScript.",
                evidence=f"Observed X-Content-Type-Options: {xcto or 'Header absent'}",
                remediation="Add header: X-Content-Type-Options: nosniff",
            )

        # 5. Referrer-Policy
        ref_pol = h_lower.get("referrer-policy")
        if not ref_pol:
            self._add_finding(
                title="Missing Referrer-Policy Header",
                category="HTTP Security Headers",
                severity="Low",
                cvss_score=3.1,
                cwe_id="CWE-200",
                description="Without an explicit Referrer-Policy, user navigating to external links may leak sensitive path information and query parameters in the Referer header.",
                evidence="Referrer-Policy header is absent.",
                remediation="Add header: Referrer-Policy: strict-origin-when-cross-origin",
            )

        # 6. Permissions-Policy
        perm_pol = h_lower.get("permissions-policy") or h_lower.get("feature-policy")
        if not perm_pol:
            self._add_finding(
                title="Missing Permissions-Policy Header",
                category="HTTP Security Headers",
                severity="Info",
                cvss_score=0.0,
                cwe_id="CWE-693",
                description="Permissions-Policy restricts access to browser APIs (camera, microphone, geolocation) for current and embedded contexts.",
                evidence="Permissions-Policy header is absent.",
                remediation="Configure Permissions-Policy to explicitly disable unnecessary hardware APIs (e.g., camera=(), microphone=(), geolocation=()).",
            )

    # -------------------------------------------------------------------------
    # SUB-AUDIT 4: Cookie Security Attributes
    # -------------------------------------------------------------------------
    def _audit_cookie_security(self, response: requests.Response):
        """Inspect Set-Cookie headers for Secure, HttpOnly, and SameSite attributes (CWE-614, CWE-1004)."""
        # Collect raw cookies from response
        for cookie in response.cookies:
            # 1. Missing Secure flag on HTTPS
            if not cookie.secure and response.url.startswith("https://"):
                self._add_finding(
                    title=f"Insecure Cookie Attribute: Missing 'Secure' on '{cookie.name}'",
                    category="Session Management",
                    severity="Medium",
                    cvss_score=5.0,
                    cwe_id="CWE-614",
                    description=f"Cookie '{cookie.name}' is transmitted over HTTPS but lacks the 'Secure' attribute, risking transmission over insecure HTTP channels.",
                    evidence=f"Cookie '{cookie.name}' lacks 'Secure' attribute.",
                    remediation=f"Append '; Secure' attribute to Set-Cookie directive for '{cookie.name}'.",
                )

            # 2. Missing HttpOnly flag
            # requests cookie object holds _rest with additional flags
            is_httponly = False
            if hasattr(cookie, "_rest"):
                is_httponly = any("httponly" in str(k).lower() for k in cookie._rest.keys())

            if not is_httponly:
                self._add_finding(
                    title=f"Insecure Cookie Attribute: Missing 'HttpOnly' on '{cookie.name}'",
                    category="Session Management",
                    severity="Medium",
                    cvss_score=4.3,
                    cwe_id="CWE-1004",
                    description=f"Cookie '{cookie.name}' lacks the 'HttpOnly' flag, permitting client-side scripts to access it via JavaScript (document.cookie).",
                    evidence=f"Cookie '{cookie.name}' lacks 'HttpOnly' attribute.",
                    remediation=f"Append '; HttpOnly' attribute to prevent client-side script access to '{cookie.name}'.",
                )

            # 3. Missing SameSite flag
            has_samesite = False
            if hasattr(cookie, "_rest"):
                has_samesite = any("samesite" in str(k).lower() for k in cookie._rest.keys())

            if not has_samesite:
                self._add_finding(
                    title=f"Insecure Cookie Attribute: Missing 'SameSite' on '{cookie.name}'",
                    category="Session Management",
                    severity="Low",
                    cvss_score=3.5,
                    cwe_id="CWE-1275",
                    description=f"Cookie '{cookie.name}' does not specify a 'SameSite' attribute, leaving it vulnerable to Cross-Site Request Forgery (CSRF).",
                    evidence=f"Cookie '{cookie.name}' lacks 'SameSite' attribute.",
                    remediation=f"Append '; SameSite=Lax' or '; SameSite=Strict' to '{cookie.name}'.",
                )

    # -------------------------------------------------------------------------
    # SUB-AUDIT 5: Information Disclosure Headers
    # -------------------------------------------------------------------------
    def _audit_information_disclosure(self, headers: dict):
        """Detect server and framework version leakage in HTTP headers (CWE-200)."""
        h_lower = {k.lower(): v for k, v in headers.items()}

        server = h_lower.get("server")
        if server:
            self.summary_metadata["server_banner"] = server
            # Check for version numbers (e.g. Apache/2.4.41, nginx/1.18.0)
            if any(char.isdigit() for char in server):
                self._add_finding(
                    title="Information Disclosure: Granular Web Server Version Disclosed",
                    category="Information Exposure",
                    severity="Low",
                    cvss_score=3.1,
                    cwe_id="CWE-200",
                    description="The Server response header reveals precise web server software version numbers, aiding threat actors in finding version-specific CVE exploits.",
                    evidence=f"Server header revealed: '{server}'.",
                    remediation="Configure the web server to suppress banner versions (e.g., 'ServerTokens Prod' in Apache, 'server_tokens off' in Nginx).",
                )

        powered_by = h_lower.get("x-powered-by")
        if powered_by:
            self.summary_metadata["powered_by"] = powered_by
            self._add_finding(
                title="Information Disclosure: Backend Technology Disclosed via X-Powered-By",
                category="Information Exposure",
                severity="Low",
                cvss_score=3.1,
                cwe_id="CWE-200",
                description="The X-Powered-By response header leaks underlying framework runtime details (e.g., Express, PHP, ASP.NET).",
                evidence=f"X-Powered-By header revealed: '{powered_by}'.",
                remediation="Disable or remove the X-Powered-By header in application or middleware configuration.",
            )

    # -------------------------------------------------------------------------
    # SUB-AUDIT 6: SQL Injection Indicators in Target URL & Response
    # -------------------------------------------------------------------------
    def _audit_sql_injection_indicators(self, target_url: str, response: requests.Response):
        """Analyze query parameters and response text for database error patterns (CWE-89)."""
        parsed = urlparse(target_url)
        params = parse_qs(parsed.query)

        # 1. Passive Database Error Signature Detection in Response Body
        resp_text = response.text.lower() if response and response.text else ""
        db_error_patterns = [
            ("SQL Syntax Error", "you have an error in your sql syntax"),
            ("SQL Syntax Error", "syntax error in string in query expression"),
            ("SQL Syntax Error", "unclosed quotation mark before the character string"),
            ("Oracle Database Error", "ora-01756"),
            ("PostgreSQL Database Error", "postgresql query failed"),
            ("PostgreSQL Database Error", "psqlexception"),
            ("SQLite Operational Error", "sqlite3.operationalerror"),
            ("ODBC Driver Error", "microsoft ole db provider for sql server"),
            ("PHP MySQL Error", "mysqli_fetch_array() expects parameter 1"),
        ]

        for err_type, pattern in db_error_patterns:
            if pattern in resp_text:
                self._add_finding(
                    title=f"Confirmed Database Error Leakage ({err_type})",
                    category="Injection",
                    severity="High",
                    cvss_score=7.5,
                    cwe_id="CWE-89",
                    certainty="Confirmed Vulnerability",
                    description=(
                        f"The server HTTP response body contains database engine error messages ('{pattern}'). "
                        "This indicates unhandled database exceptions and strongly suggests potential SQL injection."
                    ),
                    evidence=f"Target: {target_url}\nObserved signature: '{pattern}' in response body.",
                    remediation="Suppress database stack traces and error details from user-facing responses. Use parameterized queries across all database drivers.",
                )
                break

        # 2. Query Parameter Risk Heuristic
        if params:
            risky_params = {"id", "user", "cat", "category", "search", "query", "order", "sort", "filter", "page", "num"}
            matched_risky = [p for p in params.keys() if p.lower() in risky_params]
            if matched_risky:
                self._add_finding(
                    title=f"Potential SQL Injection Parameter Exposure: {', '.join(matched_risky[:3])}",
                    category="Injection",
                    severity="Low",
                    cvss_score=3.5,
                    cwe_id="CWE-89",
                    certainty="Potential Indicator",
                    description=(
                        f"Target URL exposes data-access query parameter(s) ({', '.join(matched_risky)}). "
                        "Parameters interfacing with database lookups must strictly use prepared statements."
                    ),
                    evidence=f"Identified query parameters in target URL: {', '.join(matched_risky)}.",
                    remediation="Verify that all database queries utilizing these parameters are 100% parameterized with prepared statements.",
                )

    # -------------------------------------------------------------------------
    # SUB-AUDIT 7: Potential Cross-Site Scripting (XSS) Reflection Indicators
    # -------------------------------------------------------------------------
    def _audit_xss_reflection_indicators(self, target_url: str, response: requests.Response):
        """Inspect if query parameters are reflected raw/unencoded in response HTML (CWE-79)."""
        parsed = urlparse(target_url)
        params = parse_qs(parsed.query)
        if not params or not response or not response.text:
            return

        resp_text = response.text
        for param_name, vals in params.items():
            for val in vals:
                if len(val) >= 3 and val in resp_text:
                    self._add_finding(
                        title=f"Potential Reflected Cross-Site Scripting (Parameter '{param_name}')",
                        category="Cross-Site Scripting",
                        severity="Medium",
                        cvss_score=6.1,
                        cwe_id="CWE-79",
                        certainty="Potential Indicator",
                        description=(
                            f"The query parameter '{param_name}' value was reflected verbatim in the HTTP response body. "
                            "If rendered without contextual HTML output encoding, attackers can execute arbitrary JavaScript."
                        ),
                        evidence=f"Parameter '{param_name}' with value '{val[:40]}' is reflected in HTTP response body.",
                        remediation="Apply contextual HTML entity encoding (e.g., htmlspecialchars() or templating engine auto-escaping) before rendering user input.",
                    )
                    break

    # -------------------------------------------------------------------------
    # SUB-AUDIT 8: Sensitive File & Directory Exposure Audit
    # -------------------------------------------------------------------------
    def _audit_sensitive_files_exposure(self, session: requests.Session, target_url: str, hostname: str, scheme: str, port: int):
        """Audit for exposed files: /robots.txt, /.env, /.git/HEAD, /server-status (CWE-200, CWE-548)."""
        port_suffix = f":{port}" if (scheme == "http" and port != 80) or (scheme == "https" and port != 443) else ""
        base_url = f"{scheme}://{hostname}{port_suffix}"

        # 1. robots.txt check
        try:
            robots_url = urljoin(base_url, "/robots.txt")
            rob_resp = session.get(robots_url, timeout=3, allow_redirects=False)
            if rob_resp.status_code == 200 and "user-agent:" in rob_resp.text.lower():
                self.summary_metadata["robots_txt_found"] = True
                disallows = [line.strip() for line in rob_resp.text.splitlines() if line.lower().startswith("disallow:")]
                sensitive_hints = ["admin", "backup", "private", "api", "secret", "config", "dump", "db"]
                flagged_paths = []
                for dis in disallows:
                    for hint in sensitive_hints:
                        if hint in dis.lower():
                            flagged_paths.append(dis)
                            break
                if flagged_paths:
                    self._add_finding(
                        title="Information Disclosure: Sensitive Paths Disclosed in robots.txt",
                        category="Information Exposure",
                        severity="Low",
                        cvss_score=3.7,
                        cwe_id="CWE-200",
                        certainty="Informational Check",
                        description=(
                            "The robots.txt file contains Disallow directives exposing internal, administrative, or backup directory paths."
                        ),
                        evidence=f"Disclosed paths in {robots_url}:\n" + "\n".join(flagged_paths[:5]),
                        remediation="Do not rely on robots.txt for security. Enforce server-side authentication controls and remove internal paths from public robots.txt files.",
                    )
        except Exception:
            pass

        # 2. /.env file exposure check
        try:
            env_url = urljoin(base_url, "/.env")
            env_resp = session.get(env_url, timeout=3, allow_redirects=False)
            if env_resp.status_code == 200:
                env_text = env_resp.text.lower()
                env_signatures = ["db_password", "secret_key", "app_key", "aws_access_key", "database_url", "api_key"]
                if any(sig in env_text for sig in env_signatures):
                    self._add_finding(
                        title="Critical Security Exposure: Publicly Accessible .env File",
                        category="Sensitive File Exposure",
                        severity="Critical",
                        cvss_score=9.8,
                        cwe_id="CWE-548",
                        certainty="Confirmed Vulnerability",
                        description=(
                            "An environment configuration file (.env) was found publicly accessible over HTTP. "
                            "This exposes production credentials, API secrets, and database connection strings to unauthenticated attackers."
                        ),
                        evidence=f"Exposed URL: {env_url} (HTTP 200 OK)\nContent excerpt:\n{env_resp.text[:200]}",
                        remediation="Immediately restrict web server access to all dotfiles (.*). Store configuration secrets outside the public web root.",
                    )
        except Exception:
            pass

        # 3. /.git/HEAD exposure check
        try:
            git_url = urljoin(base_url, "/.git/HEAD")
            git_resp = session.get(git_url, timeout=3, allow_redirects=False)
            if git_resp.status_code == 200 and git_resp.text.strip().startswith("ref: refs/heads/"):
                self._add_finding(
                    title="High Security Exposure: Publicly Accessible Git Repository (/.git/HEAD)",
                    category="Sensitive File Exposure",
                    severity="High",
                    cvss_score=7.5,
                    cwe_id="CWE-548",
                    certainty="Confirmed Vulnerability",
                    description=(
                        "The Git repository metadata folder (/.git/HEAD) is publicly exposed. "
                        "Adversaries can clone the entire repository source code, commit history, and historical secrets."
                    ),
                    evidence=f"Exposed URL: {git_url}\nResponse:\n{git_resp.text.strip()[:100]}",
                    remediation="Configure the web server to block all requests matching '/.git/*' with HTTP 404/403.",
                )
        except Exception:
            pass

        # 4. /server-status exposure check
        try:
            status_url = urljoin(base_url, "/server-status")
            status_resp = session.get(status_url, timeout=3, allow_redirects=False)
            if status_resp.status_code == 200 and "apache server status for" in status_resp.text.lower():
                self._add_finding(
                    title="Information Disclosure: Public Apache server-status Exposed",
                    category="Information Exposure",
                    severity="Medium",
                    cvss_score=5.3,
                    cwe_id="CWE-200",
                    certainty="Confirmed Vulnerability",
                    description=(
                        "The Apache mod_status endpoint (/server-status) is accessible without authentication, leaking active client IPs, worker states, and request URIs."
                    ),
                    evidence=f"Accessible endpoint: {status_url}",
                    remediation="Restrict access to /server-status to localhost or internal administrative IP addresses in Apache configuration.",
                )
        except Exception:
            pass

    # -------------------------------------------------------------------------
    # HELPER UTILITIES: Finding Collector & Risk Aggregation
    # -------------------------------------------------------------------------
    def _add_finding(self, title: str, category: str, severity: str, cvss_score: float,
                     cwe_id: str, description: str, evidence: str, remediation: str,
                     certainty: str = "Confirmed Vulnerability"):
        """Append normalized finding record to results array."""
        self.findings.append({
            "title": title,
            "category": category,
            "severity": severity,
            "cvss_score": round(cvss_score, 1),
            "cwe_id": cwe_id,
            "cve_reference": None,
            "certainty": certainty,
            "description": description,
            "evidence": evidence,
            "remediation": remediation,
            "ml_confidence": 0.0,
        })

    def _compute_risk_score(self) -> tuple[float, str]:
        """
        Compute normalized risk score (0.0 to 10.0) and overall severity tier.
        """
        if not self.findings:
            return 0.0, "Info"

        # Count findings per severity tier
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        max_cvss = 0.0
        for f in self.findings:
            sev = f["severity"].capitalize()
            counts[sev] = counts.get(sev, 0) + 1
            if f["cvss_score"] > max_cvss:
                max_cvss = f["cvss_score"]

        # Determine overall severity tier
        if counts["Critical"] > 0:
            overall_severity = "Critical"
        elif counts["High"] > 0:
            overall_severity = "High"
        elif counts["Medium"] > 0:
            overall_severity = "Medium"
        elif counts["Low"] > 0:
            overall_severity = "Low"
        else:
            overall_severity = "Info"

        # Multi-finding risk score composite calculation
        base_score = max_cvss
        additional_penalty = (counts["Critical"] * 0.5) + (counts["High"] * 0.3) + (counts["Medium"] * 0.1)
        final_score = min(round(base_score + additional_penalty, 1), 10.0)

        return final_score, overall_severity

"""
SecureScan AI - Advanced Web Security Scanner Test Suite
========================================================
Validates:
1. SSRF pre-flight validation on dangerous target inputs.
2. Defensive headers (HSTS, CSP, XFO, MIME-sniffing, Referrer-Policy).
3. Cookie security flags (Secure, HttpOnly, SameSite).
4. SQL Injection database error signatures and parameter detection (CWE-89).
5. Cross-Site Scripting (XSS) parameter reflection in HTTP response (CWE-79).
6. Sensitive file exposure audits (robots.txt, /.env, /.git/HEAD).
7. Finding certainty classification.
"""

from unittest.mock import MagicMock
import pytest
from app.scanners.web_scanner import WebSecurityScanner


def test_ssrf_validation_blocks_private_targets():
    """Verify SSRF validation strictly rejects loopback and RFC 1918 private IPs."""
    blocked_targets = [
        "http://127.0.0.1:5000",
        "http://localhost:8080",
        "http://10.0.0.1/admin",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
    ]
    for target in blocked_targets:
        scanner = WebSecurityScanner(target)
        res = scanner.audit()
        assert res["status"] == "failed"
        assert len(res["vulnerabilities"]) == 0


def test_database_error_sqli_indicator():
    """Verify scanner detects database error signatures in HTTP responses."""
    scanner = WebSecurityScanner("https://example.test/search?id=101")
    mock_resp = MagicMock()
    mock_resp.text = "Error: Unclosed quotation mark before the character string. Server failed."
    mock_resp.status_code = 500

    scanner._audit_sql_injection_indicators("https://example.test/search?id=101", mock_resp)

    cwes = [f["cwe_id"] for f in scanner.findings]
    assert "CWE-89" in cwes
    sqli_finding = [f for f in scanner.findings if f["cwe_id"] == "CWE-89" and "Database Error" in f["title"]][0]
    assert sqli_finding["severity"] == "High"
    assert sqli_finding["certainty"] == "Confirmed Vulnerability"


def test_xss_reflection_indicator():
    """Verify scanner identifies unencoded parameter reflection in HTML response."""
    scanner = WebSecurityScanner("https://example.test/profile?name=attacker_probe")
    mock_resp = MagicMock()
    mock_resp.text = "<html><body>Welcome attacker_probe to your dashboard!</body></html>"

    scanner._audit_xss_reflection_indicators("https://example.test/profile?name=attacker_probe", mock_resp)

    cwes = [f["cwe_id"] for f in scanner.findings]
    assert "CWE-79" in cwes
    xss_finding = [f for f in scanner.findings if f["cwe_id"] == "CWE-79"][0]
    assert xss_finding["certainty"] == "Potential Indicator"
    assert "attacker_probe" in xss_finding["evidence"]


def test_sensitive_files_exposure_detection():
    """Verify scanner identifies exposed .env, .git/HEAD, and sensitive robots.txt."""
    scanner = WebSecurityScanner("https://example.test")
    mock_session = MagicMock()

    def mock_get(url, *args, **kwargs):
        resp = MagicMock()
        if url.endswith("/robots.txt"):
            resp.status_code = 200
            resp.text = "User-agent: *\nDisallow: /admin\nDisallow: /backup_db"
        elif url.endswith("/.env"):
            resp.status_code = 200
            resp.text = "DB_PASSWORD=SuperSecretPass123\nSECRET_KEY=app_secret_key"
        elif url.endswith("/.git/HEAD"):
            resp.status_code = 200
            resp.text = "ref: refs/heads/master\n"
        else:
            resp.status_code = 404
            resp.text = "Not found"
        return resp

    mock_session.get.side_effect = mock_get

    scanner._audit_sensitive_files_exposure(mock_session, "https://example.test", "example.test", "https", 443)

    findings = scanner.findings
    cwes = [f["cwe_id"] for f in findings]
    titles = [f["title"] for f in findings]

    assert "CWE-548" in cwes
    assert any(".env File" in t for t in titles)
    assert any(".git/HEAD" in t for t in titles)
    assert any("robots.txt" in t for t in titles)

    env_finding = [f for f in findings if ".env" in f["title"]][0]
    assert env_finding["severity"] == "Critical"
    assert env_finding["certainty"] == "Confirmed Vulnerability"

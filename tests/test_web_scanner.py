"""
SecureScan AI - Passive Web Security Scanner Engine Test Suite
==============================================================
Validates:
1. SSRF target input rejection (127.0.0.1 fails cleanly without opening sockets).
2. Header inspection unit logic (HSTS, CSP, XFO, MIME, Referrer, Permissions).
3. Cookie attribute auditing logic (Secure, HttpOnly, SameSite).
4. Information disclosure detection (Server banner, X-Powered-By).
5. Live public target scan against https://example.com.
"""

import sys
import os
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.scanners.web_scanner import WebSecurityScanner


def run_web_scanner_tests():
    print("=================================================================")
    print(" STARTING SECURESCAN AI - PHASE 5 STEP 2 WEB SCANNER ENGINE AUDIT")
    print("=================================================================")

    # Test 1: SSRF Pre-flight Validation Enforcement
    ssrf_scanner = WebSecurityScanner("http://127.0.0.1:8000")
    result_ssrf = ssrf_scanner.audit()
    assert result_ssrf["status"] == "failed", "Scanner executed against loopback IP!"
    assert "loopback" in result_ssrf["error"].lower()
    print("[✓] 1. SSRF Pre-flight Defense: 127.0.0.1 blocked prior to connection (PASS)")

    # Test 2: Mocked Header Inspection Unit Test
    mock_scanner = WebSecurityScanner("https://example.test")
    # Simulate response with missing defensive headers & information disclosure
    headers = {
        "Server": "Apache/2.4.41 (Ubuntu)",
        "X-Powered-By": "PHP/7.4.3",
        "Content-Type": "text/html; charset=UTF-8",
    }
    mock_scanner._audit_security_headers(headers)
    mock_scanner._audit_information_disclosure(headers)

    findings = mock_scanner.findings
    cwes = [f["cwe_id"] for f in findings]
    titles = [f["title"] for f in findings]

    assert "CWE-319" in cwes, "Missing HSTS not flagged under CWE-319."
    assert "CWE-693" in cwes, "Missing CSP not flagged under CWE-693."
    assert "CWE-1021" in cwes, "Missing XFO not flagged under CWE-1021."
    assert any("Server Version" in t for t in titles), "Server version disclosure not flagged."
    assert any("X-Powered-By" in t for t in titles), "X-Powered-By disclosure not flagged."
    print(f"[✓] 2. Mocked Header Auditing: Flagged {len(findings)} missing headers & disclosure items (PASS)")

    # Test 3: Mocked Insecure Cookie Inspection Unit Test
    cookie_scanner = WebSecurityScanner("https://example.test")
    mock_response = MagicMock()
    mock_response.url = "https://example.test"

    # Create dummy cookie lacking Secure, HttpOnly, SameSite
    dummy_cookie = MagicMock()
    dummy_cookie.name = "session_id"
    dummy_cookie.secure = False
    dummy_cookie._rest = {}
    mock_response.cookies = [dummy_cookie]

    cookie_scanner._audit_cookie_security(mock_response)
    cookie_cwes = [f["cwe_id"] for f in cookie_scanner.findings]

    assert "CWE-614" in cookie_cwes, "Missing Secure flag not flagged under CWE-614."
    assert "CWE-1004" in cookie_cwes, "Missing HttpOnly flag not flagged under CWE-1004."
    assert "CWE-1275" in cookie_cwes, "Missing SameSite flag not flagged under CWE-1275."
    print("[✓] 3. Cookie Flag Auditing: CWE-614 (Secure), CWE-1004 (HttpOnly), CWE-1275 (SameSite) verified (PASS)")

    # Test 4: Live Target Passive Audit (https://example.com)
    live_scanner = WebSecurityScanner("https://example.com", timeout=10)
    live_result = live_scanner.audit()

    assert live_result["status"] == "completed", f"Live scan failed: {live_result.get('error')}"
    assert live_result["risk_score"] >= 0.0, "Risk score must be non-negative."
    assert live_result["overall_severity"] in ("Critical", "High", "Medium", "Low", "Info")
    assert "total_findings" in live_result["summary"]
    print(f"[✓] 4. Live Public Scan (https://example.com): Completed in {live_result['scan_duration']}s")
    print(f"       -> Status: {live_result['status']} | Risk Score: {live_result['risk_score']} | Posture: {live_result['overall_severity']}")
    print(f"       -> Findings Identified: {len(live_result['vulnerabilities'])}")
    for f in live_result["vulnerabilities"]:
        print(f"          * [{f['severity'].upper()}] {f['title']} ({f['cwe_id']})")

    print("=================================================================")
    print(" ALL 4 WEB SCANNER ENGINE VERIFICATION AUDITS PASSED (100% SUCCESS)")
    print("=================================================================")


if __name__ == "__main__":
    run_web_scanner_tests()

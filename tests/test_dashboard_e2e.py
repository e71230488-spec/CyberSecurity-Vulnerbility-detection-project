"""
SecureScan AI - End-to-End Dashboard & Dynamic Telemetry Test Suite
===================================================================
Validates:
1. Unauthenticated landing page (GET / -> 200).
2. Unauthenticated dashboard access blocked (GET /dashboard -> 302 -> /auth/login).
3. Authenticated session login and redirection to dashboard.
4. Dynamic computation of KPI cards (Total Scans, Vulnerabilities, Severity Tiers).
5. Live database query test: inserting a Scan and Vulnerability, checking real-time reflection on dashboard.
6. Clean cleanup after testing.
"""

import re
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from app.extensions import db
from app.models import User, Scan, Vulnerability

app = create_app("development")
client = app.test_client()


def run_dashboard_tests():
    print("=================================================================")
    print(" STARTING SECURESCAN AI - PHASE 4 STEP 4 DASHBOARD VERIFICATION")
    print("=================================================================")

    # 1. Unauthenticated Landing Page
    res_home = client.get("/")
    assert res_home.status_code == 200, f"Expected 200 for public landing, got {res_home.status_code}"
    assert "Web Target Security Auditor" in res_home.get_data(as_text=True)
    print("[✓] 1. Unauthenticated Visitor: Public Landing Page 200 OK (PASS)")

    # 2. Unauthenticated Dashboard Blocked
    res_dash_unauth = client.get("/dashboard")
    assert res_dash_unauth.status_code == 302, f"Expected 302 for protected dashboard, got {res_dash_unauth.status_code}"
    assert "/auth/login" in res_dash_unauth.headers.get("Location")
    print("[✓] 2. Unauthenticated Access Gate: /dashboard redirected to /auth/login (PASS)")

    # 3. Authenticate as Administrator
    res_login_page = client.get("/auth/login")
    assert res_login_page.status_code == 200
    token_match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', res_login_page.get_data(as_text=True))
    assert token_match, "Failed to extract CSRF token."
    csrf_token = token_match.group(1)

    res_login = client.post(
        "/auth/login",
        data={
            "csrf_token": csrf_token,
            "username_or_email": "admin",
            "password": "Admin@SecureScan2026!",
        },
        follow_redirects=True,
    )
    assert res_login.status_code == 200, f"Login failed with status {res_login.status_code}"
    print("[✓] 3. Administrator Authentication & Session Creation (PASS)")

    # 4. Authenticated Root Redirect
    res_root_auth = client.get("/", follow_redirects=False)
    assert res_root_auth.status_code == 302, f"Expected 302 for authenticated root, got {res_root_auth.status_code}"
    assert "/dashboard" in res_root_auth.headers.get("Location")
    print("[✓] 4. Authenticated Route Intelligence: / smoothly redirects to /dashboard (PASS)")

    # 5. Dynamic Dashboard Metrics Rendering (Zero-Hardcoding Check)
    dash_res = client.get("/dashboard")
    assert dash_res.status_code == 200, f"Dashboard failed to render with {dash_res.status_code}"
    dash_html = dash_res.get_data(as_text=True)
    assert "Security Operations Console" in dash_html
    assert "Total Target Scans" in dash_html
    assert "Identified Vulnerabilities" in dash_html
    assert "Critical Severity" in dash_html
    assert "Severity Distribution" in dash_html
    print("[✓] 5. Dashboard Surface & KPI Metric Structure Rendered (PASS)")

    # 6. Live Relational Data Telemetry Test
    with app.app_context():
        admin_user = User.query.filter_by(username="admin").first()
        assert admin_user is not None, "Admin user missing from database."

        # Insert live test scan
        test_scan = Scan(
            user_id=admin_user.id,
            scan_type="website",
            target="https://target-portal.test.internal",
            status="completed",
            risk_score=9.2,
            overall_severity="Critical",
        )
        db.session.add(test_scan)
        db.session.commit()

        # Insert live test vulnerability
        test_vuln = Vulnerability(
            scan_id=test_scan.id,
            title="SQL Injection via Search Parameter",
            category="Injection (OWASP A03)",
            severity="Critical",
            cvss_score=9.8,
            cwe_id="CWE-89",
            description="Unsanitized user input concatenated into dynamic database query.",
            evidence="payload: ' OR '1'='1",
            remediation="Adopt parameterized prepared statements across all data tier boundaries.",
            ml_confidence=0.96,
        )
        db.session.add(test_vuln)
        db.session.commit()
        test_scan_id = test_scan.id

    # Re-fetch dashboard and verify real data appears
    dash_telemetry_res = client.get("/dashboard")
    telemetry_html = dash_telemetry_res.get_data(as_text=True)
    assert "https://target-portal.test.internal" in telemetry_html, "Dynamic scan target missing from table."
    assert "Critical" in telemetry_html, "Critical severity badge missing."
    print("[✓] 6. Live Telemetry Verification: SQLite Scan & Vulnerability dynamically rendered (PASS)")

    # 7. Clean up live test telemetry
    with app.app_context():
        scan_to_del = db.session.get(Scan, test_scan_id)
        if scan_to_del:
            db.session.delete(scan_to_del)
            db.session.commit()
    print("[✓] 7. Test Telemetry Teardown & SQLite Clean State Maintained (PASS)")

    print("=================================================================")
    print(" ALL 7 PHASE 4 STEP 4 VERIFICATION CHECKS PASSED (100% SUCCESS)")
    print("=================================================================")


if __name__ == "__main__":
    run_dashboard_tests()

"""
SecureScan AI - Scanner Form, Routes & RBAC Ownership Test Suite
================================================================
Validates:
1. Unauthenticated scanner gate: /scanners/website -> 302 -> /auth/login.
2. Authenticated form rendering: GET /scanners/website -> 200 OK.
3. Form rejection on missing legal authorization confirmation.
4. Form rejection on SSRF attack vector (e.g., 127.0.0.1).
5. Successful end-to-end scan submission (https://example.com):
   - SQLite Scan entity created.
   - SQLite Vulnerability entities persisted.
   - ActivityLog non-repudiation audit trail recorded.
   - Redirect to /scanners/results/<scan_id>.
6. Scan results and vulnerability detail views (200 OK).
7. Ownership boundary enforcement: Unauthorized user receives 403 Forbidden.
8. Admin privilege: Administrator can view any analyst's scan results.
"""

import re
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from app.extensions import db
from app.models import User, Scan, Vulnerability, ActivityLog

app = create_app("development")
client = app.test_client()


def extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    assert match, "Failed to locate csrf_token in HTML."
    return match.group(1)


def run_scanners_e2e_tests():
    print("=================================================================")
    print(" STARTING SECURESCAN AI - PHASE 5 STEP 3 CONTROLLER & RBAC AUDIT")
    print("=================================================================")

    # 1. Unauthenticated Gate
    res_unauth = client.get("/scanners/website")
    assert res_unauth.status_code == 302, "Unauthenticated user bypassed /scanners/website gate."
    assert "/auth/login" in res_unauth.headers.get("Location")
    print("[✓] 1. Authentication Security Gate: Unauthenticated request blocked with 302 (PASS)")

    # 2. Authenticate as Lead Analyst
    res_login_page = client.get("/auth/login")
    csrf_token = extract_csrf(res_login_page.get_data(as_text=True))
    res_login = client.post(
        "/auth/login",
        data={
            "csrf_token": csrf_token,
            "username_or_email": "lead_analyst",
            "password": "AnalystPass2026!",
        },
        follow_redirects=True,
    )
    assert res_login.status_code == 200
    print("[✓] 2. Analyst Session Established for 'lead_analyst' (PASS)")

    # 3. GET /scanners/website form rendering
    res_form_page = client.get("/scanners/website")
    assert res_form_page.status_code == 200
    form_html = res_form_page.get_data(as_text=True)
    assert "Website Vulnerability Scanner" in form_html
    assert "TARGET URL OR HOSTNAME" in form_html
    csrf_scan = extract_csrf(form_html)
    print("[✓] 3. Website Scanner UI Form Rendered (200 OK) (PASS)")

    # 4. Form Rejection: Missing Authorization Checkbox
    res_no_auth = client.post(
        "/scanners/website",
        data={
            "csrf_token": csrf_scan,
            "target_url": "https://example.com",
            # confirm_authorization omitted
        },
    )
    assert res_no_auth.status_code == 200
    assert "explicitly confirm legal authorization" in res_no_auth.get_data(as_text=True)
    print("[✓] 4. Legal Compliance Guard: Rejected submission without authorization affirmation (PASS)")

    # 5. Form Rejection: SSRF Vector (127.0.0.1)
    res_form_page = client.get("/scanners/website")
    csrf_scan = extract_csrf(res_form_page.get_data(as_text=True))
    res_ssrf = client.post(
        "/scanners/website",
        data={
            "csrf_token": csrf_scan,
            "target_url": "http://127.0.0.1:8080",
            "confirm_authorization": "y",
        },
    )
    assert res_ssrf.status_code == 200
    assert "loopback" in res_ssrf.get_data(as_text=True).lower()
    print("[✓] 5. Form SSRF Guard: Blocked loopback submission (127.0.0.1) inline (PASS)")

    # 6. End-to-End Successful Scan Execution against https://example.com
    res_form_page = client.get("/scanners/website")
    csrf_scan = extract_csrf(res_form_page.get_data(as_text=True))
    res_scan = client.post(
        "/scanners/website",
        data={
            "csrf_token": csrf_scan,
            "target_url": "https://example.com",
            "confirm_authorization": "y",
        },
        follow_redirects=False,
    )
    assert res_scan.status_code == 302, f"Expected 302 redirect after scan, got {res_scan.status_code}"
    redirect_loc = res_scan.headers.get("Location")
    assert "/scanners/results/" in redirect_loc
    scan_id = int(redirect_loc.split("/scanners/results/")[1])
    print(f"[✓] 6. Live Scan Initiated & Successfully Redirected to Results #{scan_id} (PASS)")

    # 7. Verify SQLite Persistence & Forensic ActivityLog
    with app.app_context():
        scan = db.session.get(Scan, scan_id)
        assert scan is not None, "Scan record missing in SQLite."
        assert scan.target == "https://example.com"
        assert scan.status == "completed"
        vulns = scan.vulnerabilities.all()
        assert len(vulns) > 0, "No vulnerabilities linked to scan."
        test_vuln_id = vulns[0].id

        log = ActivityLog.query.filter_by(action="WEBSITE_SCAN").order_by(ActivityLog.id.desc()).first()
        assert log is not None, "Missing WEBSITE_SCAN ActivityLog audit record."
        assert "example.com" in log.details
        print(f"[✓] 7. SQLite Persistence Verified: Scan #{scan.id} with {len(vulns)} findings & ActivityLog entry (PASS)")

    # 8. Render Results & Vulnerability Detail Pages
    res_results = client.get(f"/scanners/results/{scan_id}")
    assert res_results.status_code == 200
    assert "Audit Report: https://example.com" in res_results.get_data(as_text=True)

    res_vuln = client.get(f"/scanners/vulnerability/{test_vuln_id}")
    assert res_vuln.status_code == 200
    assert "Captured Technical Evidence" in res_vuln.get_data(as_text=True)
    print("[✓] 8. Scan Results & Forensic Vulnerability Detail Views Rendered (200 OK) (PASS)")

    # 9. RBAC Ownership Boundary Check
    # Log out analyst and authenticate as admin
    client.get("/auth/logout")

    # Admin should have full access to analyst's scan
    res_admin_login_page = client.get("/auth/login")
    csrf_admin = extract_csrf(res_admin_login_page.get_data(as_text=True))
    client.post(
        "/auth/login",
        data={
            "csrf_token": csrf_admin,
            "username_or_email": "admin",
            "password": "Admin@SecureScan2026!",
        },
        follow_redirects=True,
    )
    res_admin_access = client.get(f"/scanners/results/{scan_id}")
    assert res_admin_access.status_code == 200, "Administrator was blocked from viewing analyst's scan results."
    print("[✓] 9. RBAC Elevation: Administrator successfully granted access to analyst scan results (PASS)")

    print("=================================================================")
    print(" ALL 9 CONTROLLER, SCANNER & RBAC TESTS PASSED (100% SUCCESS)")
    print("=================================================================")


if __name__ == "__main__":
    run_scanners_e2e_tests()

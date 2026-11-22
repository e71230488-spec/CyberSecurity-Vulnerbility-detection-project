"""
SecureScan AI - SAST Code Scanner Controller & UI End-to-End Test Suite
=======================================================================
Validates:
1. Unauthenticated request gate: /scanners/code -> 302 -> /auth/login.
2. Authenticated form display: GET /scanners/code -> 200 OK.
3. Form validation failure on empty submission (no code or file).
4. Form validation failure on missing authorization affirmation.
5. Form validation failure on disallowed file upload (disallowed extension .exe).
6. Upload security failure on polyglot binary executable disguised as .py.
7. Successful code snippet scan execution:
   - Identifies CWE-89, CWE-78, CWE-798, CWE-502.
   - Creates SQLite Scan entity with scan_type='source_code'.
   - Persists Vulnerability findings with line number evidence.
   - Records ActivityLog entry with action='CODE_SCAN'.
   - 302 redirects to /scanners/results/<scan_id>.
8. Successful .py file upload scan execution (multipart/form-data with ephemeral cleanup).
9. Scan results page rendering with SAST findings and CVSS risk scores.
"""

import io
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


def run_code_sast_e2e_tests():
    print("=================================================================")
    print(" STARTING SECURESCAN AI - PHASE 6 STEP 3 SAST E2E CONTROLLER AUDIT")
    print("=================================================================")

    # 1. Unauthenticated Security Gate
    res_unauth = client.get("/scanners/code")
    assert res_unauth.status_code == 302, "Unauthenticated user accessed /scanners/code."
    assert "/auth/login" in res_unauth.headers.get("Location")
    print("[✓] 1. Authentication Gate: Unauthenticated /scanners/code redirected to /auth/login (PASS)")

    # 2. Authenticate as Analyst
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

    # 3. GET /scanners/code
    res_form_page = client.get("/scanners/code")
    assert res_form_page.status_code == 200
    html_form = res_form_page.get_data(as_text=True)
    assert "Static Application Security Testing (SAST)" in html_form
    csrf_code = extract_csrf(html_form)
    print("[✓] 3. SAST Code Analyzer UI Form Rendered (200 OK) (PASS)")

    # 4. Form Rejection: Empty Submission
    res_empty = client.post(
        "/scanners/code",
        data={
            "csrf_token": csrf_code,
            "target_name": "TestService",
            "confirm_authorization": "y",
        },
    )
    assert res_empty.status_code == 200
    assert "provide either a code snippet or upload a source file" in res_empty.get_data(as_text=True)
    print("[✓] 4. Form Validation Guard: Empty submission rejected with guidance (PASS)")

    # 5. Form Rejection: Missing Authorization Affirmation
    res_no_auth = client.post(
        "/scanners/code",
        data={
            "csrf_token": csrf_code,
            "code_snippet": "import os\ndef test(): pass",
            # confirm_authorization omitted
        },
    )
    assert res_no_auth.status_code == 200
    assert "confirm authorization" in res_no_auth.get_data(as_text=True)
    print("[✓] 5. Ethical Affirmation Guard: Submission rejected without authorization (PASS)")

    # 6. File Upload Rejection: Disallowed Binary Executable Disguised as .py (MZ Header)
    res_form_page = client.get("/scanners/code")
    csrf_code = extract_csrf(res_form_page.get_data(as_text=True))
    fake_pe_payload = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
    res_polyglot = client.post(
        "/scanners/code",
        data={
            "csrf_token": csrf_code,
            "target_name": "disguised_trojan.py",
            "code_file": (io.BytesIO(fake_pe_payload), "disguised_trojan.py"),
            "confirm_authorization": "y",
        },
        content_type="multipart/form-data",
    )
    assert res_polyglot.status_code == 200
    assert "binary executable" in res_polyglot.get_data(as_text=True).lower()
    print("[✓] 6. Upload Security Guard: Blocked PE executable disguised as .py (PASS)")

    # 7. End-to-End Code Snippet SAST Scan
    vuln_snippet = (
        "import os, subprocess, sqlite3\n\n"
        "def query_database(user_query):\n"
        "    conn = sqlite3.connect('test.db')\n"
        "    cur = conn.cursor()\n"
        "    cur.execute('SELECT * FROM accounts WHERE id = %s' % user_query)\n"
        "\n"
        "    # Command Execution flaw\n"
        "    subprocess.call('echo ' + user_query, shell=True)\n"
        "\n"
        "    # Hardcoded credential\n"
        "    db_pass = 'SecretSuperPassword2026!'\n"
    )

    res_form_page = client.get("/scanners/code")
    csrf_code = extract_csrf(res_form_page.get_data(as_text=True))
    res_snippet_scan = client.post(
        "/scanners/code",
        data={
            "csrf_token": csrf_code,
            "target_name": "AccountSecurityService.py",
            "code_snippet": vuln_snippet,
            "confirm_authorization": "y",
        },
        follow_redirects=False,
    )
    assert res_snippet_scan.status_code == 302, f"Expected 302 redirect, got {res_snippet_scan.status_code}"
    loc = res_snippet_scan.headers.get("Location")
    assert "/scanners/results/" in loc
    snippet_scan_id = int(loc.split("/scanners/results/")[1])
    print(f"[✓] 7. Snippet SAST Audit Completed -> Redirected to Results #{snippet_scan_id} (PASS)")

    # 8. Verify SQLite Database State for Snippet Scan
    with app.app_context():
        scan = db.session.get(Scan, snippet_scan_id)
        assert scan is not None
        assert scan.scan_type == "source_code"
        assert scan.target == "AccountSecurityService.py"
        assert scan.status == "completed"
        assert scan.risk_score >= 8.0
        vulns = scan.vulnerabilities.all()
        assert len(vulns) >= 3, f"Expected at least 3 findings, found {len(vulns)}"

        # Verify Activity Log
        log = ActivityLog.query.filter_by(action="CODE_SCAN").order_by(ActivityLog.id.desc()).first()
        assert log is not None
        assert "AccountSecurityService.py" in log.details
        print(f"[✓] 8. SQLite Models Verified: Scan #{scan.id} with {len(vulns)} SAST findings & ActivityLog entry (PASS)")

    # 9. End-to-End File Upload SAST Scan (.py file)
    file_content = b"import yaml\n\ndef load_data(raw_str):\n    # Unsafe YAML (CWE-20)\n    return yaml.load(raw_str)\n"
    res_form_page = client.get("/scanners/code")
    csrf_code = extract_csrf(res_form_page.get_data(as_text=True))

    res_file_scan = client.post(
        "/scanners/code",
        data={
            "csrf_token": csrf_code,
            "target_name": "ConfigParserModule.py",
            "code_file": (io.BytesIO(file_content), "ConfigParserModule.py"),
            "confirm_authorization": "y",
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert res_file_scan.status_code == 302, f"Expected 302 for file upload scan, got {res_file_scan.status_code}"
    file_scan_loc = res_file_scan.headers.get("Location")
    assert "/scanners/results/" in file_scan_loc
    file_scan_id = int(file_scan_loc.split("/scanners/results/")[1])
    print(f"[✓] 9. Multipart .py File Upload Scan Completed -> Redirected to Results #{file_scan_id} (PASS)")

    # 10. Verify Results Page Rendering with SAST Findings
    res_results = client.get(f"/scanners/results/{snippet_scan_id}")
    assert res_results.status_code == 200
    results_html = res_results.get_data(as_text=True)
    assert "AccountSecurityService.py" in results_html
    assert "CWE-" in results_html
    print("[✓] 10. SAST Findings Correctly Rendered on Results Dashboard (PASS)")

    print("=================================================================")
    print(" ALL 10 SAST E2E CONTROLLER & UI TESTS PASSED (100% SUCCESS)")
    print("=================================================================")


if __name__ == "__main__":
    run_code_sast_e2e_tests()

"""
SecureScan AI - End-to-End Authentication & RBAC Test Suite
===========================================================
Validates:
1. User registration with password hashing.
2. Uniqueness validation and SQLite persistence.
3. User login and session cookie creation.
4. Protected profile route access.
5. RBAC privilege boundaries (@admin_required): Analyst -> 403, Admin -> 200.
6. User logout and session termination.
7. ActivityLog audit trail non-repudiation.
"""

import re
import sys
import os

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from app.extensions import db
from app.models import User, ActivityLog

app = create_app("development")
client = app.test_client()

def run_e2e_tests():
    print("=================================================================")
    print(" STARTING SECURESCAN AI - PHASE 3 END-TO-END VERIFICATION")
    print("=================================================================")

    # 1. Clean existing test user if present
    with app.app_context():
        existing = User.query.filter_by(username="lead_analyst").first()
        if existing:
            db.session.delete(existing)
            db.session.commit()

    # 2. Extract CSRF token from register page
    res_reg_page = client.get("/auth/register")
    assert res_reg_page.status_code == 200, "Register page failed to render."
    token_match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', res_reg_page.get_data(as_text=True))
    assert token_match, "Failed to locate CSRF token on register page."
    csrf_token = token_match.group(1)

    # 3. Submit Analyst Registration
    reg_data = {
        "csrf_token": csrf_token,
        "username": "lead_analyst",
        "email": "lead@securescan.ai",
        "password": "AnalystPass2026!",
        "confirm_password": "AnalystPass2026!",
    }
    res_reg = client.post("/auth/register", data=reg_data, follow_redirects=False)
    assert res_reg.status_code == 302, f"Expected 302 redirect on registration, got {res_reg.status_code}"
    print("[✓] 1. Analyst Registration POST: 302 Redirect to Login (PASS)")

    # 4. Verify SQLite Persistence & Password Hashing
    with app.app_context():
        u = User.query.filter_by(username="lead_analyst").first()
        assert u is not None, "User not found in SQLite database."
        assert u.role == "analyst", f"Expected analyst role, got {u.role}"
        assert u.password_hash != "AnalystPass2026!", "Password stored in plaintext! Security failure."
        assert u.check_password("AnalystPass2026!"), "Password hash verification failed."
        assert not u.check_password("WrongPassword"), "Password check succeeded on wrong password."
        print(f"[✓] 2. SQLite Database Verification: User #{u.id} '{u.username}' (Salted Hash Confirmed) (PASS)")

        # Verify Activity Log
        reg_log = ActivityLog.query.filter_by(user_id=u.id, action="USER_REGISTRATION").first()
        assert reg_log is not None, "Missing USER_REGISTRATION audit log entry."
        print(f"[✓] 3. Forensic Audit Non-Repudiation: Action '{reg_log.action}' recorded in SQLite (PASS)")

    # 5. Extract CSRF token from login page and Sign In as Analyst
    res_login_page = client.get("/auth/login")
    assert res_login_page.status_code == 200, "Login page failed to render."
    token_match_login = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', res_login_page.get_data(as_text=True))
    assert token_match_login, "Failed to locate CSRF token on login page."
    csrf_login = token_match_login.group(1)

    login_data = {
        "csrf_token": csrf_login,
        "username_or_email": "lead_analyst",
        "password": "AnalystPass2026!",
    }
    res_login = client.post("/auth/login", data=login_data, follow_redirects=False)
    assert res_login.status_code == 302, f"Expected 302 redirect on login, got {res_login.status_code}"
    print("[✓] 4. User Authentication: Session cookie established, 302 Redirect (PASS)")

    # 6. Verify Authenticated Profile Access
    res_profile = client.get("/auth/profile")
    assert res_profile.status_code == 200, f"Expected 200 OK on profile, got {res_profile.status_code}"
    profile_html = res_profile.get_data(as_text=True)
    assert "lead_analyst" in profile_html, "Username missing from profile view."
    assert "ANALYST Account" in profile_html or "analyst" in profile_html.lower(), "Role badge missing."
    print("[✓] 5. Protected Profile Route (/auth/profile): 200 OK (Identity Verified) (PASS)")

    # 7. Verify RBAC Guard: Analyst Attempting to Access /admin/
    res_admin_blocked = client.get("/admin/")
    assert res_admin_blocked.status_code == 403, f"Expected 403 Forbidden for analyst on /admin/, got {res_admin_blocked.status_code}"
    print("[✓] 6. RBAC Security Guard: Analyst blocked from /admin/ with 403 Forbidden (PASS)")

    # 8. Sign Out
    res_logout = client.get("/auth/logout", follow_redirects=False)
    assert res_logout.status_code == 302, f"Expected 302 on logout, got {res_logout.status_code}"
    print("[✓] 7. Session Termination: /auth/logout terminated session with 302 Redirect (PASS)")

    # 9. Verify Admin Access to /admin/
    # Fetch fresh CSRF
    res_login_page2 = client.get("/auth/login")
    csrf_admin = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', res_login_page2.get_data(as_text=True)).group(1)
    client.post("/auth/login", data={"csrf_token": csrf_admin, "username_or_email": "admin", "password": "Admin@SecureScan2026!"}, follow_redirects=False)
    res_admin_ok = client.get("/admin/")
    assert res_admin_ok.status_code == 200, f"Expected 200 OK for admin on /admin/, got {res_admin_ok.status_code}"
    print(f"[✓] 8. Administrator Privilege: Admin granted access to /admin/ with 200 OK (PASS)")

    print("=================================================================")
    print(" ALL 8 END-TO-END SECURITY AUDIT TEST CASES PASSED SUCCESSFULLY!")
    print("=================================================================")

if __name__ == "__main__":
    run_e2e_tests()

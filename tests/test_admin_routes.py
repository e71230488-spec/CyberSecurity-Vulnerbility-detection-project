"""
SecureScan AI - Unit Tests for Admin Dashboard & RBAC Routes
============================================================
Validates administrative privilege boundaries, analyst 403 rejection,
self-demotion/self-deactivation prevention guards, ML model switching,
scanner rule toggling, and audit log generation.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from app import create_app
from app.extensions import db
from app.models import User, Scan, Vulnerability, MLModel, ActivityLog


@pytest.fixture
def admin_env(tmp_path):
    """Create test environment with an administrator, analyst, sample models, and scans."""
    app = create_app("testing")
    with app.app_context():
        db.create_all()

        # Admin user
        admin = User.query.filter_by(username="root_admin").first()
        if not admin:
            admin = User(username="root_admin", email="admin@securescan.ai", role="admin")
            admin.set_password("AdminSecurePass2026!")
            db.session.add(admin)

        # Analyst user
        analyst = User.query.filter_by(username="charlie_analyst").first()
        if not analyst:
            analyst = User(username="charlie_analyst", email="charlie@securescan.ai", role="analyst")
            analyst.set_password("CharliePass2026!")
            db.session.add(analyst)

        db.session.commit()

        # Dummy ML Models
        dummy_model_file_1 = tmp_path / "model_v1.joblib"
        dummy_model_file_1.write_bytes(b"dummy_model_payload_v1")

        dummy_model_file_2 = tmp_path / "model_v2.joblib"
        dummy_model_file_2.write_bytes(b"dummy_model_payload_v2")

        m1 = MLModel.query.filter_by(name="SecureScan-RF-v1").first()
        if not m1:
            m1 = MLModel(
                name="SecureScan-RF-v1",
                algorithm="RandomForestClassifier",
                version="1.0.0",
                accuracy=0.96,
                precision=0.95,
                recall=0.96,
                f1_score=0.95,
                file_path=str(dummy_model_file_1),
                is_active=True,
            )
            db.session.add(m1)

        m2 = MLModel.query.filter_by(name="SecureScan-XGB-v2").first()
        if not m2:
            m2 = MLModel(
                name="SecureScan-XGB-v2",
                algorithm="GradientBoostingClassifier",
                version="2.0.0",
                accuracy=0.98,
                precision=0.98,
                recall=0.98,
                f1_score=0.98,
                file_path=str(dummy_model_file_2),
                is_active=False,
            )
            db.session.add(m2)

        # Sample scan
        scan = Scan(
            user_id=analyst.id,
            scan_type="source_code",
            target="app_server.py",
            status="completed",
            risk_score=9.1,
            overall_severity="Critical Risk",
        )
        db.session.add(scan)
        db.session.flush()

        vuln = Vulnerability(
            scan_id=scan.id,
            title="SQL Injection in Auth Route",
            category="SQL Injection",
            severity="Critical",
            cvss_score=9.1,
            cwe_id="CWE-89",
            description="Raw string formatting in SQL query.",
            evidence="SELECT * FROM users WHERE id = %s",
            remediation="Use parameterized queries.",
        )
        db.session.add(vuln)
        db.session.commit()

        client = app.test_client()
        yield app, client, admin, analyst, m1, m2
        db.session.remove()


def login_helper(client, identifier, password):
    """Helper function to log in a test client."""
    return client.post("/auth/login", data={
        "username_or_email": identifier,
        "password": password,
    }, follow_redirects=True)


def test_unauthenticated_user_redirected_to_login(admin_env):
    """Unauthenticated users attempting to access /admin routes must be redirected to /auth/login."""
    _, client, _, _, _, _ = admin_env
    resp = client.get("/admin/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/auth/login" in resp.headers["Location"]


def test_analyst_role_access_forbidden(admin_env):
    """Analyst users attempting to access administrative routes must receive 403 Forbidden."""
    _, client, _, analyst, _, _ = admin_env

    with client:
        login_helper(client, "charlie@securescan.ai", "CharliePass2026!")

        # 1. Admin dashboard access -> 403
        resp_dash = client.get("/admin/dashboard")
        assert resp_dash.status_code == 403

        # 2. Scanner rules access -> 403
        resp_rules = client.get("/admin/rules")
        assert resp_rules.status_code == 403

        # 3. User role toggle -> 403
        resp_toggle = client.post(f"/admin/users/toggle-role/{analyst.id}")
        assert resp_toggle.status_code == 403

        # 4. User status toggle -> 403
        resp_status = client.post(f"/admin/users/toggle-status/{analyst.id}")
        assert resp_status.status_code == 403


def test_admin_dashboard_metrics_and_telemetry(admin_env):
    """Admin users must be granted 200 OK with accurate system metrics and operational health."""
    _, client, admin, _, _, _ = admin_env

    with client:
        login_helper(client, "admin@securescan.ai", "AdminSecurePass2026!")

        # HTML response
        resp = client.get("/admin/dashboard")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "Admin Security Operations Console" in html
        assert "SQLite Engine" in html

        # JSON response
        resp_json = client.get("/admin/dashboard", headers={"Accept": "application/json"})
        assert resp_json.status_code == 200
        data = resp_json.get_json()
        assert data["status"] == "success"
        assert data["health"]["database"]["healthy"] is True
        assert data["metrics"]["total_users"] >= 2
        assert data["metrics"]["total_scans"] >= 1
        assert data["metrics"]["critical_vulns"] >= 1


def test_admin_self_protection_guards(admin_env):
    """Admin users must not be permitted to demote or deactivate their own accounts."""
    app, client, admin, _, _, _ = admin_env

    with client:
        login_helper(client, "admin@securescan.ai", "AdminSecurePass2026!")

        # 1. Self-demotion attempt
        resp_demote = client.post(f"/admin/users/toggle-role/{admin.id}", follow_redirects=True)
        assert resp_demote.status_code == 200
        with app.app_context():
            refreshed_admin = db.session.get(User, admin.id)
            assert refreshed_admin.role == "admin"

        # 2. Self-deactivation attempt
        resp_deact = client.post(f"/admin/users/toggle-status/{admin.id}", follow_redirects=True)
        assert resp_deact.status_code == 200
        with app.app_context():
            refreshed_admin = db.session.get(User, admin.id)
            assert refreshed_admin.is_active is True


def test_admin_user_lifecycle_management(admin_env):
    """Admin can promote an analyst to admin, demote back, and toggle account activation."""
    app, client, admin, analyst, _, _ = admin_env

    with client:
        login_helper(client, "admin@securescan.ai", "AdminSecurePass2026!")

        # 1. Promote analyst to admin
        resp_promote = client.post(f"/admin/users/toggle-role/{analyst.id}", follow_redirects=True)
        assert resp_promote.status_code == 200
        with app.app_context():
            assert db.session.get(User, analyst.id).role == "admin"
            log_promo = ActivityLog.query.filter_by(action="USER_ROLE_UPDATED").first()
            assert log_promo is not None

        # 2. Deactivate user account
        resp_deact = client.post(f"/admin/users/toggle-status/{analyst.id}", follow_redirects=True)
        assert resp_deact.status_code == 200
        with app.app_context():
            assert db.session.get(User, analyst.id).is_active is False
            log_deact = ActivityLog.query.filter_by(action="USER_STATUS_UPDATED").first()
            assert log_deact is not None

        # 3. Reactivate user account
        resp_react = client.post(f"/admin/users/toggle-status/{analyst.id}", follow_redirects=True)
        assert resp_react.status_code == 200
        with app.app_context():
            assert db.session.get(User, analyst.id).is_active is True


def test_admin_ml_model_activation(admin_env):
    """Admin can switch the active ML model, deactivating previous models and logging the event."""
    app, client, admin, _, m1, m2 = admin_env

    with client:
        login_helper(client, "admin@securescan.ai", "AdminSecurePass2026!")

        # Activate model 2
        resp = client.post(f"/admin/ml-models/activate/{m2.id}", follow_redirects=True)
        assert resp.status_code == 200

        with app.app_context():
            refreshed_m1 = db.session.get(MLModel, m1.id)
            refreshed_m2 = db.session.get(MLModel, m2.id)

            assert refreshed_m1.is_active is False
            assert refreshed_m2.is_active is True

            log = ActivityLog.query.filter_by(action="ML_MODEL_ACTIVATED").first()
            assert log is not None
            assert m2.name in log.details


def test_admin_scanner_rules_configuration(admin_env):
    """Admin can view rules and toggle rule activation, persisting changes to scanner_rules.json."""
    _, client, admin, _, _, _ = admin_env

    with client:
        login_helper(client, "admin@securescan.ai", "AdminSecurePass2026!")

        # 1. Fetch rules via JSON
        resp_get = client.get("/admin/rules", headers={"Accept": "application/json"})
        assert resp_get.status_code == 200
        rules = resp_get.get_json()
        assert "web_scanner" in rules
        assert "security_headers" in rules["web_scanner"]
        assert rules["web_scanner"]["security_headers"]["enabled"] is True

        # 2. Toggle rule to disabled via JSON POST
        resp_toggle = client.post(
            "/admin/rules",
            json={
                "scanner_type": "web_scanner",
                "rule_key": "security_headers",
                "enabled": False,
            },
        )
        assert resp_toggle.status_code == 200
        data = resp_toggle.get_json()
        assert data["status"] == "success"
        assert data["rules"]["web_scanner"]["security_headers"]["enabled"] is False

        # 3. Toggle back via Form POST
        resp_form = client.post(
            "/admin/rules",
            data={
                "scanner_type": "web_scanner",
                "rule_key": "security_headers",
                "enabled": "true",
            },
            follow_redirects=True,
        )
        assert resp_form.status_code == 200

        # Verify persisted state
        resp_check = client.get("/admin/rules", headers={"Accept": "application/json"})
        updated_rules = resp_check.get_json()
        assert updated_rules["web_scanner"]["security_headers"]["enabled"] is True


if __name__ == "__main__":
    pytest.main(["-v", __file__])

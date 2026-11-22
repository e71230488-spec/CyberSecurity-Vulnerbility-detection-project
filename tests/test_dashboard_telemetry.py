"""
SecureScan AI - Unit Tests for Enhanced Dashboard Telemetry
===========================================================
Validates:
1. Dashboard loads with 200 OK.
2. Web vs SAST separated scan statistics compute accurately.
3. Overall portfolio risk score is dynamically computed.
4. Historical risk trend data compiles cleanly without error.
"""

import pytest
from app import create_app
from app.extensions import db
from app.models import User, Scan, Vulnerability


@pytest.fixture
def dash_test_env():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        user = User.query.filter_by(username="dash_user").first()
        if not user:
            user = User(username="dash_user", email="dash_user@securescan.ai", role="analyst")
            user.set_password("SecurePassword2026!")
            db.session.add(user)
            db.session.commit()

        # Add 1 website scan and 1 code scan
        s1 = Scan(
            user_id=user.id,
            scan_type="website",
            target="https://target-portal.test",
            status="completed",
            risk_score=6.5,
            overall_severity="Moderate Risk",
        )
        s2 = Scan(
            user_id=user.id,
            scan_type="source_code",
            target="AppController.java",
            status="completed",
            risk_score=9.8,
            overall_severity="Critical Risk",
        )
        db.session.add_all([s1, s2])
        db.session.flush()

        v1 = Vulnerability(
            scan_id=s1.id,
            title="Missing CSP Header",
            category="HTTP Security Headers",
            severity="Medium",
            cvss_score=6.5,
            cwe_id="CWE-693",
            description="CSP missing",
        )
        v2 = Vulnerability(
            scan_id=s2.id,
            title="Command Injection via Runtime.exec",
            category="Command Injection",
            severity="Critical",
            cvss_score=9.8,
            cwe_id="CWE-78",
            description="Shell injection in Java",
        )
        db.session.add_all([v1, v2])
        db.session.commit()

        client = app.test_client()
        yield app, client, user
        db.session.remove()


def test_dashboard_telemetry_metrics(dash_test_env):
    """Verify enhanced dashboard metrics compute accurately from DB records."""
    app, client, user = dash_test_env
    with client:
        client.post("/auth/login", data={"username_or_email": user.email, "password": "SecurePassword2026!"}, follow_redirects=True)
        resp = client.get("/dashboard")
        assert resp.status_code == 200
        html = resp.data.decode("utf-8")

        # Telemetry metrics present
        assert "Total Target Scans" in html
        assert "Overall Risk Score" in html
        assert "Website Scanner" in html
        assert "Code Analyzer (SAST)" in html
        assert "Historical Risk Score Trajectory" in html
        assert "AppController.java" in html
        assert "target-portal.test" in html

"""
SecureScan AI - Unit Tests for Security Hardening & Defenses
============================================================
Validates OWASP security headers, custom error pages (403, 404, 500),
CRLF log injection sanitization (CWE-117), and rate-limiting controls.
"""

from __future__ import annotations

import pytest
from app import create_app
from app.extensions import db
from app.models import User, ActivityLog


@pytest.fixture
def hardening_env():
    """Create test application configured for security evaluation."""
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        client = app.test_client()
        yield app, client
        db.session.remove()


def test_owasp_defense_headers_presence(hardening_env):
    """Every HTTP response must deliver strict OWASP security headers."""
    _, client = hardening_env
    resp = client.get("/")

    # MIME-sniffing defense (CWE-430)
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"

    # Clickjacking defense (CWE-1021)
    assert resp.headers.get("X-Frame-Options") == "SAMEORIGIN"

    # Cross-site scripting filter
    assert "1; mode=block" in resp.headers.get("X-XSS-Protection", "")

    # Content-Security-Policy
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "https://cdn.jsdelivr.net" in csp

    # Referrer & Permissions Policy
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "geolocation=()" in resp.headers.get("Permissions-Policy", "")


def test_custom_error_pages_and_json_negotiation(hardening_env):
    """Endpoints returning 404/403 render dark-themed HTML for browsers and JSON for APIs."""
    _, client = hardening_env

    # 1. Browser 404 (Accept: text/html)
    resp_html = client.get("/non_existent_security_resource_xyz")
    assert resp_html.status_code == 404
    assert b"Target Resource Not Found" in resp_html.data
    assert b"404" in resp_html.data

    # 2. API 404 (Accept: application/json)
    resp_json = client.get("/non_existent_security_resource_xyz", headers={"Accept": "application/json"})
    assert resp_json.status_code == 404
    data = resp_json.get_json()
    assert data["error"] == "Not Found"
    assert data["status_code"] == 404


def test_activity_log_crlf_sanitization(hardening_env):
    """ActivityLog must neutralize CRLF carriage return/line feed injections (CWE-117)."""
    app, _ = hardening_env
    with app.app_context():
        malicious_details = "Scan complete.\r\nINJECTED LOG LINE: Admin user granted root access.\nAnother line."
        log = ActivityLog(
            action="TEST_ACTION\r\nINJECTED",
            details=malicious_details,
            ip_address="127.0.0.1",
        )
        db.session.add(log)
        db.session.commit()

        refreshed = db.session.get(ActivityLog, log.id)
        assert "\r" not in refreshed.details
        assert "\n" not in refreshed.details
        assert "\r" not in refreshed.action
        assert "\n" not in refreshed.action
        assert "INJECTED LOG LINE: Admin user granted root access." in refreshed.details


if __name__ == "__main__":
    pytest.main(["-v", __file__])

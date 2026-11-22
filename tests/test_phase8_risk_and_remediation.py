"""
SecureScan AI - End-to-End Tests for Phase 8 Risk Assessment & Remediation
=========================================================================
Verifies CVSS risk scoring, ML confidence assignment, context-aware remediation
enrichment, SQLite persistence, and enhanced vulnerability detail view rendering.
"""

from __future__ import annotations

import pytest
from app import create_app
from app.extensions import db
from app.models import User, Scan, Vulnerability
from app.scanners.routes import process_and_enrich_findings
from app.scanners.remediation_kb import get_remediation_guidance
from app.scanners.risk_engine import compute_vulnerability_risk, compute_scan_risk_score


@pytest.fixture
def app_and_client():
    """Create configured test application and client."""
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        # Create test user
        user = User.query.filter_by(username="phase8_tester").first()
        if not user:
            user = User(username="phase8_tester", email="phase8@securescan.ai", role="admin")
            user.set_password("SecurePassword2026!")
            db.session.add(user)
            db.session.commit()
        client = app.test_client()
        yield app, client, user
        db.session.remove()


def test_process_and_enrich_findings_pipeline():
    """Verify findings pass through Risk Engine and Remediation KB with CVSS and ML confidence."""
    raw_findings = [
        {
            "title": "Subprocess Shell Execution",
            "category": "Command Injection",
            "cwe_id": "CWE-78",
            "severity": "Critical",
            "description": "User input passed to shell=True",
            "evidence": "subprocess.run('ping ' + ip, shell=True)",
        },
        {
            "title": "SQL Injection in User Lookup",
            "category": "SQL Injection",
            "cwe_id": "CWE-89",
            "severity": "High",
            "description": "String formatting in SQL statement",
            "evidence": "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
        },
        {
            "title": "Missing HTTP Strict Transport Security",
            "category": "Security Misconfiguration",
            "cwe_id": "CWE-319",
            "severity": "Low",
            "description": "Strict-Transport-Security header omitted",
            "evidence": "HTTP/1.1 200 OK",
        },
    ]

    enriched, scan_risk, posture = process_and_enrich_findings(raw_findings, source_type="source_code")

    assert len(enriched) == 3
    assert 7.0 <= scan_risk <= 10.0
    assert posture in ["Critical Risk", "High Risk"]

    # Verify Command Injection
    cmd = next(f for f in enriched if f["cwe_id"] == "CWE-78")
    assert cmd["cvss_score"] >= 9.0
    assert cmd["severity"] == "Critical"
    assert cmd["ml_confidence"] > 0.0
    assert "Technical Fix:" in cmd["remediation"]
    assert "Vulnerable Example:" in cmd["remediation"]
    assert "Secure Example:" in cmd["remediation"]

    # Verify SQL Injection
    sqli = next(f for f in enriched if f["cwe_id"] == "CWE-89")
    assert sqli["cvss_score"] >= 8.0
    assert sqli["severity"] in ["Critical", "High"]


def test_vuln_detail_view_rendering(app_and_client):
    """Verify enhanced Vulnerability Detail page renders CVSS breakdown and remediation sections."""
    app, client, user = app_and_client

    # Log in test user
    with client:
        login_res = client.post("/auth/login", data={
            "username_or_email": "phase8@securescan.ai",
            "password": "SecurePassword2026!",
        }, follow_redirects=True)
        assert login_res.status_code == 200

        with app.app_context():
            # Create a test scan and vulnerability
            scan = Scan(
                user_id=user.id,
                scan_type="source_code",
                target="benchmark_test.py",
                status="completed",
                risk_score=9.8,
                overall_severity="Critical Risk",
            )
            db.session.add(scan)
            db.session.flush()

            kb = get_remediation_guidance(cwe_id="CWE-78")
            vuln = Vulnerability(
                scan_id=scan.id,
                title="OS Command Injection in Deploy Script",
                category="Command Injection",
                severity="Critical",
                cvss_score=9.8,
                cwe_id="CWE-78",
                cve_reference="CVE-2021-34527",
                description="Unsanitized shell invocation allows arbitrary host command execution.",
                evidence="subprocess.Popen('deploy ' + branch, shell=True)",
                remediation=kb["technical_remediation"],
                ml_confidence=0.92,
            )
            db.session.add(vuln)
            db.session.commit()
            vuln_id = vuln.id

        # Access vulnerability detail view
        resp = client.get(f"/scanners/vulnerability/{vuln_id}")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)

        # Assert CVSS, ML Explainability, and Remediation content rendered
        assert "CVSS v3.1 Quantitative Scoring" in html
        assert "Vector String:" in html
        assert "Exploitability Sub-Score" in html
        assert "Machine Learning Explainability" in html
        assert "Vulnerable Implementation" in html
        assert "Remediated Secure Code" in html
        assert "Secure SDLC & Long-Term Prevention Checklist" in html
        assert "Standards & External References" in html


if __name__ == "__main__":
    pytest.main(["-v", __file__])

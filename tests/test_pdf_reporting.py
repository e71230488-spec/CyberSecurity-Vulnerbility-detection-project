"""
SecureScan AI - Unit Tests for ReportLab PDF Report Generation
==============================================================
Validates ReportLab document compilation, target metadata formatting,
executive summary tables, IDOR protection on PDF downloads, and archive listing.
"""

from __future__ import annotations

import io
from pathlib import Path
import pytest
from app import create_app
from app.extensions import db
from app.models import User, Scan, Vulnerability, Report, ActivityLog
from app.reporting.pdf_generator import build_pdf_report


@pytest.fixture
def reporting_env(tmp_path):
    """Create test environment with sample scan and test users."""
    app = create_app("testing")
    with app.app_context():
        db.create_all()

        user_alice = User.query.filter_by(username="alice_pdf").first()
        if not user_alice:
            user_alice = User(username="alice_pdf", email="alice_pdf@securescan.ai", role="analyst")
            user_alice.set_password("SecurePassword2026!")
            db.session.add(user_alice)

        user_bob = User.query.filter_by(username="bob_intruder_pdf").first()
        if not user_bob:
            user_bob = User(username="bob_intruder_pdf", email="bob_pdf@securescan.ai", role="analyst")
            user_bob.set_password("SecurePassword2026!")
            db.session.add(user_bob)

        db.session.commit()

        # Alice's Scan
        scan = Scan(
            user_id=user_alice.id,
            scan_type="source_code",
            target="critical_banking_core.py",
            status="completed",
            risk_score=9.8,
            overall_severity="Critical Risk",
        )
        db.session.add(scan)
        db.session.flush()

        v1 = Vulnerability(
            scan_id=scan.id,
            title="Remote OS Command Injection via Subprocess",
            category="Command Injection",
            severity="Critical",
            cvss_score=9.8,
            cwe_id="CWE-78",
            cve_reference="CVE-2021-34527",
            description="Arbitrary command execution through shell=True.",
            evidence="subprocess.Popen('ping ' + ip, shell=True)",
            remediation="Use list of args with shell=False.",
            ml_confidence=0.92,
        )
        v2 = Vulnerability(
            scan_id=scan.id,
            title="Hardcoded Production Master Key",
            category="Hardcoded Credentials",
            severity="High",
            cvss_score=8.6,
            cwe_id="CWE-798",
            cve_reference="CVE-2022-26138",
            description="Permanent credentials stored in repository.",
            evidence="MASTER_KEY = 'AKIAIOSFODNN7EXAMPLE'",
            remediation="Load from environment variables.",
            ml_confidence=0.88,
        )
        db.session.add_all([v1, v2])
        db.session.commit()

        client = app.test_client()
        yield app, client, user_alice, user_bob, scan, tmp_path
        db.session.remove()


def test_build_pdf_report_direct(reporting_env):
    """Verify build_pdf_report compiles a valid, non-empty binary PDF."""
    _, _, _, _, scan, tmp_path = reporting_env
    pdf_out = tmp_path / "test_report.pdf"

    generated_path = build_pdf_report(
        scan=scan,
        vulnerabilities=scan.vulnerabilities.all(),
        output_path=pdf_out,
        analyst_name="alice_pdf",
    )

    assert generated_path.exists()
    file_bytes = generated_path.read_bytes()
    assert len(file_bytes) > 2000
    assert file_bytes.startswith(b"%PDF-")


def test_reporting_routes_generation_and_idor(reporting_env):
    """Verify report generation endpoint, download streaming, and IDOR 403 enforcement."""
    app, client, alice, bob, scan, _ = reporting_env

    # 1. Bob attempts to generate report for Alice's scan -> 403 Forbidden
    with client:
        client.post("/auth/login", data={"username_or_email": "bob_pdf@securescan.ai", "password": "SecurePassword2026!"}, follow_redirects=True)
        resp_bob = client.get(f"/reports/generate/{scan.id}")
        assert resp_bob.status_code == 403
        client.get("/auth/logout", follow_redirects=True)

    # 2. Alice generates report -> 200 OK with PDF attachment
    with client:
        client.post("/auth/login", data={"username_or_email": "alice_pdf@securescan.ai", "password": "SecurePassword2026!"}, follow_redirects=True)
        resp_alice = client.get(f"/reports/generate/{scan.id}")
        assert resp_alice.status_code == 200
        assert resp_alice.mimetype == "application/pdf"
        assert resp_alice.data.startswith(b"%PDF-")

        # Verify Report model persisted
        with app.app_context():
            rep = Report.query.filter_by(scan_id=scan.id).first()
            assert rep is not None
            assert Path(rep.file_path).exists()
            assert rep.user_id == alice.id

            # Verify ActivityLog recorded
            log = ActivityLog.query.filter_by(action="REPORT_GENERATED").first()
            assert log is not None
            assert str(scan.id) in log.details


def test_automatic_pdf_archival_on_code_scan(reporting_env):
    """Verify that completing a scan automatically compiles and archives a PDF report."""
    app, client, alice, _, _, _ = reporting_env

    with client:
        client.post("/auth/login", data={"username_or_email": "alice_pdf@securescan.ai", "password": "SecurePassword2026!"}, follow_redirects=True)
        # Execute code scan with sample snippet
        resp = client.post("/scanners/code", data={
            "target_name": "auto_pdf_test.py",
            "code_snippet": "import os\nos.system('ls')",
            "confirm_authorization": "y",
        }, follow_redirects=True)
        assert resp.status_code == 200

        with app.app_context():
            # Scan created
            new_scan = Scan.query.filter_by(target="auto_pdf_test.py").first()
            assert new_scan is not None

            # Report automatically created and persisted
            auto_report = Report.query.filter_by(scan_id=new_scan.id).first()
            assert auto_report is not None
            assert Path(auto_report.file_path).exists()
            assert Path(auto_report.file_path).stat().st_size > 1000


if __name__ == "__main__":
    pytest.main(["-v", __file__])

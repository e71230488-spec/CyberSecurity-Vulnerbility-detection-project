"""
SecureScan AI - Reporting Controller Routes
===========================================
Generates and serves executive-grade PDF security assessment reports.
Maintains report generation history, enforces strict IDOR ownership controls,
and records immutable forensic audit logs.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from flask import render_template, redirect, url_for, flash, request, abort, send_file, current_app
from flask_login import login_required, current_user

from app.extensions import db
from app.models import Scan, Vulnerability, Report, ActivityLog
from app.reporting import reporting_bp
from app.reporting.pdf_generator import build_pdf_report


def get_reports_dir() -> Path:
    """Returns the dedicated reports directory inside instance/."""
    reports_dir = Path(current_app.instance_path) / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir


def create_pdf_report_for_scan(
    scan: Scan,
    user_id: int,
    username: str,
    ip_address: str = "127.0.0.1",
) -> Report | None:
    """
    Automatically compiles and archives an executive PDF report for a completed scan.
    Persists Report model and ActivityLog record in database.
    """
    vulnerabilities = scan.vulnerabilities.order_by(Vulnerability.cvss_score.desc()).all()
    reports_dir = get_reports_dir()

    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    pdf_filename = f"securescan_audit_{scan.id}_{timestamp_str}.pdf"
    pdf_path = reports_dir / pdf_filename

    # Build PDF with ReportLab
    try:
        build_pdf_report(
            scan=scan,
            vulnerabilities=vulnerabilities,
            output_path=pdf_path,
            analyst_name=username,
        )
    except Exception as e:
        print(f"[!] Warning: Automatic PDF compilation failed for scan #{scan.id}: {e}")
        return None

    # Persist Report model in database
    report = Report(
        scan_id=scan.id,
        user_id=user_id,
        file_path=str(pdf_path),
        generated_at=datetime.now(timezone.utc),
    )
    db.session.add(report)

    # Audit logging
    audit = ActivityLog(
        user_id=user_id,
        action="REPORT_GENERATED",
        details=f"Automatically compiled & archived executive PDF for scan #{scan.id} ('{scan.target[:60]}').",
        ip_address=ip_address,
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add(audit)
    db.session.commit()

    return report


@reporting_bp.route("/generate/<int:scan_id>", methods=["GET"], endpoint="generate_report")
@login_required
def generate_report(scan_id: int):
    """
    Generate and stream an executive-grade PDF security report for a completed scan.
    Enforces strict IDOR authorization on target scan.
    """
    scan = db.session.get(Scan, scan_id)
    if not scan:
        abort(404)

    # Strict IDOR Access Control: Only owner or admin may generate report
    if scan.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    # Check if an existing report file is already archived on disk
    existing_report = Report.query.filter_by(scan_id=scan.id).order_by(Report.generated_at.desc()).first()
    if existing_report and Path(existing_report.file_path).exists():
        return send_file(
            existing_report.file_path,
            as_attachment=True,
            download_name=Path(existing_report.file_path).name,
            mimetype="application/pdf",
        )

    # Automatically compile new report if not yet archived
    report = create_pdf_report_for_scan(
        scan=scan,
        user_id=current_user.id,
        username=current_user.username,
        ip_address=request.remote_addr,
    )
    if not report or not Path(report.file_path).exists():
        flash("Failed to compile PDF report.", "danger")
        return redirect(url_for("scanners.scan_results", scan_id=scan.id))

    return send_file(
        report.file_path,
        as_attachment=True,
        download_name=f"SecureScan_AI_Report_{scan.id}.pdf",
        mimetype="application/pdf",
    )


@reporting_bp.route("/", methods=["GET"], endpoint="list_reports")
@reporting_bp.route("/history", methods=["GET"], endpoint="reports_history")
@login_required
def list_reports():
    """
    Display archive of generated PDF security reports.
    Restricted to user's reports unless logged in as administrator.
    """
    page = request.args.get("page", 1, type=int)
    per_page = 10

    if current_user.is_admin:
        query = Report.query
    else:
        query = Report.query.filter_by(user_id=current_user.id)

    pagination = query.order_by(Report.generated_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return render_template(
        "reporting/reports_list.html",
        reports=pagination.items,
        pagination=pagination,
    )


@reporting_bp.route("/download/<int:report_id>", methods=["GET"])
@login_required
def download_report(report_id: int):
    """
    Download a previously generated PDF report from the reports archive.
    Enforces strict IDOR authorization on report owner.
    """
    report = db.session.get(Report, report_id)
    if not report:
        abort(404)

    # Strict IDOR Access Control
    if report.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    pdf_path = Path(report.file_path)
    if not pdf_path.exists():
        flash("The requested PDF report file is no longer available on disk.", "warning")
        return redirect(url_for("reporting.reports_history"))

    return send_file(
        pdf_path,
        as_attachment=True,
        download_name=f"SecureScan_AI_Report_{report.scan_id}.pdf",
        mimetype="application/pdf",
    )

"""
SecureScan AI - Reporting Controller Routes
===========================================
Generates and serves executive-grade PDF security assessment reports.
Maintains report generation history, enforces strict IDOR ownership controls,
and records immutable forensic audit logs.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
from pathlib import Path
from flask import (
    render_template,
    redirect,
    url_for,
    flash,
    request,
    abort,
    send_file,
    current_app,
    Response,
    jsonify,
)
from flask_login import login_required, current_user

from app.extensions import db
from app.models import Scan, Vulnerability, Report, ActivityLog
from app.reporting import reporting_bp
from app.reporting.pdf_generator import build_pdf_report, build_combined_pdf_report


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
    Display archive of generated PDF security reports with search and filtering.
    Restricted to user's reports unless logged in as administrator.
    """
    page = request.args.get("page", 1, type=int)
    q = request.args.get("q", "").strip()
    scan_type = request.args.get("scan_type", "").strip()
    per_page = 10

    query = Report.query.join(Scan)
    if not current_user.is_admin:
        query = query.filter(Report.user_id == current_user.id)

    if q:
        query = query.filter(Scan.target.ilike(f"%{q}%"))
    if scan_type in ("website", "source_code"):
        query = query.filter(Scan.scan_type == scan_type)

    pagination = query.order_by(Report.generated_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    # Fetch user's completed scans for the "Combined Security Assessment" builder
    scans_query = Scan.query.filter_by(status="completed")
    if not current_user.is_admin:
        scans_query = scans_query.filter_by(user_id=current_user.id)
    recent_scans = scans_query.order_by(Scan.created_at.desc()).limit(20).all()

    return render_template(
        "reporting/reports_list.html",
        reports=pagination.items,
        pagination=pagination,
        recent_scans=recent_scans,
        search_query=q,
        current_scan_type=scan_type,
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


@reporting_bp.route("/export/csv/<int:scan_id>", methods=["GET"])
@login_required
def export_csv(scan_id: int):
    """
    Export security scan findings in structured CSV format.
    Enforces strict IDOR authorization on target scan.
    """
    scan = db.session.get(Scan, scan_id)
    if not scan:
        abort(404)
    if scan.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Finding ID",
        "Scan ID",
        "Target Entity",
        "Scan Type",
        "Finding Title",
        "Category",
        "Severity",
        "CVSS v3.1 Score",
        "CWE ID",
        "Risk Description",
        "Technical Evidence",
        "Remediation Guidance",
        "ML Confidence",
    ])

    for vuln in scan.vulnerabilities.order_by(Vulnerability.cvss_score.desc()).all():
        writer.writerow([
            vuln.id,
            scan.id,
            scan.target,
            scan.scan_type,
            vuln.title,
            vuln.category,
            vuln.severity,
            vuln.cvss_score,
            vuln.cwe_id,
            vuln.description,
            vuln.evidence,
            vuln.remediation,
            f"{vuln.ml_confidence:.2f}",
        ])

    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=securescan_findings_scan_{scan.id}.csv"
        },
    )


@reporting_bp.route("/export/json/<int:scan_id>", methods=["GET"])
@login_required
def export_json(scan_id: int):
    """
    Export security scan findings and metadata in structured JSON format.
    Enforces strict IDOR authorization on target scan.
    """
    scan = db.session.get(Scan, scan_id)
    if not scan:
        abort(404)
    if scan.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    data = {
        "scan_metadata": {
            "scan_id": scan.id,
            "target": scan.target,
            "scan_type": scan.scan_type,
            "status": scan.status,
            "overall_severity": scan.overall_severity,
            "risk_score": scan.risk_score,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "total_findings": len(scan.vulnerabilities.all()),
        },
        "vulnerabilities": [
            {
                "id": v.id,
                "title": v.title,
                "category": v.category,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "cwe_id": v.cwe_id,
                "description": v.description,
                "evidence": v.evidence,
                "remediation": v.remediation,
                "ml_confidence": v.ml_confidence,
            }
            for v in scan.vulnerabilities.order_by(Vulnerability.cvss_score.desc()).all()
        ],
    }
    return jsonify(data)


@reporting_bp.route("/combined", methods=["POST"])
@login_required
def combined_report():
    """
    Tier 3: Compile and download a Unified Combined Security Assessment PDF
    evaluating multiple selected website and source code scans.
    """
    scan_ids = request.form.getlist("scan_ids", type=int)
    if not scan_ids or len(scan_ids) < 2:
        flash("Please select at least two completed scans to generate a combined assessment report.", "warning")
        return redirect(url_for("reporting.list_reports"))

    scans = Scan.query.filter(Scan.id.in_(scan_ids)).all()
    for s in scans:
        if s.user_id != current_user.id and not current_user.is_admin:
            abort(403)

    reports_dir = get_reports_dir()
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    pdf_filename = f"combined_assessment_{current_user.id}_{timestamp_str}.pdf"
    out_path = reports_dir / pdf_filename

    try:
        build_combined_pdf_report(
            scans=scans,
            output_path=out_path,
            organization_name="Enterprise Cyber Security Operations",
            analyst_name=current_user.username,
        )
    except Exception as e:
        flash(f"Failed to generate combined report: {str(e)}", "danger")
        return redirect(url_for("reporting.list_reports"))

    # Log activity
    audit = ActivityLog(
        user_id=current_user.id,
        action="REPORT_GENERATED",
        details=f"Compiled Combined Security Assessment across {len(scans)} assets: {[s.id for s in scans]}.",
        ip_address=request.remote_addr,
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add(audit)
    db.session.commit()

    return send_file(
        out_path,
        as_attachment=True,
        download_name=f"SecureScan_AI_Combined_Threat_Assessment_{timestamp_str}.pdf",
        mimetype="application/pdf",
    )

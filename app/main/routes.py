"""
SecureScan AI - Main Controller
===============================
Handles public marketing landing page, system diagnostics,
and data-driven operations dashboard.
"""

from flask import render_template, redirect, url_for, jsonify
from flask_login import login_required, current_user
from sqlalchemy import func
from app.main import main_bp
from app.models import Scan, Vulnerability


@main_bp.route("/")
def index():
    """Public landing page or automatic redirect to operations console."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    return render_template("main/index.html")


@main_bp.route("/dashboard")
@login_required
def dashboard():
    """
    Data-driven operations dashboard.
    Dynamically computes KPI metrics, severity breakdowns, and recent scan audits.
    """
    # 1. Base Query Scoping: Admins see enterprise scans; analysts see their own
    if current_user.is_admin:
        scans_query = Scan.query
        vuln_query = Vulnerability.query.join(Scan, Vulnerability.scan_id == Scan.id)
    else:
        scans_query = Scan.query.filter_by(user_id=current_user.id)
        vuln_query = Vulnerability.query.join(Scan, Vulnerability.scan_id == Scan.id).filter(Scan.user_id == current_user.id)

    # 2. Key Performance Indicators (KPIs)
    total_scans = scans_query.count()
    successful_scans = scans_query.filter_by(status="completed").count()
    failed_scans = scans_query.filter_by(status="failed").count()
    pending_scans = scans_query.filter(Scan.status.in_(["pending", "scanning"])).count()
    total_vulnerabilities = vuln_query.count()

    # 3. Dynamic Severity Breakdown (Zero hardcoding)
    severity_counts_raw = (
        vuln_query.with_entities(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity)
        .all()
    )

    severity_stats = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0,
    }
    for sev_name, count in severity_counts_raw:
        capitalized = sev_name.capitalize() if sev_name else "Info"
        if capitalized in severity_stats:
            severity_stats[capitalized] = count
        else:
            severity_stats[capitalized] = count

    # 4. Recent Scanning Activity (Latest 5 executions)
    recent_scans = scans_query.order_by(Scan.created_at.desc()).limit(5).all()

    return render_template(
        "main/dashboard.html",
        total_scans=total_scans,
        successful_scans=successful_scans,
        failed_scans=failed_scans,
        pending_scans=pending_scans,
        total_vulnerabilities=total_vulnerabilities,
        severity_stats=severity_stats,
        recent_scans=recent_scans,
    )


@main_bp.route("/health")
def health_check():
    """System health check endpoint for monitoring uptime."""
    return jsonify({
        "status": "healthy",
        "service": "securescan-core",
        "environment": "operational",
    }), 200

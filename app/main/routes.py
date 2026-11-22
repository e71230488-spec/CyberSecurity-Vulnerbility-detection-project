"""
SecureScan AI - Main Controller
===============================
Handles public marketing landing page, system diagnostics,
data-driven operations dashboard, and AI/ML model intelligence console.
"""

from __future__ import annotations

import json
from pathlib import Path
from flask import render_template, redirect, url_for, jsonify, request, current_app
from flask_login import login_required, current_user
from sqlalchemy import func

from app.main import main_bp
from app.models import Scan, Vulnerability, MLModel
from app.ml_engine.predictor import predict_vulnerability_risk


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
    Dynamically computes KPI metrics, severity breakdowns, separate web vs SAST
    telemetry, historical risk trends, and recent scan audits.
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

    # 3. Modular Scan Scope Analytics (Web vs SAST)
    website_scans_count = scans_query.filter_by(scan_type="website").count()
    code_scans_count = scans_query.filter_by(scan_type="source_code").count()
    website_vulns_count = vuln_query.filter(Scan.scan_type == "website").count()
    code_vulns_count = vuln_query.filter(Scan.scan_type == "source_code").count()

    # 4. Overall Aggregate Risk Score
    completed_scans = scans_query.filter_by(status="completed")
    avg_risk_raw = completed_scans.with_entities(func.avg(Scan.risk_score)).scalar()
    overall_avg_risk = round(float(avg_risk_raw), 1) if avg_risk_raw is not None else 0.0

    # 5. Dynamic Severity Breakdown (Zero hardcoding)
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

    # 6. Historical Risk Trend Telemetry (Latest 7 scans)
    trend_scans = (
        completed_scans.order_by(Scan.created_at.asc())
        .limit(7)
        .all()
    )
    trend_labels = [s.created_at.strftime("%b %d") for s in trend_scans] if trend_scans else []
    trend_scores = [s.risk_score for s in trend_scans] if trend_scans else []

    # 7. Recent Scanning Activity (Latest 5 executions)
    recent_scans = scans_query.order_by(Scan.created_at.desc()).limit(5).all()

    return render_template(
        "main/dashboard.html",
        total_scans=total_scans,
        successful_scans=successful_scans,
        failed_scans=failed_scans,
        pending_scans=pending_scans,
        total_vulnerabilities=total_vulnerabilities,
        overall_avg_risk=overall_avg_risk,
        website_scans_count=website_scans_count,
        code_scans_count=code_scans_count,
        website_vulns_count=website_vulns_count,
        code_vulns_count=code_vulns_count,
        severity_stats=severity_stats,
        trend_labels=trend_labels,
        trend_scores=trend_scores,
        recent_scans=recent_scans,
    )


@main_bp.route("/ml-analytics", methods=["GET", "POST"])
@login_required
def ml_analytics():
    """
    Interactive AI/ML Vulnerability Intelligence & Explainability Console.
    Displays model benchmarks (Random Forest, Decision Tree, Logistic Regression, SVM),
    5-fold CV metrics, confusion matrix, and live inference simulator with feature token rationales.
    """
    metrics_path = Path(current_app.root_path).parent / "ml_data" / "models" / "evaluation_metrics.json"
    metrics_data = {}
    if metrics_path.exists():
        try:
            with open(metrics_path, "r", encoding="utf-8") as f:
                metrics_data = json.load(f)
        except Exception:
            pass

    # Registered models from DB
    registered_models = MLModel.query.order_by(MLModel.is_active.desc(), MLModel.f1_score.desc()).all()
    active_model = MLModel.query.filter_by(is_active=True).first()

    # Simulator defaults or submitted parameters
    sample_title = "Remote Command Injection in System Subprocess"
    sample_desc = "Application concatenates unvalidated user input into operating system shell."
    sample_evid = "subprocess.Popen('ping ' + user_ip, shell=True)"
    sample_cat = "Command Injection"
    sample_cwe = "CWE-78"
    sample_source = "source_code"

    if request.method == "POST":
        sample_title = request.form.get("title", "").strip() or sample_title
        sample_desc = request.form.get("description", "").strip() or sample_desc
        sample_evid = request.form.get("evidence", "").strip() or sample_evid
        sample_cat = request.form.get("category", "").strip() or sample_cat
        sample_cwe = request.form.get("cwe_id", "").strip() or sample_cwe
        sample_source = request.form.get("source_type", "source_code").strip()

    prediction_result = predict_vulnerability_risk(
        title=sample_title,
        description=sample_desc,
        evidence=sample_evid,
        category=sample_cat,
        cwe_id=sample_cwe,
        source_type=sample_source,
    )

    return render_template(
        "main/ml_analysis.html",
        metrics=metrics_data,
        registered_models=registered_models,
        active_model=active_model,
        prediction_result=prediction_result,
        form_data={
            "title": sample_title,
            "description": sample_desc,
            "evidence": sample_evid,
            "category": sample_cat,
            "cwe_id": sample_cwe,
            "source_type": sample_source,
        },
    )


@main_bp.route("/health")
def health_check():
    """System health check endpoint for monitoring uptime."""
    return jsonify({
        "status": "healthy",
        "service": "securescan-core",
        "environment": "operational",
    }), 200

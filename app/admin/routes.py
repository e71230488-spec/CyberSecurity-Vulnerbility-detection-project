"""
SecureScan AI - Administrative Security Management Routes
=========================================================
Enterprise Role-Based Access Control (RBAC) console providing:
1. System-wide vulnerability metrics and real-time operational health checks.
2. User account lifecycle management (privilege promotion/demotion and deactivation).
3. Self-protection security controls preventing administrative lockout.
4. Active Machine Learning model selection and pipeline reloading.
5. Modular scanner rule enforcement configuration stored in JSON.
6. Immutable security audit logging for all administrative actions.
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from flask import (
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import text

from app.admin import admin_bp
from app.auth.decorators import admin_required
from app.extensions import db
from app.ml_engine.predictor import DEFAULT_MODEL_PATH, load_model_pipeline
from app.models import ActivityLog, MLModel, Scan, User, Vulnerability

# Default baseline configuration for passive and static scanner rule categories
DEFAULT_SCANNER_RULES: Dict[str, Dict[str, Dict[str, Any]]] = {
    "web_scanner": {
        "security_headers": {
            "name": "HTTP Security Headers",
            "description": "Analyze missing or misconfigured security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options).",
            "enabled": True,
            "severity": "Medium",
        },
        "cookie_flags": {
            "name": "Cookie Security Flags",
            "description": "Inspect Set-Cookie directives for Secure, HttpOnly, and SameSite attributes.",
            "enabled": True,
            "severity": "Medium",
        },
        "tls_ssl": {
            "name": "TLS/SSL Encryption & Certificates",
            "description": "Evaluate certificate validity, expiration, and legacy protocol negotiation.",
            "enabled": True,
            "severity": "High",
        },
        "server_fingerprinting": {
            "name": "Server Information Disclosure",
            "description": "Detect banner grabbing and verbose header leakage (Server, X-Powered-By, X-AspNet-Version).",
            "enabled": True,
            "severity": "Low",
        },
    },
    "code_scanner": {
        "injection_flaws": {
            "name": "Command & SQL Injection",
            "description": "Detect raw string formatting in SQL queries and unescaped subprocess/os.system invocations (CWE-78, CWE-89).",
            "enabled": True,
            "severity": "Critical",
        },
        "hardcoded_secrets": {
            "name": "Hardcoded Credentials & Tokens",
            "description": "Identify hardcoded API keys, private keys, passwords, and tokens in source code (CWE-798).",
            "enabled": True,
            "severity": "High",
        },
        "insecure_deserialization": {
            "name": "Insecure Object Deserialization",
            "description": "Detect unsafe deserialization using pickle.loads, marshal, or PyYAML yaml.load (CWE-502).",
            "enabled": True,
            "severity": "Critical",
        },
        "cryptographic_weaknesses": {
            "name": "Weak Cryptographic Primitives",
            "description": "Detect broken cryptographic algorithms (MD5, SHA1, DES) and pseudo-random generators (CWE-327, CWE-338).",
            "enabled": True,
            "severity": "Medium",
        },
        "path_traversal": {
            "name": "Path Traversal & Arbitrary File Access",
            "description": "Detect unsanitized file path concatenation and directory traversal (CWE-22).",
            "enabled": True,
            "severity": "High",
        },
        "ssrf_vulnerabilities": {
            "name": "Server-Side Request Forgery (SSRF)",
            "description": "Identify unvalidated HTTP client requests targeting loopback or internal metadata IP addresses (CWE-918).",
            "enabled": True,
            "severity": "High",
        },
    },
}


def get_rules_file_path() -> Path:
    """Return the absolute path to scanner_rules.json inside the instance directory."""
    instance_dir = Path(current_app.instance_path)
    instance_dir.mkdir(parents=True, exist_ok=True)
    return instance_dir / "scanner_rules.json"


def load_scanner_rules() -> Dict[str, Any]:
    """
    Safely load scanner rules configuration from disk.
    If the file does not exist or is corrupted, initializes with defaults.
    """
    rules_file = get_rules_file_path()
    if not rules_file.exists():
        save_scanner_rules(DEFAULT_SCANNER_RULES)
        return DEFAULT_SCANNER_RULES

    try:
        with open(rules_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "web_scanner" in data and "code_scanner" in data:
                return data
            return DEFAULT_SCANNER_RULES
    except Exception as e:
        print(f"[!] Warning: Failed reading scanner rules ({e}). Restoring defaults.")
        save_scanner_rules(DEFAULT_SCANNER_RULES)
        return DEFAULT_SCANNER_RULES


def save_scanner_rules(rules: Dict[str, Any]) -> None:
    """Safely persist scanner rules to disk via an atomic temporary file replacement."""
    rules_file = get_rules_file_path()
    temp_file = rules_file.with_suffix(".tmp")
    with open(temp_file, "w", encoding="utf-8") as f:
        json.dump(rules, f, indent=2)
    temp_file.replace(rules_file)


@admin_bp.route("/", methods=["GET"], endpoint="admin_panel")
@admin_bp.route("/dashboard", methods=["GET"], endpoint="admin_dashboard")
@login_required
@admin_required
def admin_dashboard():
    """
    Administrative Operations Dashboard.
    Provides system health telemetry, metrics aggregation, user roster,
    audit activity timeline, and active ML model management.
    """
    # 1. System Health Telemetry
    # Database connectivity check
    try:
        db.session.execute(text("SELECT 1")).scalar()
        db_status = "Operational (Healthy)"
        db_healthy = True
    except Exception as e:
        db_status = f"Degraded ({str(e)[:40]})"
        db_healthy = False

    # ML Inference Engine load check
    active_ml_record = MLModel.query.filter_by(is_active=True).first()
    active_model_path = Path(active_ml_record.file_path) if active_ml_record else DEFAULT_MODEL_PATH
    ml_loaded = False
    ml_version_str = "None Registered"

    if active_model_path.exists():
        pipe = load_model_pipeline(active_model_path)
        if pipe is not None:
            ml_loaded = True
            ml_version_str = active_ml_record.name if active_ml_record else "SecureScan-RF-v1"

    # Disk Storage Telemetry
    try:
        disk_usage = shutil.disk_usage(current_app.instance_path)
        free_gb = round(disk_usage.free / (1024**3), 2)
        total_gb = round(disk_usage.total / (1024**3), 2)
        used_percent = round((disk_usage.used / disk_usage.total) * 100, 1)
    except Exception:
        free_gb = 0.0
        total_gb = 0.0
        used_percent = 0.0

    health = {
        "database": {"status": db_status, "healthy": db_healthy},
        "ml_engine": {"loaded": ml_loaded, "active_model": ml_version_str},
        "disk": {"free_gb": free_gb, "total_gb": total_gb, "used_percent": used_percent},
    }

    # 2. Aggregated Platform Metrics
    metrics = {
        "total_users": User.query.count(),
        "active_users": User.query.filter_by(is_active=True).count(),
        "total_scans": Scan.query.count(),
        "website_scans": Scan.query.filter_by(scan_type="website").count(),
        "code_scans": Scan.query.filter_by(scan_type="source_code").count(),
        "total_vulns": Vulnerability.query.count(),
        "critical_vulns": Vulnerability.query.filter_by(severity="Critical").count(),
        "high_vulns": Vulnerability.query.filter_by(severity="High").count(),
        "medium_vulns": Vulnerability.query.filter_by(severity="Medium").count(),
        "low_vulns": Vulnerability.query.filter_by(severity="Low").count(),
    }

    # 3. Recent Records & Entities
    users = User.query.order_by(User.created_at.desc()).all()
    recent_scans = Scan.query.order_by(Scan.created_at.desc()).limit(10).all()
    recent_logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(25).all()
    ml_models = MLModel.query.order_by(MLModel.trained_at.desc()).all()

    if request.headers.get("Accept") == "application/json" or request.args.get("format") == "json":
        return jsonify({
            "status": "success",
            "health": health,
            "metrics": metrics,
        })

    return render_template(
        "admin/dashboard.html",
        title="Admin Control Center",
        health=health,
        metrics=metrics,
        users=users,
        recent_scans=recent_scans,
        recent_logs=recent_logs,
        ml_models=ml_models,
    )


@admin_bp.route("/users/toggle-role/<int:user_id>", methods=["POST"], endpoint="toggle_user_role")
@login_required
@admin_required
def toggle_user_role(user_id: int):
    """
    Promote or demote user role between 'analyst' and 'admin'.
    Enforces strict self-protection to prevent accidental admin lockout.
    """
    target_user = db.session.get(User, user_id)
    if not target_user:
        abort(404)

    # Self-demotion defense guard (CWE-284)
    if target_user.id == current_user.id:
        flash("Privilege alteration rejected: Administrators cannot alter their own role.", "danger")
        return redirect(url_for("admin.admin_dashboard"))

    previous_role = target_user.role
    target_user.role = "analyst" if previous_role == "admin" else "admin"

    # Audit logging
    audit = ActivityLog(
        user_id=current_user.id,
        action="USER_ROLE_UPDATED",
        details=f"Admin {current_user.username} changed role of '{target_user.username}' from '{previous_role}' to '{target_user.role}'.",
        ip_address=request.remote_addr,
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add(audit)
    db.session.commit()

    flash(f"Role for user '{target_user.username}' successfully updated to {target_user.role}.", "success")
    return redirect(url_for("admin.admin_dashboard"))


@admin_bp.route("/users/toggle-status/<int:user_id>", methods=["POST"], endpoint="toggle_user_status")
@login_required
@admin_required
def toggle_user_status(user_id: int):
    """
    Activate or deactivate user account.
    Enforces self-protection to prevent administrators from deactivating themselves.
    """
    target_user = db.session.get(User, user_id)
    if not target_user:
        abort(404)

    # Self-deactivation defense guard (CWE-284)
    if target_user.id == current_user.id:
        flash("Account alteration rejected: Administrators cannot deactivate their own account.", "danger")
        return redirect(url_for("admin.admin_dashboard"))

    target_user.is_active = not target_user.is_active
    status_label = "activated" if target_user.is_active else "deactivated"

    # Audit logging
    audit = ActivityLog(
        user_id=current_user.id,
        action="USER_STATUS_UPDATED",
        details=f"Admin {current_user.username} {status_label} account for '{target_user.username}'.",
        ip_address=request.remote_addr,
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add(audit)
    db.session.commit()

    flash(f"Account for user '{target_user.username}' was successfully {status_label}.", "success")
    return redirect(url_for("admin.admin_dashboard"))


@admin_bp.route("/ml-models/activate/<int:model_id>", methods=["POST"], endpoint="activate_ml_model")
@login_required
@admin_required
def activate_ml_model(model_id: int):
    """
    Designate an MLModel record as active and reload the runtime inference pipeline.
    """
    target_model = db.session.get(MLModel, model_id)
    if not target_model:
        abort(404)

    model_path = Path(target_model.file_path)
    if not model_path.exists():
        flash(f"Model artifact not found on filesystem at '{model_path}'. Cannot activate.", "danger")
        return redirect(url_for("admin.admin_dashboard"))

    # Deactivate all models and mark selected as active
    MLModel.query.update({MLModel.is_active: False})
    target_model.is_active = True

    # Reload runtime inference pipeline cache
    load_model_pipeline(model_path, force_reload=True)

    # Audit logging
    audit = ActivityLog(
        user_id=current_user.id,
        action="ML_MODEL_ACTIVATED",
        details=f"Admin {current_user.username} activated ML model '{target_model.name}' v{target_model.version}.",
        ip_address=request.remote_addr,
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add(audit)
    db.session.commit()

    flash(f"ML Model '{target_model.name}' v{target_model.version} is now active for vulnerability inference.", "success")
    return redirect(url_for("admin.admin_dashboard"))


@admin_bp.route("/rules", methods=["GET", "POST"], endpoint="scanner_rules")
@login_required
@admin_required
def scanner_rules():
    """
    View and toggle active scanner rule categories stored in instance/scanner_rules.json.
    Supports both browser HTML form submissions and programmatic JSON payloads.
    """
    rules = load_scanner_rules()

    if request.method == "POST":
        if request.is_json:
            payload = request.get_json() or {}
            scanner_type = payload.get("scanner_type")
            rule_key = payload.get("rule_key")
            enabled = bool(payload.get("enabled", True))
        else:
            scanner_type = request.form.get("scanner_type")
            rule_key = request.form.get("rule_key")
            enabled = request.form.get("enabled", "true").lower() in ("true", "1", "yes", "on")

        if scanner_type in rules and rule_key in rules[scanner_type]:
            rules[scanner_type][rule_key]["enabled"] = enabled
            save_scanner_rules(rules)
            status_text = "enabled" if enabled else "disabled"

            audit = ActivityLog(
                user_id=current_user.id,
                action="SCANNER_RULES_UPDATED",
                details=f"Admin {current_user.username} {status_text} rule '{rule_key}' in category '{scanner_type}'.",
                ip_address=request.remote_addr,
                timestamp=datetime.now(timezone.utc),
            )
            db.session.add(audit)
            db.session.commit()

            if request.is_json:
                return jsonify({
                    "status": "success",
                    "message": f"Rule '{rule_key}' {status_text}.",
                    "rules": rules,
                }), 200

            flash(f"Scanner rule '{rules[scanner_type][rule_key]['name']}' was {status_text}.", "success")
        else:
            if request.is_json:
                return jsonify({"status": "error", "message": f"Rule '{rule_key}' not found in '{scanner_type}'."}), 400
            flash("Invalid scanner category or rule identifier.", "danger")

        return redirect(url_for("admin.scanner_rules"))

    if request.headers.get("Accept") == "application/json" or request.args.get("format") == "json":
        return jsonify(rules), 200

    return render_template(
        "admin/rules.html",
        title="Scanner Rule Configuration",
        rules=rules,
    )

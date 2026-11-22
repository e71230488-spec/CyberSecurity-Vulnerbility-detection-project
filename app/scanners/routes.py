"""
SecureScan AI - Scanner Controller Routes
=========================================
Handles website vulnerability scanning workflows:
1. Target input and legal authorization confirmation.
2. Invocation of passive web scanner engine.
3. Database persistence of Scan and Vulnerability models.
4. ActivityLog forensic provenance tracking.
5. Ownership-protected scan results and vulnerability detail views.
"""

from datetime import datetime, timezone
from flask import render_template, redirect, url_for, flash, request, abort
from flask_login import login_required, current_user

from app.extensions import db
from app.models import Scan, Vulnerability, ActivityLog
from app.scanners import scanners_bp
from app.scanners.forms import WebsiteScanForm
from app.scanners.web_scanner import WebSecurityScanner


@scanners_bp.route("/", methods=["GET"])
@login_required
def dashboard():
    """Default scanner endpoint: redirects to Website Security Auditor."""
    return redirect(url_for("scanners.website_scan"))


@scanners_bp.route("/website", methods=["GET", "POST"])
@login_required
def website_scan():
    """
    Initiate a passive website vulnerability scan.
    Enforces SSRF boundaries, saves findings to SQLite, and generates audit logs.
    """
    form = WebsiteScanForm()

    if form.validate_on_submit():
        target_input = form.target_url.data.strip()

        # Execute passive web security scan
        scanner = WebSecurityScanner(target_input, timeout=10)
        results = scanner.audit()

        if results["status"] == "failed":
            flash(
                f"Scan Failed: {results.get('error', 'Target host was unreachable or rejected by security boundaries.')}",
                "danger",
            )
            return render_template("scanners/website_scan.html", form=form)

        # 1. Create normalized Scan entity
        scan = Scan(
            user_id=current_user.id,
            scan_type="website",
            target=results["target"],
            status="completed",
            risk_score=results["risk_score"],
            overall_severity=results["overall_severity"],
            created_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
        )
        db.session.add(scan)
        db.session.flush()  # Obtain scan.id for foreign key mapping

        # 2. Persist detected Vulnerabilities
        for item in results["vulnerabilities"]:
            vuln = Vulnerability(
                scan_id=scan.id,
                title=item["title"],
                category=item["category"],
                severity=item["severity"],
                cvss_score=item["cvss_score"],
                cwe_id=item["cwe_id"],
                cve_reference=item.get("cve_reference"),
                description=item["description"],
                evidence=item["evidence"],
                remediation=item["remediation"],
                ml_confidence=item.get("ml_confidence", 0.0),
                created_at=datetime.now(timezone.utc),
            )
            db.session.add(vuln)

        # 3. Non-repudiation Audit Trail (ActivityLog)
        audit_entry = ActivityLog(
            user_id=current_user.id,
            action="WEBSITE_SCAN",
            details=(
                f"Passive scan: '{scan.target[:80]}'. "
                f"Findings: {len(results['vulnerabilities'])}, Posture: {scan.overall_severity}, "
                f"Risk: {scan.risk_score}."
            )[:250],
            ip_address=request.remote_addr,
            timestamp=datetime.now(timezone.utc),
        )
        db.session.add(audit_entry)

        db.session.commit()

        flash(
            f"Security audit for '{scan.target}' completed successfully. "
            f"Threat Posture: {scan.overall_severity} ({len(results['vulnerabilities'])} findings).",
            "success",
        )
        return redirect(url_for("scanners.scan_results", scan_id=scan.id))

    return render_template("scanners/website_scan.html", form=form)


@scanners_bp.route("/results/<int:scan_id>", methods=["GET"])
@login_required
def scan_results(scan_id: int):
    """
    Display comprehensive findings and evidence report for an audited target.
    Restricted to scan author or administrators (RBAC).
    """
    scan = db.session.get(Scan, scan_id)
    if not scan:
        abort(404)

    # Ownership check
    if scan.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    vulnerabilities = scan.vulnerabilities.order_by(Vulnerability.cvss_score.desc()).all()

    return render_template(
        "scanners/scan_results.html",
        scan=scan,
        vulnerabilities=vulnerabilities,
    )


@scanners_bp.route("/vulnerability/<int:vuln_id>", methods=["GET"])
@login_required
def vuln_detail(vuln_id: int):
    """
    Display technical deep-dive, raw evidence, and remediation steps for a specific vulnerability.
    Restricted to scan author or administrators (RBAC).
    """
    vuln = db.session.get(Vulnerability, vuln_id)
    if not vuln:
        abort(404)

    # Ownership check via parent scan
    if vuln.scan.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    return render_template("scanners/vuln_detail.html", vuln=vuln)

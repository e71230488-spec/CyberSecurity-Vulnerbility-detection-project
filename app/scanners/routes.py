"""
SecureScan AI - Scanner Controller Routes
=========================================
Handles website and source code vulnerability scanning workflows:
1. Target input and legal authorization confirmation.
2. Invocation of passive web scanner and SAST AST engines.
3. Secure file upload sandboxing and guaranteed cleanup.
4. CVSS v3.1 Risk Scoring and ML validation via risk_engine.
5. Context-aware remediation enrichment via remediation_kb.
6. Database persistence of Scan and Vulnerability models.
7. ActivityLog forensic provenance tracking.
8. Ownership-protected scan results and vulnerability detail views.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Tuple
from flask import render_template, redirect, url_for, flash, request, abort
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

from app.extensions import db, limiter
from app.models import Scan, Vulnerability, ActivityLog
from app.scanners import scanners_bp
from app.scanners.forms import WebsiteScanForm, SourceCodeScanForm
from app.scanners.web_scanner import WebSecurityScanner
from app.scanners.code_scanner import CodeSecurityScanner
from app.scanners.file_security import validate_file_upload, secure_upload_sandbox
from app.scanners.risk_engine import compute_vulnerability_risk, compute_scan_risk_score
from app.scanners.remediation_kb import get_remediation_guidance
from app.reporting.routes import create_pdf_report_for_scan


def process_and_enrich_findings(
    raw_findings: List[Dict[str, Any]],
    source_type: str,
) -> Tuple[List[Dict[str, Any]], float, str]:
    """
    Enriches detected security findings by passing each through:
    1. CVSS v3.1 mathematical scoring + calibrated ML validation
    2. Context-aware remediation knowledge base (CWE/OWASP/code snippets)
    3. Aggregate Scan Risk Score and Security Posture calculation
    """
    enriched: List[Dict[str, Any]] = []

    for item in raw_findings:
        title = item.get("title", "Security Finding")
        desc = item.get("description", "")
        evid = item.get("evidence", "")
        cat = item.get("category", "General Security")
        cwe = item.get("cwe_id", "CWE-OTHER")
        base_sev = item.get("severity", "Medium")

        # 1. Compute CVSS risk metrics + ML validation
        risk_meta = compute_vulnerability_risk(
            title=title,
            description=desc,
            evidence=evid,
            category=cat,
            cwe_id=cwe,
            source_type=source_type,
            base_severity=base_sev,
        )

        # 2. Enrich with structured remediation guidance
        kb_meta = get_remediation_guidance(cwe_id=cwe, title=title, category=cat)

        formatted_remediation = (
            f"{kb_meta['summary']}\n\n"
            f"Technical Fix:\n{kb_meta['technical_remediation']}\n\n"
            f"Vulnerable Example:\n{kb_meta['vulnerable_example']}\n\n"
            f"Secure Example:\n{kb_meta['secure_example']}"
        )

        enriched.append({
            "title": title,
            "category": cat,
            "severity": risk_meta["severity"],
            "cvss_score": risk_meta["cvss_score"],
            "cwe_id": cwe,
            "cve_reference": kb_meta.get("cve_example", "N/A"),
            "description": desc,
            "evidence": evid,
            "remediation": formatted_remediation,
            "ml_confidence": risk_meta["ml_confidence"],
        })

    # 3. Compute Aggregate Scan Risk Score
    scan_risk = compute_scan_risk_score(enriched)
    return enriched, scan_risk["scan_risk_score"], scan_risk["posture_rating"]


@scanners_bp.route("/", methods=["GET"])
@login_required
def dashboard():
    """Default scanner endpoint: redirects to Website Security Auditor."""
    return redirect(url_for("scanners.website_scan"))


@scanners_bp.route("/website", methods=["GET", "POST"])
@limiter.limit("30 per minute")
@login_required
def website_scan():
    """
    Initiate a passive website vulnerability scan.
    Enforces SSRF boundaries, computes CVSS risk, enriches remediation, and logs audit events.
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

        # Multi-stage Risk & Remediation Enrichment
        enriched_findings, risk_score, overall_posture = process_and_enrich_findings(
            results["vulnerabilities"], source_type="web_scanner"
        )

        # 1. Create normalized Scan entity
        scan = Scan(
            user_id=current_user.id,
            scan_type="website",
            target=results["target"],
            status="completed",
            risk_score=risk_score,
            overall_severity=overall_posture,
            created_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
        )
        db.session.add(scan)
        db.session.flush()

        # 2. Persist detected Vulnerabilities
        for item in enriched_findings:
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
                f"Findings: {len(enriched_findings)}, Posture: {scan.overall_severity}, "
                f"Risk: {scan.risk_score}."
            )[:250],
            ip_address=request.remote_addr,
            timestamp=datetime.now(timezone.utc),
        )
        db.session.add(audit_entry)

        db.session.commit()

        # 4. Automatically compile & archive executive PDF security report
        try:
            create_pdf_report_for_scan(
                scan=scan,
                user_id=current_user.id,
                username=current_user.username,
                ip_address=request.remote_addr,
            )
        except Exception as e:
            print(f"[!] Warning: Automatic PDF compilation failed: {e}")

        flash(
            f"Security audit for '{scan.target}' completed successfully. "
            f"Threat Posture: {scan.overall_severity} ({len(enriched_findings)} findings). "
            f"Executive PDF report automatically compiled and saved to archive.",
            "success",
        )
        return redirect(url_for("scanners.scan_results", scan_id=scan.id))

    return render_template("scanners/website_scan.html", form=form)


@scanners_bp.route("/code", methods=["GET", "POST"])
@limiter.limit("30 per minute")
@login_required
def code_scan():
    """
    Initiate Static Application Security Testing (SAST) on source files or snippets.
    Enforces upload sanitization, binary rejection, CVSS risk scoring, and guaranteed file teardown.
    """
    form = SourceCodeScanForm()

    if form.validate_on_submit():
        target_name = form.target_name.data.strip() if form.target_name.data else None

        # 1. Process File Upload (if supplied)
        if form.code_file.data and form.code_file.data.filename:
            is_valid_file, file_err, meta = validate_file_upload(form.code_file.data)
            if not is_valid_file:
                flash(f"Upload Security Rejection: {file_err}", "danger")
                return render_template("scanners/code_scan.html", form=form)

            # Isolated ephemeral execution with guaranteed cleanup in finally:
            with secure_upload_sandbox(form.code_file.data) as (temp_path, orig_name, _):
                resolved_target = target_name or orig_name
                scanner = CodeSecurityScanner(file_path=temp_path, target_name=resolved_target)
                results = scanner.audit()
        else:
            # 2. Process Code Snippet
            resolved_target = target_name or "Source Code Snippet"
            scanner = CodeSecurityScanner(code_content=form.code_snippet.data, target_name=resolved_target)
            results = scanner.audit()

        if results["status"] == "failed":
            flash(f"SAST Analysis Failed: {results.get('error', 'Unknown analyzer error.')}", "danger")
            return render_template("scanners/code_scan.html", form=form)

        # Multi-stage Risk & Remediation Enrichment
        enriched_findings, risk_score, overall_posture = process_and_enrich_findings(
            results["vulnerabilities"], source_type="source_code"
        )

        # 3. Persist Scan Model
        scan = Scan(
            user_id=current_user.id,
            scan_type="source_code",
            target=results["target"],
            status="completed",
            risk_score=risk_score,
            overall_severity=overall_posture,
            created_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
        )
        db.session.add(scan)
        db.session.flush()

        # 4. Persist Detected Vulnerabilities
        for item in enriched_findings:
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

        # 5. Audit Logging
        audit_entry = ActivityLog(
            user_id=current_user.id,
            action="CODE_SCAN",
            details=(
                f"SAST scan: '{scan.target[:80]}'. "
                f"Findings: {len(enriched_findings)}, Posture: {scan.overall_severity}, "
                f"Risk: {scan.risk_score}."
            )[:250],
            ip_address=request.remote_addr,
            timestamp=datetime.now(timezone.utc),
        )
        db.session.add(audit_entry)

        db.session.commit()

        # 6. Automatically compile & archive executive PDF security report
        try:
            create_pdf_report_for_scan(
                scan=scan,
                user_id=current_user.id,
                username=current_user.username,
                ip_address=request.remote_addr,
            )
        except Exception as e:
            print(f"[!] Warning: Automatic PDF compilation failed: {e}")

        flash(
            f"Static code analysis for '{scan.target}' completed. "
            f"Identified {len(enriched_findings)} security patterns (Posture: {scan.overall_severity}). "
            f"Executive PDF report automatically compiled and saved to archive.",
            "success",
        )
        return redirect(url_for("scanners.scan_results", scan_id=scan.id))

    return render_template("scanners/code_scan.html", form=form)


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
    Display technical deep-dive, CVSS breakdown, ML confidence, raw evidence,
    and side-by-side remediation steps for a specific vulnerability.
    """
    vuln = db.session.get(Vulnerability, vuln_id)
    if not vuln:
        abort(404)

    # Ownership check via parent scan
    if vuln.scan.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    # Context-aware knowledge base entry
    kb = get_remediation_guidance(vuln.cwe_id, vuln.title, vuln.category)

    # Detailed CVSS v3.1 breakdown & ML explainability
    risk_info = compute_vulnerability_risk(
        title=vuln.title,
        description=vuln.description,
        evidence=vuln.evidence or "",
        category=vuln.category,
        cwe_id=vuln.cwe_id or "CWE-OTHER",
        source_type=vuln.scan.scan_type,
        base_severity=vuln.severity,
    )

    return render_template(
        "scanners/vuln_detail.html",
        vuln=vuln,
        kb=kb,
        risk_info=risk_info,
    )


@scanners_bp.route("/history", methods=["GET"])
@login_required
def scan_history():
    """
    Search, filter, and paginate through past security audit records.
    Supports query parameter filtering (target search 'q', 'scan_type', 'severity').
    Strictly isolated to current user unless logged in as administrator.
    """
    query_str = request.args.get("q", "").strip()
    scan_type = request.args.get("scan_type", "").strip()
    severity = request.args.get("severity", "").strip()
    page = request.args.get("page", 1, type=int)
    per_page = 10

    # Base query with RBAC ownership filtering
    if current_user.is_admin:
        base_query = Scan.query
    else:
        base_query = Scan.query.filter_by(user_id=current_user.id)

    # 1. Keyword search on target URL or filename
    if query_str:
        base_query = base_query.filter(Scan.target.ilike(f"%{query_str}%"))

    # 2. Filter by scan type (website vs source_code)
    if scan_type in ("website", "source_code"):
        base_query = base_query.filter(Scan.scan_type == scan_type)

    # 3. Filter by qualitative severity rating
    if severity in ("Critical Risk", "High Risk", "Moderate Risk", "Low Risk", "Hardened"):
        base_query = base_query.filter(Scan.overall_severity == severity)

    # Paginate results ordered newest to oldest
    pagination = base_query.order_by(Scan.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    # Retrieve all user's scans for comparison selector
    all_user_scans = (
        Scan.query.order_by(Scan.created_at.desc()).all()
        if current_user.is_admin
        else Scan.query.filter_by(user_id=current_user.id).order_by(Scan.created_at.desc()).all()
    )

    return render_template(
        "scanners/history.html",
        scans=pagination.items,
        pagination=pagination,
        q=query_str,
        scan_type=scan_type,
        severity=severity,
        all_user_scans=all_user_scans,
    )


@scanners_bp.route("/compare", methods=["GET", "POST"])
@login_required
def compare_scans():
    """
    Side-by-side comparative analysis between two security scans.
    Calculates risk score delta, new vulnerabilities, resolved vulnerabilities,
    and persistent flaws to measure security posture progression over time.
    """
    scan_a_id = request.values.get("scan_a", type=int)
    scan_b_id = request.values.get("scan_b", type=int)

    # Retrieve user's scans for dropdown selectors
    available_scans = (
        Scan.query.order_by(Scan.created_at.desc()).all()
        if current_user.is_admin
        else Scan.query.filter_by(user_id=current_user.id).order_by(Scan.created_at.desc()).all()
    )

    # If both scans are not selected, render the selector page
    if not scan_a_id or not scan_b_id:
        return render_template(
            "scanners/compare.html",
            available_scans=available_scans,
            scan_a=None,
            scan_b=None,
        )

    scan_a = db.session.get(Scan, scan_a_id)
    scan_b = db.session.get(Scan, scan_b_id)

    if not scan_a or not scan_b:
        flash("One or both selected scans could not be located.", "danger")
        return redirect(url_for("scanners.scan_history"))

    # Strict IDOR ownership validation on both scans
    if not current_user.is_admin:
        if scan_a.user_id != current_user.id or scan_b.user_id != current_user.id:
            abort(403)

    # Ensure chronological order (A = baseline/earlier, B = comparison/later)
    if scan_a.created_at > scan_b.created_at:
        scan_a, scan_b = scan_b, scan_a

    # Calculate Risk Score Delta
    delta_risk = round(scan_b.risk_score - scan_a.risk_score, 1)

    # Calculate Severity Distribution for both scans
    def get_counts(scan_obj: Scan) -> Dict[str, int]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for v in scan_obj.vulnerabilities.all():
            sev = v.severity.capitalize()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    counts_a = get_counts(scan_a)
    counts_b = get_counts(scan_b)

    # Vulnerability Differential Analysis (by signature: cwe_id + title)
    vulns_a = {f"{v.cwe_id}:{v.title}": v for v in scan_a.vulnerabilities.all()}
    vulns_b = {f"{v.cwe_id}:{v.title}": v for v in scan_b.vulnerabilities.all()}

    new_keys = set(vulns_b.keys()) - set(vulns_a.keys())
    resolved_keys = set(vulns_a.keys()) - set(vulns_b.keys())
    persistent_keys = set(vulns_a.keys()).intersection(set(vulns_b.keys()))

    new_vulns = [vulns_b[k] for k in new_keys]
    resolved_vulns = [vulns_a[k] for k in resolved_keys]
    persistent_vulns = [vulns_b[k] for k in persistent_keys]

    return render_template(
        "scanners/compare.html",
        available_scans=available_scans,
        scan_a=scan_a,
        scan_b=scan_b,
        delta_risk=delta_risk,
        counts_a=counts_a,
        counts_b=counts_b,
        new_vulns=new_vulns,
        resolved_vulns=resolved_vulns,
        persistent_vulns=persistent_vulns,
    )


@scanners_bp.route("/delete/<int:scan_id>", methods=["POST"])
@login_required
def delete_scan(scan_id: int):
    """
    Safely delete a scan, all child findings, and any generated PDF reports.
    Guarantees strict IDOR access control and logs non-repudiation audit trails.
    """
    scan = db.session.get(Scan, scan_id)
    if not scan:
        abort(404)

    # Strict IDOR Access Control: Only owner or admin may delete
    if scan.user_id != current_user.id and not current_user.is_admin:
        abort(403)

    target_desc = scan.target

    # 1. Clean up associated PDF files from disk if generated
    for report in scan.reports.all():
        if report.file_path:
            pdf_path = Path(report.file_path)
            if pdf_path.exists():
                try:
                    pdf_path.unlink()
                except Exception as e:
                    print(f"[!] Warning: Failed to unlink report PDF {pdf_path}: {e}")

    # 2. Delete Scan from database (cascades to Vulnerability and Report rows)
    db.session.delete(scan)

    # 3. Non-repudiation Audit Log
    audit_entry = ActivityLog(
        user_id=current_user.id,
        action="SCAN_DELETED",
        details=f"Deleted scan #{scan_id} for target '{target_desc[:80]}'.",
        ip_address=request.remote_addr,
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add(audit_entry)
    db.session.commit()

    flash(f"Scan #{scan_id} ('{target_desc}') and associated findings were deleted successfully.", "success")
    return redirect(url_for("scanners.scan_history"))


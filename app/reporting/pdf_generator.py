"""
SecureScan AI - 3-Tier Executive & Forensic PDF Report Generator
================================================================
Generates professional, publication-ready security audit PDF reports using ReportLab:
1. Tier 1: Website Security Assessment (OWASP Top 10, TLS profile, HTTP headers, endpoints).
2. Tier 2: Source Code Security Audit (SAST AST rules, CWE Top 25, code context evidence).
3. Tier 3: Combined Organizational Security Assessment (Multi-target executive rollup).
Includes cover branding, executive summary severity matrix, CVSS v3.1 quantitative breakdowns,
forensic code evidence with line numbers, context-aware remediation, and compliance mapping.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether,
)
from reportlab.pdfgen import canvas

# Color Palette (Cybersecurity Dark / Executive Print Theme)
PRIMARY_COLOR = colors.HexColor("#0f172a")     # Slate 900
CYAN_ACCENT = colors.HexColor("#0891b2")       # Cyan 600
BORDER_COLOR = colors.HexColor("#334155")      # Slate 700
BG_DARK = colors.HexColor("#1e293b")           # Slate 800
BG_LIGHT = colors.HexColor("#f8fafc")          # Slate 50

# Severity Colors
SEV_COLORS = {
    "Critical": colors.HexColor("#ef4444"),    # Red 500
    "High": colors.HexColor("#f97316"),        # Orange 500
    "Medium": colors.HexColor("#eab308"),      # Yellow 500
    "Low": colors.HexColor("#3b82f6"),         # Blue 500
    "Info": colors.HexColor("#64748b"),        # Slate 500
}


class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas to dynamically compute and render total page count
    and professional confidentiality footer stamps.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, total_pages: int):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))

        # Running Header (pages > 1)
        if self._pageNumber > 1:
            self.drawString(54, 750, "SecureScan AI — Cybersecurity Vulnerability & Threat Assessment Report")
            self.drawRightString(612 - 54, 750, "STRICTLY CONFIDENTIAL")
            self.setStrokeColor(BORDER_COLOR)
            self.setLineWidth(0.5)
            self.line(54, 744, 612 - 54, 744)

        # Running Footer
        page_str = f"Page {self._pageNumber} of {total_pages}"
        self.drawString(54, 36, "STRICTLY CONFIDENTIAL — FOR AUTHORIZED SECURITY PERSONNEL ONLY")
        self.drawRightString(612 - 54, 36, page_str)
        self.setStrokeColor(BORDER_COLOR)
        self.setLineWidth(0.5)
        self.line(54, 46, 612 - 54, 46)

        self.restoreState()


def _get_report_styles():
    """Build reusable typography styles."""
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CoverTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=22,
        leading=26,
        textColor=PRIMARY_COLOR,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "CoverSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=14,
        textColor=CYAN_ACCENT,
        spaceAfter=14,
    )
    heading2_style = ParagraphStyle(
        "ReportHeading2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=17,
        textColor=PRIMARY_COLOR,
        spaceBefore=14,
        spaceAfter=8,
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155"),
        spaceAfter=6,
    )
    code_style = ParagraphStyle(
        "EvidenceCode",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
        borderPadding=6,
        spaceAfter=6,
    )
    return {
        "title": title_style,
        "subtitle": subtitle_style,
        "heading2": heading2_style,
        "body": body_style,
        "code": code_style,
    }


def build_pdf_report(
    scan: Any,
    vulnerabilities: List[Any],
    output_path: Path | str,
    analyst_name: str = "SecureScan Analyst",
    report_tier: Optional[str] = None,
) -> Path:
    """
    Builds and writes a comprehensive executive & technical security report to disk.
    Supports Tier 1 (Website Security Assessment) and Tier 2 (Source Code Security Audit).
    """
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(out_file),
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54,
    )

    sty = _get_report_styles()
    story = []

    # 1. Header Banner & Branding
    is_website = (scan.scan_type == "website")
    tier_title = "WEBSITE SECURITY ASSESSMENT REPORT" if is_website else "SOURCE CODE SECURITY AUDIT REPORT"
    tier_subtitle = (
        "Authorized Web Perimeter & Passive Transport Layer Security Assessment (OWASP Top 10 Aligned)"
        if is_website
        else "Static Application Security Testing (SAST) Code Audit & Forensic Evidence Report (CWE Top 25 Aligned)"
    )

    story.append(Paragraph(f"SECURESCAN AI — {tier_title}", sty["title"]))
    story.append(Paragraph(tier_subtitle, sty["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN_ACCENT, spaceAfter=14))

    # 2. Target & Audit Metadata Table
    audit_date = (
        scan.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        if getattr(scan, "created_at", None)
        else datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    meta_data = [
        [Paragraph("<b>Target Asset:</b>", sty["body"]), Paragraph(str(scan.target), sty["body"]),
         Paragraph("<b>Audit Scope:</b>", sty["body"]), Paragraph("Web Perimeter" if is_website else "Static Source Code", sty["body"])],
        [Paragraph("<b>Timestamp:</b>", sty["body"]), Paragraph(audit_date, sty["body"]),
         Paragraph("<b>Lead Auditor:</b>", sty["body"]), Paragraph(analyst_name, sty["body"])],
        [Paragraph("<b>Threat Posture:</b>", sty["body"]), Paragraph(f"<b>{scan.overall_severity}</b>", sty["body"]),
         Paragraph("<b>Composite Risk:</b>", sty["body"]), Paragraph(f"<b>{scan.risk_score} / 10.0 (CVSS v3.1)</b>", sty["body"])],
    ]

    meta_table = Table(meta_data, colWidths=[110, 150, 110, 134])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 12))

    # 3. Executive Threat Summary & Severity Breakdown
    story.append(Paragraph("Executive Threat Summary & Risk Matrix", sty["heading2"]))

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for v in vulnerabilities:
        sev = v.severity.capitalize() if hasattr(v, "severity") else v.get("severity", "Low").capitalize()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    summary_text = (
        f"This automated cybersecurity assessment identified a total of <b>{len(vulnerabilities)}</b> findings "
        f"across the target surface. The overall organizational risk is assessed at <b>{scan.overall_severity}</b> "
        f"(Composite Risk Score: <b>{scan.risk_score} / 10.0</b>). All findings are mapped to MITRE CWE taxonomies "
        f"and calibrated via supervised machine learning probability distributions."
    )
    story.append(Paragraph(summary_text, sty["body"]))
    story.append(Spacer(1, 6))

    sev_table_data = [
        ["Severity Rating", "CVSS v3.1 Scale", "Detected Count", "Action Mandate"],
        ["Critical Risk", "9.0 - 10.0", str(sev_counts["Critical"]), "Immediate Remediation Required"],
        ["High Risk", "7.0 - 8.9", str(sev_counts["High"]), "Remediate within 24-48 Hours"],
        ["Moderate Risk", "4.0 - 6.9", str(sev_counts["Medium"]), "Address during standard release cycle"],
        ["Low Risk", "0.1 - 3.9", str(sev_counts["Low"]), "Hardening & defense-in-depth"],
    ]

    sev_table = Table(sev_table_data, colWidths=[110, 100, 100, 194])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY_COLOR),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
        ("BACKGROUND", (0, 1), (0, 1), SEV_COLORS["Critical"]),
        ("BACKGROUND", (0, 2), (0, 2), SEV_COLORS["High"]),
        ("BACKGROUND", (0, 3), (0, 3), SEV_COLORS["Medium"]),
        ("BACKGROUND", (0, 4), (0, 4), SEV_COLORS["Low"]),
        ("TEXTCOLOR", (0, 1), (0, -1), colors.white),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ALIGN", (1, 0), (2, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 4.5),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 12))

    # 4. Standards & Compliance Alignment Section
    story.append(Paragraph("Security Standards & Framework Alignment", sty["heading2"]))
    if is_website:
        compliance_text = (
            "This web assessment aligns with the <b>OWASP Top 10 (2021)</b> web security framework, evaluating "
            "Broken Access Control (A01), Cryptographic Failures (A02), Injection Flaws (A03), and Security Misconfigurations (A05). "
            "Transport-layer defenses are verified against RFC 6797 (HSTS) and RFC 8996 (TLS deprecation)."
        )
    else:
        compliance_text = (
            "This static source code audit aligns with the <b>MITRE CWE Top 25 Most Dangerous Software Weaknesses</b>, "
            "focusing on SQL Injection (CWE-89), OS Command Injection (CWE-78), Cross-Site Scripting (CWE-79), "
            "XML External Entity Injection (CWE-611), Insecure Deserialization (CWE-502), and Hardcoded Secrets (CWE-798)."
        )
    story.append(Paragraph(compliance_text, sty["body"]))
    story.append(Spacer(1, 10))

    # 5. Detailed Forensic Findings
    story.append(Paragraph("Detailed Technical Findings & Remediation Roadmap", sty["heading2"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER_COLOR, spaceAfter=8))

    if not vulnerabilities:
        story.append(Paragraph("<i>No security vulnerabilities were identified during this audit. Target demonstrates a hardened security posture.</i>", sty["body"]))
    else:
        for idx, vuln in enumerate(vulnerabilities, start=1):
            if isinstance(vuln, dict):
                title = vuln.get("title", "Vulnerability")
                severity = str(vuln.get("severity", "Low")).capitalize()
                cvss = vuln.get("cvss_score", 0.0)
                cwe = vuln.get("cwe_id", "CWE-OTHER") or "CWE-OTHER"
                certainty = vuln.get("certainty", "Confirmed Vulnerability")
                desc = vuln.get("description", "No description provided.")
                evid = vuln.get("evidence", "No technical evidence recorded.") or "No payload recorded."
                remed = vuln.get("remediation", "Apply defensive validation.")
                ml_conf = vuln.get("ml_confidence", 0.0)
            else:
                title = getattr(vuln, "title", "Vulnerability")
                severity = str(getattr(vuln, "severity", "Low")).capitalize()
                cvss = getattr(vuln, "cvss_score", 0.0)
                cwe = getattr(vuln, "cwe_id", "CWE-OTHER") or "CWE-OTHER"
                certainty = getattr(vuln, "certainty", "Confirmed Vulnerability")
                desc = getattr(vuln, "description", "No description provided.")
                evid = getattr(vuln, "evidence", "No technical evidence recorded.") or "No payload recorded."
                remed = getattr(vuln, "remediation", "Apply defensive validation.")
                ml_conf = getattr(vuln, "ml_confidence", 0.0)

            finding_header = [
                [
                    Paragraph(f"<b>#{idx}. {title}</b>", ParagraphStyle("FTitle", parent=sty["body"], fontName="Helvetica-Bold", fontSize=9.5, textColor=PRIMARY_COLOR)),
                    Paragraph(f"<b>{severity}</b>", ParagraphStyle("FSev", parent=sty["body"], fontName="Helvetica-Bold", textColor=SEV_COLORS.get(severity, colors.black), alignment=1)),
                    Paragraph(f"CVSS: <b>{cvss}</b>", ParagraphStyle("FCVSS", parent=sty["body"], fontName="Helvetica-Bold", alignment=1)),
                    Paragraph(f"ML Conf: <b>{ml_conf*100:.1f}%</b>", ParagraphStyle("FML", parent=sty["body"], alignment=2)),
                ]
            ]
            f_table = Table(finding_header, colWidths=[264, 80, 80, 80])
            f_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f5f9")),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
                ("PADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))

            formatted_evid = evid.replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br/>")

            elements = [
                f_table,
                Spacer(1, 4),
                Paragraph(f"<b>Taxonomy:</b> {cwe} | <b>Classification:</b> {certainty} | <b>Target:</b> {scan.target}", sty["body"]),
                Paragraph(f"<b>Risk Description:</b> {desc}", sty["body"]),
                Paragraph("<b>Captured Forensic Evidence:</b>", sty["body"]),
                Paragraph(formatted_evid, sty["code"]),
                Paragraph(f"<b>Recommended Remediation:</b> {remed.replace(chr(10), '<br/>')}", sty["body"]),
                Spacer(1, 10),
            ]
            story.append(KeepTogether(elements))

    # 6. Methodological Disclaimer
    story.append(Spacer(1, 10))
    story.append(Paragraph("Audit Methodology & Legal Notice", ParagraphStyle("DisclaimerH", parent=sty["heading2"], fontSize=10, leading=13)))
    disclaimer = (
        "This security assessment was conducted through non-destructive, authorized vulnerability scanning "
        "and static AST rule analysis. Testing is limited to the defined target boundaries. "
        "SecureScan AI disclaims liability for any environmental modifications made following this report. "
        "All vulnerability data is classified as STRICTLY CONFIDENTIAL."
    )
    story.append(Paragraph(disclaimer, ParagraphStyle("DiscBody", parent=sty["body"], fontSize=7, leading=9.5, textColor=colors.HexColor("#64748b"))))

    doc.build(story, canvasmaker=NumberedCanvas)
    return out_file


def build_combined_pdf_report(
    scans: List[Any],
    output_path: Path | str,
    organization_name: str = "Enterprise Security Operations",
    analyst_name: str = "SecureScan Analyst",
) -> Path:
    """
    Tier 3: Generates a unified Organizational Cybersecurity Threat Assessment PDF
    aggregating findings from multiple website and source code scans.
    """
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(out_file),
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54,
    )

    sty = _get_report_styles()
    story = []

    # 1. Header Banner & Branding
    story.append(Paragraph("SECURESCAN AI — COMBINED SECURITY ASSESSMENT", sty["title"]))
    story.append(Paragraph("Unified Multi-Target Cyber Risk & Compliance Assessment Report", sty["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN_ACCENT, spaceAfter=14))

    # Aggregate Statistics
    total_findings = sum(len(s.vulnerabilities.all()) for s in scans)
    max_risk = max((s.risk_score for s in scans), default=0.0)
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    for s in scans:
        for v in s.vulnerabilities.all():
            sev = v.severity.capitalize()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

    overall_org_posture = (
        "Critical" if sev_counts["Critical"] > 0
        else ("High" if sev_counts["High"] > 0
        else ("Medium" if sev_counts["Medium"] > 0
        else "Low"))
    )

    # 2. Executive Metadata Table
    audit_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    meta_data = [
        [Paragraph("<b>Organization:</b>", sty["body"]), Paragraph(organization_name, sty["body"]),
         Paragraph("<b>Evaluated Assets:</b>", sty["body"]), Paragraph(f"{len(scans)} Target Assets", sty["body"])],
        [Paragraph("<b>Audit Date:</b>", sty["body"]), Paragraph(audit_date, sty["body"]),
         Paragraph("<b>Lead Auditor:</b>", sty["body"]), Paragraph(analyst_name, sty["body"])],
        [Paragraph("<b>Unified Threat Posture:</b>", sty["body"]), Paragraph(f"<b>{overall_org_posture} Risk</b>", sty["body"]),
         Paragraph("<b>Peak Target Risk:</b>", sty["body"]), Paragraph(f"<b>{max_risk} / 10.0</b>", sty["body"])],
    ]

    meta_table = Table(meta_data, colWidths=[110, 150, 110, 134])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 14))

    # 3. Evaluated Target Assets Summary Table
    story.append(Paragraph("Evaluated Target Scope & Threat Distribution", sty["heading2"]))

    target_table_data = [["Asset Identifier", "Asset Scope", "Vulnerabilities", "Peak Risk", "Threat Posture"]]
    for s in scans:
        scope_label = "Web Application" if s.scan_type == "website" else "Source Code Repo"
        target_table_data.append([
            str(s.target)[:30],
            scope_label,
            str(len(s.vulnerabilities.all())),
            f"{s.risk_score} / 10.0",
            s.overall_severity,
        ])

    target_table = Table(target_table_data, colWidths=[160, 100, 80, 80, 84])
    target_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY_COLOR),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(target_table)
    story.append(Spacer(1, 14))

    # 4. Aggregated Technical Findings by Asset
    story.append(Paragraph("Consolidated High-Priority Vulnerabilities Across Organization", sty["heading2"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER_COLOR, spaceAfter=8))

    item_num = 1
    for s in scans:
        vulns = sorted(s.vulnerabilities.all(), key=lambda v: getattr(v, "cvss_score", 0.0), reverse=True)
        for vuln in vulns:
            sev = str(vuln.severity).capitalize()
            # Only include Critical and High findings in combined executive summary if list is very large
            if total_findings > 15 and sev not in ("Critical", "High"):
                continue

            finding_header = [
                [
                    Paragraph(f"<b>#{item_num}. {vuln.title}</b>", ParagraphStyle("FTitle", parent=sty["body"], fontName="Helvetica-Bold", fontSize=9, textColor=PRIMARY_COLOR)),
                    Paragraph(f"<b>{sev}</b>", ParagraphStyle("FSev", parent=sty["body"], fontName="Helvetica-Bold", textColor=SEV_COLORS.get(sev, colors.black), alignment=1)),
                    Paragraph(f"Asset: <b>{s.target[:20]}</b>", ParagraphStyle("FAsset", parent=sty["body"], fontSize=8, alignment=1)),
                    Paragraph(f"CVSS: <b>{vuln.cvss_score}</b>", ParagraphStyle("FCVSS", parent=sty["body"], fontName="Helvetica-Bold", alignment=2)),
                ]
            ]
            f_table = Table(finding_header, colWidths=[244, 70, 110, 80])
            f_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f5f9")),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]))

            elements = [
                f_table,
                Spacer(1, 3),
                Paragraph(f"<b>Taxonomy:</b> {vuln.cwe_id} | <b>Target:</b> {s.target}", sty["body"]),
                Paragraph(f"<b>Remediation Mandate:</b> {vuln.remediation.splitlines()[0] if vuln.remediation else 'Apply mitigation'}", sty["body"]),
                Spacer(1, 8),
            ]
            story.append(KeepTogether(elements))
            item_num += 1

    # 5. Methodological Disclaimer
    story.append(Spacer(1, 10))
    story.append(Paragraph("Enterprise Governance & Compliance Disclaimer", ParagraphStyle("DisclaimerH", parent=sty["heading2"], fontSize=10, leading=13)))
    disclaimer = (
        "This combined threat report aggregates multi-vector passive web scans and static code analysis. "
        "It provides executive leadership with unified visibility into cross-platform software vulnerabilities. "
        "Confidential document. Unauthorized reproduction or dissemination is strictly prohibited."
    )
    story.append(Paragraph(disclaimer, ParagraphStyle("DiscBody", parent=sty["body"], fontSize=7, leading=9.5, textColor=colors.HexColor("#64748b"))))

    doc.build(story, canvasmaker=NumberedCanvas)
    return out_file

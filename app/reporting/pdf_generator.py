"""
SecureScan AI - Executive & Forensic PDF Report Generator
=========================================================
Generates professional, publication-ready security audit PDF reports using ReportLab.
Includes cover header branding, target metadata, executive summary severity tables,
CVSS quantitative breakdowns, technical payload evidence, and remediation guidance.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List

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

# Color Palette (Cybersecurity Dark Theme in Print)
PRIMARY_COLOR = colors.HexColor("#0f172a")     # Slate 900
CYAN_ACCENT = colors.HexColor("#06b6d4")       # Cyan 500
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
            self.drawString(54, 750, "SecureScan AI — Vulnerability Assessment & Risk Report")
            self.drawRightString(612 - 54, 750, "CONFIDENTIAL")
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


def build_pdf_report(
    scan: Any,
    vulnerabilities: List[Any],
    output_path: Path | str,
    analyst_name: str = "SecureScan Analyst",
) -> Path:
    """
    Builds and writes a comprehensive executive & technical security report to disk.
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

    styles = getSampleStyleSheet()

    # Custom Typography Styles
    title_style = ParagraphStyle(
        "CoverTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=28,
        textColor=PRIMARY_COLOR,
        spaceAfter=4,
    )

    subtitle_style = ParagraphStyle(
        "CoverSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
        textColor=CYAN_ACCENT,
        spaceAfter=15,
    )

    heading2_style = ParagraphStyle(
        "ReportHeading2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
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
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
        borderPadding=6,
        spaceAfter=6,
    )

    story = []

    # 1. Header Banner & Branding
    story.append(Paragraph("SECURESCAN AI", title_style))
    story.append(Paragraph("Automated Vulnerability Assessment & Machine Learning Risk Audit", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN_ACCENT, spaceAfter=14))

    # 2. Target & Audit Metadata Table
    audit_date = scan.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if scan.created_at else datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    meta_data = [
        [Paragraph("<b>Target Entity:</b>", body_style), Paragraph(str(scan.target), body_style),
         Paragraph("<b>Scan Type:</b>", body_style), Paragraph(str(scan.scan_type).upper(), body_style)],
        [Paragraph("<b>Audit Timestamp:</b>", body_style), Paragraph(audit_date, body_style),
         Paragraph("<b>Auditor / Analyst:</b>", body_style), Paragraph(analyst_name, body_style)],
        [Paragraph("<b>Security Posture:</b>", body_style), Paragraph(f"<b>{scan.overall_severity}</b>", body_style),
         Paragraph("<b>Aggregate Risk Score:</b>", body_style), Paragraph(f"<b>{scan.risk_score} / 10.0</b>", body_style)],
    ]

    meta_table = Table(meta_data, colWidths=[110, 150, 110, 134])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 14))

    # 3. Executive Summary & Severity Counts Breakdown
    story.append(Paragraph("Executive Threat Summary", heading2_style))
    
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for v in vulnerabilities:
        sev = v.severity.capitalize() if hasattr(v, "severity") else v.get("severity", "Low").capitalize()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    summary_text = (
        f"This automated security evaluation identified a total of <b>{len(vulnerabilities)}</b> findings "
        f"across the target surface. The overall risk rating is assessed at <b>{scan.overall_severity}</b> "
        f"(Composite Risk Score: <b>{scan.risk_score}/10.0</b>). All findings have been cross-validated "
        f"using CVSS v3.1 mathematical vectors and supervised machine learning probability classifiers."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 6))

    sev_table_data = [
        ["Severity Rating", "CVSS v3.1 Range", "Detected Count", "Action Mandate"],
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
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("BACKGROUND", (0, 1), (0, 1), SEV_COLORS["Critical"]),
        ("BACKGROUND", (0, 2), (0, 2), SEV_COLORS["High"]),
        ("BACKGROUND", (0, 3), (0, 3), SEV_COLORS["Medium"]),
        ("BACKGROUND", (0, 4), (0, 4), SEV_COLORS["Low"]),
        ("TEXTCOLOR", (0, 1), (0, -1), colors.white),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ALIGN", (1, 0), (2, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 16))

    # 4. Detailed Technical Findings
    story.append(Paragraph("Forensic Technical Findings", heading2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER_COLOR, spaceAfter=10))

    if not vulnerabilities:
        story.append(Paragraph("<i>No security vulnerabilities were identified during this audit. Target demonstrates a hardened security posture.</i>", body_style))
    else:
        for idx, vuln in enumerate(vulnerabilities, start=1):
            if isinstance(vuln, dict):
                title = vuln.get("title", "Vulnerability")
                severity = str(vuln.get("severity", "Low")).capitalize()
                cvss = vuln.get("cvss_score", 0.0)
                cwe = vuln.get("cwe_id", "CWE-OTHER") or "CWE-OTHER"
                desc = vuln.get("description", "No description provided.")
                evid = vuln.get("evidence", "No technical evidence recorded.") or "No payload recorded."
                remed = vuln.get("remediation", "Apply defensive validation.")
                ml_conf = vuln.get("ml_confidence", 0.0)
            else:
                title = getattr(vuln, "title", "Vulnerability")
                severity = str(getattr(vuln, "severity", "Low")).capitalize()
                cvss = getattr(vuln, "cvss_score", 0.0)
                cwe = getattr(vuln, "cwe_id", "CWE-OTHER") or "CWE-OTHER"
                desc = getattr(vuln, "description", "No description provided.")
                evid = getattr(vuln, "evidence", "No technical evidence recorded.") or "No payload recorded."
                remed = getattr(vuln, "remediation", "Apply defensive validation.")
                ml_conf = getattr(vuln, "ml_confidence", 0.0)

            finding_header = [
                [
                    Paragraph(f"<b>#{idx}. {title}</b>", ParagraphStyle("FTitle", parent=body_style, fontName="Helvetica-Bold", fontSize=10, textColor=PRIMARY_COLOR)),
                    Paragraph(f"<b>{severity}</b>", ParagraphStyle("FSev", parent=body_style, fontName="Helvetica-Bold", textColor=SEV_COLORS.get(severity, colors.black), alignment=1)),
                    Paragraph(f"CVSS: <b>{cvss}</b>", ParagraphStyle("FCVSS", parent=body_style, fontName="Helvetica-Bold", alignment=1)),
                    Paragraph(f"ML Conf: <b>{ml_conf*100:.1f}%</b>", ParagraphStyle("FML", parent=body_style, alignment=2)),
                ]
            ]
            f_table = Table(finding_header, colWidths=[270, 74, 80, 80])
            f_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f5f9")),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
                ("PADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))

            elements = [
                f_table,
                Spacer(1, 4),
                Paragraph(f"<b>Taxonomy:</b> {cwe} | <b>Target:</b> {scan.target}", body_style),
                Paragraph(f"<b>Description:</b> {desc}", body_style),
                Paragraph("<b>Captured Forensic Evidence:</b>", body_style),
                Paragraph(evid.replace("<", "&lt;").replace(">", "&gt;"), code_style),
                Paragraph(f"<b>Remediation Guidance:</b> {remed}", body_style),
                Spacer(1, 10),
            ]
            story.append(KeepTogether(elements))

    # 5. Methodological Disclaimer
    story.append(Spacer(1, 10))
    story.append(Paragraph("Audit Methodology & Disclaimer", ParagraphStyle("DisclaimerH", parent=heading2_style, fontSize=11, leading=14)))
    disclaimer = (
        "This security assessment was conducted through non-destructive, authorized vulnerability scanning "
        "and static AST rule analysis. Testing is limited to the defined target boundary. "
        "SecureScan AI disclaims liability for any environmental modifications made following this report. "
        "All vulnerability data is classified as STRICTLY CONFIDENTIAL."
    )
    story.append(Paragraph(disclaimer, ParagraphStyle("DiscBody", parent=body_style, fontSize=7.5, leading=10, textColor=colors.HexColor("#64748b"))))

    # Build PDF with dynamic 2-pass canvas
    doc.build(story, canvasmaker=NumberedCanvas)
    return out_file

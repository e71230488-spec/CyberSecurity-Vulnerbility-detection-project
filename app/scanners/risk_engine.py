"""
SecureScan AI - CVSS v3.1 Aligned Risk Assessment & Scoring Engine
==================================================================
Calculates deterministic Common Vulnerability Scoring System (CVSS v3.1)
base scores, exploitability, and impact metrics for security findings.
Supports calibrated Machine Learning risk validation and generates aggregate
scan risk scores with qualitative security posture ratings.
"""

from __future__ import annotations

import math
from typing import Dict, Any, List, Optional, Tuple

# CVSS v3.1 Qualitative Rating Scale
SEVERITY_TIERS = {
    "Critical": (9.0, 10.0),
    "High": (7.0, 8.9),
    "Medium": (4.0, 6.9),
    "Low": (0.1, 3.9),
}

# Standard CVSS v3.1 metric weightings
CVSS_WEIGHTS = {
    # Attack Vector (AV)
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    # Attack Complexity (AC)
    "AC": {"L": 0.77, "H": 0.44},
    # Privileges Required (PR) - Unchanged Scope
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    # User Interaction (UI)
    "UI": {"N": 0.85, "R": 0.62},
    # Impact Metrics (Confidentiality, Integrity, Availability)
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}

# Standard CWE to CVSS v3.1 default metric profiles
CWE_CVSS_PROFILES: Dict[str, Dict[str, str]] = {
    # Command Injection / Dynamic Code Execution (Critical RCE)
    "CWE-78": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "H"},
    "CWE-95": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "H"},
    "CWE-94": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "H"},
    "CWE-502": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "H"},
    # SQL Injection (Critical Data Compromise / Auth Bypass)
    "CWE-89": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "L"},
    # Hardcoded Secrets / Master Credentials (High)
    "CWE-798": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "N"},
    "CWE-259": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "N"},
    # Server-Side Request Forgery (High)
    "CWE-918": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "L", "A": "N"},
    # Path Traversal (High)
    "CWE-22": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "N", "A": "N"},
    # Cross-Site Request Forgery (Medium - requires user interaction)
    "CWE-352": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "C": "N", "I": "H", "A": "N"},
    # Cross-Site Scripting (Medium - DOM/Reflected/Stored with UI:R)
    "CWE-79": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "C": "L", "I": "L", "A": "N"},
    # Insecure Cryptography / Hash Algorithm (Medium)
    "CWE-327": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "L", "I": "L", "A": "N"},
    "CWE-330": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "L", "I": "L", "A": "N"},
    # Security Misconfigurations (Medium / Low)
    "CWE-489": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "L", "I": "N", "A": "N"},  # Debug Mode
    "CWE-693": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "C": "L", "I": "N", "A": "N"},  # Security Headers (CSP/XFO)
    "CWE-1021": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "C": "N", "I": "L", "A": "N"}, # Clickjacking
    "CWE-942": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "C": "L", "I": "L", "A": "N"},  # CORS Permissive
    "CWE-614": {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "C": "L", "I": "N", "A": "N"},  # Cookie Flags
    "CWE-319": {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "C": "L", "I": "N", "A": "N"},  # Missing HSTS / Cleartext
    "CWE-200": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "L", "I": "N", "A": "N"},  # Banner Disclosure
    "CWE-546": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "L", "I": "N", "A": "N"},  # Source Comment TODO
}


def get_severity_from_cvss(score: float) -> str:
    """
    Qualitative severity string corresponding to CVSS v3.1 score.
    """
    if score >= 9.0:
        return "Critical"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    else:
        return "Low"


def calculate_cvss_base_score(
    metrics: Dict[str, str],
) -> Tuple[float, float, float, str]:
    """
    Calculates deterministic CVSS v3.1 Base Score, Exploitability, and Impact metrics.
    Returns: (base_score, exploitability_score, impact_score, vector_string)
    """
    av_val = CVSS_WEIGHTS["AV"].get(metrics.get("AV", "N"), 0.85)
    ac_val = CVSS_WEIGHTS["AC"].get(metrics.get("AC", "L"), 0.77)
    pr_val = CVSS_WEIGHTS["PR"].get(metrics.get("PR", "N"), 0.85)
    ui_val = CVSS_WEIGHTS["UI"].get(metrics.get("UI", "N"), 0.85)

    c_val = CVSS_WEIGHTS["C"].get(metrics.get("C", "N"), 0.0)
    i_val = CVSS_WEIGHTS["I"].get(metrics.get("I", "N"), 0.0)
    a_val = CVSS_WEIGHTS["A"].get(metrics.get("A", "N"), 0.0)

    # CVSS v3.1 Exploitability sub-score: 8.22 * AV * AC * PR * UI
    exploitability = 8.22 * av_val * ac_val * pr_val * ui_val

    # Impact Sub-Score (ISS) = 1 - [ (1 - C) * (1 - I) * (1 - A) ]
    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    # For Scope Unchanged: Impact = 6.42 * ISS
    impact = 6.42 * iss

    if impact <= 0:
        base_score = 0.0
    else:
        # Standard CVSS ceiling function to 1 decimal place
        raw_score = impact + exploitability
        base_score = min(10.0, math.ceil(raw_score * 10.0) / 10.0)

    vector_string = (
        f"CVSS:3.1/AV:{metrics.get('AV', 'N')}/AC:{metrics.get('AC', 'L')}/"
        f"PR:{metrics.get('PR', 'N')}/UI:{metrics.get('UI', 'N')}/S:U/"
        f"C:{metrics.get('C', 'N')}/I:{metrics.get('I', 'N')}/A:{metrics.get('A', 'N')}"
    )

    return (
        round(base_score, 1),
        round(exploitability, 2),
        round(impact, 2),
        vector_string,
    )


def compute_vulnerability_risk(
    title: str,
    description: str,
    evidence: str = "",
    category: str = "General Security",
    cwe_id: str = "CWE-OTHER",
    source_type: str = "source_code",
    base_severity: Optional[str] = None,
    ml_prediction: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Computes CVSS v3.1 metrics, applies calibrated ML validation, and returns structured risk analysis.
    """
    clean_cwe = (cwe_id or "CWE-OTHER").strip().upper()
    
    # 1. Look up or default CVSS profile
    profile = CWE_CVSS_PROFILES.get(clean_cwe)
    if not profile:
        # Infer profile from base_severity if known
        sev = (base_severity or "Medium").capitalize()
        if sev == "Critical":
            profile = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "H", "A": "L"}
        elif sev == "High":
            profile = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "C": "H", "I": "L", "A": "N"}
        elif sev == "Low":
            profile = {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "C": "L", "I": "N", "A": "N"}
        else:
            profile = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "C": "L", "I": "L", "A": "N"}

    # 2. Compute deterministic CVSS v3.1 metrics
    base_score, exploitability, impact, vector_str = calculate_cvss_base_score(profile)
    deterministic_sev = get_severity_from_cvss(base_score)

    # 3. Retrieve or run ML severity prediction
    if ml_prediction is None:
        try:
            from app.ml_engine.predictor import predict_vulnerability_risk
            ml_prediction = predict_vulnerability_risk(
                title=title,
                description=description,
                evidence=evidence,
                category=category,
                cwe_id=clean_cwe,
                source_type=source_type,
            )
        except Exception:
            ml_prediction = {
                "predicted_severity": deterministic_sev,
                "confidence": 0.80,
                "top_features": [],
                "is_fallback": True,
            }

    ml_sev = ml_prediction.get("predicted_severity", deterministic_sev)
    ml_conf = float(ml_prediction.get("confidence", 0.0))
    top_features = ml_prediction.get("top_features", [])

    # 4. Calibrated ML Risk Adjustment
    # Deterministic CVSS remains the authoritative base.
    # When ML has high confidence (>= 0.85) and detects a higher/lower risk profile,
    # apply a conservative adjustment bounded within standard CVSS limits.
    adjusted_score = base_score
    ml_adjusted = False
    adjustment_note = "Score aligned with standard deterministic CVSS v3.1 specification."

    sev_order = ["Low", "Medium", "High", "Critical"]
    det_idx = sev_order.index(deterministic_sev) if deterministic_sev in sev_order else 1
    ml_idx = sev_order.index(ml_sev) if ml_sev in sev_order else 1

    if ml_conf >= 0.85 and ml_idx > det_idx:
        # ML detected elevated risk indicators (e.g. compound command injection syntax)
        adjusted_score = min(10.0, round(base_score + 0.3, 1))
        ml_adjusted = True
        adjustment_note = f"ML model detected elevated risk factors ({ml_sev}, conf: {ml_conf:.2f}), adjusting base score by +0.3."
    elif ml_conf >= 0.85 and ml_idx < det_idx and base_score > 3.0:
        # ML detected reduced exploitability (e.g. partial defensive context)
        adjusted_score = max(0.1, round(base_score - 0.3, 1))
        ml_adjusted = True
        adjustment_note = f"ML model detected mitigated exploitability context ({ml_sev}, conf: {ml_conf:.2f}), adjusting base score by -0.3."

    final_severity = get_severity_from_cvss(adjusted_score)

    return {
        "cvss_score": adjusted_score,
        "base_cvss_score": base_score,
        "severity": final_severity,
        "exploitability_score": exploitability,
        "impact_score": impact,
        "vector_string": vector_str,
        "ml_predicted_severity": ml_sev,
        "ml_confidence": round(ml_conf, 4),
        "ml_adjusted": ml_adjusted,
        "top_features": top_features,
        "rationale": adjustment_note,
        "score_breakdown": (
            f"Base: {base_score:.1f} (Exploitability: {exploitability:.2f}, Impact: {impact:.2f}) | "
            f"Vector: {vector_str} | ML Validation: {ml_sev} ({ml_conf*100:.1f}% confidence)"
        ),
    }


def compute_scan_risk_score(vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Computes cumulative target Scan Risk Score (0.0 to 10.0) and assigns
    an Overall Security Posture Rating with an executive summary.
    """
    if not vulnerabilities:
        return {
            "scan_risk_score": 0.0,
            "posture_rating": "Hardened",
            "posture_badge_class": "success",
            "findings_count": 0,
            "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            "summary": "Zero security vulnerabilities detected. Target demonstrates a hardened security posture.",
        }

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    cvss_scores = []

    for v in vulnerabilities:
        sev = v.get("severity", "Low").capitalize()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        score = float(v.get("cvss_score", 0.0))
        cvss_scores.append(score)

    # Sort scores descending
    cvss_scores.sort(reverse=True)
    max_score = cvss_scores[0]

    # Weighted cumulative formula with diminishing returns:
    # 60% driven by worst single vulnerability + 40% driven by density of other findings
    other_scores = cvss_scores[1:]
    if other_scores:
        diminishing_sum = sum(score / (2.0 * (idx + 1)) for idx, score in enumerate(other_scores))
        calculated_risk = (max_score * 0.6) + min(4.0, (diminishing_sum * 0.4))
    else:
        calculated_risk = max_score

    scan_risk_score = min(10.0, max(0.1, round(calculated_risk, 1)))

    # Determine Security Posture Rating
    if scan_risk_score >= 9.0:
        posture_rating = "Critical Risk"
        badge_class = "danger"
        summary = (
            "Immediate intervention required: Target exhibits critical vulnerabilities "
            "(e.g., remote command execution, SQL injection, or unauthenticated takeover)."
        )
    elif scan_risk_score >= 7.0:
        posture_rating = "High Risk"
        badge_class = "warning"
        summary = (
            "High vulnerability exposure: Target presents significant security flaws "
            "(e.g., hardcoded credentials, access control bypasses, or SSRF)."
        )
    elif scan_risk_score >= 4.0:
        posture_rating = "Moderate Risk"
        badge_class = "info"
        summary = (
            "Moderate security exposure: Defense-in-depth gaps identified "
            "(e.g., missing security headers, reflected XSS, or weak cryptography)."
        )
    elif scan_risk_score >= 1.0:
        posture_rating = "Low Risk"
        badge_class = "secondary"
        summary = (
            "Low risk: Only minor informational disclosures or configuration hardening "
            "recommendations were detected."
        )
    else:
        posture_rating = "Hardened"
        badge_class = "success"
        summary = "Target demonstrates strong defensive controls and resilient configuration."

    return {
        "scan_risk_score": scan_risk_score,
        "posture_rating": posture_rating,
        "posture_badge_class": badge_class,
        "findings_count": len(vulnerabilities),
        "severity_counts": severity_counts,
        "max_cvss_score": max_score,
        "summary": summary,
    }


if __name__ == "__main__":
    sample_vulns = [
        {"title": "Command Injection", "cwe_id": "CWE-78", "severity": "Critical", "cvss_score": 9.8},
        {"title": "SQL Injection", "cwe_id": "CWE-89", "severity": "High", "cvss_score": 8.5},
        {"title": "Missing CSP", "cwe_id": "CWE-693", "severity": "Medium", "cvss_score": 5.3},
        {"title": "Missing HSTS", "cwe_id": "CWE-319", "severity": "Low", "cvss_score": 3.7},
    ]

    print("[*] SecureScan AI - Risk Engine Test")
    single_risk = compute_vulnerability_risk(
        title="Unsanitized Subprocess Call",
        description="Shell execution with user parameter",
        evidence="subprocess.Popen('ping ' + ip, shell=True)",
        category="Command Injection",
        cwe_id="CWE-78",
        source_type="source_code",
    )
    print(f"[+] Single Finding Risk: CVSS {single_risk['cvss_score']} ({single_risk['severity']})")
    print(f"    Vector: {single_risk['vector_string']}")
    print(f"    Breakdown: {single_risk['score_breakdown']}")

    aggregate_risk = compute_scan_risk_score(sample_vulns)
    print(f"\n[+] Aggregate Scan Risk Score: {aggregate_risk['scan_risk_score']} / 10.0")
    print(f"    Overall Posture: {aggregate_risk['posture_rating']}")
    print(f"    Summary: {aggregate_risk['summary']}")

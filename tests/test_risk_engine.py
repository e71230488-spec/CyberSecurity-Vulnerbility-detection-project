"""
SecureScan AI - Unit Tests for Risk Assessment & Scoring Engine
==============================================================
Validates CVSS v3.1 mathematical calculations, exploitability/impact sub-scores,
vector strings, ML confidence blending, and aggregate scan risk scoring.
"""

from __future__ import annotations

import pytest
from app.scanners.risk_engine import (
    calculate_cvss_base_score,
    get_severity_from_cvss,
    compute_vulnerability_risk,
    compute_scan_risk_score,
    CWE_CVSS_PROFILES,
)


def test_cvss_severity_tier_classification():
    """Verify standard CVSS v3.1 qualitative rating thresholds."""
    assert get_severity_from_cvss(10.0) == "Critical"
    assert get_severity_from_cvss(9.0) == "Critical"
    assert get_severity_from_cvss(8.9) == "High"
    assert get_severity_from_cvss(7.0) == "High"
    assert get_severity_from_cvss(6.9) == "Medium"
    assert get_severity_from_cvss(4.0) == "Medium"
    assert get_severity_from_cvss(3.9) == "Low"
    assert get_severity_from_cvss(0.1) == "Low"


def test_cvss_calculation_command_injection():
    """Verify CVSS v3.1 calculation for Remote Command Injection (CWE-78)."""
    profile = CWE_CVSS_PROFILES["CWE-78"]
    base_score, exp, impact, vector_str = calculate_cvss_base_score(profile)

    assert base_score == 9.8
    assert exp == 3.89
    assert impact == 5.87
    assert vector_str == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert get_severity_from_cvss(base_score) == "Critical"


def test_cvss_calculation_cross_site_scripting():
    """Verify CVSS v3.1 calculation for Cross-Site Scripting (CWE-79)."""
    profile = CWE_CVSS_PROFILES["CWE-79"]
    base_score, exp, impact, vector_str = calculate_cvss_base_score(profile)

    assert 5.0 <= base_score <= 6.5
    assert exp > 0
    assert impact > 0
    assert "UI:R" in vector_str
    assert get_severity_from_cvss(base_score) == "Medium"


def test_compute_vulnerability_risk_with_ml_adjustment():
    """Verify ML confidence elevates score when high-risk indicator is detected."""
    # When ML confidence is very high (>= 0.85) and detects Critical for a Medium base
    mock_ml = {
        "predicted_severity": "Critical",
        "confidence": 0.92,
        "top_features": [{"feature": "shell", "weight": 0.1}],
        "is_fallback": False,
    }

    result = compute_vulnerability_risk(
        title="Dynamic Exec Pattern",
        description="Dangerous execution sink",
        category="Cross-Site Scripting",
        cwe_id="CWE-79",  # Base is Medium (5.3)
        ml_prediction=mock_ml,
    )

    assert result["ml_adjusted"] is True
    assert result["cvss_score"] > result["base_cvss_score"]
    assert result["ml_confidence"] == 0.92


def test_compute_scan_risk_score_empty():
    """Verify empty vulnerability list returns Hardened posture."""
    res = compute_scan_risk_score([])
    assert res["scan_risk_score"] == 0.0
    assert res["posture_rating"] == "Hardened"
    assert res["findings_count"] == 0


def test_compute_scan_risk_score_aggregation():
    """Verify cumulative scan risk score computes diminishing returns properly."""
    vulns = [
        {"title": "Command Injection", "cwe_id": "CWE-78", "severity": "Critical", "cvss_score": 9.8},
        {"title": "SQL Injection", "cwe_id": "CWE-89", "severity": "High", "cvss_score": 8.5},
        {"title": "Missing CSP", "cwe_id": "CWE-693", "severity": "Medium", "cvss_score": 5.3},
    ]

    res = compute_scan_risk_score(vulns)
    assert 7.0 <= res["scan_risk_score"] <= 10.0
    assert res["findings_count"] == 3
    assert res["severity_counts"]["Critical"] == 1
    assert res["severity_counts"]["High"] == 1
    assert res["severity_counts"]["Medium"] == 1
    assert res["posture_rating"] in ["Critical Risk", "High Risk"]


if __name__ == "__main__":
    pytest.main(["-v", __file__])

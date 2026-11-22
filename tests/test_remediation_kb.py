"""
SecureScan AI - Unit Tests for Remediation Knowledge Base
=========================================================
Validates CWE lookup, OWASP mapping, secure code snippets,
prevention checklists, and external authority reference links.
"""

from __future__ import annotations

import pytest
from app.scanners.remediation_kb import get_remediation_guidance, KNOWLEDGE_BASE


def test_core_cwe_coverage():
    """Verify primary CWE categories have rich, complete guidance entries."""
    required_cwes = [
        "CWE-78", "CWE-89", "CWE-79", "CWE-95", "CWE-502",
        "CWE-798", "CWE-918", "CWE-22", "CWE-693", "CWE-319",
        "CWE-327", "CWE-489",
    ]

    for cwe in required_cwes:
        entry = get_remediation_guidance(cwe_id=cwe)
        assert entry is not None, f"Missing KB entry for {cwe}"
        assert entry["cwe_id"] == cwe
        assert len(entry["summary"]) > 20
        assert len(entry["business_impact"]) > 20
        assert len(entry["technical_remediation"]) > 20
        assert "# INSECURE" in entry["vulnerable_example"] or "// INSECURE" in entry["vulnerable_example"]
        assert "# SECURE" in entry["secure_example"] or "// SECURE" in entry["secure_example"]
        assert len(entry["prevention_checklist"]) >= 3
        assert len(entry["references"]) >= 2
        for ref in entry["references"]:
            assert ref["url"].startswith("http")


def test_alias_cwe_resolution():
    """Verify CWE aliases resolve to canonical entries."""
    entry_259 = get_remediation_guidance(cwe_id="CWE-259")  # Hardcoded password -> CWE-798
    assert entry_259["cwe_id"] == "CWE-798"

    entry_1021 = get_remediation_guidance(cwe_id="CWE-1021")  # Clickjacking -> CWE-693
    assert entry_1021["cwe_id"] == "CWE-693"


def test_text_heuristic_fallback():
    """Verify unmapped findings match via title/category keywords."""
    entry = get_remediation_guidance(title="SQL Injection inside filter", category="Injection")
    assert entry["cwe_id"] == "CWE-89"

    entry_cmd = get_remediation_guidance(title="Dangerous subprocess call", category="Command Injection")
    assert entry_cmd["cwe_id"] == "CWE-78"


def test_unknown_cwe_safe_fallback():
    """Verify completely unknown vulnerabilities receive safe, structured generic remediation."""
    entry = get_remediation_guidance(cwe_id="CWE-9999", title="Obscure Exotic Vulnerability")
    assert entry["cwe_id"] == "CWE-9999"
    assert "defense-in-depth" in entry["technical_remediation"].lower()
    assert len(entry["prevention_checklist"]) > 0


if __name__ == "__main__":
    pytest.main(["-v", __file__])

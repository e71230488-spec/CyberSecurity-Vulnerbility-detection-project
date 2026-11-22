"""
SecureScan AI - Unit Tests for Vulnerability Dataset Builder
============================================================
Validates dataset pipeline execution, schema integrity,
CVSS score mapping, null value absence, and class balance.
"""

from __future__ import annotations

import json
from pathlib import Path
import pandas as pd
import pytest

from app.ml_engine.dataset_builder import (
    run_pipeline,
    map_cvss_to_severity,
    clean_text_field,
    RAW_DIR,
    PROCESSED_DIR,
)


def test_cvss_severity_mapping():
    """Verify standard CVSS v3.1 qualitative severity tier mapping."""
    assert map_cvss_to_severity(10.0) == "Critical"
    assert map_cvss_to_severity(9.0) == "Critical"
    assert map_cvss_to_severity(8.9) == "High"
    assert map_cvss_to_severity(7.0) == "High"
    assert map_cvss_to_severity(6.9) == "Medium"
    assert map_cvss_to_severity(4.0) == "Medium"
    assert map_cvss_to_severity(3.9) == "Low"
    assert map_cvss_to_severity(0.1) == "Low"


def test_text_cleaning_sanitization():
    """Verify text field sanitization strips control chars and collapses spaces."""
    dirty = "  SELECT   * \x00 FROM \x07 users  \t\n  "
    cleaned = clean_text_field(dirty)
    assert cleaned == "SELECT * FROM users"
    assert clean_text_field(None) == ""


def test_pipeline_execution_and_file_generation():
    """Verify end-to-end dataset generation produces valid CSV and JSON artifacts."""
    result = run_pipeline()
    assert result["raw_records"] >= 200
    assert result["clean_records"] >= 200

    raw_csv = RAW_DIR / "vulnerabilities_raw.csv"
    raw_json = RAW_DIR / "vulnerabilities_raw.json"
    clean_csv = PROCESSED_DIR / "vulnerabilities_clean.csv"

    assert raw_csv.exists(), "Raw CSV was not created"
    assert raw_json.exists(), "Raw JSON was not created"
    assert clean_csv.exists(), "Processed clean CSV was not created"

    # Verify JSON content
    with open(raw_json, "r", encoding="utf-8") as f:
        json_data = json.load(f)
    assert len(json_data) == result["raw_records"]


def test_clean_dataset_schema_and_integrity():
    """Verify processed dataset adheres to schema and has zero null values in critical fields."""
    clean_csv = PROCESSED_DIR / "vulnerabilities_clean.csv"
    df = pd.read_csv(clean_csv)

    expected_columns = {
        "cve_id",
        "title",
        "description",
        "evidence",
        "cwe_id",
        "category",
        "source_type",
        "cvss_score",
        "severity",
        "cleaned_text",
    }
    assert expected_columns.issubset(set(df.columns)), f"Missing columns: {expected_columns - set(df.columns)}"

    # Check zero nulls in essential fields
    for col in ["title", "description", "cwe_id", "category", "source_type", "severity", "cleaned_text"]:
        assert df[col].isnull().sum() == 0, f"Column {col} has unexpected null values"

    # Check 4 distinct classes exist
    unique_severities = set(df["severity"].unique())
    assert unique_severities == {"Critical", "High", "Medium", "Low"}

    # Check class balance (each class has at least 40 samples for 5-fold CV)
    class_counts = df["severity"].value_counts()
    for sev in ["Critical", "High", "Medium", "Low"]:
        assert class_counts[sev] >= 40, f"Class {sev} has fewer than 40 samples ({class_counts[sev]})"


if __name__ == "__main__":
    pytest.main(["-v", __file__])

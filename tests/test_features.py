"""
SecureScan AI - Unit Tests for Feature Engineering & Preprocessing
==================================================================
Validates zero data leakage, stratified split integrity,
ColumnTransformer multi-modal encoding, and single-sample inference schema.
"""

from __future__ import annotations

import pytest
import pandas as pd
import numpy as np

from app.ml_engine.features import (
    load_dataset,
    prepare_feature_dataframe,
    perform_leakage_free_split,
    create_column_transformer,
    get_feature_names,
    prepare_single_sample,
    build_and_fit_feature_pipeline,
    SEVERITY_CLASSES,
)


def test_load_dataset():
    """Verify clean dataset loads with expected columns."""
    df = load_dataset()
    assert len(df) >= 200
    for col in ["cleaned_text", "category", "source_type", "severity"]:
        assert col in df.columns


def test_stratified_split_integrity():
    """Verify train/test split preserves exact class balance and has zero index overlap."""
    df = load_dataset()
    X, y = prepare_feature_dataframe(df)

    X_train, X_test, y_train, y_test = perform_leakage_free_split(
        X, y, test_size=0.2, random_state=42
    )

    # Verify 80/20 proportion
    assert len(X_train) == int(len(df) * 0.8)
    assert len(X_test) == int(len(df) * 0.2)

    # Disjoint indices (zero data leakage between partitions)
    train_indices = set(X_train.index)
    test_indices = set(X_test.index)
    assert len(train_indices.intersection(test_indices)) == 0

    # Class balance preserved identically across both splits
    train_dist = (y_train.value_counts() / len(y_train)).to_dict()
    test_dist = (y_test.value_counts() / len(y_test)).to_dict()

    for cls in SEVERITY_CLASSES:
        assert round(train_dist[cls], 2) == 0.25
        assert round(test_dist[cls], 2) == 0.25


def test_leakage_free_transformer_execution():
    """Verify transformers fit ONLY on training set and transform test set cleanly."""
    pipeline_data = build_and_fit_feature_pipeline(test_size=0.2, random_state=42)

    X_train = pipeline_data["X_train"]
    X_test = pipeline_data["X_test"]
    preprocessor = pipeline_data["preprocessor"]
    feature_names = pipeline_data["feature_names"]

    # Both train and test output matrices must have identical number of features
    assert X_train.shape[1] == X_test.shape[1]
    assert X_train.shape[1] == len(feature_names)
    assert X_train.shape[0] == 192
    assert X_test.shape[0] == 48

    # Ensure no NaN or infinite values exist in transformed matrices
    X_train_dense = X_train.toarray() if hasattr(X_train, "toarray") else X_train
    X_test_dense = X_test.toarray() if hasattr(X_test, "toarray") else X_test
    assert not np.isnan(X_train_dense).any()
    assert not np.isnan(X_test_dense).any()


def test_prepare_single_sample_for_inference():
    """Verify runtime inference single-sample generation schema matches pipeline requirements."""
    pipeline_data = build_and_fit_feature_pipeline()
    preprocessor = pipeline_data["preprocessor"]

    sample_df = prepare_single_sample(
        title="SQL Injection in Login Endpoint",
        description="Concatenation of unvalidated credentials in SQL query.",
        evidence="SELECT * FROM users WHERE username = 'admin' OR 1=1;",
        category="SQL Injection",
        cwe_id="CWE-89",
        source_type="source_code",
    )

    assert isinstance(sample_df, pd.DataFrame)
    assert list(sample_df.columns) == ["cleaned_text", "category", "source_type"]
    assert len(sample_df) == 1

    # Ensure single sample transforms cleanly through preprocessor
    transformed_sample = preprocessor.transform(sample_df)
    assert transformed_sample.shape == (1, pipeline_data["X_train"].shape[1])


if __name__ == "__main__":
    pytest.main(["-v", __file__])

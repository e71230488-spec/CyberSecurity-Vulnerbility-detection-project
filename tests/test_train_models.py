"""
SecureScan AI - Unit Tests for Multi-Model Training & Evaluation
================================================================
Validates 4-model benchmarking, artifact persistence, metric JSON export,
joblib model reloadability, predict_proba calibration, and database registration.
"""

from __future__ import annotations

import json
from pathlib import Path
import joblib
import pytest
import pandas as pd

from app.ml_engine.train_models import (
    get_candidate_models,
    run_training_pipeline,
    PRIMARY_MODEL_PATH,
    METRICS_REPORT_PATH,
)
from app.ml_engine.features import prepare_single_sample, SEVERITY_CLASSES
from app import create_app
from app.models import MLModel


def test_candidate_models_suite():
    """Verify 4 distinct supervised classifiers are configured."""
    models = get_candidate_models()
    expected = {"Random Forest", "Decision Tree", "Logistic Regression", "Support Vector Machine"}
    assert set(models.keys()) == expected


def test_training_pipeline_artifacts_generated():
    """Verify training pipeline generates both joblib model and JSON metrics report."""
    assert PRIMARY_MODEL_PATH.exists(), f"Model artifact not found at {PRIMARY_MODEL_PATH}"
    assert METRICS_REPORT_PATH.exists(), f"Metrics JSON not found at {METRICS_REPORT_PATH}"

    with open(METRICS_REPORT_PATH, "r", encoding="utf-8") as f:
        metrics_data = json.load(f)

    assert "models" in metrics_data
    assert len(metrics_data["models"]) == 4
    for model_name in ["Random Forest", "Decision Tree", "Logistic Regression", "Support Vector Machine"]:
        assert model_name in metrics_data["models"]
        m = metrics_data["models"][model_name]
        assert "cv_f1_macro_mean" in m
        assert "test_f1_macro" in m
        assert "confusion_matrix" in m
        assert len(m["confusion_matrix"]) == 4  # 4x4 matrix


def test_saved_champion_model_inference_and_calibration():
    """Verify the saved joblib pipeline loads and predicts with valid probability distribution."""
    pipeline = joblib.load(PRIMARY_MODEL_PATH)
    assert pipeline is not None

    # Test single sample input
    sample = prepare_single_sample(
        title="Remote OS Command Execution in Subprocess",
        description="Arbitrary shell execution via user supplied command input.",
        evidence="subprocess.Popen('ping ' + target, shell=True)",
        category="Command Injection",
        cwe_id="CWE-78",
        source_type="source_code",
    )

    pred = pipeline.predict(sample)
    assert len(pred) == 1
    assert pred[0] in SEVERITY_CLASSES

    # Verify probability calibration
    if hasattr(pipeline, "predict_proba"):
        probs = pipeline.predict_proba(sample)[0]
        assert len(probs) == len(SEVERITY_CLASSES)
        assert round(float(sum(probs)), 2) == 1.0


def test_ml_model_registered_in_sqlite():
    """Verify the champion model is properly registered and marked active in SQLite."""
    app = create_app()
    with app.app_context():
        active_model = MLModel.query.filter_by(is_active=True).first()
        assert active_model is not None
        assert active_model.name == "SecureScan-RF-v1"
        assert active_model.f1_score >= 0.85
        assert "securescan_rf_v1.joblib" in active_model.file_path


if __name__ == "__main__":
    pytest.main(["-v", __file__])

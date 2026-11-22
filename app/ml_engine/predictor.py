"""
SecureScan AI - Machine Learning Inference & Explainability Service
===================================================================
Provides runtime vulnerability severity prediction, calibrated confidence scoring,
and explainability by extracting top contributing features from the Scikit-learn
Random Forest pipeline. Includes safe deterministic fallback if model artifact is missing.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, Any, List, Optional
import joblib
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.ml_engine.features import (
    prepare_single_sample,
    get_feature_names,
    SEVERITY_CLASSES,
)

MODELS_DIR = BASE_DIR / "ml_data" / "models"
DEFAULT_MODEL_PATH = MODELS_DIR / "securescan_rf_v1.joblib"

# Module-level cached pipeline
_CACHED_PIPELINE = None


def load_model_pipeline(model_path: Optional[Path | str] = None, force_reload: bool = False) -> Any:
    """
    Load and cache the trained Scikit-learn pipeline artifact.
    """
    global _CACHED_PIPELINE
    if _CACHED_PIPELINE is not None and not force_reload and model_path is None:
        return _CACHED_PIPELINE

    target_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
    if target_path.exists():
        try:
            _CACHED_PIPELINE = joblib.load(target_path)
            return _CACHED_PIPELINE
        except Exception as e:
            print(f"[!] Warning: Failed to load ML model from {target_path}: {e}")
            return None
    return None


def get_deterministic_fallback(category: str, cwe_id: str) -> Dict[str, Any]:
    """
    Safe deterministic rule fallback when ML model is unavailable.
    """
    cwe_upper = (cwe_id or "").upper()
    cat_upper = (category or "").upper()

    if any(k in cwe_upper or k in cat_upper for k in ["78", "502", "95", "COMMAND", "DESERIALIZATION", "RCE"]):
        sev = "Critical"
        conf = 0.95
    elif any(k in cwe_upper or k in cat_upper for k in ["89", "798", "22", "SQL", "SECRET", "PASSWORD", "TRAVERSAL"]):
        sev = "High"
        conf = 0.90
    elif any(k in cwe_upper or k in cat_upper for k in ["79", "352", "327", "489", "693", "XSS", "CSRF", "CRYPTO"]):
        sev = "Medium"
        conf = 0.85
    else:
        sev = "Low"
        conf = 0.75

    probs = {c: 0.05 for c in SEVERITY_CLASSES}
    probs[sev] = conf

    return {
        "predicted_severity": sev,
        "confidence": conf,
        "probabilities": probs,
        "top_features": [{"feature": "rule_heuristic", "weight": conf}],
        "model_name": "Deterministic-Rule-Fallback",
        "model_version": "0.0.0",
        "is_fallback": True,
    }


def predict_vulnerability_risk(
    title: str,
    description: str,
    evidence: str = "",
    category: str = "General Security",
    cwe_id: str = "CWE-OTHER",
    source_type: str = "source_code",
    model_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """
    Predict vulnerability risk severity and return calibrated probability and top explainability features.
    """
    pipeline = load_model_pipeline(model_path)
    if pipeline is None:
        return get_deterministic_fallback(category, cwe_id)

    try:
        sample_df = prepare_single_sample(
            title=title,
            description=description,
            evidence=evidence,
            category=category,
            cwe_id=cwe_id,
            source_type=source_type,
        )

        # Predict severity class
        pred = pipeline.predict(sample_df)[0]

        # Extract calibrated probabilities
        probabilities: Dict[str, float] = {}
        confidence = 0.5

        if hasattr(pipeline, "predict_proba"):
            raw_probs = pipeline.predict_proba(sample_df)[0]
            classes = pipeline.classes_
            for cls_name, prob in zip(classes, raw_probs):
                probabilities[str(cls_name)] = round(float(prob), 4)
            confidence = probabilities.get(pred, float(np.max(raw_probs)))
        else:
            probabilities = {c: 0.25 for c in SEVERITY_CLASSES}
            probabilities[pred] = 0.85
            confidence = 0.85

        # Extract Explainability Features
        top_features: List[Dict[str, Any]] = []
        try:
            preprocessor = pipeline.named_steps.get("preprocessor")
            classifier = pipeline.named_steps.get("classifier")

            if preprocessor and classifier and hasattr(classifier, "feature_importances_"):
                # Transform single sample to get active non-zero feature indices
                transformed_vec = preprocessor.transform(sample_df)
                if hasattr(transformed_vec, "toarray"):
                    vec_dense = transformed_vec.toarray()[0]
                else:
                    vec_dense = np.asarray(transformed_vec)[0]

                feature_names = get_feature_names(preprocessor)
                importances = classifier.feature_importances_

                # Combine active features (non-zero TF-IDF / one-hot) with Gini importance
                active_indices = np.where(vec_dense > 0)[0]
                active_scored = []
                for idx in active_indices:
                    if idx < len(feature_names) and idx < len(importances):
                        score = float(vec_dense[idx] * importances[idx])
                        active_scored.append((feature_names[idx], score))

                # Sort by weighted score descending
                active_scored.sort(key=lambda x: x[1], reverse=True)
                top_features = [
                    {"feature": feat, "weight": round(score, 4)}
                    for feat, score in active_scored[:6]
                ]
        except Exception as e:
            # Non-fatal explainability extraction fallback
            top_features = [{"feature": "text_tokens", "weight": float(confidence)}]

        return {
            "predicted_severity": str(pred),
            "confidence": round(float(confidence), 4),
            "probabilities": probabilities,
            "top_features": top_features,
            "model_name": "SecureScan-RF-v1",
            "model_version": "1.0.0",
            "is_fallback": False,
        }
    except Exception as e:
        print(f"[!] Warning: ML prediction failed: {e}. Utilizing fallback.")
        return get_deterministic_fallback(category, cwe_id)


if __name__ == "__main__":
    test_cases = [
        ("Remote OS Command Injection via Ping", "Arbitrary command execution via shell=True", "subprocess.call(cmd, shell=True)", "Command Injection", "CWE-78", "source_code"),
        ("SQL Injection in Auth", "Dynamic string concatenation in query", "SELECT * FROM users WHERE id = " + "1", "SQL Injection", "CWE-89", "source_code"),
        ("Missing HSTS Header", "Strict-Transport-Security header omitted", "HTTP/1.1 200 OK", "Security Misconfiguration", "CWE-319", "web_scanner"),
    ]

    for title, desc, ev, cat, cwe, src in test_cases:
        res = predict_vulnerability_risk(title, desc, ev, cat, cwe, src)
        print(f"Finding: {title:<36} -> Severity: {res['predicted_severity']:<8} (Conf: {res['confidence']:.2f})")
        print(f"Top features: {res['top_features']}")

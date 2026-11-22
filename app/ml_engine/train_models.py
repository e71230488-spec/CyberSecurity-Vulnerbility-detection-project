"""
SecureScan AI - Multi-Model Training, Cross-Validation & Evaluation Engine
==========================================================================
Trains and rigorously benchmarks 4 supervised classification architectures:
1. Random Forest Classifier
2. Decision Tree Classifier
3. Logistic Regression
4. Support Vector Machine (Linear SVC with calibrated probabilities)

Guarantees:
- Stratified 5-Fold Cross-Validation on training split only.
- Unbiased held-out evaluation on unseen test split.
- Export of honest metrics to ml_data/models/evaluation_metrics.json.
- Persistence of production pipeline to ml_data/models/securescan_rf_v1.joblib.
- Database registration in SQLite `ml_models` table.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List

BASE_DIR = Path(__file__).resolve().parent.parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import joblib
import pandas as pd
import numpy as np

from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.model_selection import StratifiedKFold, cross_validate
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)

from app.ml_engine.features import (
    load_dataset,
    prepare_feature_dataframe,
    perform_leakage_free_split,
    create_column_transformer,
    SEVERITY_CLASSES,
)

MODELS_DIR = BASE_DIR / "ml_data" / "models"
PRIMARY_MODEL_PATH = MODELS_DIR / "securescan_rf_v1.joblib"
METRICS_REPORT_PATH = MODELS_DIR / "evaluation_metrics.json"


def get_candidate_models() -> Dict[str, Any]:
    """
    Returns the four supervised classification models configured with deterministic random seeds.
    """
    return {
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=10,
            class_weight="balanced",
            random_state=42,
        ),
        "Logistic Regression": LogisticRegression(
            max_iter=1000,
            C=1.0,
            class_weight="balanced",
            random_state=42,
        ),
        "Support Vector Machine": SVC(
            kernel="linear",
            C=1.0,
            probability=True,
            class_weight="balanced",
            random_state=42,
        ),
    }


def evaluate_model_suite(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    X_test: pd.DataFrame,
    y_test: pd.Series,
    n_splits: int = 5,
) -> Dict[str, Any]:
    """
    Execute Stratified K-Fold CV on training data and evaluate on held-out test data.
    """
    models = get_candidate_models()
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    results: Dict[str, Any] = {}

    scoring = {
        "accuracy": "accuracy",
        "precision_macro": "precision_macro",
        "recall_macro": "recall_macro",
        "f1_macro": "f1_macro",
    }

    for name, clf in models.items():
        # Complete leakage-free pipeline: Preprocessor fits inside each CV fold!
        pipeline = Pipeline([
            ("preprocessor", create_column_transformer()),
            ("classifier", clf),
        ])

        # 1. Stratified 5-Fold Cross-Validation on Training Split
        cv_scores = cross_validate(
            pipeline,
            X_train,
            y_train,
            cv=skf,
            scoring=scoring,
            n_jobs=-1,
            return_train_score=False,
        )

        # 2. Final Training on full training set
        pipeline.fit(X_train, y_train)

        # 3. Unbiased Evaluation on Held-Out Test Set
        y_pred = pipeline.predict(X_test)

        test_accuracy = float(accuracy_score(y_test, y_pred))
        test_precision = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
        test_recall = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
        test_f1_macro = float(f1_score(y_test, y_pred, average="macro", zero_division=0))
        test_f1_weighted = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

        # Per-class metrics
        class_rep = classification_report(
            y_test,
            y_pred,
            labels=SEVERITY_CLASSES,
            output_dict=True,
            zero_division=0,
        )

        # Confusion Matrix formatted according to SEVERITY_CLASSES
        cm = confusion_matrix(y_test, y_pred, labels=SEVERITY_CLASSES).tolist()

        results[name] = {
            "pipeline": pipeline,
            "cv_accuracy_mean": float(cv_scores["test_accuracy"].mean()),
            "cv_accuracy_std": float(cv_scores["test_accuracy"].std()),
            "cv_f1_macro_mean": float(cv_scores["test_f1_macro"].mean()),
            "cv_f1_macro_std": float(cv_scores["test_f1_macro"].std()),
            "test_accuracy": test_accuracy,
            "test_precision_macro": test_precision,
            "test_recall_macro": test_recall,
            "test_f1_macro": test_f1_macro,
            "test_f1_weighted": test_f1_weighted,
            "confusion_matrix": cm,
            "class_report": class_rep,
        }

    return results


def register_model_in_database(
    name: str,
    algorithm: str,
    version: str,
    metrics: Dict[str, float],
    file_path: str,
) -> bool:
    """
    Register or update the champion model metadata inside SQLite `ml_models` table.
    """
    try:
        from app import create_app
        from app.extensions import db
        from app.models import MLModel

        app = create_app()
        with app.app_context():
            # Deactivate previous active models
            MLModel.query.update({MLModel.is_active: False})

            # Check if this model record already exists
            record = MLModel.query.filter_by(name=name).first()
            if not record:
                record = MLModel(
                    name=name,
                    algorithm=algorithm,
                    version=version,
                    accuracy=round(metrics["test_accuracy"], 4),
                    precision=round(metrics["test_precision_macro"], 4),
                    recall=round(metrics["test_recall_macro"], 4),
                    f1_score=round(metrics["test_f1_macro"], 4),
                    file_path=file_path,
                    is_active=True,
                    trained_at=datetime.now(timezone.utc),
                )
                db.session.add(record)
            else:
                record.algorithm = algorithm
                record.version = version
                record.accuracy = round(metrics["test_accuracy"], 4)
                record.precision = round(metrics["test_precision_macro"], 4)
                record.recall = round(metrics["test_recall_macro"], 4)
                record.f1_score = round(metrics["test_f1_macro"], 4)
                record.file_path = file_path
                record.is_active = True
                record.trained_at = datetime.now(timezone.utc)

            db.session.commit()
            print(f"[+] Successfully registered model in SQLite: {name} (Active=True)")
            return True
    except Exception as e:
        print(f"[!] Database registration skipped or failed: {e}")
        return False


def run_training_pipeline() -> Dict[str, Any]:
    """
    Main training execution function.
    """
    print("=" * 78)
    print("  SECURESCAN AI - MULTI-MODEL TRAINING & BENCHMARKING PIPELINE")
    print("=" * 78)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Load Data & Perform Leakage-Free Stratified Split
    print("[*] Loading processed dataset...")
    df = load_dataset()
    X, y = prepare_feature_dataframe(df)
    X_train, X_test, y_train, y_test = perform_leakage_free_split(
        X, y, test_size=0.2, random_state=42
    )

    print(f"[*] Training samples: {len(X_train)} | Held-out test samples: {len(X_test)}")
    print(f"[*] Starting 5-Fold Stratified Cross-Validation across 4 algorithms...")

    # 2. Evaluate all 4 candidate models
    evaluation_results = evaluate_model_suite(X_train, y_train, X_test, y_test, n_splits=5)

    # 3. Print Comparison Table
    print("\n" + "=" * 78)
    print(f"{'Algorithm':<24} | {'CV F1-Macro':<15} | {'Test Acc':<10} | {'Test F1-Macro':<12} | {'Test F1-Weighted'}")
    print("-" * 78)
    
    serializable_report: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_samples": len(df),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "class_labels": SEVERITY_CLASSES,
        "models": {},
    }

    for name, res in evaluation_results.items():
        cv_f1_str = f"{res['cv_f1_macro_mean']:.4f} (+/-{res['cv_f1_macro_std']:.3f})"
        print(f"{name:<24} | {cv_f1_str:<15} | {res['test_accuracy']:<10.4f} | {res['test_f1_macro']:<12.4f} | {res['test_f1_weighted']:.4f}")

        serializable_report["models"][name] = {
            "cv_accuracy_mean": round(res["cv_accuracy_mean"], 4),
            "cv_accuracy_std": round(res["cv_accuracy_std"], 4),
            "cv_f1_macro_mean": round(res["cv_f1_macro_mean"], 4),
            "cv_f1_macro_std": round(res["cv_f1_macro_std"], 4),
            "test_accuracy": round(res["test_accuracy"], 4),
            "test_precision_macro": round(res["test_precision_macro"], 4),
            "test_recall_macro": round(res["test_recall_macro"], 4),
            "test_f1_macro": round(res["test_f1_macro"], 4),
            "test_f1_weighted": round(res["test_f1_weighted"], 4),
            "confusion_matrix": res["confusion_matrix"],
            "class_report": res["class_report"],
        }
    print("=" * 78)

    # 4. Select Primary / Champion Model (Random Forest for robust explainability & ensemble stability)
    champion_name = "Random Forest"
    champion_pipeline = evaluation_results[champion_name]["pipeline"]
    champion_metrics = serializable_report["models"][champion_name]

    print(f"\n[*] Saving Champion Model ({champion_name}) to {PRIMARY_MODEL_PATH}...")
    joblib.dump(champion_pipeline, PRIMARY_MODEL_PATH)
    print(f"[+] Champion model artifact saved successfully.")

    # 5. Export Evaluation Metrics JSON
    print(f"[*] Exporting complete evaluation report to {METRICS_REPORT_PATH}...")
    with open(METRICS_REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(serializable_report, f, indent=2)
    print(f"[+] Metrics report exported successfully.")

    # 6. Register in SQLite Database
    register_model_in_database(
        name="SecureScan-RF-v1",
        algorithm="Random Forest Classifier (Ensemble)",
        version="1.0.0",
        metrics=champion_metrics,
        file_path="ml_data/models/securescan_rf_v1.joblib",
    )

    return {
        "report_path": str(METRICS_REPORT_PATH),
        "model_path": str(PRIMARY_MODEL_PATH),
        "champion_name": champion_name,
        "champion_metrics": champion_metrics,
        "all_results": serializable_report["models"],
    }


if __name__ == "__main__":
    run_training_pipeline()

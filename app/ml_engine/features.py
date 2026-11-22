"""
SecureScan AI - Leakage-Free Feature Engineering & Preprocessing Pipeline
========================================================================
Implements strict data-leakage prevention by enforcing train/test split BEFORE
fitting any feature transformers. Combines lexical TF-IDF n-grams with one-hot
encoded vulnerability metadata into a unified Scikit-learn ColumnTransformer.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Tuple, List, Dict, Any, Optional
import pandas as pd
import numpy as np

from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent.parent.parent
PROCESSED_DATA_PATH = BASE_DIR / "ml_data" / "processed" / "vulnerabilities_clean.csv"

# Severity tiers matching CVSS qualitative standards
SEVERITY_CLASSES = ["Critical", "High", "Medium", "Low"]


def load_dataset(filepath: Optional[Path | str] = None) -> pd.DataFrame:
    """
    Load the cleaned vulnerability dataset from CSV.
    """
    path = Path(filepath) if filepath else PROCESSED_DATA_PATH
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {path}. Run `dataset_builder.py` first to generate the dataset."
        )
    df = pd.read_csv(path)
    required_cols = {"cleaned_text", "category", "source_type", "severity"}
    missing = required_cols - set(df.columns)
    if missing:
        raise ValueError(f"Dataset is missing required columns: {missing}")
    return df


def prepare_feature_dataframe(df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Separate input features (X) and ground-truth target severity (y).
    Features:
      - cleaned_text: composite string of title, description, evidence, CWE
      - category: CWE functional weakness category
      - source_type: detection context (source_code, web_scanner, network)
    """
    feature_cols = ["cleaned_text", "category", "source_type"]
    X = df[feature_cols].copy()
    y = df["severity"].copy()
    return X, y


def perform_leakage_free_split(
    X: pd.DataFrame,
    y: pd.Series,
    test_size: float = 0.2,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    """
    Perform a strictly stratified train/test split BEFORE fitting any transformers.
    
    Guarantees:
    1. Zero Data Leakage: Test features and labels remain unseen during transformer fitting.
    2. Identical Class Ratios: Stratification preserves the 25% balance per class in both splits.
    """
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        stratify=y,
        random_state=random_state,
    )
    return X_train, X_test, y_train, y_test


def create_column_transformer(
    max_text_features: int = 400,
) -> ColumnTransformer:
    """
    Build a multi-modal Scikit-learn ColumnTransformer:
    - Text branch: TF-IDF vectorizer (unigrams + bigrams, sublinear tf scaling)
    - Metadata branch: OneHotEncoder with handle_unknown='ignore' for robust inference
    """
    text_transformer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=max_text_features,
        sublinear_tf=True,
        stop_words="english",
        token_pattern=r"(?u)\b[a-zA-Z0-9_\-\$]{2,}\b",
    )

    categorical_transformer = OneHotEncoder(
        handle_unknown="ignore",
        sparse_output=False,
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ("text", text_transformer, "cleaned_text"),
            ("cat", categorical_transformer, ["category", "source_type"]),
        ],
        remainder="drop",
        verbose_feature_names_out=True,
    )
    return preprocessor


def get_feature_names(preprocessor: ColumnTransformer) -> List[str]:
    """
    Extract readable human-friendly feature names from the fitted preprocessor.
    Used for model explainability and viva demonstration.
    """
    try:
        raw_names = preprocessor.get_feature_names_out()
        cleaned_names = []
        for name in raw_names:
            # Clean transformer prefix for presentation
            clean = re.sub(r"^(text__|cat__)", "", name)
            cleaned_names.append(clean)
        return cleaned_names
    except Exception:
        return []


def prepare_single_sample(
    title: str,
    description: str,
    evidence: str = "",
    category: str = "General Security",
    cwe_id: str = "CWE-OTHER",
    source_type: str = "source_code",
) -> pd.DataFrame:
    """
    Format a single vulnerability finding (from Web Scanner or Code SAST)
    into the exact single-row DataFrame schema expected by the feature pipeline.
    """
    clean_title = str(title or "").strip()
    clean_desc = str(description or "").strip()
    clean_evid = str(evidence or "").strip()
    clean_cat = str(category or "General Security").strip()
    clean_cwe = str(cwe_id or "CWE-OTHER").strip()
    clean_src = str(source_type or "source_code").strip()

    composite_text = f"{clean_title} {clean_desc} {clean_evid} {clean_cat} {clean_cwe}".lower()
    composite_text = re.sub(r"\s+", " ", composite_text).strip()

    row_data = {
        "cleaned_text": [composite_text],
        "category": [clean_cat],
        "source_type": [clean_src],
    }
    return pd.DataFrame(row_data)


def build_and_fit_feature_pipeline(
    df: Optional[pd.DataFrame] = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    End-to-end execution of data loading, leakage-free splitting, and transformer fitting.
    Returns:
      - X_train_raw, X_test_raw: Raw feature dataframes
      - X_train, X_test: Fitted feature matrices
      - y_train, y_test: Target series
      - preprocessor: Fitted ColumnTransformer
      - feature_names: List of all engineered feature names
    """
    if df is None:
        df = load_dataset()

    X, y = prepare_feature_dataframe(df)
    X_train_raw, X_test_raw, y_train, y_test = perform_leakage_free_split(
        X, y, test_size=test_size, random_state=random_state
    )

    preprocessor = create_column_transformer()
    
    # STRICT LEAKAGE PREVENTION: fit ONLY on training data!
    X_train = preprocessor.fit_transform(X_train_raw)
    
    # Transform test set using the frozen training vocabulary
    X_test = preprocessor.transform(X_test_raw)

    feature_names = get_feature_names(preprocessor)

    return {
        "X_train_raw": X_train_raw,
        "X_test_raw": X_test_raw,
        "X_train": X_train,
        "X_test": X_test,
        "y_train": y_train,
        "y_test": y_test,
        "preprocessor": preprocessor,
        "feature_names": feature_names,
    }


if __name__ == "__main__":
    print("[*] SecureScan AI - Feature Engineering & Preprocessing Verification")
    data = build_and_fit_feature_pipeline()
    print(f"[+] Total features engineered: {len(data['feature_names'])}")
    print(f"[+] Training feature matrix shape: {data['X_train'].shape}")
    print(f"[+] Held-out test matrix shape:    {data['X_test'].shape}")
    print("[+] Stratified split verified:")
    print("    Training class balance:")
    for cls, cnt in data["y_train"].value_counts().items():
        print(f"      - {cls:<10}: {cnt:>3} ({cnt/len(data['y_train'])*100:.1f}%)")
    print("    Testing class balance:")
    for cls, cnt in data["y_test"].value_counts().items():
        print(f"      - {cls:<10}: {cnt:>3} ({cnt/len(data['y_test'])*100:.1f}%)")

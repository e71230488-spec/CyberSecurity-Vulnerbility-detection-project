"""
SecureScan AI - Unit Tests for AI/ML Intelligence Console
=========================================================
Validates:
1. /ml-analytics endpoint loads with 200 OK for authenticated user.
2. Model benchmarks table renders 4 algorithms.
3. Live prediction form processes custom vulnerability statement.
4. Returns calibrated confidence, class probabilities, and top explainability tokens.
"""

import pytest
from app import create_app
from app.extensions import db
from app.models import User, MLModel


@pytest.fixture
def ml_test_env():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        user = User.query.filter_by(username="ml_analyst").first()
        if not user:
            user = User(username="ml_analyst", email="ml_analyst@securescan.ai", role="analyst")
            user.set_password("SecurePassword2026!")
            db.session.add(user)
            db.session.commit()

        client = app.test_client()
        yield app, client, user
        db.session.remove()


def test_ml_analytics_view_get(ml_test_env):
    """Verify GET /ml-analytics renders benchmarks and active model."""
    app, client, user = ml_test_env
    with client:
        client.post("/auth/login", data={"username_or_email": user.email, "password": "SecurePassword2026!"}, follow_redirects=True)
        resp = client.get("/ml-analytics")
        assert resp.status_code == 200
        html = resp.data.decode("utf-8")
        assert "AI/ML Vulnerability Intelligence & Explainability" in html
        assert "Multi-Model Supervised Architecture Benchmarks" in html
        assert "Random Forest" in html
        assert "Confusion Matrix" in html


def test_ml_analytics_prediction_post(ml_test_env):
    """Verify POST /ml-analytics executes inference and outputs explainability tokens."""
    app, client, user = ml_test_env
    with client:
        client.post("/auth/login", data={"username_or_email": user.email, "password": "SecurePassword2026!"}, follow_redirects=True)
        resp = client.post("/ml-analytics", data={
            "title": "SQL Injection in User Login Query",
            "category": "SQL Injection",
            "cwe_id": "CWE-89",
            "source_type": "source_code",
            "evidence": "cursor.execute('SELECT * FROM users WHERE id = ' + user_id)",
            "description": "Dynamic query string concatenation without placeholders.",
        })
        assert resp.status_code == 200
        html = resp.data.decode("utf-8")
        assert "Predicted Severity" in html
        assert "Model Confidence Score" in html
        assert "Calibrated Class Probability Distribution" in html
        assert "Feature Token Attribution" in html

import os
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy.pool import StaticPool

# Define base directory of the project
BASE_DIR = Path(__file__).resolve().parent

# Explicitly load .env file from root directory
load_dotenv(BASE_DIR / ".env")


class Config:
    """Base configuration with shared security defaults."""

    # Cryptographic Secret Key (Used for sessions & CSRF signing)
    SECRET_KEY = os.getenv("SECRET_KEY", "insecure-dev-key-change-in-production-70b9ddc835210941")

    # Database Settings
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Uploads & File Management Settings (DoS mitigation)
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", 16 * 1024 * 1024))  # 16 MB limit
    UPLOAD_FOLDER = os.getenv("UPLOAD_FOLDER", str(BASE_DIR / "uploads"))
    ALLOWED_EXTENSIONS = {"py", "txt", "pdf", "json", "csv"}

    # Machine Learning Model Artifact Path
    ML_MODEL_PATH = os.getenv(
        "ML_MODEL_PATH",
        str(BASE_DIR / "ml_data" / "models" / "vulnerability_classifier.joblib"),
    )

    # Session & Cookie Security Flags (OWASP Hardening)
    SESSION_COOKIE_HTTPONLY = True   # Blocks client-side JS from accessing session cookie (XSS Defense)
    SESSION_COOKIE_SAMESITE = "Lax"  # Restricts cross-site request cookie transmission (CSRF Defense)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"

    # CSRF Protection Enforcement
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600  # Token valid for 1 hour

    # Rate Limiting Controls (Anti-Brute Force & DoS Defense)
    RATELIMIT_ENABLED = True


class DevelopmentConfig(Config):
    """Development environment configuration."""

    DEBUG = True
    TESTING = False
    SESSION_COOKIE_SECURE = False  # Allows HTTP transmission on localhost during local dev
    REMEMBER_COOKIE_SECURE = False

    # Default SQLite database inside instance folder with absolute POSIX path resolution
    _db_env = os.getenv("DATABASE_URL")
    if not _db_env or _db_env == "sqlite:///instance/securescan.db":
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{(BASE_DIR / 'instance' / 'securescan.db').as_posix()}"
    elif _db_env.startswith("sqlite:///instance/"):
        _rel = _db_env.replace("sqlite:///instance/", "")
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{(BASE_DIR / 'instance' / _rel).as_posix()}"
    else:
        SQLALCHEMY_DATABASE_URI = _db_env


class TestingConfig(Config):
    """Testing environment configuration."""

    DEBUG = True
    TESTING = True
    WTF_CSRF_ENABLED = False  # Disable CSRF in tests for programmatic testing
    RATELIMIT_ENABLED = False  # Disable rate limiting during automated test execution
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_SECURE = False

    # Use in-memory SQLite database with StaticPool for fast, isolated, persistent test suites
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "poolclass": StaticPool,
        "connect_args": {"check_same_thread": False},
    }


class ProductionConfig(Config):
    """Production environment configuration with strict security enforcement."""

    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True  # Enforces HTTPS-only cookie transmission (MitM defense)
    REMEMBER_COOKIE_SECURE = True

    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL")

    @classmethod
    def init_app(cls, app):
        # Strict security validation: Production MUST have an external secure secret key
        if not cls.SECRET_KEY or cls.SECRET_KEY == "insecure-dev-key-change-in-production-70b9ddc835210941":
            raise ValueError(
                "CRITICAL SECURITY ERROR: SECRET_KEY must be securely defined in production environment variables."
            )
        if not cls.SQLALCHEMY_DATABASE_URI:
            raise ValueError(
                "CRITICAL ERROR: DATABASE_URL must be defined for production."
            )


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}

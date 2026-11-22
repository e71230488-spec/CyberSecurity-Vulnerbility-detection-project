"""
SecureScan AI - Relational Database Schema & Domain Models
==========================================================
Normalized SQLAlchemy models implementing primary/foreign keys, strict
constraints, indexing, forensic timestamps, and RBAC authorization attributes.
"""

from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from app.extensions import db, login_manager


class User(db.Model, UserMixin):
    """User account entity supporting Role-Based Access Control (RBAC)."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="analyst", nullable=False)  # 'admin' or 'analyst'
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_login = db.Column(db.DateTime, nullable=True)

    # Relationships
    scans = db.relationship("Scan", backref="author", lazy="dynamic", cascade="all, delete-orphan")
    reports = db.relationship("Report", backref="recipient", lazy="dynamic", cascade="all, delete-orphan")
    activity_logs = db.relationship("ActivityLog", backref="actor", lazy="dynamic", cascade="all, delete-orphan")

    def set_password(self, password: str) -> None:
        """Hash and salt raw password using modern scrypt/PBKDF2 algorithm."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """Verify constant-time password hash to defend against timing attacks."""
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self) -> bool:
        """Determine whether the user possesses administrative privileges."""
        return self.role.lower() == "admin"

    def __repr__(self) -> str:
        return f"<User id={self.id} username='{self.username}' role='{self.role}'>"


@login_manager.user_loader
def load_user(user_id: str):
    """Flask-Login session loader to rehydrate User object from session cookie."""
    return db.session.get(User, int(user_id))


class Scan(db.Model):
    """Vulnerability scan execution tracking web targets and source code repositories."""

    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_type = db.Column(db.String(32), nullable=False)  # 'website' or 'source_code'
    target = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(32), default="pending", nullable=False)  # 'pending', 'scanning', 'completed', 'failed'
    risk_score = db.Column(db.Float, default=0.0, nullable=False)
    overall_severity = db.Column(db.String(20), default="Info", nullable=False)  # 'Critical', 'High', 'Medium', 'Low', 'Info'
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    completed_at = db.Column(db.DateTime, nullable=True)

    # Relationships
    vulnerabilities = db.relationship("Vulnerability", backref="scan", lazy="dynamic", cascade="all, delete-orphan")
    reports = db.relationship("Report", backref="scan", lazy="dynamic", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Scan id={self.id} type='{self.scan_type}' status='{self.status}'>"


class Vulnerability(db.Model):
    """Detailed vulnerability security finding identified during an automated scan."""

    __tablename__ = "vulnerabilities"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(64), nullable=False)
    severity = db.Column(db.String(20), nullable=False)  # 'Critical', 'High', 'Medium', 'Low', 'Info'
    cvss_score = db.Column(db.Float, default=0.0, nullable=False)
    cwe_id = db.Column(db.String(32), nullable=True)  # e.g., 'CWE-89'
    cve_reference = db.Column(db.String(64), nullable=True)  # e.g., 'CVE-2023-XXXX'
    description = db.Column(db.Text, nullable=False)
    evidence = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)
    ml_confidence = db.Column(db.Float, default=0.0, nullable=False)
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<Vulnerability id={self.id} severity='{self.severity}' title='{self.title[:30]}'>"


class MLModel(db.Model):
    """Registry tracking machine learning model weights, architectures, and evaluation metrics."""

    __tablename__ = "ml_models"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    algorithm = db.Column(db.String(64), nullable=False)
    version = db.Column(db.String(32), nullable=False)
    accuracy = db.Column(db.Float, default=0.0, nullable=False)
    precision = db.Column(db.Float, default=0.0, nullable=False)
    recall = db.Column(db.Float, default=0.0, nullable=False)
    f1_score = db.Column(db.Float, default=0.0, nullable=False)
    file_path = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=False, nullable=False)
    trained_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<MLModel id={self.id} name='{self.name}' version='{self.version}' active={self.is_active}>"


class Report(db.Model):
    """Generated vulnerability assessment and executive summary reports."""

    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    file_path = db.Column(db.String(255), nullable=False)
    generated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<Report id={self.id} scan_id={self.scan_id} path='{self.file_path}'>"


class ActivityLog(db.Model):
    """Append-only security audit log recording user actions and security events."""

    __tablename__ = "activity_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action = db.Column(db.String(64), nullable=False)  # 'USER_LOGIN', 'SCAN_INITIATED', etc.
    details = db.Column(db.String(255), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)  # IPv4/IPv6 support
    timestamp = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def __init__(self, **kwargs):
        """Sanitize details and action attributes against CRLF Log Injection (CWE-117)."""
        if "details" in kwargs and kwargs["details"]:
            sanitized = str(kwargs["details"]).replace("\r", " ").replace("\n", " ").strip()
            kwargs["details"] = sanitized[:255]
        if "action" in kwargs and kwargs["action"]:
            sanitized_act = str(kwargs["action"]).replace("\r", "").replace("\n", "").strip()
            kwargs["action"] = sanitized_act[:64]
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return f"<ActivityLog id={self.id} action='{self.action}' user_id={self.user_id}>"

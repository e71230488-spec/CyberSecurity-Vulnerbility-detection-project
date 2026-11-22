"""
SecureScan AI - Flask Extensions Registry
=========================================
Centralized extension instantiation preventing circular import dependencies.
Extensions are initialized without an app object, and bound to the app later
in the Application Factory (create_app) via `extension.init_app(app)`.
"""

from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Database ORM instance (Defends against SQL Injection via parameterized queries)
db = SQLAlchemy()

# Database Migration Engine
migrate = Migrate()

# Authentication & Session State Management
login_manager = LoginManager()

# Cross-Site Request Forgery (CSRF) Protection Engine
csrf = CSRFProtect()

# Rate Limiter (Defends against Brute Force & DoS attacks)
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["300 per day", "100 per hour"],
    storage_uri="memory://",
)

# Security Configuration for Flask-Login
# Redirect unauthenticated users to auth blueprint login route
login_manager.login_view = "auth.login"
login_manager.login_message = "Authentication required. Please sign in to access security resources."
login_manager.login_message_category = "warning"

# Session Protection: 'strong' marks the session as invalid if the User-Agent
# or IP-identifying attributes change mid-session, mitigating Session Hijacking.
login_manager.session_protection = "strong"

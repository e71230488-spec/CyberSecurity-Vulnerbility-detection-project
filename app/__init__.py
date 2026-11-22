"""
SecureScan AI - Application Factory
====================================
Implements the Flask Application Factory pattern (create_app).
Initializes extensions, registers modular Blueprints, configures
hardened security response headers, and implements custom error handlers.
"""

import os
from pathlib import Path
from flask import Flask, jsonify, request, render_template
from config import config_by_name
from app.extensions import db, migrate, login_manager, csrf, limiter

# Import Blueprints
from app.main import main_bp
from app.auth import auth_bp
from app.scanners import scanners_bp
from app.reporting import reporting_bp
from app.admin import admin_bp


def create_app(config_name=None):
    """
    Application Factory function. Creates and configures the Flask instance.
    
    :param config_name: String environment key ('development', 'testing', 'production')
    :return: Configured Flask application instance
    """
    if config_name is None:
        config_name = os.getenv("FLASK_ENV", "development").lower()

    app = Flask(__name__, instance_relative_config=True)

    # 1. Load configuration from object
    config_class = config_by_name.get(config_name, config_by_name["default"])
    app.config.from_object(config_class)

    # Optional environment-specific initialization hook
    if hasattr(config_class, "init_app"):
        config_class.init_app(app)

    # 2. Ensure instance and upload directories exist
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    # 3. Bind extensions to app instance
    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Import models so Alembic/SQLAlchemy detects metadata
    from app import models

    # 4. Register modular Blueprints
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(scanners_bp)
    app.register_blueprint(reporting_bp)
    app.register_blueprint(admin_bp)

    # 5. Security Response Headers (OWASP Defense-in-Depth)
    @app.after_request
    def set_security_headers(response):
        """Inject strict security headers into every outgoing HTTP response."""
        # Prevent MIME-type confusion attacks (MIME-sniffing / CWE-430)
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Defend against UI Redressing / Clickjacking (CWE-1021)
        response.headers["X-Frame-Options"] = "SAMEORIGIN"

        # Cross-Site Scripting filter protection
        response.headers["X-XSS-Protection"] = "1; mode=block"

        # Content Security Policy (Restricts unauthorized script/resource loading)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "connect-src 'self';"
        )

        # Referrer Policy: omit sensitive URL parameters across origins
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Permissions Policy: disable sensitive hardware APIs
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        # HTTP Strict Transport Security (HSTS) when operating in production or HTTPS
        if not app.debug or request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        return response

    # Helper function to detect client expectation
    def _prefers_json() -> bool:
        return (
            request.is_json
            or request.headers.get("Accept") == "application/json"
            or request.path.startswith("/api/")
        )

    # 6. Global Security Error Handlers (CWE-209 Info Exposure Mitigation)
    @app.errorhandler(400)
    def bad_request_error(error):
        if _prefers_json():
            return jsonify({
                "error": "Bad Request",
                "message": "The client submitted an invalid or malformed request payload.",
                "status_code": 400,
            }), 400
        return render_template("errors/400.html"), 400

    @app.errorhandler(403)
    def forbidden_error(error):
        if _prefers_json():
            return jsonify({
                "error": "Forbidden",
                "message": "Access denied. You do not possess the required security privileges.",
                "status_code": 403,
            }), 403
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found_error(error):
        if _prefers_json():
            return jsonify({
                "error": "Not Found",
                "message": "The requested security endpoint or resource does not exist.",
                "status_code": 404,
            }), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def payload_too_large_error(error):
        msg = f"Uploaded file exceeds maximum allowed threshold ({app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)} MB)."
        if _prefers_json():
            return jsonify({
                "error": "Payload Too Large",
                "message": msg,
                "status_code": 413,
            }), 413
        return render_template("errors/400.html", message=msg), 413

    @app.errorhandler(429)
    def rate_limit_error(error):
        if _prefers_json():
            return jsonify({
                "error": "Too Many Requests",
                "message": "Request rate limit exceeded. Please back off before retrying.",
                "status_code": 429,
            }), 429
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def internal_server_error(error):
        if _prefers_json():
            return jsonify({
                "error": "Internal Server Error",
                "message": "An unexpected server-side error occurred. Audit logs have captured the event.",
                "status_code": 500,
            }), 500
        return render_template("errors/500.html"), 500

    return app

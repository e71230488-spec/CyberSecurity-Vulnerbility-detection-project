from flask import jsonify
from app.main import main_bp


@main_bp.route("/")
def index():
    return jsonify({
        "system": "SecureScan AI",
        "status": "active",
        "message": "Vulnerability Scanner Application Factory Operational",
        "version": "1.0.0",
    }), 200


@main_bp.route("/health")
def health_check():
    return jsonify({
        "status": "healthy",
        "service": "securescan-core",
        "environment": "operational",
    }), 200

from flask import jsonify
from app.auth import auth_bp


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    return jsonify({
        "endpoint": "auth.login",
        "status": "authentication_ready",
        "message": "Authentication endpoint initialized.",
    }), 200


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    return jsonify({
        "endpoint": "auth.register",
        "status": "registration_ready",
        "message": "User registration endpoint initialized.",
    }), 200


@auth_bp.route("/logout", methods=["POST"])
def logout():
    return jsonify({
        "endpoint": "auth.logout",
        "status": "logged_out",
        "message": "User session terminated.",
    }), 200

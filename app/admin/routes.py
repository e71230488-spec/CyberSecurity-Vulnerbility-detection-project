from flask import jsonify
from app.admin import admin_bp


@admin_bp.route("/", methods=["GET"])
def admin_panel():
    return jsonify({
        "module": "Administrative Security Control",
        "status": "restricted",
        "message": "Administrative interface initialized.",
    }), 200

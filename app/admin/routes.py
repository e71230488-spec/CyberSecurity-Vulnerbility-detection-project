from flask import jsonify
from app.admin import admin_bp
from app.auth.decorators import admin_required


@admin_bp.route("/", methods=["GET"])
@admin_required
def admin_panel():
    return jsonify({
        "module": "Administrative Security Control",
        "status": "granted",
        "message": "Administrative privilege verified. System console accessible.",
    }), 200

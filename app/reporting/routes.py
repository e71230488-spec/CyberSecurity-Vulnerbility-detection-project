from flask import jsonify
from app.reporting import reporting_bp


@reporting_bp.route("/", methods=["GET"])
def list_reports():
    return jsonify({
        "module": "Audit Reporting Engine",
        "status": "ready",
        "reports": [],
    }), 200


@reporting_bp.route("/export/<int:report_id>", methods=["GET"])
def export_report(report_id):
    return jsonify({
        "action": "export_pdf",
        "report_id": report_id,
        "status": "generator_ready",
    }), 200

from flask import jsonify
from app.scanners import scanners_bp


@scanners_bp.route("/", methods=["GET"])
def dashboard():
    return jsonify({
        "module": "Vulnerability Scanners",
        "status": "ready",
        "scanners_available": [
            "bandit_sast",
            "ml_code_classifier",
            "http_header_auditor",
        ],
    }), 200


@scanners_bp.route("/scan", methods=["POST"])
def initiate_scan():
    return jsonify({
        "action": "scan_initiated",
        "status": "queue_ready",
        "message": "Vulnerability scan controller initialized.",
    }), 202

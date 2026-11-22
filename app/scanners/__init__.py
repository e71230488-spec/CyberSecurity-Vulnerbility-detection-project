from flask import Blueprint

scanners_bp = Blueprint("scanners", __name__, url_prefix="/scanners")

from app.scanners import routes

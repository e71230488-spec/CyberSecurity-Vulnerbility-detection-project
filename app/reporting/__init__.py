from flask import Blueprint

reporting_bp = Blueprint("reporting", __name__, url_prefix="/reports")

from app.reporting import routes

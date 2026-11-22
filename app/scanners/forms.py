"""
SecureScan AI - Scanner Form Controllers
========================================
Defines WTForms models with CSRF validation, strict SSRF target validation,
and mandatory ethical authorization confirmations.
"""

from flask_wtf import FlaskForm
from wtforms import StringField, BooleanField, SubmitField
from wtforms.validators import DataRequired, Length
from app.scanners.validators import SafeTargetURL


class WebsiteScanForm(FlaskForm):
    """
    Website security audit initiation form.
    Enforces SSRF boundary validation and legal authorization confirmation.
    """

    target_url = StringField(
        "Target Website URL",
        validators=[
            DataRequired(message="Target URL is required to initiate an audit."),
            Length(max=255, message="Target URL exceeds maximum length of 255 characters."),
            SafeTargetURL(),
        ],
        render_kw={
            "placeholder": "https://example.com or scanme.nmap.org",
            "class": "form-control bg-dark border-secondary text-light font-monospace",
            "autocomplete": "off",
        },
    )

    confirm_authorization = BooleanField(
        "I certify that I am the authorized owner of this target or possess explicit written authorization to perform passive security audits against it.",
        validators=[
            DataRequired(message="You must explicitly confirm legal authorization prior to launching an audit.")
        ],
    )

    submit = SubmitField("Initiate Passive Security Audit")

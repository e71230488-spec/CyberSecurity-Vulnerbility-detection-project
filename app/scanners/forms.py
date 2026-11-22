"""
SecureScan AI - Scanner Form Controllers
========================================
Defines WTForms models with CSRF validation, strict SSRF target validation,
source code file upload validation, and mandatory ethical authorization confirmations.
"""

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed
from wtforms import StringField, TextAreaField, BooleanField, SubmitField
from wtforms.validators import DataRequired, Length, Optional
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


class SourceCodeScanForm(FlaskForm):
    """
    Static Application Security Testing (SAST) initiation form.
    Supports either direct Python snippet input or .py file upload.
    """

    target_name = StringField(
        "Module or Service Identifier (Optional)",
        validators=[
            Optional(),
            Length(max=100, message="Identifier must not exceed 100 characters."),
        ],
        render_kw={
            "placeholder": "e.g., AuthController.py or PaymentMicroservice",
            "class": "form-control bg-dark border-secondary text-light",
            "autocomplete": "off",
        },
    )

    code_snippet = TextAreaField(
        "Python Source Code Snippet",
        validators=[
            Optional(),
            Length(max=100000, message="Code snippet exceeds maximum limit of 100,000 characters."),
        ],
        render_kw={
            "rows": 12,
            "placeholder": "Paste Python source code here...\n\nimport os, subprocess\n\ndef execute_command(user_param):\n    subprocess.call(user_param, shell=True)",
            "class": "form-control bg-dark border-secondary text-light font-monospace small",
            "spellcheck": "false",
        },
    )

    code_file = FileField(
        "Upload Python Source File (.py)",
        validators=[
            Optional(),
            FileAllowed(["py"], "Only Python (.py) source files are supported for static analysis."),
        ],
        render_kw={
            "class": "form-control bg-dark border-secondary text-light",
            "accept": ".py",
        },
    )

    confirm_authorization = BooleanField(
        "I certify that I am authorized to perform static security analysis on this source code.",
        validators=[
            DataRequired(message="You must confirm authorization before scanning source code.")
        ],
    )

    submit = SubmitField("Execute Static Code Analysis (SAST)")

    def validate(self, extra_validators=None):
        """Ensure either code_snippet or code_file is supplied."""
        initial_valid = super().validate(extra_validators=extra_validators)
        if not initial_valid:
            return False

        has_snippet = bool(self.code_snippet.data and self.code_snippet.data.strip())
        has_file = bool(self.code_file.data and hasattr(self.code_file.data, "filename") and self.code_file.data.filename)

        if not has_snippet and not has_file:
            self.code_snippet.errors.append("You must provide either a Python code snippet or upload a .py file.")
            return False

        return True

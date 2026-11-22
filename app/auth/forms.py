"""
SecureScan AI - Authentication & Profile Forms
==============================================
WTForms implementing strict server-side input validation, CSRF protection,
regex-enforced password complexity, and database uniqueness verifications.
"""

import re
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo, ValidationError, Regexp
from app.models import User

# Strong Password Regular Expression Pattern:
# At least 8 characters, 1 uppercase letter, 1 lowercase letter, 1 digit, and 1 special symbol.
PASSWORD_REGEX = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$"
PASSWORD_ERROR_MSG = (
    "Password must be at least 8 characters long, contain an uppercase letter, "
    "a lowercase letter, a digit, and a special character (@$!%*?&)."
)


class LoginForm(FlaskForm):
    """User authentication sign-in form."""

    username_or_email = StringField(
        "Username or Email",
        validators=[
            DataRequired(message="Please provide your username or email address."),
            Length(min=3, max=120),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Please enter your account password.")],
    )
    remember_me = BooleanField("Keep me signed in on this device")
    submit = SubmitField("Sign In to SecureScan")


class RegistrationForm(FlaskForm):
    """New analyst user account registration form."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=30, message="Username must be between 3 and 30 characters."),
            Regexp(
                r"^[A-Za-z0-9_.]+$",
                message="Username may only contain letters, numbers, periods, and underscores.",
            ),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Valid email address is required."),
            Email(message="Please provide a valid email format."),
            Length(max=120),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, max=128),
            Regexp(PASSWORD_REGEX, message=PASSWORD_ERROR_MSG),
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Password confirmation is required."),
            EqualTo("password", message="Passwords must match exactly."),
        ],
    )
    submit = SubmitField("Create Analyst Account")

    def validate_username(self, username):
        """Verify username uniqueness against database."""
        user = User.query.filter_by(username=username.data.strip()).first()
        if user:
            raise ValidationError("This username is already taken. Please choose another.")

    def validate_email(self, email):
        """Verify email address uniqueness against database."""
        user = User.query.filter_by(email=email.data.strip().lower()).first()
        if user:
            raise ValidationError("This email address is already registered.")


class ProfileUpdateForm(FlaskForm):
    """Authenticated user profile & credential modification form."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=30),
            Regexp(r"^[A-Za-z0-9_.]+$", message="Invalid username format."),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[DataRequired(), Email(), Length(max=120)],
    )
    current_password = PasswordField(
        "Current Password",
        validators=[DataRequired(message="Current password is required to verify identity before saving changes.")],
    )
    new_password = PasswordField(
        "New Password (Optional)",
        validators=[Length(min=0, max=128)],
    )
    confirm_new_password = PasswordField(
        "Confirm New Password",
        validators=[EqualTo("new_password", message="New passwords must match.")],
    )
    submit = SubmitField("Save Changes")

    def __init__(self, original_user, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.original_user = original_user

    def validate_username(self, username):
        if username.data.strip() != self.original_user.username:
            user = User.query.filter_by(username=username.data.strip()).first()
            if user:
                raise ValidationError("This username is already taken.")

    def validate_email(self, email):
        if email.data.strip().lower() != self.original_user.email:
            user = User.query.filter_by(email=email.data.strip().lower()).first()
            if user:
                raise ValidationError("This email address is already registered.")

    def validate_new_password(self, new_password):
        if new_password.data:
            if not re.match(PASSWORD_REGEX, new_password.data):
                raise ValidationError(PASSWORD_ERROR_MSG)

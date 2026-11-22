"""
SecureScan AI - Authentication Routing Controller
=================================================
Handles user registration, authentication, session lifecycle,
profile management, open redirect validation, and forensic activity logging.
"""

from datetime import datetime, timezone
from urllib.parse import urlsplit
from flask import render_template, redirect, url_for, flash, request, abort, jsonify
from flask_login import login_user, logout_user, login_required, current_user
from app.extensions import db, limiter
from app.models import User, ActivityLog
from app.auth import auth_bp
from app.auth.forms import LoginForm, RegistrationForm, ProfileUpdateForm


def is_safe_url(target):
    """Mitigate Open Redirect Vulnerabilities (CWE-601) by ensuring target is relative."""
    if not target:
        return False
    ref_url = urlsplit(request.host_url)
    test_url = urlsplit(target)
    return test_url.scheme in ("", "http", "https") and (test_url.netloc == "" or test_url.netloc == ref_url.netloc)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Analyst account registration endpoint."""
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))

    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(
            username=form.username.data.strip(),
            email=form.email.data.strip().lower(),
            role="analyst",
            is_active=True,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        # Audit log creation
        log = ActivityLog(
            user_id=user.id,
            action="USER_REGISTRATION",
            details=f"New analyst user '{user.username}' registered successfully.",
            ip_address=request.remote_addr,
        )
        db.session.add(log)
        db.session.commit()

        flash("Account created successfully! You may now sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", title="Register", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    """User authentication and session initiation endpoint."""
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))

    form = LoginForm()
    if form.validate_on_submit():
        identifier = form.username_or_email.data.strip()
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

        # Constant-time password verification check
        if user and user.check_password(form.password.data):
            if not user.is_active:
                flash("Your account has been deactivated. Please contact an administrator.", "danger")
                return redirect(url_for("auth.login"))

            # Initialize authenticated session
            login_user(user, remember=form.remember_me.data)
            user.last_login = datetime.now(timezone.utc)

            # Audit log success
            log = ActivityLog(
                user_id=user.id,
                action="USER_LOGIN_SUCCESS",
                details=f"User '{user.username}' authenticated successfully.",
                ip_address=request.remote_addr,
            )
            db.session.add(log)
            db.session.commit()

            flash(f"Welcome back, {user.username}!", "success")

            # Validate redirect URL against CWE-601 Open Redirect attacks
            next_page = request.args.get("next")
            if not is_safe_url(next_page) or not next_page:
                next_page = url_for("main.index")
            return redirect(next_page)

        # Audit log failed login attempt
        log = ActivityLog(
            user_id=user.id if user else None,
            action="USER_LOGIN_FAILED",
            details=f"Failed login attempt for identifier '{identifier}'.",
            ip_address=request.remote_addr,
        )
        db.session.add(log)
        db.session.commit()

        # Generic error message to prevent account enumeration (OWASP A07)
        flash("Invalid username/email or password.", "danger")

    return render_template("auth/login.html", title="Sign In", form=form)


@auth_bp.route("/logout", methods=["GET", "POST"])
@login_required
def logout():
    """Safely terminate user session and log event."""
    log = ActivityLog(
        user_id=current_user.id,
        action="USER_LOGOUT",
        details=f"User '{current_user.username}' logged out.",
        ip_address=request.remote_addr,
    )
    db.session.add(log)
    db.session.commit()

    logout_user()
    flash("You have been securely signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """User profile review and credential update endpoint."""
    form = ProfileUpdateForm(original_user=current_user)

    if form.validate_on_submit():
        # Verify identity with current password
        if not current_user.check_password(form.current_password.data):
            flash("Current password verification failed. Profile was not updated.", "danger")
            return redirect(url_for("auth.profile"))

        current_user.username = form.username.data.strip()
        current_user.email = form.email.data.strip().lower()

        # Update password if new password was provided
        if form.new_password.data:
            current_user.set_password(form.new_password.data)

        db.session.commit()

        log = ActivityLog(
            user_id=current_user.id,
            action="PROFILE_UPDATED",
            details="User updated profile credentials.",
            ip_address=request.remote_addr,
        )
        db.session.add(log)
        db.session.commit()

        flash("Your profile has been updated successfully.", "success")
        return redirect(url_for("auth.profile"))

    elif request.method == "GET":
        form.username.data = current_user.username
        form.email.data = current_user.email

    return render_template("auth/profile.html", title="User Profile", form=form)

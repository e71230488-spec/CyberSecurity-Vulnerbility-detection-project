"""
SecureScan AI - Authorization Decorators
========================================
Role-Based Access Control (RBAC) decorators enforcing privilege boundaries.
"""

from functools import wraps
from flask import abort, flash, redirect, url_for
from flask_login import current_user


def admin_required(f):
    """
    Decorator to restrict endpoint access exclusively to users with 'admin' role.
    Unauthenticated users are redirected to login; non-admin users receive 403 Forbidden.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            flash("Please sign in to access administrative resources.", "warning")
            return redirect(url_for("auth.login"))
        if not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)

    return decorated_function

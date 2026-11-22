"""
SecureScan AI - Administrative Seeding Utility
==============================================
Securely seeds the initial administrator account into SQLite database
with hashed credentials and audit logging.
"""

import os
import sys
from app import create_app
from app.extensions import db
from app.models import User, ActivityLog

app = create_app(os.getenv("FLASK_ENV", "development"))

def seed_admin(username="admin", email="admin@securescan.ai", password=None):
    """Create initial administrator account if not already present."""
    if password is None:
        password = os.getenv("ADMIN_INITIAL_PASSWORD", "Admin@SecureScan2026!")

    with app.app_context():
        # Check if admin already exists
        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()

        if existing_user:
            print(f"[!] User with username '{username}' or email '{email}' already exists (Role: {existing_user.role}).")
            return existing_user

        # Create new admin user
        admin = User(
            username=username,
            email=email,
            role="admin",
            is_active=True,
        )
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()

        # Log seeding event in ActivityLog
        log_entry = ActivityLog(
            user_id=admin.id,
            action="SYSTEM_SEED",
            details=f"Initial administrator account '{username}' provisioned.",
            ip_address="127.0.0.1",
        )
        db.session.add(log_entry)
        db.session.commit()

        print("=================================================================")
        print(" [✓] Initial Administrator Account Successfully Seeded!")
        print(f"     Username: {username}")
        print(f"     Email   : {email}")
        print(f"     Role    : admin")
        print("=================================================================")
        return admin


if __name__ == "__main__":
    admin_user = sys.argv[1] if len(sys.argv) > 1 else "admin"
    admin_email = sys.argv[2] if len(sys.argv) > 2 else "admin@securescan.ai"
    admin_pass = sys.argv[3] if len(sys.argv) > 3 else None

    seed_admin(username=admin_user, email=admin_email, password=admin_pass)

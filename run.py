"""
SecureScan AI - Application Entrypoint
======================================
Root execution script for running the SecureScan AI Flask application.
Loads environment configuration, instantiates the app via the Application
Factory, and binds the development server to localhost.
"""

import os
from app import create_app

# Instantiate the Flask application via factory
app = create_app(os.getenv("FLASK_ENV", "development"))

if __name__ == "__main__":
    # Security Default: Bind strictly to loopback interface (127.0.0.1)
    # Never default to 0.0.0.0 in local dev to prevent LAN exposure on shared networks.
    host = os.getenv("FLASK_RUN_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_RUN_PORT", 5000))
    debug_mode = app.config.get("DEBUG", False)

    print("=================================================================")
    print(f" SecureScan AI Server Initializing on http://{host}:{port}")
    print(f" Environment: {os.getenv('FLASK_ENV', 'development')}")
    print(f" Debug Mode : {debug_mode}")
    print("=================================================================")

    app.run(host=host, port=port, debug=debug_mode)

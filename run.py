"""
SecureScan AI - Application Entrypoint
======================================
Root execution script for running the SecureScan AI Flask application.
Loads environment configuration, instantiates the app via the Application
Factory, and binds either the production Waitress WSGI server or local development server.
"""

import os
import sys
from app import create_app

# Instantiate the Flask application via factory
app = create_app(os.getenv("FLASK_ENV", "development"))

if __name__ == "__main__":
    host = os.getenv("FLASK_RUN_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_RUN_PORT", 5000))
    debug_mode = app.config.get("DEBUG", False)

    print("=================================================================")
    print(f" SecureScan AI Server Initializing on http://{host}:{port}")
    print(f" Environment: {os.getenv('FLASK_ENV', 'development')}")
    print(f" Debug Mode : {debug_mode}")
    print("=================================================================")

    use_waitress = os.getenv("USE_WAITRESS", "false").lower() in ("true", "1", "yes") or "--waitress" in sys.argv
    if use_waitress or not debug_mode:
        try:
            from waitress import serve
            print(f" [*] Running under Production Waitress WSGI Server (threads=4)...")
            serve(app, host=host, port=port, threads=4)
        except ImportError:
            print(" [!] Waitress not found, falling back to built-in development server.")
            app.run(host=host, port=port, debug=debug_mode)
    else:
        app.run(host=host, port=port, debug=debug_mode)

"""
SecureScan AI - Context-Aware Remediation & Reference Knowledge Base
===================================================================
Authoritative cybersecurity remediation guidance, code snippets,
hardening directives, and standards mapping (MITRE CWE, OWASP Top 10, NVD).
"""

from __future__ import annotations

import re
from typing import Dict, Any, Optional

# Structured remediation entries for all supported CWE and Scanner Rules
KNOWLEDGE_BASE: Dict[str, Dict[str, Any]] = {
    # -------------------------------------------------------------------------
    # CWE-78: OS Command Injection
    # -------------------------------------------------------------------------
    "CWE-78": {
        "title": "Improper Neutralization of Special Elements used in an OS Command (Command Injection)",
        "cwe_id": "CWE-78",
        "owasp_category": "A03:2021 - Injection",
        "cve_example": "CVE-2021-34527 (PrintNightmare)",
        "summary": "The application passes unvalidated user input directly to an operating system shell interpreter (e.g., via subprocess with shell=True, os.system, or os.popen). This allows attackers to append command separators (;, &&, |, `) and execute arbitrary operating system commands with application privileges.",
        "business_impact": "Full host operating system compromise, unauthorized lateral network movement, ransomware deployment, and exfiltration of sensitive server configurations and databases.",
        "technical_remediation": "Never invoke the host shell interpreter with user-supplied arguments. Pass command arguments as a discrete list of strings with `shell=False` to prevent shell metacharacter parsing, or use native language APIs instead of CLI utilities.",
        "vulnerable_example": (
            "# INSECURE: Shell interpreter enabled with string formatting\n"
            "import subprocess\n"
            "subprocess.run('ping -c 4 ' + user_ip, shell=True)\n"
            "os.system(f'nslookup {domain}')"
        ),
        "secure_example": (
            "# SECURE: Command arguments passed as a list with shell=False (default)\n"
            "import subprocess, ipaddress\n"
            "ip = str(ipaddress.ip_address(user_ip.strip()))  # Validate IP\n"
            "subprocess.run(['ping', '-c', '4', ip], shell=False, check=True)"
        ),
        "prevention_checklist": [
            "Avoid invoking external shell utilities when native Python libraries exist (e.g. use requests instead of curl, dnspython instead of nslookup).",
            "Always set shell=False in subprocess.run(), subprocess.Popen(), and subprocess.call().",
            "Strictly whitelist and validate all command arguments against expected data types (e.g., ipaddress, integer IDs).",
            "Run application processes with the least-privileged service account with no sudo/admin privileges.",
        ],
        "references": [
            {"title": "MITRE CWE-78: OS Command Injection", "url": "https://cwe.mitre.org/data/definitions/78.html"},
            {"title": "OWASP Command Injection Defense Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-78", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-78"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-89: SQL Injection (SQLi)
    # -------------------------------------------------------------------------
    "CWE-89": {
        "title": "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
        "cwe_id": "CWE-89",
        "owasp_category": "A03:2021 - Injection",
        "cve_example": "CVE-2023-34362 (MOVEit Transfer SQLi)",
        "summary": "Untrusted user data is concatenated, formatted with f-strings, or interpolated directly into dynamic SQL queries instead of using parameterized queries or object-relational mapping (ORM) bindings.",
        "business_impact": "Complete database extraction, authentication bypass, data tampering or deletion, administrative privilege escalation, and potential remote code execution via database extensions (e.g., xp_cmdshell).",
        "technical_remediation": "Always use parameterized queries (prepared statements) with parameter placeholders, or utilize ORM abstractions (SQLAlchemy, Django ORM). The database driver handles character escaping and data type separation natively.",
        "vulnerable_example": (
            "# INSECURE: Dynamic string formatting in SQL query\n"
            "query = f'SELECT id, email FROM users WHERE username = \"{user_input}\"'\n"
            "cursor.execute(query)"
        ),
        "secure_example": (
            "# SECURE: Parameterized query with query placeholders\n"
            "query = 'SELECT id, email FROM users WHERE username = :uname'\n"
            "cursor.execute(query, {'uname': user_input})\n"
            "# OR via SQLAlchemy ORM:\n"
            "user = User.query.filter_by(username=user_input).first()"
        ),
        "prevention_checklist": [
            "Enforce parameterized prepared statements across 100% of database queries.",
            "Never construct SQL statements using string concatenation, %, format(), or f-strings.",
            "Apply principle of least privilege to database users (e.g., deny DROP, ALTER, and administrative procedures).",
            "Use Object-Relational Mappers (ORM) with automated parameter binding.",
        ],
        "references": [
            {"title": "MITRE CWE-89: SQL Injection", "url": "https://cwe.mitre.org/data/definitions/89.html"},
            {"title": "OWASP SQL Injection Prevention Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-89", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-89"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-79: Cross-Site Scripting (XSS)
    # -------------------------------------------------------------------------
    "CWE-79": {
        "title": "Improper Neutralization of Input During Web Page Generation (Cross-Site Scripting)",
        "cwe_id": "CWE-79",
        "owasp_category": "A03:2021 - Injection",
        "cve_example": "CVE-2022-31160 (jQuery UI Datepicker XSS)",
        "summary": "User input is rendered into web browser HTML contexts without adequate contextual output encoding, or assigned to unsafe client-side DOM sinks (e.g., innerHTML, document.write(), or Jinja2 | safe).",
        "business_impact": "Session cookie theft, account hijacking, credential harvesting via DOM phishing overlays, arbitrary client-side action execution on behalf of authenticated users, and defacement.",
        "technical_remediation": "Apply contextual output encoding for the target browser context (HTML body, attribute, JavaScript, CSS). Avoid DOM sinks like innerHTML; use textContent instead. Remove Jinja2 | safe filters on user inputs.",
        "vulnerable_example": (
            "// INSECURE: Assigning unvalidated input to innerHTML sink\n"
            "document.getElementById('bio').innerHTML = userBio;\n"
            "<!-- Jinja2 Insecure Template: -->\n"
            "<div>{{ user_comment | safe }}</div>"
        ),
        "secure_example": (
            "// SECURE: Use textContent to ensure text is rendered as data, not code\n"
            "document.getElementById('bio').textContent = userBio;\n"
            "<!-- Jinja2 Secure Template (default auto-escaping): -->\n"
            "<div>{{ user_comment }}</div>"
        ),
        "prevention_checklist": [
            "Enable template engine contextual auto-escaping across all view layers.",
            "Enforce a strict Content-Security-Policy (CSP) with script-src 'self' to restrict inline scripts.",
            "Sanitize unavoidable rich-text inputs using audited sanitizers like DOMPurify or Bleach.",
            "Store authentication tokens in HttpOnly cookies to block JavaScript extraction.",
        ],
        "references": [
            {"title": "MITRE CWE-79: Cross-Site Scripting", "url": "https://cwe.mitre.org/data/definitions/79.html"},
            {"title": "OWASP Cross Site Scripting Prevention Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-79", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-79"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-95: Dynamic Code Execution (Eval / Exec)
    # -------------------------------------------------------------------------
    "CWE-95": {
        "title": "Improper Neutralization of Directives in Dynamically Evaluated Code (Eval Injection)",
        "cwe_id": "CWE-95",
        "owasp_category": "A03:2021 - Injection",
        "cve_example": "CVE-2021-26084 (Confluence OGNL Eval RCE)",
        "summary": "Application executes dynamic code strings generated from untrusted input using language evaluation sinks such as eval(), exec(), compile(), or dynamic importlib handlers.",
        "business_impact": "Direct, immediate remote code execution, full application server compromise, file system takeover, and persistent backdoor installation.",
        "technical_remediation": "Eliminate dynamic code execution sinks completely. For mathematical formulas, use ast.literal_eval() or specialized safe parsing engines (e.g., sympy or simpleeval) with restricted grammars.",
        "vulnerable_example": (
            "# INSECURE: Executing user formula directly with eval()\n"
            "result = eval(user_expression)\n"
            "exec(f'handler_{action_name}()')"
        ),
        "secure_example": (
            "# SECURE: Safe literal parsing and explicit action dispatch table\n"
            "import ast\n"
            "safe_val = ast.literal_eval(untrusted_scalar_string)\n"
            "# For action dispatching, use an explicit whitelist dict:\n"
            "HANDLERS = {'save': handle_save, 'delete': handle_delete}\n"
            "handler = HANDLERS.get(action_name, handle_default)\n"
            "result = handler()"
        ),
        "prevention_checklist": [
            "Ban eval() and exec() completely across the codebase via automated SAST and linter rules.",
            "Use ast.literal_eval() when parsing Python data structures from strings.",
            "Implement dispatch dictionaries instead of dynamic function name resolution.",
            "Use sandboxed mathematical expression parsers that do not expose __builtins__.",
        ],
        "references": [
            {"title": "MITRE CWE-95: Eval Injection", "url": "https://cwe.mitre.org/data/definitions/95.html"},
            {"title": "OWASP Injection Flaws", "url": "https://owasp.org/Top10/A03_2021-Injection/"},
            {"title": "NVD Vulnerability Search: CWE-95", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-95"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-502: Insecure Deserialization
    # -------------------------------------------------------------------------
    "CWE-502": {
        "title": "Deserialization of Untrusted Data",
        "cwe_id": "CWE-502",
        "owasp_category": "A08:2021 - Software and Data Integrity Failures",
        "cve_example": "CVE-2021-44228 (Log4Shell) / CVE-2023-46604 (ActiveMQ)",
        "summary": "Application reconstructs objects from serialized byte streams (e.g., Python pickle, marshal, shelve, or PyYAML with default Loader) originating from untrusted client cookies or network requests.",
        "business_impact": "Arbitrary code execution via object instantiation gadget chains (__reduce__ in Python, ClassPathXmlApplicationContext in Java), Denial of Service, and privilege escalation.",
        "technical_remediation": "Do not deserialize complex executable objects from untrusted sources. Use safe data interchange formats such as standard JSON, Protocol Buffers, or yaml.safe_load().",
        "vulnerable_example": (
            "# INSECURE: Deserializing client cookies with pickle or full YAML loader\n"
            "user_data = pickle.loads(raw_cookie_data)\n"
            "config = yaml.load(user_stream, Loader=yaml.Loader)"
        ),
        "secure_example": (
            "# SECURE: Use JSON or yaml.safe_load for data serialization\n"
            "import json, yaml\n"
            "user_data = json.loads(raw_cookie_data.decode('utf-8'))\n"
            "config = yaml.safe_load(user_stream)"
        ),
        "prevention_checklist": [
            "Never accept pickle, marshal, or shelve streams from network clients.",
            "Always use yaml.safe_load() rather than yaml.load().",
            "Sign serialized payloads with HMAC-SHA256 if serialization is unavoidable, and verify signatures before deserialization.",
            "Default to standard schema-validated JSON formats.",
        ],
        "references": [
            {"title": "MITRE CWE-502: Deserialization of Untrusted Data", "url": "https://cwe.mitre.org/data/definitions/502.html"},
            {"title": "OWASP Deserialization Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-502", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-502"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-798 / CWE-259: Hardcoded Credentials & Secrets
    # -------------------------------------------------------------------------
    "CWE-798": {
        "title": "Use of Hard-coded Credentials",
        "cwe_id": "CWE-798",
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "cve_example": "CVE-2022-26138 (Questions for Confluence Hardcoded Password)",
        "summary": "Cryptographic keys, database passwords, API tokens (AWS, Stripe, GitHub, Slack), or private certificates are embedded directly into source code files committed to revision control.",
        "business_impact": "Immediate unauthorized administrative access, public cloud infrastructure takeover, financial loss through unauthorized API usage, and exposure of confidential customer databases.",
        "technical_remediation": "Extract all sensitive credentials out of code into environment variables (.env) or managed secret vaults (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault). Revoke and rotate exposed credentials immediately.",
        "vulnerable_example": (
            "# INSECURE: Production secret embedded in code\n"
            "SECRET_KEY = 'super_secret_jwt_key_2026_xyz'\n"
            "DATABASE_URI = 'postgresql://admin:P@ssw0rd123@db.prod.internal/main'\n"
            "AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"
        ),
        "secure_example": (
            "# SECURE: Load secrets from OS environment variables\n"
            "import os\n"
            "SECRET_KEY = os.environ.get('SECRET_KEY')\n"
            "DATABASE_URI = os.environ.get('DATABASE_URI')\n"
            "if not SECRET_KEY:\n"
            "    raise RuntimeError('CRITICAL: SECRET_KEY environment variable is not configured!')"
        ),
        "prevention_checklist": [
            "Include .env, secrets.json, and certificate files in .gitignore.",
            "Integrate automated pre-commit hooks (e.g. detect-secrets, git-secrets, TruffleHog) in CI/CD pipelines.",
            "Establish automated credential rotation policies.",
            "Implement centralized secret management solutions in production environments.",
        ],
        "references": [
            {"title": "MITRE CWE-798: Use of Hard-coded Credentials", "url": "https://cwe.mitre.org/data/definitions/798.html"},
            {"title": "OWASP Secrets Management Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-798", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-798"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-918: Server-Side Request Forgery (SSRF)
    # -------------------------------------------------------------------------
    "CWE-918": {
        "title": "Server-Side Request Forgery (SSRF)",
        "cwe_id": "CWE-918",
        "owasp_category": "A10:2021 - Server-Side Request Forgery",
        "cve_example": "CVE-2022-41082 (ProxyNotShell SSRF Chaining)",
        "summary": "Application fetches remote web resources or webhooks based on user-supplied URLs without restricting requests to public, non-loopback, and non-metadata network addresses.",
        "business_impact": "Access to cloud instance metadata services (169.254.169.254) leading to IAM credential theft, internal network port scanning, and exploitation of unauthenticated internal microservices.",
        "technical_remediation": "Enforce strict URL schema validation (http/https only), resolve hostnames to IP addresses, and reject all loopback (127.0.0.0/8), RFC 1918 private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), and link-local (169.254.0.0/16) addresses.",
        "vulnerable_example": (
            "# INSECURE: Direct outbound request to user-supplied URL\n"
            "import requests\n"
            "res = requests.get(request.args.get('target_url'))"
        ),
        "secure_example": (
            "# SECURE: Validate URL scheme and IP address using SSRF Guard\n"
            "from app.scanners.validators import validate_target_url\n"
            "is_valid, err_msg, validated_url = validate_target_url(request.args.get('target_url'))\n"
            "if not is_valid:\n"
            "    abort(400, description=err_msg)\n"
            "res = requests.get(validated_url, timeout=5)"
        ),
        "prevention_checklist": [
            "Block access to cloud metadata services (IMDSv2 token enforcement).",
            "Implement network-layer egress filtering restricting outbound requests to approved IP ranges.",
            "Resolve DNS and validate the destination IP immediately prior to connection (prevent DNS rebinding).",
            "Disable HTTP redirection following on outgoing HTTP clients.",
        ],
        "references": [
            {"title": "MITRE CWE-918: Server-Side Request Forgery", "url": "https://cwe.mitre.org/data/definitions/918.html"},
            {"title": "OWASP SSRF Prevention Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-918", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-918"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-22: Path Traversal
    # -------------------------------------------------------------------------
    "CWE-22": {
        "title": "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
        "cwe_id": "CWE-22",
        "owasp_category": "A01:2021 - Broken Access Control",
        "cve_example": "CVE-2019-11510 (Pulse Secure File Read)",
        "summary": "Application resolves file paths using untrusted user input containing dot-dot-slash (../ or ..\\) sequences, allowing access to files outside intended directories.",
        "business_impact": "Exposure of system configuration files (/etc/passwd, /etc/shadow, win.ini), application source code, database dumps, and server private keys.",
        "technical_remediation": "Sanitize filenames using secure_filename(), verify that canonical resolved paths reside strictly within the intended base directory using os.path.realpath() or Path.resolve(), or use database lookup IDs instead of filenames.",
        "vulnerable_example": (
            "# INSECURE: Unchecked path concatenation\n"
            "file_path = os.path.join('/var/www/uploads', request.args.get('filename'))\n"
            "return open(file_path).read()"
        ),
        "secure_example": (
            "# SECURE: Canonical path validation against base directory\n"
            "from pathlib import Path\n"
            "from werkzeug.utils import secure_filename\n"
            "base_dir = Path('/var/www/uploads').resolve()\n"
            "safe_name = secure_filename(request.args.get('filename'))\n"
            "target = (base_dir / safe_name).resolve()\n"
            "if not target.is_relative_to(base_dir):\n"
            "    abort(403, 'Path traversal detected')\n"
            "return target.read_bytes()"
        ),
        "prevention_checklist": [
            "Use werkzeug.utils.secure_filename() to strip directory traversal sequences.",
            "Verify canonical destination with Path.resolve() and is_relative_to().",
            "Store uploaded files using randomized UUIDs in decoupled cloud storage (S3/GCS).",
            "Run web server processes with restricted chroot or container namespaces.",
        ],
        "references": [
            {"title": "MITRE CWE-22: Path Traversal", "url": "https://cwe.mitre.org/data/definitions/22.html"},
            {"title": "OWASP Path Traversal Overview", "url": "https://owasp.org/www-community/attacks/Path_Traversal"},
            {"title": "NVD Vulnerability Search: CWE-22", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-22"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-693 / CWE-1021: Security Headers (CSP, X-Frame-Options, MIME)
    # -------------------------------------------------------------------------
    "CWE-693": {
        "title": "Protection Mechanism Failure (Missing Security Headers)",
        "cwe_id": "CWE-693",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cve_example": "CWE-1021 (Clickjacking Exposure)",
        "summary": "Web application omits modern browser defense-in-depth headers such as Content-Security-Policy (CSP), X-Frame-Options, or X-Content-Type-Options.",
        "business_impact": "Exposure to client-side injection attacks, cross-site frame embedding (clickjacking), UI redressing, and MIME-type sniffing attacks.",
        "technical_remediation": "Configure modern security response headers on all HTTP endpoints via web server (Nginx/Apache) or Flask after_request middleware.",
        "vulnerable_example": (
            "# INSECURE: Flask response lacking security headers\n"
            "@app.route('/')\n"
            "def index():\n"
            "    return render_template('index.html')"
        ),
        "secure_example": (
            "# SECURE: Add standard headers in Flask after_request hook\n"
            "@app.after_request\n"
            "def add_security_headers(response):\n"
            "    response.headers['Content-Security-Policy'] = \"default-src 'self'; script-src 'self'; object-src 'none';\"\n"
            "    response.headers['X-Frame-Options'] = 'DENY'\n"
            "    response.headers['X-Content-Type-Options'] = 'nosniff'\n"
            "    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'\n"
            "    return response"
        ),
        "prevention_checklist": [
            "Enforce a restrictive Content-Security-Policy restricting script sources to 'self'.",
            "Set X-Frame-Options: DENY or frame-ancestors 'none' to block clickjacking.",
            "Set X-Content-Type-Options: nosniff on all responses.",
            "Verify header configurations automatically using automated DAST scanners.",
        ],
        "references": [
            {"title": "MITRE CWE-693: Protection Mechanism Failure", "url": "https://cwe.mitre.org/data/definitions/693.html"},
            {"title": "OWASP Secure Headers Project", "url": "https://owasp.org/www-project-secure-headers/"},
            {"title": "NVD Vulnerability Search: CWE-693", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-693"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-319: Cleartext Transmission / Missing HSTS
    # -------------------------------------------------------------------------
    "CWE-319": {
        "title": "Cleartext Transmission of Sensitive Information (Missing HSTS)",
        "cwe_id": "CWE-319",
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cve_example": "CWE-319 (SSL Stripping Attack Exposure)",
        "summary": "Server transmits communications over unencrypted HTTP, or fails to set HTTP Strict Transport Security (HSTS) headers, leaving users vulnerable to SSL-stripping and man-in-the-middle attacks.",
        "business_impact": "Network eavesdropping, credential interception over public or untrusted Wi-Fi, and session hijacking.",
        "technical_remediation": "Enforce HTTPS redirection for all HTTP traffic and include the Strict-Transport-Security response header with a minimum max-age of 1 year (31536000 seconds).",
        "vulnerable_example": (
            "# INSECURE: Nginx server block without HTTPS redirect or HSTS\n"
            "server {\n"
            "    listen 80;\n"
            "    server_name example.com;\n"
            "}"
        ),
        "secure_example": (
            "# SECURE: Enforce HTTPS redirection and HSTS\n"
            "server {\n"
            "    listen 80;\n"
            "    server_name example.com;\n"
            "    return 301 https://$host$request_uri;\n"
            "}\n"
            "server {\n"
            "    listen 443 ssl http2;\n"
            "    server_name example.com;\n"
            "    add_header Strict-Transport-Security 'max-age=31536000; includeSubDomains; preload' always;\n"
            "}"
        ),
        "prevention_checklist": [
            "Redirect all port 80 HTTP traffic to port 443 HTTPS with 301 Permanent Redirect.",
            "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
            "Submit domains to Google Chrome HSTS preload list (hstspreload.org).",
            "Disable legacy TLS protocols (TLS 1.0 and 1.1) in web server configurations.",
        ],
        "references": [
            {"title": "MITRE CWE-319: Cleartext Transmission", "url": "https://cwe.mitre.org/data/definitions/319.html"},
            {"title": "OWASP Transport Layer Protection Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-319", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-319"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-327: Broken Cryptography
    # -------------------------------------------------------------------------
    "CWE-327": {
        "title": "Use of a Broken or Risky Cryptographic Algorithm",
        "cwe_id": "CWE-327",
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cve_example": "CVE-2020-0601 (CurveBall Crypto Spoofing)",
        "summary": "Application utilizes obsolete cryptographic algorithms (MD5, SHA-1, DES, 3DES, RC4) or uses standard pseudo-random number generators (random module) for security-sensitive tokens.",
        "business_impact": "Cryptographic hash collisions, offline password cracking via rainbow tables, deterministic session token prediction, and decryption of intercepted traffic.",
        "technical_remediation": "For passwords, use adaptive work-factor hashing algorithms (Argon2id, bcrypt, or PBKDF2-HMAC-SHA256). For general hashing, use SHA-256 or SHA-3. For token generation, use Python's secrets module.",
        "vulnerable_example": (
            "# INSECURE: Using MD5 for passwords and random for tokens\n"
            "import hashlib, random\n"
            "pwd_hash = hashlib.md5(user_pass.encode()).hexdigest()\n"
            "token = ''.join(random.choice('abcdef') for _ in range(32))"
        ),
        "secure_example": (
            "# SECURE: Using werkzeug/bcrypt and secrets module\n"
            "import secrets\n"
            "from werkzeug.security import generate_password_hash\n"
            "pwd_hash = generate_password_hash(user_pass, method='scrypt')\n"
            "secure_token = secrets.token_urlsafe(32)"
        ),
        "prevention_checklist": [
            "Use Argon2id, scrypt, or PBKDF2 with minimum 600,000 iterations for password storage.",
            "Use secrets.token_hex() or secrets.token_urlsafe() for security tokens.",
            "Prohibit MD5 and SHA-1 usage across all source repositories via linter rules.",
            "Use AES-256-GCM or ChaCha20-Poly1305 for authenticated symmetric encryption.",
        ],
        "references": [
            {"title": "MITRE CWE-327: Broken Cryptography", "url": "https://cwe.mitre.org/data/definitions/327.html"},
            {"title": "OWASP Cryptographic Storage Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-327", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-327"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-489: Active Debug Code in Production
    # -------------------------------------------------------------------------
    "CWE-489": {
        "title": "Active Debug Code in Production (Debug Mode Enabled)",
        "cwe_id": "CWE-489",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cve_example": "CWE-489 (Werkzeug Interactive Debugger RCE)",
        "summary": "Application framework is initialized with debug=True in a production environment, exposing interactive debugging consoles and verbose system stack traces to visitors.",
        "business_impact": "Direct interactive Python console execution via the Werkzeug debugger pin/bypass, exposure of server environment variables, and complete host compromise.",
        "technical_remediation": "Explicitly disable debug mode in production. Read configuration settings from environment variables with safe defaults (FLASK_DEBUG=0).",
        "vulnerable_example": (
            "# INSECURE: Flask debug=True hardcoded\n"
            "if __name__ == '__main__':\n"
            "    app.run(host='0.0.0.0', port=5000, debug=True)"
        ),
        "secure_example": (
            "# SECURE: Read environment variable with default False\n"
            "import os\n"
            "debug_mode = os.environ.get('FLASK_DEBUG', 'False').lower() in ('true', '1')\n"
            "if __name__ == '__main__':\n"
            "    app.run(host='0.0.0.0', port=5000, debug=debug_mode)"
        ),
        "prevention_checklist": [
            "Never deploy applications using app.run(debug=True) in production.",
            "Use production WSGI/ASGI servers (Gunicorn, uWSGI) behind a reverse proxy (Nginx).",
            "Set FLASK_ENV=production and FLASK_DEBUG=0 in container environments.",
            "Implement generic custom error handlers for HTTP 500 responses.",
        ],
        "references": [
            {"title": "MITRE CWE-489: Active Debug Code", "url": "https://cwe.mitre.org/data/definitions/489.html"},
            {"title": "OWASP Configuration Management Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Configuration_and_Deployment_Management_Cheat_Sheet.html"},
            {"title": "NVD Vulnerability Search: CWE-489", "url": "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=CWE-489"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-611: XML External Entity (XXE) Injection
    # -------------------------------------------------------------------------
    "CWE-611": {
        "title": "Improper Restriction of XML External Entity Reference (XXE)",
        "cwe_id": "CWE-611",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cve_example": "CVE-2021-44228 (Log4j XXE / JNDI vectors)",
        "summary": "The application parses XML input using a parser configured with default entity resolution, allowing external general entities (DOCTYPE / ENTITY) to access local files (file:///etc/passwd) or trigger Server-Side Request Forgery (SSRF).",
        "business_impact": "Unauthorized reading of sensitive local filesystem assets, internal network reconnaissance via SSRF, Denial of Service via recursive entity expansion (Billion Laughs), and potential remote code execution.",
        "technical_remediation": "Completely disable external DTDs and entity expansion in XML parsers (e.g. DocumentBuilderFactory.setFeature('http://apache.org/xml/features/disallow-doctype-decl', true), or defusedxml in Python).",
        "vulnerable_example": (
            "// INSECURE: Java XML DocumentBuilderFactory with default external entities\n"
            "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n"
            "DocumentBuilder db = dbf.newDocumentBuilder();\n"
            "Document doc = db.parse(xmlInputStream);"
        ),
        "secure_example": (
            "// SECURE: Disallow DOCTYPE declarations and external entities\n"
            "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n"
            "dbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n"
            "dbf.setFeature(\"http://xml.org/sax/features/external-general-entities\", false);\n"
            "dbf.setFeature(\"http://xml.org/sax/features/external-parameter-entities\", false);\n"
            "DocumentBuilder db = dbf.newDocumentBuilder();"
        ),
        "prevention_checklist": [
            "Disable DTD processing (disallow-doctype-decl) across all XML parsing engines.",
            "Use safer serialization formats like JSON when structured data exchange is needed.",
            "In Python, use defusedxml instead of xml.etree.ElementTree or minidom.",
        ],
        "references": [
            {"title": "MITRE CWE-611: XML External Entity", "url": "https://cwe.mitre.org/data/definitions/611.html"},
            {"title": "OWASP XXE Prevention Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-200: Information Exposure (Banners & Diagnostics)
    # -------------------------------------------------------------------------
    "CWE-200": {
        "title": "Exposure of Sensitive Information to an Unauthorized Actor",
        "cwe_id": "CWE-200",
        "owasp_category": "A01:2021 - Broken Access Control",
        "cve_example": "CVE-2022-22965 (Spring Framework Information Exposure)",
        "summary": "The web application or server leaks sensitive implementation details, software version numbers in headers (Server, X-Powered-By), debug diagnostics, or internal file paths to unauthenticated clients.",
        "business_impact": "Accelerates attacker reconnaissance, enabling targeted exploits against known software versions, frameworks, and architecture footprints.",
        "technical_remediation": "Suppress informative response headers in web servers (ServerTokens Prod in Apache, server_tokens off in Nginx) and disable framework banners like X-Powered-By.",
        "vulnerable_example": (
            "# INSECURE: Leaking version banners\n"
            "Server: Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1\n"
            "X-Powered-By: PHP/7.4.3"
        ),
        "secure_example": (
            "# SECURE: Suppressed banners in Nginx configuration\n"
            "server_tokens off;\n"
            "# In Express.js:\n"
            "app.disable('x-powered-by');"
        ),
        "prevention_checklist": [
            "Disable ServerTokens and X-Powered-By banners across all web server environments.",
            "Obfuscate or strip technology headers at the edge reverse proxy or CDN layer.",
            "Ensure error responses do not leak database stack traces or software build identifiers.",
        ],
        "references": [
            {"title": "MITRE CWE-200: Information Exposure", "url": "https://cwe.mitre.org/data/definitions/200.html"},
            {"title": "OWASP Information Leakage Prevention", "url": "https://owasp.org/www-community/attacks/Information_Leakage"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-548: Sensitive File & Directory Exposure
    # -------------------------------------------------------------------------
    "CWE-548": {
        "title": "Exposure of Information Through Directory Listing or Exposed Files",
        "cwe_id": "CWE-548",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cve_example": "CVE-2021-26084 (Confluence File Exposure)",
        "summary": "Sensitive configuration files (e.g., .env, config.json), version control folders (/.git), backup archives, or directory indexes are publicly accessible via HTTP without authentication.",
        "business_impact": "Catastrophic credential leakage (database passwords, cloud API keys, secret salts), full source code reconstruction via Git scraping, and total infrastructure compromise.",
        "technical_remediation": "Block access to dotfiles (.*) and version control directories at the web server / reverse proxy layer. Disable directory browsing ('Options -Indexes' in Apache, 'autoindex off' in Nginx).",
        "vulnerable_example": (
            "# INSECURE: Publicly serving web root including .env file\n"
            "GET /.env HTTP/1.1\n"
            "Host: target.com\n"
            "# Returns: DB_PASSWORD=Secret123"
        ),
        "secure_example": (
            "# SECURE: Nginx block rule for hidden files and sensitive directories\n"
            "location ~ /\\.(?!well-known).* {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}"
        ),
        "prevention_checklist": [
            "Store configuration files outside the web server's public document root.",
            "Enforce web server rules that block all requests starting with dot (.) or containing .git, .env, or backup extensions (.bak, .old).",
            "Disable directory listing on all production servers.",
        ],
        "references": [
            {"title": "MITRE CWE-548: Directory Exposure", "url": "https://cwe.mitre.org/data/definitions/548.html"},
            {"title": "OWASP Configuration Hardening", "url": "https://cheatsheetseries.owasp.org/cheatsheets/DotNet_Security_Cheat_Sheet.html"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-98: PHP Remote / Local File Inclusion (LFI/RFI)
    # -------------------------------------------------------------------------
    "CWE-98": {
        "title": "Improper Control of Filename for Include/Require Statement in PHP",
        "cwe_id": "CWE-98",
        "owasp_category": "A03:2021 - Injection",
        "cve_example": "CVE-2018-19518 (PHP UW-IMAP LFI)",
        "summary": "The application passes unvalidated user input into PHP include, require, include_once, or require_once directives, permitting local file disclosure (LFI) or remote code execution via remote URLs (RFI) or PHP wrappers (php://filter, php://input).",
        "business_impact": "Arbitrary file disclosure (/etc/passwd, configuration scripts) and remote code execution through log poisoning or wrapper injection.",
        "technical_remediation": "Do not pass user-controlled values into include/require. Maintain an explicit whitelist of allowed template names or map input to an array of static file identifiers.",
        "vulnerable_example": (
            "// INSECURE: Dynamic file inclusion from GET parameter\n"
            "<?php\n"
            "$page = $_GET['page'];\n"
            "include($page . '.php');\n"
            "?>"
        ),
        "secure_example": (
            "// SECURE: Whitelist lookup\n"
            "<?php\n"
            "$whitelist = ['home' => 'views/home.php', 'about' => 'views/about.php'];\n"
            "$page = $_GET['page'] ?? 'home';\n"
            "if (array_key_exists($page, $whitelist)) {\n"
            "    include($whitelist[$page]);\n"
            "} else {\n"
            "    http_response_code(404);\n"
            "}\n"
            "?>"
        ),
        "prevention_checklist": [
            "Disable allow_url_include and allow_url_fopen in php.ini.",
            "Use strict whitelists for dynamic includes rather than user-supplied paths.",
            "Sanitize and basename() inputs if dynamic paths are unavoidable.",
        ],
        "references": [
            {"title": "MITRE CWE-98: PHP File Inclusion", "url": "https://cwe.mitre.org/data/definitions/98.html"},
            {"title": "OWASP File Inclusion", "url": "https://owasp.org/www-community/attacks/Path_Traversal"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-1321: Prototype Pollution
    # -------------------------------------------------------------------------
    "CWE-1321": {
        "title": "Improperly Controlled Modification of Object Prototype Attributes (Prototype Pollution)",
        "cwe_id": "CWE-1321",
        "owasp_category": "A03:2021 - Injection",
        "cve_example": "CVE-2019-10744 (lodash prototype pollution)",
        "summary": "An application recursively merges, clones, or assigns untrusted user properties to JavaScript objects without validating key paths, allowing attackers to overwrite Object.prototype attributes like '__proto__' or 'constructor.prototype'.",
        "business_impact": "Property injection leading to application logic bypass, cross-site scripting (client-side), denial of service, and potential Remote Code Execution in Node.js environments.",
        "technical_remediation": "Freeze Object.prototype via Object.freeze(), validate and reject keys named '__proto__', 'constructor', or 'prototype', or use Map / Object.create(null) for dictionary lookups.",
        "vulnerable_example": (
            "// INSECURE: Unchecked recursive object merge\n"
            "function merge(target, source) {\n"
            "    for (let key in source) {\n"
            "        target[key] = source[key];\n"
            "    }\n"
            "}"
        ),
        "secure_example": (
            "// SECURE: Reject hazardous prototype properties\n"
            "function safeMerge(target, source) {\n"
            "    for (let key of Object.keys(source)) {\n"
            "        if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;\n"
            "        target[key] = source[key];\n"
            "    }\n"
            "}"
        ),
        "prevention_checklist": [
            "Sanitize incoming JSON keys against '__proto__', 'constructor', and 'prototype'.",
            "Create objects without prototypes using Object.create(null) for key-value maps.",
            "Use Object.freeze(Object.prototype) to prevent runtime mutation.",
        ],
        "references": [
            {"title": "MITRE CWE-1321: Prototype Pollution", "url": "https://cwe.mitre.org/data/definitions/1321.html"},
            {"title": "OWASP Prototype Pollution Prevention", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-312: Cleartext Storage of Sensitive Data in LocalStorage
    # -------------------------------------------------------------------------
    "CWE-312": {
        "title": "Cleartext Storage of Sensitive Information in Client Web Storage",
        "cwe_id": "CWE-312",
        "owasp_category": "A04:2021 - Insecure Design",
        "cve_example": "CWE-312 (Client-Side JWT/Token Exposure)",
        "summary": "Authentication tokens, session identifiers, or API credentials are stored in browser localStorage or sessionStorage, making them permanently accessible to any JavaScript executing in the origin (including via XSS).",
        "business_impact": "Complete account takeover: any Cross-Site Scripting (XSS) vulnerability can immediately exfiltrate authentication tokens and hijack user sessions.",
        "technical_remediation": "Store session tokens in secure, HttpOnly, SameSite cookies rather than web storage. Ensure cookies cannot be accessed via document.cookie.",
        "vulnerable_example": (
            "// INSECURE: Storing authentication token in localStorage\n"
            "localStorage.setItem('auth_token', response.data.jwtToken);"
        ),
        "secure_example": (
            "// SECURE: Backend issues token via HttpOnly, Secure cookie\n"
            "// In server response header:\n"
            "Set-Cookie: session_id=token_val; Path=/; Secure; HttpOnly; SameSite=Lax"
        ),
        "prevention_checklist": [
            "Never store authentication tokens, secrets, or PII in localStorage or sessionStorage.",
            "Issue authentication cookies with the HttpOnly and Secure flags enabled.",
            "Enforce short expiration times and rotate tokens periodically.",
        ],
        "references": [
            {"title": "MITRE CWE-312: Cleartext Storage", "url": "https://cwe.mitre.org/data/definitions/312.html"},
            {"title": "OWASP HTML5 Security Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html"},
        ],
    },

    # -------------------------------------------------------------------------
    # CWE-295: Improper Certificate Validation
    # -------------------------------------------------------------------------
    "CWE-295": {
        "title": "Improper Certificate Validation / Trust All Verification",
        "cwe_id": "CWE-295",
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cve_example": "CVE-2015-5254 (TLS Certificate Validation Bypass)",
        "summary": "Application code explicitly disables SSL/TLS certificate verification (e.g., verify=False in Python requests, empty X509TrustManager in Java, NODE_TLS_REJECT_UNAUTHORIZED=0 in Node.js).",
        "business_impact": "Complete vulnerability to Man-in-the-Middle (MitM) attacks: network adversaries can intercept, decrypt, and manipulate API traffic and credentials.",
        "technical_remediation": "Enforce strict TLS certificate verification against trusted Certificate Authority (CA) bundles. Do not install blanket trust managers.",
        "vulnerable_example": (
            "# INSECURE: Disabling TLS verification\n"
            "requests.get('https://internal.api/data', verify=False)\n"
            "// Java:\n"
            "class InsecureTrustManager implements X509TrustManager {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {} // Empty\n"
            "}"
        ),
        "secure_example": (
            "# SECURE: Default TLS validation enabled\n"
            "requests.get('https://internal.api/data', verify=True)\n"
            "# Provide custom internal CA bundle if private CA is used:\n"
            "requests.get('https://internal.api/data', verify='/etc/ssl/internal_ca.pem')"
        ),
        "prevention_checklist": [
            "Never set verify=False or rejectUnauthorized=false in production code.",
            "Install internal enterprise root CAs into the system trust store rather than bypassing validation.",
            "Use certificate pinning for high-security mobile and microservice communications.",
        ],
        "references": [
            {"title": "MITRE CWE-295: Improper Certificate Validation", "url": "https://cwe.mitre.org/data/definitions/295.html"},
            {"title": "OWASP Transport Layer Protection", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html"},
        ],
    },
}

# Alias mapping for related CWE variants
CWE_ALIASES = {
    "CWE-259": "CWE-798",
    "CWE-94": "CWE-95",
    "CWE-1021": "CWE-693",
    "CWE-942": "CWE-693",
    "CWE-614": "CWE-693",
    "CWE-200": "CWE-693",
    "CWE-546": "CWE-489",
    "CWE-330": "CWE-327",
    "CWE-352": "CWE-79",
}


def get_remediation_guidance(
    cwe_id: Optional[str] = None,
    title: Optional[str] = None,
    category: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Retrieve rich, structured remediation guidance, secure code patterns,
    prevention checklists, and external authority references.
    """
    clean_cwe = (cwe_id or "").strip().upper()
    
    # Check direct match
    if clean_cwe in KNOWLEDGE_BASE:
        return KNOWLEDGE_BASE[clean_cwe]

    # Check alias match
    if clean_cwe in CWE_ALIASES:
        target_cwe = CWE_ALIASES[clean_cwe]
        if target_cwe in KNOWLEDGE_BASE:
            return KNOWLEDGE_BASE[target_cwe]

    # Heuristic text match on title or category
    search_text = f"{title or ''} {category or ''}".upper()
    if "COMMAND" in search_text or "SUBPROCESS" in search_text:
        return KNOWLEDGE_BASE["CWE-78"]
    elif "SQL" in search_text:
        return KNOWLEDGE_BASE["CWE-89"]
    elif "XSS" in search_text or "SCRIPTING" in search_text:
        return KNOWLEDGE_BASE["CWE-79"]
    elif "XXE" in search_text or "XML" in search_text:
        return KNOWLEDGE_BASE["CWE-611"]
    elif "PROTOTYPE" in search_text:
        return KNOWLEDGE_BASE["CWE-1321"]
    elif "LOCALSTORAGE" in search_text or "TOKEN STORAGE" in search_text:
        return KNOWLEDGE_BASE["CWE-312"]
    elif "EXPOSED" in search_text or "ROBOTS" in search_text or ".ENV" in search_text or ".GIT" in search_text:
        return KNOWLEDGE_BASE["CWE-548"]
    elif "BANNER" in search_text or "DISCLOSURE" in search_text or "SERVER-STATUS" in search_text:
        return KNOWLEDGE_BASE["CWE-200"]
    elif "EVAL" in search_text or "EXEC" in search_text:
        return KNOWLEDGE_BASE["CWE-95"]
    elif "DESERIAL" in search_text or "PICKLE" in search_text or "YAML" in search_text:
        return KNOWLEDGE_BASE["CWE-502"]
    elif "SECRET" in search_text or "KEY" in search_text or "CREDENTIAL" in search_text or "PASSWORD" in search_text:
        return KNOWLEDGE_BASE["CWE-798"]
    elif "SSRF" in search_text:
        return KNOWLEDGE_BASE["CWE-918"]
    elif "TRAVERSAL" in search_text or "PATH" in search_text:
        return KNOWLEDGE_BASE["CWE-22"]
    elif "CRYPTO" in search_text or "HASH" in search_text or "MD5" in search_text:
        return KNOWLEDGE_BASE["CWE-327"]
    elif "DEBUG" in search_text:
        return KNOWLEDGE_BASE["CWE-489"]
    elif "HEADER" in search_text or "CSP" in search_text or "FRAME" in search_text:
        return KNOWLEDGE_BASE["CWE-693"]
    elif "HSTS" in search_text or "HTTPS" in search_text or "CLEARTEXT" in search_text:
        return KNOWLEDGE_BASE["CWE-319"]

    # Generic fallback guidance
    return {
        "title": title or "General Security Finding",
        "cwe_id": clean_cwe or "CWE-OTHER",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cve_example": "N/A",
        "summary": "This finding represents a security weakness or defense-in-depth gap detected during analysis.",
        "business_impact": "May increase attack surface or facilitate multi-stage exploitation chains.",
        "technical_remediation": "Apply defense-in-depth principles: validate all inputs, restrict network exposure, and enforce the principle of least privilege.",
        "vulnerable_example": "# Unvalidated or permissive configuration",
        "secure_example": "# Enforce strict validation, least privilege, and defense-in-depth controls",
        "prevention_checklist": [
            "Perform regular code reviews and dependency updates.",
            "Implement automated continuous security testing in CI/CD pipelines.",
            "Follow the principle of least privilege across all system components.",
        ],
        "references": [
            {"title": "MITRE Common Weakness Enumeration", "url": "https://cwe.mitre.org/"},
            {"title": "OWASP Top Ten Security Risks", "url": "https://owasp.org/Top10/"},
        ],
    }


if __name__ == "__main__":
    test_cwes = ["CWE-89", "CWE-78", "CWE-798", "CWE-319", "CWE-693", "UNKNOWN_CWE"]
    for cwe in test_cwes:
        kb = get_remediation_guidance(cwe_id=cwe)
        print(f"[{cwe}] -> Title: {kb['title'][:50]} | References: {len(kb['references'])}")

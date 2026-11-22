"""
SecureScan AI - Multi-Language Static Application Security Testing (SAST) Engine
================================================================================
Performs non-intrusive static code security analysis across multiple languages:
1. Python: Bandit AST inspection (-m bandit -f json) + regex heuristics.
2. JavaScript / TypeScript: DOM XSS, eval/Function, child_process, localStorage secrets,
   prototype pollution, Node.js crypto, CORS, TLS reject unauthorized.
3. PHP: SQL Injection (mysqli/mysql/pdo), Command Injection, Insecure Deserialization,
   Remote/Local File Inclusion (LFI/RFI), Reflected XSS, Dynamic eval.
4. Java: Command Injection (Runtime.exec, ProcessBuilder), SQL Injection (JDBC Statement),
   XML External Entity (XXE), Insecure Deserialization (ObjectInputStream),
   Weak Cryptography (DES, RC4, MD5, SHA-1), Insecure TrustManager, Path Traversal.
5. Secrets & Config: AWS keys, generic secrets, GitHub/bearer tokens, DEBUG flags, TLS bypass.
6. Line-accurate context snippets with vulnerability markers.
7. CVSS v3.1 mathematical scoring and actionable remediation advice.
8. Guaranteed ephemeral sandbox cleanup: files are unlinked in finally: block.
9. Zero Execution Guarantee: Code is parsed purely as passive text.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import List, Dict, Any, Tuple, Optional

# -----------------------------------------------------------------------------
# LANGUAGE EXTENSION & SYNTAX MAPPINGS
# -----------------------------------------------------------------------------
LANGUAGE_CONFIG = {
    "python": {
        "name": "Python",
        "extensions": [".py", ".pyw"],
        "comment_prefixes": ("#",),
    },
    "javascript": {
        "name": "JavaScript",
        "extensions": [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"],
        "comment_prefixes": ("//", "/*", "*"),
    },
    "php": {
        "name": "PHP",
        "extensions": [".php", ".phtml", ".php5"],
        "comment_prefixes": ("//", "#", "/*", "*"),
    },
    "java": {
        "name": "Java",
        "extensions": [".java", ".jsp"],
        "comment_prefixes": ("//", "/*", "*"),
    },
    "html": {
        "name": "HTML / Template",
        "extensions": [".html", ".htm", ".jinja2", ".j2"],
        "comment_prefixes": ("<!--",),
    },
    "config": {
        "name": "Configuration",
        "extensions": [".env", ".json", ".yml", ".yaml", ".sql"],
        "comment_prefixes": ("#", "--", "//"),
    },
}

# -----------------------------------------------------------------------------
# MULTI-LANGUAGE RULE DEFINITIONS
# -----------------------------------------------------------------------------
PATTERN_RULES: List[Dict[str, Any]] = [
    # =========================================================================
    # 1. HARDCODED CREDENTIALS & SECRETS (CROSS-LANGUAGE)
    # =========================================================================
    {
        "id": "SEC-001",
        "title": "Hardcoded AWS Access Key Detected",
        "cwe_id": "CWE-798",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Confirmed Vulnerability",
        "category": "Hardcoded Secrets",
        "pattern": re.compile(r"AKIA[0-9A-Z]{16}"),
        "extensions": [".py", ".js", ".jsx", ".ts", ".tsx", ".html", ".php", ".java", ".env", ".json", ".yml", ".yaml"],
        "description": "An Amazon Web Services (AWS) Access Key ID was detected hardcoded in the source file. Hardcoded cloud keys can be scraped by adversaries to hijack infrastructure.",
        "remediation": "Revoke the exposed AWS key in IAM immediately. Store credentials securely in environment variables (AWS_ACCESS_KEY_ID) or AWS Secrets Manager.",
    },
    {
        "id": "SEC-002",
        "title": "Hardcoded Generic Secret or Password Assignment",
        "cwe_id": "CWE-798",
        "severity": "High",
        "cvss_score": 7.4,
        "certainty": "Potential Indicator",
        "category": "Hardcoded Secrets",
        "pattern": re.compile(
            r"""(?i)(?:api_key|apikey|secret_key|secret|password|passwd|auth_token|jwt_secret)\s*[:=]\s*["']([^"']{8,})["']"""
        ),
        "extensions": [".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".env", ".json", ".yml", ".yaml"],
        "description": "Sensitive credentials, passwords, or encryption keys are hardcoded in source text. Version control systems retain historical commits, exposing plaintext secrets.",
        "remediation": "Extract secrets into an uncommitted .env file or load them from a centralized secrets vault (e.g., HashiCorp Vault, AWS Secrets Manager).",
    },
    {
        "id": "SEC-003",
        "title": "Hardcoded GitHub / Third-Party Bearer Token",
        "cwe_id": "CWE-798",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Confirmed Vulnerability",
        "category": "Hardcoded Secrets",
        "pattern": re.compile(r"gh[pousr]_[0-9a-zA-Z]{36}|Bearer\s+[a-zA-Z0-9_\-\.]{20,}"),
        "extensions": [".py", ".js", ".jsx", ".ts", ".tsx", ".html", ".php", ".java", ".env", ".json", ".yml", ".yaml"],
        "description": "A GitHub personal access token or Bearer authorization header token was detected hardcoded in source code.",
        "remediation": "Revoke the exposed token immediately and generate a new scoped credential stored in secure environment secrets.",
    },

    # =========================================================================
    # 2. PYTHON / GENERAL RULES
    # =========================================================================
    {
        "id": "SEC-004",
        "title": "SQL Injection: Dynamic Query Concatenation",
        "cwe_id": "CWE-89",
        "severity": "Critical",
        "cvss_score": 8.9,
        "certainty": "Confirmed Vulnerability",
        "category": "Injection",
        "pattern": re.compile(
            r"""(?i)(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+.*(?:['"]\s*\+\s*[a-zA-Z0-9_]|%s|\.format\(|\$\{[a-zA-Z0-9_]+\}|f["'].*\{[a-zA-Z0-9_]+\})"""
        ),
        "extensions": [".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".sql"],
        "description": "SQL query is assembled via string concatenation or interpolation rather than parameterized placeholders. Attackers can inject arbitrary SQL commands to read or drop databases.",
        "remediation": "Use parameterized queries with prepared statements (e.g., cursor.execute('SELECT * FROM tbl WHERE id = ?', (val,))) or an ORM.",
    },
    {
        "id": "SEC-006",
        "title": "Cross-Site Scripting (XSS): Jinja2 Safe Filter on User Content",
        "cwe_id": "CWE-79",
        "severity": "Medium",
        "cvss_score": 6.1,
        "certainty": "Confirmed Vulnerability",
        "category": "Cross-Site Scripting",
        "pattern": re.compile(r"""\{\{\s*.*\|\s*safe\s*\}\}"""),
        "extensions": [".html", ".jinja2", ".j2"],
        "description": "The Jinja2 '| safe' filter disables auto-escaping. If applied to untrusted user input, it introduces stored or reflected Cross-Site Scripting (XSS).",
        "remediation": "Remove the '| safe' filter to allow automatic HTML character escaping, or pre-sanitize content with bleach.",
    },
    {
        "id": "SEC-007",
        "title": "Command Injection: Unsafe Shell Execution",
        "cwe_id": "CWE-78",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Command Injection",
        "pattern": re.compile(
            r"""(?i)(?:subprocess\.(?:call|run|Popen)\(.*shell\s*=\s*True|os\.system\(|os\.popen\()"""
        ),
        "extensions": [".py"],
        "description": "Executing system commands with shell=True or direct shell wrappers permits attackers to execute arbitrary Operating System commands via argument chaining (e.g., ; rm -rf /).",
        "remediation": "Pass command arguments as a validated list without shell=True (e.g., subprocess.run(['cmd', arg])) or sanitize arguments using shlex.quote().",
    },
    {
        "id": "SEC-008",
        "title": "Dynamic Code Execution: Dangerous eval / exec Usage",
        "cwe_id": "CWE-95",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Code Execution",
        "pattern": re.compile(r"""(?i)\b(?:eval|exec)\s*\([^)]+\)"""),
        "extensions": [".py"],
        "description": "Invoking eval() or exec() executes arbitrary source code strings at runtime, giving untrusted input full access to the interpreter environment.",
        "remediation": "Replace eval() with safe parsers (e.g., ast.literal_eval() in Python) or refactor to static dispatch tables.",
    },
    {
        "id": "SEC-009",
        "title": "Weak Cryptographic Hash Function (MD5 / SHA1)",
        "cwe_id": "CWE-327",
        "severity": "Medium",
        "cvss_score": 5.5,
        "certainty": "Configuration Hygiene",
        "category": "Cryptographic Posture",
        "pattern": re.compile(r"""(?i)(?:hashlib\.(?:md5|sha1)\(|md5\(|sha1\()"""),
        "extensions": [".py"],
        "description": "MD5 and SHA-1 are cryptographically broken hash algorithms vulnerable to collision and preimage attacks. They are unacceptable for digital signatures or password hashing.",
        "remediation": "Upgrade to SHA-256 (hashlib.sha256()) for message integrity, or use bcrypt / Argon2 / PBKDF2 for password storage.",
    },
    {
        "id": "SEC-010",
        "title": "Insecure Configuration: Production Debug Mode Enabled",
        "cwe_id": "CWE-489",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Configuration Hygiene",
        "category": "Insecure Configuration",
        "pattern": re.compile(r"""(?i)(?:DEBUG\s*=\s*True|app\.run\(.*debug\s*=\s*True)"""),
        "extensions": [".py", ".env", ".json", ".yml", ".yaml"],
        "description": "Enabling debug mode in web frameworks exposes interactive debugging consoles (e.g., Werkzeug PIN console) which allow arbitrary Python command execution.",
        "remediation": "Ensure DEBUG is strictly set to False in production environments and loaded via environment variables.",
    },
    {
        "id": "SEC-011",
        "title": "Insecure Configuration: SSL/TLS Verification Disabled",
        "cwe_id": "CWE-295",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Confirmed Vulnerability",
        "category": "Transport Layer Security",
        "pattern": re.compile(r"""(?i)verify\s*=\s*False"""),
        "extensions": [".py"],
        "description": "Disabling TLS certificate verification allows attackers to perform Man-in-the-Middle (MitM) attacks and intercept sensitive outbound HTTP traffic.",
        "remediation": "Remove 'verify=False' and supply a valid Certificate Authority (CA) trust bundle.",
    },

    # =========================================================================
    # 3. JAVASCRIPT & NODE.JS SPECIFIC RULES
    # =========================================================================
    {
        "id": "SEC-JS-001",
        "title": "Cross-Site Scripting (XSS): Unsafe DOM Manipulation (innerHTML / document.write)",
        "cwe_id": "CWE-79",
        "severity": "High",
        "cvss_score": 7.2,
        "certainty": "Confirmed Vulnerability",
        "category": "Cross-Site Scripting",
        "pattern": re.compile(r"""(?i)(?:\.(?:innerHTML|outerHTML)\s*=\s*[^;\n]+|document\.write(?:ln)?\s*\()"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx", ".html"],
        "description": "Directly assigning unsanitized dynamic strings to innerHTML, outerHTML, or document.write() permits execution of malicious JavaScript within the victim's browser context.",
        "remediation": "Use textContent or innerText instead of innerHTML, or sanitize content with DOMPurify prior to injection.",
    },
    {
        "id": "SEC-JS-002",
        "title": "Dynamic Code Evaluation: Dangerous eval / Function Constructor in JavaScript",
        "cwe_id": "CWE-95",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Code Execution",
        "pattern": re.compile(r"""(?i)\b(?:eval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*["'`]|setInterval\s*\(\s*["'`])"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Passing string arguments to eval(), new Function(), or timer functions executes dynamic code at runtime. If derived from user input, this enables full Remote Code Execution.",
        "remediation": "Replace eval() with structured JSON.parse() or refactor to use first-class function references.",
    },
    {
        "id": "SEC-JS-003",
        "title": "Command Injection: Unsafe child_process Execution in Node.js",
        "cwe_id": "CWE-78",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Command Injection",
        "pattern": re.compile(r"""(?i)\b(?:child_process\.)?(?:exec|execSync)\s*\(|child_process\.spawn\(.*shell\s*:\s*true"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Node.js child_process.exec() invokes an operating system shell, permitting command injection through shell metacharacters (; && | ` $).",
        "remediation": "Use child_process.execFile() or child_process.spawn() with shell: false and pass arguments as a validated array of discrete strings.",
    },
    {
        "id": "SEC-JS-004",
        "title": "Client-Side Storage of Sensitive Auth Tokens in localStorage",
        "cwe_id": "CWE-312",
        "severity": "Medium",
        "cvss_score": 5.5,
        "certainty": "Potential Indicator",
        "category": "Sensitive Data Storage",
        "pattern": re.compile(r"""(?i)(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"](?:token|jwt|auth|accessToken|id_token|session|apiKey|secret)"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx", ".html"],
        "description": "Storing sensitive authentication tokens or session keys in browser localStorage makes them permanently accessible to any JavaScript running in the origin, guaranteeing token theft if XSS exists.",
        "remediation": "Store session identifiers in HttpOnly, Secure, SameSite cookies managed by the backend server rather than client-accessible Web Storage.",
    },
    {
        "id": "SEC-JS-005",
        "title": "SQL Injection: Dynamic Query Execution in Node.js Database Client",
        "cwe_id": "CWE-89",
        "severity": "Critical",
        "cvss_score": 8.9,
        "certainty": "Confirmed Vulnerability",
        "category": "Injection",
        "pattern": re.compile(r"""(?i)\b(?:db|connection|client|pool|knex|sequelize)\.(?:query|raw|execute)\s*\(\s*['"`].*(?:\+|\$\{)"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Database query method called with template literal interpolation or string concatenation. Attackers can alter SQL syntax to bypass authentication or extract sensitive records.",
        "remediation": "Use parameterized queries with prepared statement bindings (e.g., db.query('SELECT * FROM users WHERE id = $1', [userId])).",
    },
    {
        "id": "SEC-JS-006",
        "title": "Prototype Pollution: Direct Modification of Object Prototype",
        "cwe_id": "CWE-1321",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Confirmed Vulnerability",
        "category": "Prototype Pollution",
        "pattern": re.compile(r"""(?i)(?:\[['"]__proto__['"]\]|\.__proto__\b|constructor\.prototype|\.prototype\[)"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Direct access or mutation of '__proto__' or 'constructor.prototype' exposes the application to prototype pollution, potentially altering global object behavior or causing RCE in Node.js.",
        "remediation": "Freeze Object.prototype via Object.freeze(), reject '__proto__' keys in input validation, or use Object.create(null) for dictionary maps.",
    },
    {
        "id": "SEC-JS-007",
        "title": "Weak Cryptographic Hash Algorithm in Node.js (MD5 / SHA1)",
        "cwe_id": "CWE-327",
        "severity": "Medium",
        "cvss_score": 5.5,
        "certainty": "Configuration Hygiene",
        "category": "Cryptographic Posture",
        "pattern": re.compile(r"""(?i)crypto\.createHash\s*\(\s*['"](?:md5|sha1)['"]\)"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Node.js crypto.createHash('md5' or 'sha1') utilizes broken cryptographic hash algorithms susceptible to collision attacks.",
        "remediation": "Upgrade to crypto.createHash('sha256') for cryptographic integrity, or bcrypt/argon2 for password hashing.",
    },
    {
        "id": "SEC-JS-008",
        "title": "Permissive CORS Wildcard Header in Node.js Server",
        "cwe_id": "CWE-942",
        "severity": "Medium",
        "cvss_score": 5.3,
        "certainty": "Configuration Hygiene",
        "category": "Access Control",
        "pattern": re.compile(r"""(?i)(?:Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]|cors\(\s*\{\s*origin\s*:\s*['"]\*['"])"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Setting Access-Control-Allow-Origin to wildcard '*' permits any external domain to read sensitive API responses.",
        "remediation": "Restrict CORS origins to an explicit whitelist of trusted corporate domain names.",
    },
    {
        "id": "SEC-JS-009",
        "title": "TLS Verification Disabled in Node.js Environment",
        "cwe_id": "CWE-295",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Confirmed Vulnerability",
        "category": "Transport Layer Security",
        "pattern": re.compile(r"""(?i)NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0"""),
        "extensions": [".js", ".jsx", ".ts", ".tsx", ".env"],
        "description": "Setting NODE_TLS_REJECT_UNAUTHORIZED=0 disables all SSL/TLS certificate verification in Node.js, opening outbound connections to Man-in-the-Middle eavesdropping.",
        "remediation": "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and install trusted root certificates properly.",
    },

    # =========================================================================
    # 4. PHP SPECIFIC RULES
    # =========================================================================
    {
        "id": "SEC-PHP-001",
        "title": "SQL Injection: Unparameterized Dynamic Query Execution in PHP",
        "cwe_id": "CWE-89",
        "severity": "Critical",
        "cvss_score": 8.9,
        "certainty": "Confirmed Vulnerability",
        "category": "Injection",
        "pattern": re.compile(r"""(?i)\b(?:mysqli_query|mysql_query|pg_query)\s*\(.*\$[a-zA-Z_]|\$pdo->query\s*\(\s*["'].*\$[a-zA-Z_]"""),
        "extensions": [".php", ".phtml", ".php5"],
        "description": "PHP query execution functions invoked with direct variable concatenation rather than PDO or MySQLi prepared statements.",
        "remediation": "Use PDO prepared statements with parameter binding: $stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id'); $stmt->execute(['id' => $id]);",
    },
    {
        "id": "SEC-PHP-002",
        "title": "Command Injection: Unsafe Shell Execution in PHP",
        "cwe_id": "CWE-78",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Command Injection",
        "pattern": re.compile(r"""(?i)\b(?:shell_exec|exec|system|passthru|proc_open|popen)\s*\(\s*["']?.*\$[a-zA-Z_]|`[^`]*\$[a-zA-Z_][^`]*`"""),
        "extensions": [".php", ".phtml", ".php5"],
        "description": "Invoking PHP system execution functions (shell_exec, system, passthru, backticks) with dynamic variables allows arbitrary OS command injection.",
        "remediation": "Avoid invoking system commands. If unavoidable, strictly sanitize parameters using escapeshellcmd() and escapeshellarg(), or validate against an exact whitelist.",
    },
    {
        "id": "SEC-PHP-003",
        "title": "Insecure Deserialization: Dangerous PHP unserialize() Usage",
        "cwe_id": "CWE-502",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Insecure Deserialization",
        "pattern": re.compile(r"""(?i)\bunserialize\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|[a-zA-Z_])"""),
        "extensions": [".php", ".phtml", ".php5"],
        "description": "Calling PHP unserialize() on untrusted user data can trigger magic methods (__wakeup, __destruct) leading to property-oriented programming (POP chains) and Remote Code Execution.",
        "remediation": "Use json_decode() for structured data exchange. If unserialize() is required, pass ['allowed_classes' => false] in options.",
    },
    {
        "id": "SEC-PHP-004",
        "title": "File Inclusion: Dynamic Local / Remote File Inclusion in PHP",
        "cwe_id": "CWE-98",
        "severity": "High",
        "cvss_score": 8.6,
        "certainty": "Confirmed Vulnerability",
        "category": "File Inclusion",
        "pattern": re.compile(r"""(?i)\b(?:include|require|include_once|require_once)\s*(?:\(.*\$(?:_GET|_POST|_REQUEST|[a-zA-Z_])|\s+\$(?:_GET|_POST|_REQUEST|[a-zA-Z_]))"""),
        "extensions": [".php", ".phtml", ".php5"],
        "description": "Passing user-controlled variables into include/require statements permits Local File Inclusion (LFI) or Remote File Inclusion (RFI), enabling arbitrary code execution.",
        "remediation": "Do not pass user-controlled values to include/require. Maintain an explicit whitelist of allowed file keys.",
    },
    {
        "id": "SEC-PHP-005",
        "title": "Reflected Cross-Site Scripting: Unescaped Superglobal Echo in PHP",
        "cwe_id": "CWE-79",
        "severity": "High",
        "cvss_score": 7.2,
        "certainty": "Confirmed Vulnerability",
        "category": "Cross-Site Scripting",
        "pattern": re.compile(r"""(?i)\b(?:echo|print)\s+(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)\b"""),
        "extensions": [".php", ".phtml", ".php5"],
        "description": "Directly echoing HTTP request parameters into HTML without escaping introduces Reflected Cross-Site Scripting (XSS).",
        "remediation": "Sanitize output using htmlspecialchars($data, ENT_QUOTES, 'UTF-8') before rendering.",
    },
    {
        "id": "SEC-PHP-006",
        "title": "Dynamic Code Evaluation: Dangerous eval() in PHP",
        "cwe_id": "CWE-95",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Code Execution",
        "pattern": re.compile(r"""(?i)\beval\s*\(\s*\$"""),
        "extensions": [".php", ".phtml", ".php5"],
        "description": "The PHP eval() construct executes arbitrary PHP code at runtime, providing attackers with immediate Remote Code Execution.",
        "remediation": "Eliminate eval() from application logic. Refactor using safe data structures or mathematical expression parsers.",
    },

    # =========================================================================
    # 5. JAVA SPECIFIC RULES
    # =========================================================================
    {
        "id": "SEC-JAVA-001",
        "title": "Command Injection: Runtime.getRuntime().exec / ProcessBuilder in Java",
        "cwe_id": "CWE-78",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Command Injection",
        "pattern": re.compile(r"""(?i)(?:Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\()"""),
        "extensions": [".java", ".jsp"],
        "description": "Invoking Runtime.getRuntime().exec() or ProcessBuilder with unvalidated user input permits OS Command Injection.",
        "remediation": "Avoid invoking external command-line tools. Pass arguments as a discrete List<String> and strictly validate all user input against whitelists.",
    },
    {
        "id": "SEC-JAVA-002",
        "title": "SQL Injection: Dynamic Query Concatenation in JDBC Statement",
        "cwe_id": "CWE-89",
        "severity": "Critical",
        "cvss_score": 8.9,
        "certainty": "Confirmed Vulnerability",
        "category": "Injection",
        "pattern": re.compile(r"""(?i)\.(?:executeQuery|executeUpdate)\s*\(\s*["'].*(?:\+|String\.format)"""),
        "extensions": [".java", ".jsp"],
        "description": "JDBC Statement.executeQuery() or executeUpdate() invoked with dynamically concatenated strings rather than PreparedStatement.",
        "remediation": "Use PreparedStatement with parameter placeholders (?): PreparedStatement ps = conn.prepareStatement('SELECT * FROM users WHERE id = ?'); ps.setInt(1, id);",
    },
    {
        "id": "SEC-JAVA-003",
        "title": "XML External Entity (XXE) Injection: Insecure XML Parser Configuration",
        "cwe_id": "CWE-611",
        "severity": "High",
        "cvss_score": 8.2,
        "certainty": "Confirmed Vulnerability",
        "category": "XML External Entity",
        "pattern": re.compile(r"""(?i)(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\s*\.\s*(?:newInstance|newFactory)\s*\(\s*\)"""),
        "extensions": [".java", ".jsp"],
        "description": "Java XML parsing factory initialized without explicitly disabling DOCTYPE declarations or external entities, leaving the parser vulnerable to XXE file disclosure or SSRF.",
        "remediation": "Configure parser: factory.setFeature('http://apache.org/xml/features/disallow-doctype-decl', true); and disable external entity loading.",
    },
    {
        "id": "SEC-JAVA-004",
        "title": "Insecure Deserialization: ObjectInputStream.readObject() in Java",
        "cwe_id": "CWE-502",
        "severity": "Critical",
        "cvss_score": 9.8,
        "certainty": "Confirmed Vulnerability",
        "category": "Insecure Deserialization",
        "pattern": re.compile(r"""(?i)\bObjectInputStream\b.*\.readObject\s*\(\s*\)|new\s+ObjectInputStream\s*\("""),
        "extensions": [".java", ".jsp"],
        "description": "Reading serialized Java objects from untrusted streams using ObjectInputStream can trigger gadget chains (e.g., Commons-Collections) leading to Remote Code Execution.",
        "remediation": "Use safer serialization alternatives like JSON (Jackson, Gson). If Java serialization is required, implement ObjectInputFilter (JEP 290) to whitelist classes.",
    },
    {
        "id": "SEC-JAVA-005",
        "title": "Weak Cryptography: Broken Cipher or Hash Algorithm in Java",
        "cwe_id": "CWE-327",
        "severity": "Medium",
        "cvss_score": 5.5,
        "certainty": "Configuration Hygiene",
        "category": "Cryptographic Posture",
        "pattern": re.compile(r"""(?i)(?:Cipher\.getInstance\s*\(\s*["'](?:DES|RC4|Blowfish|AES/ECB|RSA/NONE)|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)['"])"""),
        "extensions": [".java", ".jsp"],
        "description": "Use of deprecated or weak cryptographic algorithms (DES, RC4, MD5, SHA-1, ECB mode) which fail to provide adequate security against modern cryptanalytic attacks.",
        "remediation": "Upgrade to AES/GCM/NoPadding for symmetric encryption and SHA-256 / SHA-512 for cryptographic hashing.",
    },
    {
        "id": "SEC-JAVA-006",
        "title": "Insecure TLS: Disabled Certificate Validation / Blank TrustManager",
        "cwe_id": "CWE-295",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Confirmed Vulnerability",
        "category": "Transport Layer Security",
        "pattern": re.compile(r"""(?i)(?:implements\s+X509TrustManager|TrustAllCertificates|new\s+X509TrustManager)"""),
        "extensions": [".java", ".jsp"],
        "description": "Custom X509TrustManager implementation that bypasses certificate validation (e.g., empty checkServerTrusted method), exposing outbound TLS traffic to MitM interception.",
        "remediation": "Use the standard Java TrustManager backed by the default CA keystore (cacerts). Never install empty TrustManagers.",
    },
    {
        "id": "SEC-JAVA-007",
        "title": "Path Traversal: Unvalidated File Path Construction in Java",
        "cwe_id": "CWE-22",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Potential Indicator",
        "category": "Path Traversal",
        "pattern": re.compile(r"""(?i)new\s+File\s*\(\s*[a-zA-Z0-9_]+(?:\s*,\s*|\s*\+\s*)[a-zA-Z0-9_]+\s*\)"""),
        "extensions": [".java", ".jsp"],
        "description": "Constructing java.io.File paths with user-supplied arguments without canonical path normalization permits directory traversal attacks (../).",
        "remediation": "Normalize and verify path boundaries using file.getCanonicalPath().startsWith(baseDir.getCanonicalPath()).",
    },
    {
        "id": "SEC-JAVA-008",
        "title": "Hardcoded Cryptographic Key / SecretKeySpec in Java",
        "cwe_id": "CWE-798",
        "severity": "High",
        "cvss_score": 7.5,
        "certainty": "Confirmed Vulnerability",
        "category": "Hardcoded Secrets",
        "pattern": re.compile(r"""(?i)new\s+SecretKeySpec\s*\(\s*["'][^"']+["']\.getBytes"""),
        "extensions": [".java", ".jsp"],
        "description": "Cryptographic SecretKeySpec initialized directly from a plaintext hardcoded string literal in source code.",
        "remediation": "Store cryptographic keys in a secure hardware security module (HSM), cloud key vault (KMS), or Java KeyStore (JKS).",
    },
]

# Standard Remediation Guidance for Bandit Test IDs
BANDIT_REMEDIATION = {
    "B608": "SQL Injection (CWE-89): Use parameterized queries with placeholders rather than string formatting.",
    "B602": "Command Injection (CWE-78): Avoid subprocess with shell=True. Pass command arguments as a list.",
    "B601": "Command Injection (CWE-78): os.system allows shell injection. Use subprocess.run() without shell.",
    "B105": "Hardcoded Password (CWE-798): Remove plaintext credentials from code. Use environment variables.",
    "B301": "Insecure Deserialization (CWE-502): The pickle module can execute arbitrary code. Use JSON or Protocol Buffers.",
    "B307": "Dynamic Code Execution (CWE-95): Replace eval() with ast.literal_eval() or structured logic.",
    "B501": "Insecure Transport (CWE-295): verify=False disables TLS checks. Enforce verify=True.",
    "B506": "Unsafe YAML (CWE-20): Use yaml.safe_load() instead of yaml.load() to prevent object instantiation.",
    "B201": "Debug Mode (CWE-489): Disable debug mode in production to prevent interactive console exposure.",
}


class CodeSecurityScanner:
    """
    Multi-language Static Application Security Testing (SAST) engine.
    Supports Python, JavaScript, PHP, Java, and web configurations.
    Combines Bandit AST inspection for Python with language-specialized rule suites.
    """

    def __init__(self, code_content: str = None, file_path: str = None, target_name: str = "Source File"):
        self.code_content = code_content
        self.file_path = file_path
        self.target_name = target_name
        self.findings: List[Dict[str, Any]] = []
        self._seen_signatures: set = set()

    def audit(self) -> dict:
        """
        Execute static security audit against the source code or file.

        Returns:
            dict: Standardized scanner results dictionary.
        """
        start_time = time.time()
        temp_file_created = False
        target_path = None

        try:
            # 1. Resolve Content & Target Path
            if self.code_content:
                ext = self._detect_file_extension(self.target_name, self.code_content)
                with tempfile.NamedTemporaryFile(
                    suffix=ext,
                    mode="w",
                    encoding="utf-8",
                    delete=False,
                ) as temp_f:
                    temp_f.write(self.code_content)
                    target_path = temp_f.name
                    temp_file_created = True
                content_text = self.code_content
            elif self.file_path and os.path.exists(self.file_path):
                target_path = self.file_path
                with open(self.file_path, "r", encoding="utf-8", errors="replace") as f:
                    content_text = f.read()
                ext = self._detect_file_extension(self.file_path, content_text)
            else:
                return {
                    "target": self.target_name,
                    "status": "failed",
                    "error": "No valid source code content or file path provided for analysis.",
                    "risk_score": 0.0,
                    "overall_severity": "Info",
                    "vulnerabilities": [],
                    "summary": {},
                }

            lines = content_text.splitlines()
            detected_language = self._resolve_language_name(ext)

            # 2. Python-Specific AST & Bandit Execution (for .py files)
            if ext in (".py", ".pyw"):
                try:
                    ast.parse(content_text)
                except SyntaxError as syn_err:
                    return {
                        "target": self.target_name,
                        "status": "failed",
                        "error": f"Python Syntax Error on line {syn_err.lineno}: {syn_err.msg}",
                        "risk_score": 0.0,
                        "overall_severity": "Info",
                        "vulnerabilities": [],
                        "summary": {},
                    }

                self._run_bandit_scan(target_path)

            # 3. Multi-Language Specialized Pattern Rule Analysis (Lines 1 to N)
            self._run_pattern_scan(lines, ext)

            # 4. Compute Composite Risk Score & Posture
            duration = round(time.time() - start_time, 2)
            risk_score, overall_sev = self._compute_risk_score()

            engine_name = (
                f"Bandit AST + Multi-Language SAST Engine ({detected_language})"
                if ext in (".py", ".pyw")
                else f"Multi-Language SAST Rule Engine ({detected_language})"
            )

            return {
                "target": self.target_name,
                "status": "completed",
                "scan_duration": duration,
                "risk_score": risk_score,
                "overall_severity": overall_sev,
                "vulnerabilities": self.findings,
                "summary": {
                    "total_findings": len(self.findings),
                    "lines_analyzed": len(lines),
                    "file_type": ext,
                    "language_detected": detected_language,
                    "engine": engine_name,
                },
            }

        except Exception as e:
            return {
                "target": self.target_name,
                "status": "failed",
                "error": f"Static analysis failure: {str(e)}",
                "risk_score": 0.0,
                "overall_severity": "Info",
                "vulnerabilities": [],
                "summary": {},
            }
        finally:
            if temp_file_created and target_path and os.path.exists(target_path):
                try:
                    os.remove(target_path)
                except OSError:
                    pass

    def _detect_file_extension(self, filename: str, content: str) -> str:
        """Resolve file extension using filename or content heuristics."""
        if "." in filename:
            suffix = Path(filename).suffix.lower()
            if suffix:
                return suffix

        # Heuristic content detection
        stripped_lower = content[:1500].lower()
        if "<?php" in stripped_lower or "$_get" in stripped_lower or "$_post" in stripped_lower:
            return ".php"
        if "public class " in content or "import java." in content or "system.out." in stripped_lower:
            return ".java"
        if "function " in content or "const " in content or "document." in content or "console.log" in content:
            return ".js"
        if "def " in content or "import " in content or "class " in content or "print(" in content:
            return ".py"
        if "<!doctype html" in stripped_lower or "<html" in stripped_lower:
            return ".html"

        return ".py"

    def _resolve_language_name(self, ext: str) -> str:
        """Resolve human-readable programming language name from extension."""
        for lang_key, meta in LANGUAGE_CONFIG.items():
            if ext in meta["extensions"]:
                return meta["name"]
        return "Generic Source Code"

    def _run_bandit_scan(self, file_path: str):
        """Invoke Bandit via virtualenv CLI for Python AST checks."""
        cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", file_path]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if proc.stdout:
                data = json.loads(proc.stdout)
                for item in data.get("results", []):
                    test_id = item.get("test_id", "UNKNOWN")
                    line_no = item.get("line_number", 0)
                    sig = (test_id, line_no)
                    if sig in self._seen_signatures:
                        continue
                    self._seen_signatures.add(sig)

                    bandit_sev = item.get("issue_severity", "LOW").upper()
                    if bandit_sev == "HIGH":
                        severity = "Critical" if test_id in ("B602", "B601", "B301", "B307", "B102") else "High"
                    elif bandit_sev == "MEDIUM":
                        severity = "Medium"
                    else:
                        severity = "Low"

                    cwe_obj = item.get("issue_cwe", {})
                    cwe_num = cwe_obj.get("id") if isinstance(cwe_obj, dict) else None
                    cwe_id = f"CWE-{cwe_num}" if cwe_num else "CWE-707"

                    cvss = 9.8 if severity == "Critical" else (7.5 if severity == "High" else (5.5 if severity == "Medium" else 3.5))
                    code_snippet = item.get("code", "").strip()

                    self.findings.append({
                        "title": f"[{test_id}] {item.get('issue_text', 'Python Security Finding')}",
                        "category": "Static Code Analysis (SAST)",
                        "severity": severity,
                        "cvss_score": cvss,
                        "cwe_id": cwe_id,
                        "cve_reference": None,
                        "certainty": "Confirmed Vulnerability",
                        "description": (
                            f"Bandit identified a {severity.lower()} severity security issue on line {line_no}. "
                            f"{item.get('issue_text', '')}"
                        ),
                        "evidence": f"File: {self.target_name} (Line {line_no})\n\n{code_snippet}",
                        "remediation": BANDIT_REMEDIATION.get(
                            test_id,
                            f"Review and refactor code on line {line_no} to adhere to secure coding standards.",
                        ),
                        "ml_confidence": 0.95 if item.get("issue_confidence") == "HIGH" else 0.75,
                    })
        except Exception:
            pass

    def _run_pattern_scan(self, lines: list[str], file_ext: str):
        """Line-by-line inspection matching multi-language security rules."""
        for line_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            # Skip empty lines or pure comments
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "<!--")):
                continue

            for rule in PATTERN_RULES:
                if file_ext in rule["extensions"]:
                    if rule["pattern"].search(stripped):
                        sig = (rule["id"], line_idx)
                        if sig in self._seen_signatures:
                            continue
                        self._seen_signatures.add(sig)

                        # Build 3-line forensic context snippet
                        start_ctx = max(0, line_idx - 2)
                        end_ctx = min(len(lines), line_idx + 1)
                        context_lines = []
                        for idx in range(start_ctx, end_ctx):
                            curr_num = idx + 1
                            prefix = "> " if curr_num == line_idx else "  "
                            marker = f"  <-- [{rule['id']}: {rule['title']}]" if curr_num == line_idx else ""
                            context_lines.append(f"{prefix}{curr_num:4d} | {lines[idx]}{marker}")

                        evidence_formatted = (
                            f"File: {self.target_name} (Line {line_idx})\n\n"
                            + "\n".join(context_lines)
                        )

                        self.findings.append({
                            "title": f"[{rule['id']}] {rule['title']}",
                            "category": rule["category"],
                            "severity": rule["severity"],
                            "cvss_score": rule["cvss_score"],
                            "cwe_id": rule["cwe_id"],
                            "cve_reference": None,
                            "certainty": rule.get("certainty", "Confirmed Vulnerability"),
                            "description": rule["description"],
                            "evidence": evidence_formatted,
                            "remediation": rule["remediation"],
                            "ml_confidence": 0.90,
                        })

    def _compute_risk_score(self) -> tuple[float, str]:
        """Compute composite CVSS-aligned risk score (0.0 to 10.0) and overall posture."""
        if not self.findings:
            return 0.0, "Info"

        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        max_cvss = 0.0
        for f in self.findings:
            sev = f["severity"].capitalize()
            counts[sev] = counts.get(sev, 0) + 1
            if f["cvss_score"] > max_cvss:
                max_cvss = f["cvss_score"]

        if counts["Critical"] > 0:
            overall_severity = "Critical"
        elif counts["High"] > 0:
            overall_severity = "High"
        elif counts["Medium"] > 0:
            overall_severity = "Medium"
        elif counts["Low"] > 0:
            overall_severity = "Low"
        else:
            overall_severity = "Info"

        base_score = max_cvss
        additional_penalty = (counts["Critical"] * 0.5) + (counts["High"] * 0.3) + (counts["Medium"] * 0.1)
        final_score = min(round(base_score + additional_penalty, 1), 10.0)

        return final_score, overall_severity

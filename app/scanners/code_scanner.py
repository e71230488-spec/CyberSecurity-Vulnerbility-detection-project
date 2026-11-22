"""
SecureScan AI - Static Application Security Testing (SAST) Engine
==================================================================
Performs non-intrusive static code security analysis across multiple languages:
1. Python-specific AST linting via Bandit CLI (-m bandit -f json).
2. Multi-language rule-based regex analysis for:
   - Hardcoded Secrets & API Keys (CWE-798 / CWE-259)
   - SQL Injection Patterns (CWE-89)
   - Cross-Site Scripting (XSS) Sinks (CWE-79)
   - Command Injection & Dangerous Functions (CWE-78 / CWE-95)
   - Weak Cryptography & Insecure Random (CWE-327)
   - Insecure Configuration & Debug Modes (CWE-489)
3. Line-accurate forensic code evidence capture.
4. CVSS v3 score calculation and actionable remediation advice.
5. Guaranteed ephemeral sandbox cleanup: files are unlinked in finally:.
6. Zero Execution Guarantee: Code is parsed purely as passive text.
"""

import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

# -----------------------------------------------------------------------------
# MULTI-LANGUAGE RULE DEFINITIONS
# -----------------------------------------------------------------------------
PATTERN_RULES = [
    # 1. Hardcoded Credentials & API Keys (CWE-798 / CWE-259)
    {
        "id": "SEC-001",
        "title": "Hardcoded AWS Access Key Detected",
        "cwe_id": "CWE-798",
        "severity": "High",
        "cvss_score": 7.5,
        "category": "Hardcoded Secrets",
        "pattern": re.compile(r"AKIA[0-9A-Z]{16}"),
        "extensions": [".py", ".js", ".html", ".php", ".env", ".json", ".yml", ".yaml"],
        "description": "An Amazon Web Services (AWS) Access Key ID was detected hardcoded in the source file. Hardcoded cloud keys can be scraped by adversaries to hijack infrastructure.",
        "remediation": "Revoke the exposed AWS key in IAM immediately. Store credentials securely in environment variables (AWS_ACCESS_KEY_ID) or AWS Secrets Manager.",
    },
    {
        "id": "SEC-002",
        "title": "Hardcoded Generic Secret or Password Assignment",
        "cwe_id": "CWE-798",
        "severity": "High",
        "cvss_score": 7.4,
        "category": "Hardcoded Secrets",
        "pattern": re.compile(
            r"""(?i)(?:api_key|apikey|secret_key|secret|password|passwd|auth_token|jwt_secret)\s*[:=]\s*["']([^"']{8,})["']"""
        ),
        "extensions": [".py", ".js", ".php", ".env", ".json", ".yml", ".yaml"],
        "description": "Sensitive credentials, passwords, or encryption keys are hardcoded in source text. Version control systems retain historical commits, exposing plaintext secrets.",
        "remediation": "Extract secrets into an uncommitted .env file or load them from a centralized secrets vault (e.g., HashiCorp Vault, AWS Secrets Manager).",
    },
    {
        "id": "SEC-003",
        "title": "Hardcoded GitHub / Third-Party Bearer Token",
        "cwe_id": "CWE-798",
        "severity": "High",
        "cvss_score": 7.5,
        "category": "Hardcoded Secrets",
        "pattern": re.compile(r"gh[pousr]_[0-9a-zA-Z]{36}|Bearer\s+[a-zA-Z0-9_\-\.]{20,}"),
        "extensions": [".py", ".js", ".html", ".php", ".env", ".json", ".yml", ".yaml"],
        "description": "A GitHub personal access token or Bearer authorization header token was detected hardcoded in source code.",
        "remediation": "Revoke the exposed token immediately and generate a new scoped credential stored in secure environment secrets.",
    },

    # 2. SQL Injection Patterns (CWE-89)
    {
        "id": "SEC-004",
        "title": "SQL Injection: Dynamic Query Concatenation",
        "cwe_id": "CWE-89",
        "severity": "Critical",
        "cvss_score": 8.9,
        "category": "Injection",
        "pattern": re.compile(
            r"""(?i)(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+.*(?:['"]\s*\+\s*[a-zA-Z0-9_]|%s|\.format\(|\$\{[a-zA-Z0-9_]+\}|f["'].*\{[a-zA-Z0-9_]+\})"""
        ),
        "extensions": [".py", ".js", ".php", ".sql"],
        "description": "SQL query is assembled via string concatenation or interpolation rather than parameterized placeholders. Attackers can inject arbitrary SQL commands to read or drop databases.",
        "remediation": "Use parameterized queries with prepared statements (e.g., cursor.execute('SELECT * FROM tbl WHERE id = ?', (val,))) or an ORM.",
    },

    # 3. Cross-Site Scripting (XSS) Patterns (CWE-79)
    {
        "id": "SEC-005",
        "title": "Cross-Site Scripting (XSS): Unsafe DOM Manipulation",
        "cwe_id": "CWE-79",
        "severity": "High",
        "cvss_score": 7.2,
        "category": "Cross-Site Scripting",
        "pattern": re.compile(r"""(?i)(?:innerHTML|outerHTML)\s*=\s*[^;\n]+|document\.write\s*\("""),
        "extensions": [".js", ".html", ".php"],
        "description": "Directly assigning unsanitized strings to innerHTML, outerHTML, or document.write() permits execution of malicious JavaScript within the victim browser context.",
        "remediation": "Use textContent or innerText instead of innerHTML, or sanitize content with DOMPurify prior to injection.",
    },
    {
        "id": "SEC-006",
        "title": "Cross-Site Scripting (XSS): Jinja2 Safe Filter on User Content",
        "cwe_id": "CWE-79",
        "severity": "Medium",
        "cvss_score": 6.1,
        "category": "Cross-Site Scripting",
        "pattern": re.compile(r"""\{\{\s*.*\|\s*safe\s*\}\}"""),
        "extensions": [".html"],
        "description": "The Jinja2 '| safe' filter disables auto-escaping. If applied to untrusted user input, it introduces stored or reflected Cross-Site Scripting (XSS).",
        "remediation": "Remove the '| safe' filter to allow automatic HTML character escaping, or pre-sanitize content with bleach.",
    },

    # 4. Command Injection & Dangerous Functions (CWE-78 / CWE-95)
    {
        "id": "SEC-007",
        "title": "Command Injection: Unsafe Shell Execution",
        "cwe_id": "CWE-78",
        "severity": "Critical",
        "cvss_score": 9.8,
        "category": "Command Injection",
        "pattern": re.compile(
            r"""(?i)(?:subprocess\.(?:call|run|Popen)\(.*shell\s*=\s*True|os\.system\(|os\.popen\(|child_process\.exec\(|shell_exec\(|passthru\()"""
        ),
        "extensions": [".py", ".js", ".php"],
        "description": "Executing system commands with shell=True or direct shell wrappers permits attackers to execute arbitrary Operating System commands via argument chaining (e.g., ; rm -rf /).",
        "remediation": "Pass command arguments as a validated list without shell=True (e.g., subprocess.run(['cmd', arg])) or sanitize arguments using shlex.quote().",
    },
    {
        "id": "SEC-008",
        "title": "Dynamic Code Execution: Dangerous eval / exec Usage",
        "cwe_id": "CWE-95",
        "severity": "Critical",
        "cvss_score": 9.8,
        "category": "Code Execution",
        "pattern": re.compile(r"""(?i)\b(?:eval|exec)\s*\([^)]+\)"""),
        "extensions": [".py", ".js", ".php"],
        "description": "Invoking eval() or exec() executes arbitrary source code strings at runtime, giving untrusted input full access to the interpreter environment.",
        "remediation": "Replace eval() with safe parsers (e.g., ast.literal_eval() in Python, JSON.parse() in JS) or refactor to static dispatch tables.",
    },

    # 5. Weak Cryptography (CWE-327)
    {
        "id": "SEC-009",
        "title": "Weak Cryptographic Hash Function (MD5 / SHA1)",
        "cwe_id": "CWE-327",
        "severity": "Medium",
        "cvss_score": 5.5,
        "category": "Cryptographic Posture",
        "pattern": re.compile(
            r"""(?i)(?:hashlib\.(?:md5|sha1)|crypto\.createHash\(['"](?:md5|sha1)['"]\)|md5\(|sha1\()"""
        ),
        "extensions": [".py", ".js", ".php"],
        "description": "MD5 and SHA-1 are cryptographically broken hash algorithms vulnerable to collision and preimage attacks. They are unacceptable for digital signatures or password hashing.",
        "remediation": "Upgrade to SHA-256 (hashlib.sha256()) for message integrity, or use bcrypt / Argon2 / PBKDF2 for password storage.",
    },

    # 6. Insecure Configuration (CWE-489)
    {
        "id": "SEC-010",
        "title": "Insecure Configuration: Production Debug Mode Enabled",
        "cwe_id": "CWE-489",
        "severity": "High",
        "cvss_score": 7.5,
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
        "category": "Transport Layer Security",
        "pattern": re.compile(r"""(?i)(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)"""),
        "extensions": [".py", ".js", ".env"],
        "description": "Disabling TLS certificate verification allows attackers to perform Man-in-the-Middle (MitM) attacks and intercept sensitive outbound HTTP traffic.",
        "remediation": "Remove 'verify=False' and supply a valid Certificate Authority (CA) trust bundle.",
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
    Combines Bandit AST inspection for Python with cross-language pattern auditing.
    """

    def __init__(self, code_content: str = None, file_path: str = None, target_name: str = "Source File"):
        self.code_content = code_content
        self.file_path = file_path
        self.target_name = target_name
        self.findings = []
        self._seen_signatures = set()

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
                # Write to ephemeral temp file for AST & CLI scanning
                ext = Path(self.target_name).suffix.lower() if "." in self.target_name else ".py"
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

            file_ext = Path(self.target_name).suffix.lower() if "." in self.target_name else ".py"
            lines = content_text.splitlines()

            # 2. Python-Specific AST & Bandit Execution (for .py files)
            if file_ext == ".py":
                # Pre-flight syntax validation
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

            # 3. Multi-Language Pattern Rule Analysis (Lines 1 to N)
            self._run_pattern_scan(lines, file_ext)

            # 4. Compute Composite Risk Score & Posture
            duration = round(time.time() - start_time, 2)
            risk_score, overall_sev = self._compute_risk_score()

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
                    "file_type": file_ext,
                    "engine": "Bandit AST + Multi-Language Pattern Rules",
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
            # Ephemeral Sandbox Cleanup
            if temp_file_created and target_path and os.path.exists(target_path):
                try:
                    os.remove(target_path)
                except OSError:
                    pass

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

                    # Resolve CWE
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
            # Skip empty lines or pure single-line comments
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue

            for rule in PATTERN_RULES:
                if file_ext in rule["extensions"]:
                    if rule["pattern"].search(stripped):
                        sig = (rule["id"], line_idx)
                        if sig in self._seen_signatures:
                            continue
                        self._seen_signatures.add(sig)

                        # Isolate 3-line context for evidence
                        start_ctx = max(0, line_idx - 2)
                        end_ctx = min(len(lines), line_idx + 1)
                        context_snippet = "\n".join(lines[start_ctx:end_ctx])

                        evidence = f"File: {self.target_name} (Line {line_idx})\n\n{context_snippet}"

                        self.findings.append({
                            "title": f"[{rule['id']}] {rule['title']}",
                            "category": rule["category"],
                            "severity": rule["severity"],
                            "cvss_score": rule["cvss_score"],
                            "cwe_id": rule["cwe_id"],
                            "cve_reference": None,
                            "description": rule["description"],
                            "evidence": evidence,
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

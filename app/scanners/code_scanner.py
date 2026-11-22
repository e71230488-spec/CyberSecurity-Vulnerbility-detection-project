"""
SecureScan AI - Static Application Security Testing (SAST) Engine
==================================================================
Performs AST-level source code inspection of Python applications using Bandit:
1. Syntax pre-validation via Python's native ast.parse().
2. AST security linting detecting CWE-89 (SQLi), CWE-78 (OS Command Injection),
   CWE-798 (Hardcoded Credentials), CWE-502 (Insecure Deserialization), etc.
3. Accurate code evidence capture with line ranges and snippet isolation.
4. CVSS v3 score calculation and actionable remediation generation.
5. Ephemeral sandbox management: safe creation and guaranteed teardown of temp files.
"""

import ast
import json
import os
import subprocess
import sys
import tempfile
import time

# Standard Remediation Guidance Knowledge Base mapped by Bandit Test ID / CWE
REMEDIATION_GUIDE = {
    "B608": (
        "SQL Injection (CWE-89): Avoid concatenating user input directly into SQL query strings. "
        "Use parameterized queries with placeholders (e.g., cursor.execute('SELECT * FROM tbl WHERE id = ?', (val,))) "
        "or leverage an ORM like SQLAlchemy."
    ),
    "B602": (
        "OS Command Injection (CWE-78): Avoid invoking subprocess with shell=True. "
        "Pass command arguments as a validated list (e.g., subprocess.run(['ping', '-c', '1', target])) "
        "or sanitize arguments using shlex.quote()."
    ),
    "B601": (
        "OS Command Injection (CWE-78): Direct shell execution via os.system or popen. "
        "Refactor to use subprocess.run() without shell invocation."
    ),
    "B105": (
        "Hardcoded Password (CWE-798): Remove plaintext cryptographic keys and passwords from source files. "
        "Load secrets securely at runtime from environment variables via os.getenv() or a secret management vault."
    ),
    "B106": (
        "Hardcoded Password in Function Argument (CWE-798): Do not supply hardcoded passwords in default parameters. "
        "Retrieve credentials dynamically from secure configuration stores."
    ),
    "B107": (
        "Hardcoded Password Default (CWE-798): Hardcoded secret detected in class or function signature. "
        "Store sensitive tokens externally."
    ),
    "B301": (
        "Insecure Deserialization (CWE-502): The pickle module is unsafe against untrusted data and can cause arbitrary code execution. "
        "Use safer serialization formats such as JSON or Protocol Buffers."
    ),
    "B302": (
        "Insecure Deserialization (CWE-502): Use of marshal or shelve on untrusted inputs risks code execution. "
        "Replace with json or msgpack."
    ),
    "B307": (
        "Dynamic Code Execution (CWE-95): Use of eval() executes arbitrary Python statements. "
        "Replace with ast.literal_eval() for parsing data structures or refactor to static dispatch tables."
    ),
    "B102": (
        "Dynamic Code Execution (CWE-95): Use of exec() executes arbitrary code strings. "
        "Avoid dynamic code generation."
    ),
    "B501": (
        "Improper Certificate Validation (CWE-295): Setting verify=False disables TLS certificate validation. "
        "Enable certificate verification (verify=True) to defend against Man-in-the-Middle (MitM) attacks."
    ),
    "B506": (
        "Unsafe YAML Load (CWE-20): yaml.load() without SafeLoader allows instantiation of arbitrary Python objects. "
        "Use yaml.safe_load() instead."
    ),
    "B201": (
        "Flask Debug Mode Enabled (CWE-489): Running Flask with debug=True in production exposes the interactive Werkzeug PIN console. "
        "Ensure debug=False is enforced in production environments."
    ),
}

# CVSS Score Baseline by CWE & Bandit Test ID
CVSS_WEIGHTS = {
    "B608": 8.9,  # SQL Injection
    "B602": 9.8,  # Command Injection (shell=True)
    "B601": 9.8,  # Command Injection (system)
    "B301": 9.8,  # Insecure Pickle Deserialization
    "B307": 9.8,  # eval()
    "B102": 9.8,  # exec()
    "B105": 7.4,  # Hardcoded password
    "B106": 7.4,
    "B107": 7.4,
    "B501": 7.5,  # Certificate check disabled
    "B506": 8.5,  # Unsafe YAML
    "B201": 7.5,  # Flask debug mode
}


class CodeSecurityScanner:
    """
    Static Application Security Testing (SAST) engine for Python source code.
    Analyzes Python files and code snippets using Abstract Syntax Tree inspection.
    """

    def __init__(self, code_content: str = None, file_path: str = None, target_name: str = "Source Code Snippet"):
        self.code_content = code_content
        self.file_path = file_path
        self.target_name = target_name
        self.findings = []

    def audit(self) -> dict:
        """
        Execute static code analysis against the specified Python source.

        Returns:
            dict: Standardized scanner results dictionary matching SecureScan AI schema.
        """
        start_time = time.time()
        temp_file_created = False
        target_path = None

        try:
            # 1. Input Processing & Ephemeral Sandbox Creation
            if self.code_content:
                # Syntax validation: parse AST to detect syntax errors before launching Bandit
                try:
                    ast.parse(self.code_content)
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

                # Write source snippet to secure temporary file
                with tempfile.NamedTemporaryFile(
                    suffix=".py",
                    mode="w",
                    encoding="utf-8",
                    delete=False,
                ) as temp_f:
                    temp_f.write(self.code_content)
                    target_path = temp_f.name
                    temp_file_created = True
            elif self.file_path and os.path.exists(self.file_path):
                target_path = self.file_path
            else:
                return {
                    "target": self.target_name,
                    "status": "failed",
                    "error": "No valid source code content or file path provided for static analysis.",
                    "risk_score": 0.0,
                    "overall_severity": "Info",
                    "vulnerabilities": [],
                    "summary": {},
                }

            # 2. Execute Bandit via Subprocess
            bandit_cmd = [
                sys.executable,
                "-m",
                "bandit",
                "-f",
                "json",
                "-q",
                target_path,
            ]

            process = subprocess.run(
                bandit_cmd,
                capture_output=True,
                text=True,
                timeout=30,
            )

            # Bandit returns 0 (no issues) or 1 (issues identified)
            raw_output = process.stdout
            if not raw_output and process.stderr:
                return {
                    "target": self.target_name,
                    "status": "failed",
                    "error": f"Bandit execution error: {process.stderr[:200]}",
                    "risk_score": 0.0,
                    "overall_severity": "Info",
                    "vulnerabilities": [],
                    "summary": {},
                }

            try:
                bandit_data = json.loads(raw_output) if raw_output else {"results": []}
            except json.JSONDecodeError:
                bandit_data = {"results": []}

            # 3. Transform Bandit Issues into Normalized Vulnerabilities
            raw_results = bandit_data.get("results", [])
            for item in raw_results:
                test_id = item.get("test_id", "UNKNOWN")
                bandit_sev = item.get("issue_severity", "LOW").upper()
                bandit_conf = item.get("issue_confidence", "MEDIUM").upper()

                # Severity mapping
                if bandit_sev == "HIGH":
                    severity = "Critical" if test_id in ("B602", "B601", "B301", "B307", "B102") else "High"
                elif bandit_sev == "MEDIUM":
                    severity = "Medium"
                else:
                    severity = "Low"

                # CVSS calculation
                cvss_score = CVSS_WEIGHTS.get(test_id)
                if cvss_score is None:
                    cvss_score = 7.5 if severity in ("Critical", "High") else (5.0 if severity == "Medium" else 3.5)

                # CWE ID Resolution
                cwe_obj = item.get("issue_cwe", {})
                cwe_num = cwe_obj.get("id") if isinstance(cwe_obj, dict) else None
                if cwe_num:
                    cwe_id = f"CWE-{cwe_num}"
                else:
                    # Fallback mapping
                    cwe_fallbacks = {
                        "B608": "CWE-89",
                        "B602": "CWE-78",
                        "B601": "CWE-78",
                        "B105": "CWE-798",
                        "B106": "CWE-798",
                        "B107": "CWE-798",
                        "B301": "CWE-502",
                        "B307": "CWE-95",
                        "B501": "CWE-295",
                        "B506": "CWE-20",
                        "B201": "CWE-489",
                    }
                    cwe_id = cwe_fallbacks.get(test_id, "CWE-707")

                # Confidence score mapping
                conf_val = 0.95 if bandit_conf == "HIGH" else (0.75 if bandit_conf == "MEDIUM" else 0.50)

                # Format Code Evidence String
                line_no = item.get("line_number", 0)
                code_snippet = item.get("code", "").strip()
                evidence_str = f"File: {self.target_name} (Line {line_no})\n\n{code_snippet}"

                # Remediation
                remediation = REMEDIATION_GUIDE.get(
                    test_id,
                    f"Refactor the vulnerable code pattern on line {line_no} to adhere to secure coding standards.",
                )

                self.findings.append({
                    "title": f"[{test_id}] {item.get('issue_text', 'Identified Security Flaw')}",
                    "category": "Static Code Analysis (SAST)",
                    "severity": severity,
                    "cvss_score": round(cvss_score, 1),
                    "cwe_id": cwe_id,
                    "cve_reference": None,
                    "description": (
                        f"Bandit static code analyzer identified a {severity.lower()} severity security pattern "
                        f"({item.get('test_name', test_id)}) on line {line_no}. "
                        f"{item.get('issue_text', '')}"
                    ),
                    "evidence": evidence_str,
                    "remediation": remediation,
                    "ml_confidence": conf_val,
                })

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
                    "lines_analyzed": bandit_data.get("metrics", {}).get("_totals", {}).get("loc", 0),
                    "bandit_version": bandit_data.get("generated_at", ""),
                },
            }

        except subprocess.TimeoutExpired:
            return {
                "target": self.target_name,
                "status": "failed",
                "error": "Static code analysis timed out after 30 seconds.",
                "risk_score": 0.0,
                "overall_severity": "Info",
                "vulnerabilities": [],
                "summary": {},
            }
        except Exception as e:
            return {
                "target": self.target_name,
                "status": "failed",
                "error": f"Unexpected SAST engine failure: {str(e)}",
                "risk_score": 0.0,
                "overall_severity": "Info",
                "vulnerabilities": [],
                "summary": {},
            }
        finally:
            # Ephemeral Sandbox Teardown
            if temp_file_created and target_path and os.path.exists(target_path):
                try:
                    os.remove(target_path)
                except OSError:
                    pass

    def _compute_risk_score(self) -> tuple[float, str]:
        """Compute composite risk score (0.0 to 10.0) and overall threat tier."""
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

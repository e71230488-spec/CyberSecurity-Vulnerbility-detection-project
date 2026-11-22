# SecureScan AI - User Operations Manual & University Project Viva Voce Guide

**System:** SecureScan AI (Production Version 1.0.0)  
**Target Audience:** Cybersecurity Analysts, System Administrators, University Evaluators & Examination Panels  

---

# PART I: USER OPERATIONS MANUAL

## 1. System Setup & Launch

### 1.1 Prerequisites
- **Operating System:** Windows 10/11, macOS, or Ubuntu 20.04+
- **Python Runtime:** Python 3.10 to 3.12 (Tested on Python 3.12.14)
- **Virtual Environment:** Virtualenv activated (`venv`)

### 1.2 Starting the Platform
Launch the production WSGI server or local development instance from PowerShell:

```powershell
# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Run via Production Waitress WSGI Server
.\venv\Scripts\python.exe run.py
```
The server will bind to `http://127.0.0.1:5000` (or `http://localhost:5000`).

### 1.3 Default Demonstration Credentials
The database comes pre-configured with two default accounts:
- **Administrator Account:**
  - **Username/Email:** `admin` or `admin@securescan.ai`
  - **Password:** `AdminSecure2026!`
  - **Access Level:** Full administrative privileges, user management, rule configuration, and model switching.
- **Security Analyst Account:**
  - **Username/Email:** `analyst` or `analyst@securescan.ai`
  - **Password:** `AnalystSecure2026!`
  - **Access Level:** Scanner execution, report generation, scan history management.

---

## 2. Navigating the Security Features

### 2.1 Passive Website Vulnerability Scanner (`/scanners/website`)
1. Click **Website Scanner** in the sidebar.
2. Enter a target public URL (e.g., `https://example.com` or `https://httpbin.org`).
3. Click **Initiate Security Audit**.
4. The engine will evaluate:
   - Missing HTTP security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
   - Cookie security attributes (`Secure`, `HttpOnly`, `SameSite`).
   - SSL/TLS certificate validity, expiration dates, issuer, and protocol cipher suite (RFC 8996).
   - Server header information disclosure (`Server`, `X-Powered-By`).
   - Potential SQL injection indicators (database error leakage in response body, high-risk query parameter detection).
   - Potential reflected Cross-Site Scripting (XSS) parameter reflection in HTML body.
   - Safe sensitive file & directory exposure checks (`/robots.txt`, `/.env`, `/.git/HEAD`, `/server-status`).
5. Review the resulting **Target Risk Score**, **Posture Rating**, and individual vulnerability cards.

### 2.2 Static Application Security Testing (SAST) (`/scanners/code`)
1. Click **Code Analyzer (SAST)** in the sidebar.
2. Choose either:
   - **Upload File:** Select a `.py`, `.js`, `.php`, `.java`, `.html`, `.sql`, `.env`, `.json`, `.yml`, or `.yaml` file.
   - **Paste Code:** Enter source code directly into the editor across Python, JavaScript, PHP, or Java.
3. The engine performs non-intrusive static inspection:
   - Python: Bandit AST inspection + regex heuristic matching.
   - JavaScript: DOM XSS (`innerHTML`), `eval()`, `child_process.exec`, `localStorage` token storage, prototype pollution, crypto.
   - PHP: SQLi (`mysqli_query`, `pdo->query`), command injection (`shell_exec`, `system`), `unserialize()`, file inclusion (`include`/`require`), reflected XSS.
   - Java: Command injection (`Runtime.exec`, `ProcessBuilder`), JDBC SQLi (`Statement.executeQuery`), XXE (`DocumentBuilderFactory`), `ObjectInputStream.readObject()`, weak crypto (`DES`, `MD5`).
   - Secrets & Config: AWS keys, generic passwords, GitHub tokens, `DEBUG = True`, `verify = False`.
4. Review forensic evidence with line numbers, 3-line code context markers, and context-aware remediation snippets.

### 2.3 AI/ML Vulnerability Intelligence & Explainability (`/ml-analytics`)
1. Click **AI/ML Intelligence** in the sidebar.
2. Review the Multi-Model Supervised Architecture Benchmark Table comparing 4 algorithms:
   - Random Forest Classifier (Champion)
   - Decision Tree Classifier
   - Logistic Regression
   - Support Vector Machine (Linear SVC)
3. Inspect 5-Fold Cross-Validation accuracy, Macro F1-score, Precision, and Recall.
4. View the 4x4 Multi-Class Confusion Matrix (Critical, High, Medium, Low) for empirical error analysis.
5. Use the **Live Interactive Vulnerability Predictor** to enter custom vulnerability statements or code snippets and inspect real-time calibrated probability distributions and top feature token rationales.

### 2.4 3-Tier Executive Reports & Structured Data Exports (`/reports/`)
1. Click **Audit Reports** in the sidebar.
2. Access historical PDF reports with search by target entity and filter by scan type.
3. Export findings in multiple formats:
   - **Download PDF:** Professional publication-ready report formatted with ReportLab.
     - Tier 1: Website Security Assessment (OWASP Top 10 Aligned).
     - Tier 2: Source Code Security Audit (MITRE CWE Top 25 Aligned).
   - **Export CSV:** Comma-separated structured findings for SIEM, spreadsheets, or JIRA issue tracking.
   - **Export JSON:** REST-compliant JSON payload containing scan metadata and vulnerability arrays.
4. **Combined Threat Assessment (Tier 3):**
   - Click **Combined Threat Assessment** in the header.
   - Select 2 or more completed scans (e.g., website perimeter + source code repo).
   - Generate a unified organizational threat assessment report summarizing multi-asset security postures.
3. Click **Analyze Source Code**.
4. The scanner executes within an ephemeral sandbox, performing AST analysis, Bandit static analysis, and regex checks.
5. Inspect detected flaws (e.g., Command Injection CWE-78, SQL Injection CWE-89, Insecure Deserialization CWE-502).

### 2.3 Vulnerability Forensics & Remediation Knowledge Base
1. On any scan results page, click on a specific finding title or **View Forensics**.
2. Examine:
   - **CVSS v3.1 Base Score** and official Vector String.
   - **ML Confidence Score** and contributing explainability features.
   - **Insecure vs Secure Code Implementation** tabs with production-ready code patches.
   - Step-by-step mitigation checklist and MITRE/OWASP citations.

### 2.4 Scan History & Differential Comparison (`/scanners/history` & `/scanners/compare`)
1. Navigate to **Scan History**.
2. Filter scans by target keyword, scan type (`website` vs `source_code`), or severity.
3. Select any two scans and click **Compare Scans** to view:
   - Risk score delta (improved vs degraded).
   - Resolved vulnerabilities.
   - Newly introduced vulnerabilities.
   - Persistent vulnerabilities.

### 2.5 Executive PDF Report Generation (`/reports/`)
1. From any completed scan, click **Export PDF Report**.
2. A professional, multi-page ReportLab PDF will download automatically with:
   - Executive risk posture gauge and summary statistics.
   - Comprehensive technical findings table with CVSS scores.
   - Contextual code remediation guidance.
   - Two-pass page numbering ("Page X of Y").

### 2.6 Administrator Operations Console (`/admin/dashboard`)
1. Sign in as an administrator.
2. Click **Admin Console** in the sidebar.
3. View real-time system health:
   - SQLite WAL database connectivity.
   - Active Machine Learning model inference status.
   - Available disk storage space.
4. **User Governance:** Promote analysts to admin or deactivate accounts with built-in self-protection lockout guards.
5. **ML Model Registry:** View benchmark metrics and switch the active inference engine with one click.
6. **Scanner Rule Configuration:** Click **Scanner Rules** to dynamically enable or suppress individual detection modules.

---

# PART II: UNIVERSITY PROJECT VIVA VOCE DEFENSE GUIDE

### Q1: What is the core problem SecureScan AI solves?
**Answer:** SecureScan AI addresses the dual challenge of false positives in traditional static security tools and the lack of standardization in emerging AI security scanners. By coupling deterministic AST/heuristic analyzers with an academically validated CVSS v3.1 mathematical scoring engine and a leak-free Random Forest machine learning pipeline, it delivers explainable, actionable, and standardized threat intelligence.

---

### Q2: Why did you separate Web Scanning from Code Scanning?
**Answer:** They represent two complementary cybersecurity testing methodologies:
1. **Passive Web Scanning** is an external, non-intrusive DAST-like audit of a running server's exposure (headers, TLS, cookie policies, banner grabbing).
2. **SAST Code Scanning** is an internal white-box audit that analyzes the source code logic (Abstract Syntax Trees, data flow, dangerous function calls) before code is ever executed.
Combining both provides full-spectrum visibility across the application lifecycle.

---

### Q3: How does your scanner defend against Server-Side Request Forgery (SSRF)?
**Answer:** Before the passive web scanner issues any HTTP request, `validate_target_url` resolves the hostname to an IP address and verifies that the IP does not belong to loopback (`127.0.0.0/8`), RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local addresses (`169.254.0.0/16`), or cloud metadata endpoints (`169.254.169.254`). If an analyst provides a target resolving to these ranges, the scan is immediately aborted.

---

### Q4: How is your Machine Learning model trained without data leakage?
**Answer:** Data leakage is prevented by executing a stratified 80/20 train-test split **before** fitting any vectorizers or encoders. The `TfidfVectorizer` (for vulnerability text) and `OneHotEncoder` (for CWE categories) are fitted strictly on the 192 training samples. Test samples (48 records) are transformed using only the vocabulary and categories learned during training, guaranteeing zero contamination of test statistics.

---

### Q5: Which Machine Learning algorithms did you benchmark, and why did Random Forest win?
**Answer:** We evaluated four algorithms under Stratified 5-Fold Cross Validation:
1. **Random Forest ($n=150$):** $F_1 = 0.958$ (Champion)
2. **Support Vector Classifier (RBF):** $F_1 = 0.937$
3. **Logistic Regression ($C=1.0$):** $F_1 = 0.916$
4. **Decision Tree:** $F_1 = 0.895$

Random Forest won because its ensemble of de-correlated decision trees effectively handles high-dimensional, sparse TF-IDF text features combined with categorical metadata without overfitting, achieving the highest precision and recall.

---

### Q6: Does your Machine Learning model replace deterministic vulnerability detection?
**Answer:** No, absolutely not. In cybersecurity, deterministic detection is non-negotiable for ground truth. In SecureScan AI, deterministic AST/regex/header rules detect the flaw and establish the baseline CVSS v3.1 score. The ML model acts as an **assistive risk calibration layer**, providing confidence validation and minor mathematical adjustments ($\pm 0.3$) only when statistical certainty exceeds 85%.

---

### Q7: Explain your CVSS v3.1 mathematical scoring formula.
**Answer:** Our CVSS v3.1 engine calculates an Exploitability sub-score and an Impact sub-score:
- **Exploitability (0.0 to 3.9):** Evaluates Attack Vector (AV: Network vs Local), Attack Complexity (AC: Low vs High), Privileges Required (PR: None vs Low/High), and User Interaction (UI: None vs Required).
- **Impact (0.0 to 6.0):** Evaluates Confidentiality, Integrity, and Availability impact weights based on the CWE taxonomy.
- **Base Score:** $\min(10.0, \text{Impact} + \text{Exploitability})$.
The aggregate scan score uses a diminishing returns formula: highest finding base score plus sub-linear logarithmic additions for remaining vulnerabilities, ensuring a target with one Critical flaw is rated accurately without score saturation.

---

### Q8: What is Insecure Direct Object Reference (IDOR) and how does SecureScan AI prevent it?
**Answer:** IDOR (CWE-639 / OWASP A01) occurs when an application exposes a reference to an internal object (such as `/scanners/results/5` or `/reports/generate/5`) without verifying that the requesting user owns that object. SecureScan AI prevents IDOR by enforcing strict authorization checks at the database query level:
```python
if scan.user_id != current_user.id and not current_user.is_admin:
    abort(403)
```
Non-admin users attempting to access, compare, delete, or generate reports for other users' scans receive an immediate HTTP 403 Forbidden.

---

### Q9: How do you protect against Clickjacking and MIME-Sniffing?
**Answer:** In `app/__init__.py`, the `@app.after_request` hook injects strict HTTP headers on every response:
- `X-Frame-Options: SAMEORIGIN`: Prevents rendering within unauthorized `<iframe>` tags, blocking Clickjacking (CWE-1021).
- `X-Content-Type-Options: nosniff`: Instructs the browser to strictly adhere to declared MIME types, preventing MIME-type confusion attacks (CWE-430).

---

### Q10: How do you prevent log injection (CWE-117) in the Activity Log?
**Answer:** In `app/models.py`, the `ActivityLog` constructor automatically sanitizes all incoming text, replacing Carriage Return (`\r`) and Line Feed (`\n`) characters with spaces before persisting records. This prevents attackers from injecting counterfeit log entries or forging audit trails.

---

### Q11: How does your file upload sandbox prevent Remote Code Execution (RCE)?
**Answer:** When an analyst uploads a source file for SAST auditing:
1. `validate_file_upload` enforces file size limits (16 MB), extension whitelisting (`.py`), and inspects the binary header to reject compiled executables (PE, ELF, Mach-O).
2. The file is written to an ephemeral directory with a cryptographically random UUID.
3. The file is analyzed strictly through static parsers (`ast.parse`) and Bandit—it is **never executed or imported**.
4. A Python context manager with a `finally:` block guarantees the temporary file and directory are shredded and unlinked immediately upon completion.

---

### Q12: How are passwords stored and verified?
**Answer:** Passwords are never stored in plaintext. In `app/models.py`, `User.set_password()` uses Werkzeug's `generate_password_hash()` implementing modern salted hashing (scrypt / PBKDF2 with SHA-256). Password verification uses `check_password_hash()`, which performs constant-time string comparison to defend against timing side-channel attacks.

---

### Q13: What happens if an administrator tries to delete or demote their own account?
**Answer:** The administrative controller in `app/admin/routes.py` implements self-protection lockout guards:
```python
if target_user.id == current_user.id:
    flash("Action rejected: Administrators cannot alter their own role or status.", "danger")
    return redirect(url_for("admin.admin_dashboard"))
```
This ensures the platform cannot enter an orphaned state where no administrator exists.

---

### Q14: How does the application handle rate limiting and DoS attacks?
**Answer:** We integrated `Flask-Limiter` with an in-memory storage engine. Authentication routes (`/auth/login`) are limited to 10 requests per minute to prevent brute-force attacks, while scanning endpoints (`/scanners/website`, `/scanners/code`) are limited to 30 requests per minute. Exceeding the threshold triggers a custom 429 Too Many Requests response.

---

### Q15: How does the dynamic Scanner Rules Configuration work?
**Answer:** Scanner rule definitions are decoupled into `instance/scanner_rules.json`. Administrators can toggle detection categories via `/admin/rules`. The file is updated using atomic replacement (writing to a `.tmp` file and renaming), preventing partial file corruption. Scanners query this JSON at runtime to determine whether specific checks (e.g., cookie flags or command injection) should execute.

---

### Q16: How do you ensure ReportLab generates valid, multi-page PDFs with accurate page numbers?
**Answer:** We implemented a two-pass `NumberedCanvas` class that inherits from ReportLab's `canvas.Canvas`. During the first pass, ReportLab compiles the layout and records the total page count. In the second pass, the footer callback renders "Page X of Y" and the confidentiality notice, ensuring accurate page counts regardless of how many pages the report contains.

---

### Q17: What is the purpose of SQLite Write-Ahead Logging (WAL) mode?
**Answer:** Default SQLite locks the entire database file during writes. Enabling WAL mode (`PRAGMA journal_mode=WAL;`) allows concurrent readers to access the database simultaneously while a write transaction is occurring, preventing database locked errors under multi-user scanning activity.

---

### Q18: What are the key CWEs covered by your Static Code Analyzer?
**Answer:** The SAST engine covers critical vulnerabilities including:
- **CWE-78:** OS Command Injection (`os.system`, `subprocess.Popen(..., shell=True)`)
- **CWE-89:** SQL Injection (string concatenation/formatting in `execute()`)
- **CWE-95:** Arbitrary Code Execution (`eval()`, `exec()`)
- **CWE-502:** Insecure Deserialization (`pickle.loads()`, `yaml.load()`)
- **CWE-798:** Hardcoded Credentials (AWS keys, private tokens, passwords)
- **CWE-22:** Path Traversal (unvalidated file path joins)
- **CWE-327:** Broken Cryptographic Primitives (MD5, SHA1 for security hashing)

---

### Q19: What is Content Security Policy (CSP) and what policy does SecureScan AI enforce?
**Answer:** CSP is an HTTP response header that restricts the resources (scripts, styles, images) the browser is allowed to load. SecureScan AI enforces:
```http
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; connect-src 'self';
```
This blocks attackers from injecting malicious third-party scripts, defending against Stored and Reflected XSS.

---

### Q20: How does the Differential Scan Comparison calculate improvement?
**Answer:** In `app/scanners/routes.py`, `/scanners/compare` accepts two scan IDs (`scan_a` baseline and `scan_b` follow-up). It calculates:
$$\Delta\text{Risk} = \text{RiskScore}_B - \text{RiskScore}_A$$
A negative delta indicates security posture improvement. It maps vulnerabilities by title and CWE, classifying them into:
- **Resolved:** Present in A, absent in B.
- **New Findings:** Absent in A, present in B.
- **Persistent:** Present in both A and B.

---

### Q21: What is the significance of 100% test pass rate in your project?
**Answer:** It demonstrates software engineering rigor. Our 40 unit test cases cover data integrity, feature leakage prevention, ML inference calibration, CVSS mathematical formulas, IDOR authorization, file upload security, admin self-protection, and OWASP response headers. No phase was marked complete without passing automated test verification.

---

### Q22: What are the limitations of passive scanning compared to active scanning?
**Answer:** Passive scanning inspects observable artifacts (HTTP headers, cookies, TLS certificates, HTML structure) without sending hostile payloads. While non-intrusive and safe for production environments, it cannot detect server-side vulnerabilities that require payload injection (such as blind SQL injection or deep logic flaws). For code-level depth, SecureScan AI complements passive scanning with white-box SAST code analysis.

---

### Q23: Why did you choose Waitress as the production WSGI server?
**Answer:** Waitress is a pure-Python, production-quality WSGI server designed for high performance, reliability, and security across both Windows and Unix platforms. Unlike Flask's built-in development server (which is single-threaded and warns against production use), Waitress provides multi-threaded request handling, robust connection pooling, and zero platform-specific C-extension dependencies on Windows.

---

### Q24: What makes SecureScan AI novel compared to existing open-source tools?
**Answer:** Existing open-source tools like Bandit or Nikto are either purely CLI-based or focused on a single testing modality without contextual risk scoring. SecureScan AI uniquely bridges the gap by providing:
1. Unified passive web and code-level SAST analysis in one unified platform.
2. Mathematically grounded CVSS v3.1 scoring blended with explainable machine learning.
3. Code-level `# INSECURE` vs `# SECURE` remediation guidance directly within the vulnerability view.
4. Production-grade ReportLab PDF reporting and differential scan tracking.

---

### Q25: How would you scale SecureScan AI in an enterprise cloud deployment?
**Answer:** For enterprise scaling:
1. Offload long-running scans to asynchronous task queues using Celery and Redis.
2. Migrate SQLite to a managed PostgreSQL cluster with read replicas.
3. Deploy the application as Docker containers orchestrated with Kubernetes.
4. Mount shared report storage to Amazon S3 or Google Cloud Storage.
5. Integrate with CI/CD pipelines via a secure REST API key authentication layer.

---

### Q26: How does SecureScan AI achieve multi-language SAST across Python, JavaScript, PHP, and Java without executing code?
**Answer:** SecureScan AI strictly enforces a Zero-Execution Guarantee. For Python, it uses Bandit's Abstract Syntax Tree (AST) visitor alongside regex inspection. For JavaScript, PHP, and Java, it employs specialized compiled regular expression rule engines that inspect source text line-by-line. It isolates syntactic sinks (such as `innerHTML`, `document.write`, `child_process.exec`, `mysqli_query`, `unserialize`, `Runtime.getRuntime().exec`, `DocumentBuilderFactory`, and `Statement.executeQuery`). Files are processed in ephemeral temp sandboxes and deleted in `finally:` blocks.

---

### Q27: How does the web scanner identify potential SQL injection and reflected XSS without aggressive intrusive fuzzing?
**Answer:** To adhere to ethical non-destructive testing boundaries:
1. **SQL Injection:** It passively analyzes target URL query parameters and examines the HTTP response body for database engine syntax error strings (`"you have an error in your sql syntax"`, `ORA-01756`, `psqlexception`, etc.) and flags query parameter attack surface.
2. **Reflected XSS:** It checks whether query parameter values are reflected raw/unencoded inside the HTML response without HTML entity escaping.
3. **Sensitive File Exposure:** It issues safe, read-only GET requests with strict 3-second timeouts to diagnostic endpoints (`/robots.txt`, `/.env`, `/.git/HEAD`, `/server-status`) to verify public exposure.

---

### Q28: How does the AI/ML Intelligence Console provide model explainability for security findings?
**Answer:** The AI/ML Console (`/ml-analytics`) extracts feature importance and token attribution directly from the trained ColumnTransformer and model estimators. For any given vulnerability finding, it tokenizes the textual description, category, and evidence code snippet. It computes the model's calibrated probability distribution across all 4 severity classes (`Critical`, `High`, `Medium`, `Low`) and highlights the specific n-gram tokens (e.g., `subprocess`, `shell`, `password`, `key`, `exec`, `query`) that exerted the highest positive weight on the prediction.

---

### Q29: What is the 3-Tier Reporting Architecture in SecureScan AI?
**Answer:**
1. **Tier 1 (Website Security Assessment):** Focuses on perimeter defense, HTTP security headers (HSTS, CSP, XFO, MIME), TLS cipher deprecation (RFC 8996), cookie hygiene, and OWASP Top 10 web risk alignment.
2. **Tier 2 (Source Code Security Audit):** Formats forensic code snippets with line numbers, AST findings, MITRE CWE Top 25 taxonomies, and dual `# INSECURE` vs `# SECURE` remediation code blocks.
3. **Tier 3 (Combined Threat Assessment):** Allows security officers to synthesize multi-target audits (e.g. public website + backend repository) into an enterprise-wide risk posture report with consolidated high-priority vulnerabilities and cross-asset threat matrices.

---

### Q30: What is the current automated test coverage of the platform?
**Answer:** SecureScan AI has an automated test suite comprising **54 comprehensive test cases** spanning 14 test modules with a 100% pass rate (`pytest tests/`). It validates data pipelines, leakage-free stratified splitting, multi-model training, CVSS v3.1 mathematical calculations, remediation KB lookups, scan comparison/deletion, 3-tier PDF and CSV/JSON reporting, RBAC security, and multi-language SAST auditing.

---
*End of User Operations Manual & Viva Voce Guide.*

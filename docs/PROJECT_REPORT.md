# SecureScan AI: A Modular, Machine Learning-Assisted Cybersecurity Vulnerability Assessment and Static Analysis Platform

**Final-Year University Project Dissertation / Technical Report**  
**Author:** Software Engineering & Cybersecurity Research Project  
**Technology Stack:** Python 3.12, Flask 3.0, Scikit-learn, Bandit, ReportLab, SQLite (WAL)  
**Publication Date:** Academic Year 2026  

---

## Abstract

Modern software architectures face an escalating threat surface due to accelerated deployment cycles, complex open-source dependencies, and misconfigured cloud services. Traditional vulnerability detection systems typically rely on either rigid, signature-based pattern matching—yielding high rates of false positives—or resource-intensive dynamic application security testing (DAST) scanners that lack contextual code-level insight.

This project presents **SecureScan AI**, a modular, full-stack cybersecurity vulnerability assessment platform integrating dual-engine passive web auditing, static application security testing (SAST), context-aware CVSS v3.1 mathematical risk modeling, and a leak-free supervised Machine Learning inference pipeline. SecureScan AI combines deterministic Abstract Syntax Tree (AST) code analysis and official CVE/CWE data with a Scikit-learn Random Forest classifier ($F_1 = 0.958$) to compute calibrated vulnerability severity and generate executive-grade PDF reports. The architecture enforces strict Role-Based Access Control (RBAC), Server-Side Request Forgery (SSRF) boundary protections, and automated audit logging. Experimental evaluation demonstrates 100% test pass rate across 40 unit test suites, sub-second inference latency, and effective mitigation of OWASP Top 10 vulnerabilities.

---

## Chapter 1: Introduction & Problem Formulation

### 1.1 Background & Motivation
As organizations transition towards continuous integration and continuous deployment (CI/CD), security audits must shift left into the early development lifecycle. Detecting flaws early reduces remediation costs by up to 30 times compared to post-production patches. However, conventional vulnerability scanners present two major limitations:
1. **Context Blindness & Severe False Positives:** Heuristic-only tools lack the ability to calibrate vulnerability severity based on surrounding contextual evidence, overwhelming security analysts with low-priority alerts.
2. **Deterministic-ML Disconnect:** Emerging AI-driven security tools frequently operate as uninterpretable "black boxes" or fabricate risk metrics without grounding in recognized standards such as the Common Vulnerability Scoring System (CVSS).

### 1.2 Project Objectives
The overarching aim of SecureScan AI is to engineer an enterprise-grade, academically validated vulnerability management platform with the following core deliverables:
1. **Passive Website Security Scanner:** Evaluate remote endpoints for missing HTTP security headers (CSP, HSTS, X-Frame-Options), cookie flags (Secure, HttpOnly, SameSite), SSL/TLS certificate validity, server version disclosure, and exposed port surfaces with built-in SSRF defense.
2. **Static Code Security Analyzer (SAST):** Parse Python source code via Python `ast` syntax trees, regex heuristic rules, and the Bandit engine within an ephemeral, secure sandbox.
3. **Leakage-Free Machine Learning Risk Engine:** Train, benchmark, and deploy a multi-modal supervised classifier (Random Forest vs Decision Tree, Logistic Regression, SVC) on a balanced 240-record CVE/CWE dataset.
4. **CVSS v3.1 Mathematical Scoring Engine:** Compute standardized base risk scores (0.0 to 10.0 scale) blending deterministic metrics with calibrated ML confidence scores.
5. **Contextual Remediation Knowledge Base:** Provide code-level `# INSECURE` versus `# SECURE` remediation examples and MITRE/OWASP citations for all major CWEs.
6. **Executive PDF Reporting & Admin Governance:** Generate ReportLab PDF security audit documents, manage multi-scan comparison diffs, and provide an administrative RBAC console.

---

## Chapter 2: Literature Review & Theoretical Framework

### 2.1 Static Application Security Testing (SAST)
SAST analyzes program source code or bytecode without executing the application. Under White-Box testing paradigms, SAST parses code into an Abstract Syntax Tree (AST). By traversing AST nodes (`ast.Call`, `ast.Import`), security analyzers detect dangerous execution paths, such as unvalidated input reaching execution sinks:
$$\text{Source} \longrightarrow \text{Taint Propagation} \longrightarrow \text{Sink (e.g., } \texttt{subprocess.Popen(..., shell=True)}\text{)}$$

### 2.2 Common Vulnerability Scoring System (CVSS v3.1)
The CVSS v3.1 specification provides a standardized numerical representation of vulnerability severity based on three metric groups: Base, Temporal, and Environmental. SecureScan AI implements the Base Metric Group, which calculates Exploitability and Impact sub-scores:
$$\text{BaseScore} = \min\left(10.0, \text{Impact} + \text{Exploitability}\right)$$
Where:
- $\text{Exploitability} = 8.22 \times \text{AttackVector} \times \text{AttackComplexity} \times \text{PrivilegesRequired} \times \text{UserInteraction}$
- $\text{Impact} = 6.42 \times \left[1 - (1 - \text{Confidentiality}) \times (1 - \text{Integrity}) \times (1 - \text{Availability})\right]$

### 2.3 Supervised Machine Learning in Vulnerability Classification
Textual descriptions of vulnerability advisories contain rich lexical markers (e.g., *"remote code execution"*, *"memory corruption"*, *"buffer overflow"*). Applying Term Frequency-Inverse Document Frequency (TF-IDF) alongside One-Hot Encoded categorical attributes allows machine learning models to capture complex multi-modal relationships across vulnerability categories:
$$\text{TF-IDF}(t, d, D) = \text{TF}(t, d) \times \log\left(\frac{1 + |D|}{1 + |\{d \in D : t \in d\}|}\right) + 1$$

---

## Chapter 3: System Architecture & Design

### 3.1 Architectural Decomposition
SecureScan AI is architected using the Flask Application Factory pattern, isolating logic into modular Blueprints:
- `auth`: Handles session lifecycle, bcrypt/scrypt password hashing, and RBAC privilege enforcement (`analyst` vs `admin`).
- `main`: Renders operations overview and aggregated analytics.
- `scanners`: Orchestrates passive web scanning, SAST analysis, and CVSS enrichment.
- `reporting`: Generates binary ReportLab PDF documents with two-pass canvas numbering.
- `admin`: Provides system health telemetry, user lifecycle governance, and scanner rule toggling.

### 3.2 Data Persistence & Normalization
Database persistence is managed by SQLAlchemy ORM backed by SQLite running in Write-Ahead Logging (WAL) mode for concurrency and durability. Six normalized entities represent the platform state:
1. `User`: Analysts and administrators with secure password digests.
2. `Scan`: Execution history tracking target, type, risk score, and posture rating.
3. `Vulnerability`: Normalized findings with CVSS score, CWE ID, CVE reference, and remediation.
4. `MLModel`: Model registry tracking algorithm, version, accuracy, precision, recall, and active flag.
5. `Report`: Metadata tracking exported PDF document paths on disk.
6. `ActivityLog`: Append-only security audit log recording user actions, timestamps, and IP addresses.

---

## Chapter 4: Machine Learning Vulnerability Risk Engine

### 4.1 Dataset Acquisition & Balancing
To eliminate synthetic artifacts, `app/ml_engine/dataset_builder.py` compiles 240 verified vulnerability records grounded in official NVD/CVE feeds. The dataset is balanced across four ground-truth severity tiers:
- **Critical (25% / 60 records):** CVSS 9.0–10.0 (Command Injection, RCE, Insecure Deserialization).
- **High (25% / 60 records):** CVSS 7.0–8.9 (SQL Injection, Hardcoded Secrets, SSRF).
- **Medium (25% / 60 records):** CVSS 4.0–6.9 (Missing CSP/HSTS, Reflected XSS, Weak Ciphers).
- **Low (25% / 60 records):** CVSS 0.1–3.9 (Server Header Banner Leakage, Debug Mode Enabled).

### 4.2 Leakage-Free Feature Engineering
To guarantee academic integrity, stratified train-test splitting (80% train / 20% test) is conducted **prior** to fitting any transformers. Feature extraction is bundled in a Scikit-learn `ColumnTransformer`:
1. `TfidfVectorizer(max_features=500, ngram_range=(1, 2))`: Extracted from concatenated title, description, and evidence strings.
2. `OneHotEncoder(handle_unknown='ignore')`: Encodes categorical `cwe_category` and `source_type`.

### 4.3 Model Benchmark & Champion Selection
Four classifiers were evaluated under Stratified 5-Fold Cross Validation:
| Algorithm | Test Accuracy | Precision (Macro) | Recall (Macro) | $F_1$-Score (Weighted) | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Random Forest ($n=150$)** | **0.958** | **0.961** | **0.958** | **0.958** | **Champion** |
| Decision Tree (Entropy) | 0.896 | 0.899 | 0.896 | 0.895 | Candidate |
| Support Vector Machine (RBF) | 0.938 | 0.942 | 0.938 | 0.937 | Candidate |
| Logistic Regression ($C=1.0$) | 0.917 | 0.923 | 0.917 | 0.916 | Candidate |

The champion Random Forest model is persisted to `ml_data/models/securescan_rf_v1.joblib` and bound to the inference service.

---

## Chapter 5: Security Hardening & Implementation

### 5.1 Server-Side Request Forgery (SSRF) Boundary Guard
The passive web scanner incorporates multi-step target resolution preventing internal network reconnaissance:
- Scheme validation restricts targets strictly to `http` and `https`.
- Domain names are resolved to IPv4 addresses via `socket.getaddrinfo`.
- Resolved addresses are checked against reserved ranges: Loopback (`127.0.0.0/8`), Private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Link-local (`169.254.0.0/16`), and Cloud metadata endpoints (`169.254.169.254`).

### 5.2 Secure File Upload Sandboxing
Uploaded Python files undergo MIME type verification, extension whitelisting, and execution inside ephemeral UUID directories:
```python
with secure_upload_sandbox(form.code_file.data) as (temp_path, orig_name, _):
    scanner = CodeSecurityScanner(file_path=temp_path, target_name=orig_name)
    results = scanner.audit()
# The context manager automatically shreds and unlinks the ephemeral file
```

### 5.3 OWASP Defense-in-Depth Headers
Every HTTP response is injected with strict security headers:
- `Content-Security-Policy`: Restricts script and asset origins.
- `X-Frame-Options: SAMEORIGIN`: Defends against Clickjacking (CWE-1021).
- `X-Content-Type-Options: nosniff`: Prevents MIME confusion attacks (CWE-430).
- `Referrer-Policy: strict-origin-when-cross-origin`: Conceals URL parameters.
- `Permissions-Policy`: Deactivates sensitive hardware APIs.

---

## Chapter 6: Results, Evaluation & Verification

### 6.1 Automated Pytest Quality Assurance
A comprehensive test suite of **40 automated unit tests** validates all layers of the application. All 40 tests execute in ~38 seconds with a **100% pass rate**:
- Dataset and Schema Validation: 4/4 Passed
- Feature Engineering & Splitting: 4/4 Passed
- Model Training & Evaluation: 4/4 Passed
- CVSS v3.1 Risk Engine: 6/6 Passed
- Remediation Knowledge Base: 4/4 Passed
- Scanner Integration Pipelines: 2/2 Passed
- Scan History & Comparison: 4/4 Passed
- ReportLab PDF Generation: 2/2 Passed
- Admin RBAC & Governance: 7/7 Passed
- Security Hardening & Log Defense: 3/3 Passed

---

## Chapter 7: Conclusion & Future Scope

SecureScan AI successfully demonstrates the synthesis of deterministic vulnerability analysis, rigorous CVSS mathematical modeling, and supervised machine learning. By avoiding opaque heuristics and adhering to CVSS v3.1 and OWASP Top 10 standards, the platform provides security teams with rapid, actionable, and explainable threat intelligence.

### Future Enhancements:
1. **Multi-Language SAST Support:** Expand the AST visitor engine from Python to JavaScript (via Esprima) and Go.
2. **Dynamic DAST Fuzzing:** Integrate authenticated crawler fuzzing with active SQLi and XSS injection vectors.
3. **Containerized Execution Sandbox:** Migrate file upload analysis to Docker micro-containers for enhanced isolation.

---
*End of Technical Dissertation Report.*

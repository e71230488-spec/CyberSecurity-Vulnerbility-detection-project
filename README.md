# SecureScan AI — Cybersecurity Vulnerability Detection & SAST Platform

[![GitHub Pages Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-06b6d4?style=for-the-badge&logo=github)](https://e71230488-spec.github.io/CyberSecurity-Vulnerbility-detection-project/)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0.3-000000?style=for-the-badge&logo=flask&logoColor=white)
![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-ML%20Risk%20Engine-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)

**SecureScan AI** is a modular, full-stack cybersecurity vulnerability assessment and Static Application Security Testing (SAST) platform built with **Python**, **Flask**, **SQLAlchemy**, **Bandit**, **Scikit-learn**, and **ReportLab**.

> **Live Interactive Demo (GitHub Pages):** https://e71230488-spec.github.io/CyberSecurity-Vulnerbility-detection-project/  
> *Since GitHub Pages hosts static HTML/CSS/JS only, the live link serves an interactive client-side Demo Mode featuring the Operations Dashboard, SSRF-guarded Website Auditor simulation, real client-side Multi-Language SAST rule engine, AI/ML Benchmark & Predictor Console, and JSON/CSV/Printable Report exports. Run the Flask server locally for full Bandit AST scanning, SQLite WAL persistence, and ReportLab PDF generation.*

---

## Key Features

- **Passive Website Security Scanner (DAST):** Evaluates HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`), cookie flags (`Secure`, `HttpOnly`, `SameSite`), TLS/SSL posture, and server banner disclosure with built-in **SSRF boundary protection** (blocking loopback, RFC1918 private subnets, and cloud metadata IPs).
- **Multi-Language SAST Analyzer:** Parses source code using Python AST analysis, Bandit, and regex heuristic rules to detect Command Injection (`CWE-78`), SQL Injection (`CWE-89`), Insecure Deserialization (`CWE-502`), Hardcoded Secrets (`CWE-798`), XSS (`CWE-79`), and weak cryptography (`CWE-327`) with `# INSECURE` vs `# SECURE` remediation examples.
- **Supervised Machine Learning Risk Engine:** Leakage-free Scikit-learn pipeline (`TF-IDF` + `OneHotEncoder`) benchmarking **Random Forest**, **Decision Tree**, **Logistic Regression**, and **SVM** across 240 balanced CVE/CWE records (`ml_data/models/evaluation_metrics.json`).
- **CVSS v3.1 Scoring & 3-Tier Reporting:** Standardized CVSS risk calculation, **ReportLab PDF** audit report generation, CSV/JSON export, and scan diff comparison.
- **Role-Based Access Control (RBAC) & Security Hardening:** Flask-Login authentication, CSRF protection, rate limiting (`Flask-Limiter`), secure upload sandboxing, and append-only audit logging.

---

## Project Structure

```text
├── app/
│   ├── admin/            # RBAC admin console & rule management
│   ├── auth/             # Authentication, registration & profile routes
│   ├── main/             # Operations dashboard & AI/ML intelligence views
│   ├── reporting/        # ReportLab PDF, JSON & CSV export engine
│   ├── scanners/         # Passive Web DAST, Multi-Language SAST & CVSS calculator
│   ├── static/           # Cybersecurity Operations CSS & Chart.js controllers
│   ├── templates/        # Jinja2 UI templates
│   └── ml_engine/        # Dataset builder, leakage-free trainer & inference engine
├── demo_site/            # Static GitHub Pages Interactive Demo Mode
├── docs/                 # Dissertation report, Mermaid diagrams, test cases & viva guide
├── ml_data/              # Raw/processed CVE datasets & trained model artifacts
├── tests/                # 54 automated pytest unit & route tests
├── config.py             # Environment-aware Flask configuration
├── requirements.txt      # Python dependencies
├── run.py                # Application entrypoint (Flask / Waitress)
└── seed_admin.py         # Admin account bootstrapper
```

---

## Local Setup (Full Flask + ML + PDF Backend)

1. **Clone the repository**
   ```bash
   git clone https://github.com/e71230488-spec/CyberSecurity-Vulnerbility-detection-project.git
   cd CyberSecurity-Vulnerbility-detection-project
   ```

2. **Create and activate a virtual environment**
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # Linux/macOS:
   source venv/bin/activate
   ```

3. **Install dependencies & configure environment**
   ```bash
   pip install -r requirements.txt
   cp .env.example .env
   ```

4. **Initialize database & run tests**
   ```bash
   python seed_admin.py
   python -m pytest -q
   ```

5. **Start the server**
   ```bash
   python run.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

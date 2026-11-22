# SecureScan AI - Technical Architecture & Sequence Diagrams

This document contains Mermaid diagrams illustrating the architectural components, security boundaries, scanning pipelines, and machine learning inference workflows of **SecureScan AI**.

---

## 1. High-Level System Architecture

```mermaid
graph TD
    User["Security Analyst / Administrator"] -->|HTTPS / Port 5000| NGINX["Waitress WSGI Server / Reverse Proxy"]
    NGINX -->|HTTP Session + CSRF| FlaskApp["SecureScan AI Core (Flask 3.0)"]
    
    subgraph Presentation & Controller Layer
        FlaskApp --> AuthBP["Auth Blueprint (RBAC)"]
        FlaskApp --> MainBP["Main Dashboard"]
        FlaskApp --> ScannerBP["Scanners Blueprint"]
        FlaskApp --> ReportBP["Reporting Blueprint"]
        FlaskApp --> AdminBP["Admin Control Blueprint"]
    end

    subgraph Core Detection & Risk Engines
        ScannerBP --> WebScanner["Passive Web Scanner (SSRF Guard)"]
        ScannerBP --> CodeScanner["Static Code Analyzer (AST + Bandit)"]
        ScannerBP --> RiskEngine["CVSS v3.1 Risk Scoring Engine"]
        ScannerBP --> RemediationKB["Contextual Remediation KB"]
    end

    subgraph Machine Learning Pipeline
        RiskEngine --> MLPredictor["ML Inference Service (Predictor)"]
        MLPredictor --> ScikitPipeline["Random Forest Pipeline (TF-IDF + OHE)"]
    end

    subgraph Data & Persistence Layer
        FlaskApp --> SQLiteDB[("SQLite 3 DB (WAL Engine)")]
        ReportBP --> ReportLabEngine["ReportLab 4.2 PDF Generator"]
        AdminBP --> RuleConfig["scanner_rules.json (Atomic File)"]
        ReportLabEngine --> PDFStorage["instance/reports/ (*.pdf)"]
    end
```

---

## 2. Passive Web Security Scanner Sequence Flow

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Security Analyst
    participant Route as Scanners Route (/scanners/website)
    participant SSRF as SSRF Boundary Guard
    participant Engine as WebSecurityScanner
    participant Target as External Target Web Server
    participant Risk as RiskEngine & MLPredictor
    participant DB as SQLite Database

    Analyst->>Route: Submit target URL (e.g. https://example.com)
    Route->>SSRF: validate_target_url(target)
    alt Target resolves to RFC 1918 / Loopback / Metadata IP
        SSRF-->>Route: SSRF Violation Error
        Route-->>Analyst: Flash rejection: Target in prohibited subnet
    else Target is legitimate public host
        SSRF-->>Route: Validation Approved
        Route->>Engine: audit()
        Engine->>Target: HTTP GET / HEAD with Security Headers check
        Target-->>Engine: HTTP Response Headers
        Engine->>Target: SSL/TLS Handshake evaluation
        Target-->>Engine: Certificate details & Cipher suite
        Engine->>Target: Passive port accessibility probe (80, 443, 8080, 8443)
        Engine-->>Route: Raw Vulnerability List
        Route->>Risk: process_and_enrich_findings(raw_findings)
        Risk->>Risk: Compute CVSS v3.1 base score + ML confidence
        Risk-->>Route: Enriched findings with Remediation guidance
        Route->>DB: Persist Scan and Vulnerability models
        Route->>DB: Insert ActivityLog (SCAN_INITIATED)
        Route-->>Analyst: Render detailed scan results view
    end
```

---

## 3. Static Application Security Testing (SAST) Sequence Flow

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Security Analyst
    participant Route as Scanners Route (/scanners/code)
    participant Validator as File Upload Validator
    participant Sandbox as Secure Upload Sandbox
    participant SAST as CodeSecurityScanner
    participant Bandit as Bandit Static Analyzer
    participant DB as SQLite Database

    Analyst->>Route: Upload Python script or enter code snippet
    Route->>Validator: validate_file_upload(file)
    alt Binary executable / Disallowed extension / File > 16MB
        Validator-->>Route: Validation Error
        Route-->>Analyst: Rejection: Insecure file format
    else Valid source code file
        Validator-->>Route: File Validated
        Route->>Sandbox: secure_upload_sandbox(file)
        activate Sandbox
        Sandbox->>Sandbox: Create ephemeral UUID workspace
        Route->>SAST: CodeSecurityScanner(temp_path)
        SAST->>SAST: AST Visitor (detect os.system, eval, pickle, raw SQL)
        SAST->>Bandit: Execute Bandit subprocess against sandbox path
        Bandit-->>SAST: Parsed CWE findings
        SAST-->>Route: Aggregate Vulnerability findings
        Sandbox->>Sandbox: finally: Shred and delete temporary files
        deactivate Sandbox
        Route->>DB: Persist Scan, Vulnerabilities, and ActivityLog
        Route-->>Analyst: Redirect to interactive scan report
    end
```

---

## 4. Machine Learning Training & Inference Architecture

```mermaid
flowchart TD
    RawData["240 Ground-Truth CVE/CWE Records (ml_data/raw/)"] --> CleanData["Dataset Builder & Sanitization"]
    CleanData --> ProcessedCSV["Clean Dataset (vulnerabilities_clean.csv)"]
    
    ProcessedCSV --> StratSplit["Stratified Train/Test Split (80% Train / 20% Test)"]
    
    subgraph Feature Engineering (ColumnTransformer)
        StratSplit -->|Vulnerability Text| TFIDF["TF-IDF Vectorizer (Unigrams + Bigrams, 500 features)"]
        StratSplit -->|Categorical Metadata| OHE["One-Hot Encoder (CWE Category, Source Type)"]
    end
    
    TFIDF --> FeatureMatrix["Sparse Feature Matrix X"]
    OHE --> FeatureMatrix
    
    subgraph Cross-Validation & Benchmark
        FeatureMatrix --> RF["Random Forest (Champion: F1 = 0.958)"]
        FeatureMatrix --> DT["Decision Tree"]
        FeatureMatrix --> LR["Logistic Regression"]
        FeatureMatrix --> SVC["Support Vector Classifier"]
    end
    
    RF --> PipelineJoblib["Trained Pipeline Artifact (securescan_rf_v1.joblib)"]
    PipelineJoblib --> DBModel["Register in SQLite ml_models Table"]
    
    subgraph Runtime Inference Service
        LiveFinding["Live Scanner Finding"] --> PrepareSample["Single-Sample Feature Vector"]
        PrepareSample --> Predictor["Predictor Engine (load_model_pipeline)"]
        PipelineJoblib -.-> Predictor
        Predictor --> Prediction["Predicted Severity + Calibrated Confidence"]
        Predictor --> GiniExplain["Top Gini Feature Weights (Explainability)"]
    end
```

---

## 5. Database Entity-Relationship (ER) Schema

```mermaid
erDiagram
    User ||--o{ Scan : "initiates"
    User ||--o{ Report : "downloads"
    User ||--o{ ActivityLog : "triggers"
    Scan ||--|{ Vulnerability : "contains"
    Scan ||--o{ Report : "generates"

    User {
        int id PK
        string username UK
        string email UK
        string password_hash
        string role
        boolean is_active
        datetime created_at
        datetime last_login
    }

    Scan {
        int id PK
        int user_id FK
        string scan_type
        string target
        string status
        float risk_score
        string overall_severity
        datetime created_at
        datetime completed_at
    }

    Vulnerability {
        int id PK
        int scan_id FK
        string title
        string category
        string severity
        float cvss_score
        string cwe_id
        string cve_reference
        text description
        text evidence
        text remediation
        float ml_confidence
        datetime created_at
    }

    MLModel {
        int id PK
        string name UK
        string algorithm
        string version
        float accuracy
        float precision
        float recall
        float f1_score
        string file_path
        boolean is_active
        datetime trained_at
    }

    Report {
        int id PK
        int scan_id FK
        int user_id FK
        string file_path
        datetime generated_at
    }

    ActivityLog {
        int id PK
        int user_id FK
        string action
        string details
        string ip_address
        datetime timestamp
    }
```

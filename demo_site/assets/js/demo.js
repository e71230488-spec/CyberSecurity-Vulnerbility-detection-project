/**
 * SecureScan AI - Interactive GitHub Pages Demo Engine
 * ====================================================
 * Client-side simulation and real static pattern analyzer mirroring the
 * Flask + Scikit-Learn + Bandit + ReportLab SecureScan AI platform.
 */

(function () {
    "use strict";

    const STORAGE_KEY = "securescan_demo_state_v1";

    // Empirical metrics from ml_data/models/evaluation_metrics.json
    const ML_BENCHMARKS = [
        { name: "Random Forest", cv: "89.0% (±5.7%)", acc: "89.6%", prec: "0.911", rec: "0.896", f1: "0.898", active: true, accNum: 89.58, f1Num: 89.84 },
        { name: "Support Vector Machine", cv: "89.0% (±5.4%)", acc: "93.8%", prec: "0.939", rec: "0.938", f1: "0.937", active: false, accNum: 93.75, f1Num: 93.74 },
        { name: "Logistic Regression", cv: "90.1% (±4.6%)", acc: "93.8%", prec: "0.937", rec: "0.938", f1: "0.937", active: false, accNum: 93.75, f1Num: 93.66 },
        { name: "Decision Tree", cv: "90.1% (±2.6%)", acc: "91.7%", prec: "0.923", rec: "0.917", f1: "0.917", active: false, accNum: 91.67, f1Num: 91.73 },
    ];

    const CODE_PRESETS = {
        python: {
            filename: "PaymentGateway.py",
            code: `import os
import pickle
import sqlite3
import subprocess

API_SECRET = "sk_live_99482a7bc10e44f891a2"

def run_health_check(host):
    # Vulnerable to OS command injection
    return subprocess.Popen(f"ping -c 1 {host}", shell=True)

def get_user_orders(user_id):
    conn = sqlite3.connect("orders.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE user_id = '{user_id}'"
    return cursor.execute(query).fetchall()

def load_session(blob):
    return pickle.loads(blob)`
        },
        javascript: {
            filename: "profileWidget.js",
            code: `const JWT_SECRET = "super_hardcoded_secret_key_2026";

function renderBio(userInput) {
    const el = document.getElementById("bio");
    el.innerHTML = userInput; // DOM XSS risk
}

function evaluateFormula(expr) {
    return eval(expr); // Arbitrary JS execution
}`
        },
        php: {
            filename: "auth_controller.php",
            code: `<?php
$db_pass = "P@ssw0rd123!";
$id = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = " . $id;
$res = mysqli_query($conn, $sql);
echo $_GET['msg'];
shell_exec("ls -la " . $_GET['dir']);
?>`
        }
    };

    const SAST_RULES = [
        {
            id: "CWE-78",
            title: "OS Command Injection via Shell Execution",
            severity: "Critical",
            cvss: 9.8,
            confidence: 0.96,
            regex: /(subprocess\.(Popen|run|call)\s*\([^)]*shell\s*=\s*True|os\.system\s*\(|shell_exec\s*\(|Runtime\.getRuntime\(\)\.exec)/i,
            desc: "Untrusted input concatenated into shell execution allows arbitrary operating system command execution.",
            insecure: "subprocess.Popen(f\"ping -c 1 {host}\", shell=True)",
            secure: "subprocess.run([\"ping\", \"-c\", \"1\", host], shell=False, check=True)"
        },
        {
            id: "CWE-502",
            title: "Insecure Deserialization (pickle / yaml)",
            severity: "Critical",
            cvss: 9.1,
            confidence: 0.94,
            regex: /(pickle\.loads?\s*\(|yaml\.load\s*\([^)]*\)|unserialize\s*\()/i,
            desc: "Deserializing untrusted binary or YAML payloads can trigger arbitrary object instantiation and Remote Code Execution.",
            insecure: "data = pickle.loads(user_blob)",
            secure: "data = json.loads(user_blob)"
        },
        {
            id: "CWE-89",
            title: "SQL Injection via Unparameterized Query",
            severity: "High",
            cvss: 8.6,
            confidence: 0.93,
            regex: /(f["']\s*SELECT\s+.*\{|["']\s*SELECT\s+.*["']\s*(\+|\.|\bformat\b)|cursor\.execute\s*\(\s*f["']|mysqli_query\s*\([^)]*\$)/i,
            desc: "Dynamic SQL string construction allows attackers to manipulate query syntax and exfiltrate or modify database records.",
            insecure: "cursor.execute(f\"SELECT * FROM orders WHERE user_id = '{user_id}'\")",
            secure: "cursor.execute(\"SELECT * FROM orders WHERE user_id = ?\", (user_id,))"
        },
        {
            id: "CWE-798",
            title: "Hardcoded Cryptographic Secret / Credential",
            severity: "High",
            cvss: 7.5,
            confidence: 0.91,
            regex: /(API_SECRET|SECRET_KEY|JWT_SECRET|PASSWORD|DB_PASS|api_key)\s*=\s*["'][^"']{6,}["']/i,
            desc: "Embedding credentials or signing keys directly in source control exposes systems to unauthorized access.",
            insecure: "API_SECRET = \"sk_live_99482a7bc10e44f891a2\"",
            secure: "API_SECRET = os.environ.get(\"API_SECRET\")"
        },
        {
            id: "CWE-95",
            title: "Dynamic Code Evaluation (eval / exec)",
            severity: "High",
            cvss: 8.1,
            confidence: 0.89,
            regex: /\b(eval|exec)\s*\(/i,
            desc: "Evaluating dynamic strings as executable code exposes the runtime to arbitrary code injection.",
            insecure: "return eval(expr)",
            secure: "return ast.literal_eval(expr)  # or dedicated safe parser"
        },
        {
            id: "CWE-79",
            title: "Cross-Site Scripting (DOM / Reflected Sink)",
            severity: "Medium",
            cvss: 6.1,
            confidence: 0.88,
            regex: /(\.innerHTML\s*=|document\.write\s*\(|echo\s+\$_GET)/i,
            desc: "Writing unescaped user input directly into HTML DOM or response output enables script injection.",
            insecure: "el.innerHTML = userInput;",
            secure: "el.textContent = userInput;"
        },
        {
            id: "CWE-327",
            title: "Weak Cryptographic Hash Algorithm (MD5/SHA1)",
            severity: "Medium",
            cvss: 5.3,
            confidence: 0.86,
            regex: /(hashlib\.md5|hashlib\.sha1|md5\s*\(|sha1\s*\()/i,
            desc: "MD5 and SHA-1 are collision-vulnerable and unsuitable for security-sensitive integrity or password hashing.",
            insecure: "digest = hashlib.md5(token.encode()).hexdigest()",
            secure: "digest = hashlib.sha256(token.encode()).hexdigest()"
        }
    ];

    function getDefaultState() {
        return {
            nextId: 7,
            scans: [
                {
                    id: 6,
                    target: "PaymentGateway.py",
                    type: "code",
                    language: "Python",
                    riskScore: 8.9,
                    posture: "Critical Risk",
                    timestamp: "2026-11-28 07:10 UTC",
                    findings: [
                        { cwe: "CWE-78", title: "OS Command Injection via Shell Execution", severity: "Critical", cvss: 9.8, line: 10, confidence: 0.96, evidence: 'subprocess.Popen(f"ping -c 1 {host}", shell=True)', desc: SAST_RULES[0].desc, insecure: SAST_RULES[0].insecure, secure: SAST_RULES[0].secure },
                        { cwe: "CWE-502", title: "Insecure Deserialization (pickle / yaml)", severity: "Critical", cvss: 9.1, line: 19, confidence: 0.94, evidence: "return pickle.loads(blob)", desc: SAST_RULES[1].desc, insecure: SAST_RULES[1].insecure, secure: SAST_RULES[1].secure },
                        { cwe: "CWE-89", title: "SQL Injection via Unparameterized Query", severity: "High", cvss: 8.6, line: 16, confidence: 0.93, evidence: "cursor.execute(query)", desc: SAST_RULES[2].desc, insecure: SAST_RULES[2].insecure, secure: SAST_RULES[2].secure },
                        { cwe: "CWE-798", title: "Hardcoded Cryptographic Secret / Credential", severity: "High", cvss: 7.5, line: 6, confidence: 0.91, evidence: 'API_SECRET = "sk_live_99482a7bc10e44f891a2"', desc: SAST_RULES[3].desc, insecure: SAST_RULES[3].insecure, secure: SAST_RULES[3].secure }
                    ]
                },
                {
                    id: 5,
                    target: "https://vulnerable-shop.example.com",
                    type: "website",
                    language: "HTTP/TLS",
                    riskScore: 7.2,
                    posture: "High Risk",
                    timestamp: "2026-11-28 06:45 UTC",
                    findings: [
                        { cwe: "CWE-693", title: "Missing Content-Security-Policy (CSP) Header", severity: "High", cvss: 7.4, line: null, confidence: 0.92, evidence: "Response missing Content-Security-Policy header", desc: "Absence of CSP increases susceptibility to Cross-Site Scripting and unauthorized script execution.", insecure: "# No Content-Security-Policy header returned", secure: "Content-Security-Policy: default-src 'self'; script-src 'self'" },
                        { cwe: "CWE-319", title: "Missing Strict-Transport-Security (HSTS)", severity: "Medium", cvss: 5.9, line: null, confidence: 0.90, evidence: "Strict-Transport-Security header not enforced", desc: "Without HSTS, clients may be downgraded to plaintext HTTP connections.", insecure: "# Missing HSTS", secure: "Strict-Transport-Security: max-age=31536000; includeSubDomains" },
                        { cwe: "CWE-614", title: "Session Cookie Missing HttpOnly & SameSite Flags", severity: "Medium", cvss: 5.4, line: null, confidence: 0.87, evidence: "Set-Cookie: session_id=abc123; Path=/", desc: "Cookies without HttpOnly can be read via JavaScript during XSS exploitation.", insecure: "Set-Cookie: session_id=abc123; Path=/", secure: "Set-Cookie: session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax" },
                        { cwe: "CWE-200", title: "Server Technology Banner Disclosure", severity: "Low", cvss: 3.1, line: null, confidence: 0.95, evidence: "Server: Apache/2.4.49 (Ubuntu)", desc: "Exposing exact server version assists attackers in targeting known CVEs.", insecure: "Server: Apache/2.4.49 (Ubuntu)", secure: "ServerTokens Prod / ServerSignature Off" }
                    ]
                },
                {
                    id: 4,
                    target: "api_gateway.js",
                    type: "code",
                    language: "JavaScript",
                    riskScore: 6.8,
                    posture: "High Risk",
                    timestamp: "2026-11-27 19:20 UTC",
                    findings: [
                        { cwe: "CWE-95", title: "Dynamic Code Evaluation (eval)", severity: "High", cvss: 8.1, line: 9, confidence: 0.89, evidence: "return eval(expr);", desc: SAST_RULES[4].desc, insecure: SAST_RULES[4].insecure, secure: SAST_RULES[4].secure },
                        { cwe: "CWE-79", title: "DOM Cross-Site Scripting Sink (innerHTML)", severity: "Medium", cvss: 6.1, line: 5, confidence: 0.88, evidence: "el.innerHTML = userInput;", desc: SAST_RULES[5].desc, insecure: SAST_RULES[5].insecure, secure: SAST_RULES[5].secure },
                        { cwe: "CWE-798", title: "Hardcoded JWT Signing Secret", severity: "High", cvss: 7.5, line: 1, confidence: 0.91, evidence: 'const JWT_SECRET = "super_hardcoded_secret..."', desc: SAST_RULES[3].desc, insecure: SAST_RULES[3].insecure, secure: SAST_RULES[3].secure }
                    ]
                },
                {
                    id: 3,
                    target: "https://api-gateway.example.org",
                    type: "website",
                    language: "HTTP/TLS",
                    riskScore: 4.5,
                    posture: "Moderate Risk",
                    timestamp: "2026-11-27 14:05 UTC",
                    findings: [
                        { cwe: "CWE-1021", title: "Missing X-Frame-Options Clickjacking Protection", severity: "Medium", cvss: 4.7, line: null, confidence: 0.89, evidence: "X-Frame-Options header absent", desc: "Allows site framing by malicious origins in clickjacking attacks.", insecure: "# Missing X-Frame-Options", secure: "X-Frame-Options: DENY" },
                        { cwe: "CWE-693", title: "Missing X-Content-Type-Options: nosniff", severity: "Low", cvss: 3.5, line: null, confidence: 0.93, evidence: "X-Content-Type-Options not set", desc: "Browsers may MIME-sniff responses away from declared Content-Type.", insecure: "# Missing X-Content-Type-Options", secure: "X-Content-Type-Options: nosniff" }
                    ]
                },
                {
                    id: 2,
                    target: "crypto_utils.py",
                    type: "code",
                    language: "Python",
                    riskScore: 5.3,
                    posture: "Moderate Risk",
                    timestamp: "2026-11-26 11:30 UTC",
                    findings: [
                        { cwe: "CWE-327", title: "Weak Cryptographic Hash Algorithm (MD5)", severity: "Medium", cvss: 5.3, line: 12, confidence: 0.86, evidence: "hashlib.md5(token.encode()).hexdigest()", desc: SAST_RULES[6].desc, insecure: SAST_RULES[6].insecure, secure: SAST_RULES[6].secure },
                        { cwe: "CWE-78", title: "Subprocess Shell Invocation", severity: "Critical", cvss: 9.2, line: 24, confidence: 0.94, evidence: "os.system(cmd)", desc: SAST_RULES[0].desc, insecure: SAST_RULES[0].insecure, secure: SAST_RULES[0].secure }
                    ]
                },
                {
                    id: 1,
                    target: "https://hardened-bank.example.net",
                    type: "website",
                    language: "HTTP/TLS",
                    riskScore: 1.8,
                    posture: "Low Risk",
                    timestamp: "2026-11-25 09:15 UTC",
                    findings: [
                        { cwe: "CWE-200", title: "Verbose X-Powered-By Header", severity: "Low", cvss: 2.6, line: null, confidence: 0.90, evidence: "X-Powered-By: Express", desc: "Minor framework metadata leakage.", insecure: "X-Powered-By: Express", secure: "app.disable('x-powered-by')" }
                    ]
                }
            ]
        };
    }

    function loadState() {
        try {
            const raw = localStorage.getItem(STORAGE_KEY);
            if (raw) return JSON.parse(raw);
        } catch (e) { /* ignore storage errors */ }
        return getDefaultState();
    }

    function saveState() {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
        } catch (e) { /* ignore */ }
    }

    let state = loadState();
    let donutChart = null;
    let areaChart = null;
    let mlBenchChart = null;
    let currentStatsPeriod = "this_month";

    // =========================================================================
    // NAVIGATION & VIEW ROUTING
    // =========================================================================
    function switchView(viewId) {
        document.querySelectorAll(".view-section").forEach((el) => el.classList.remove("active"));
        const target = document.getElementById(`view-${viewId}`);
        if (target) target.classList.add("active");

        document.querySelectorAll(".sidebar .nav-pill-item[data-view]").forEach((nav) => {
            nav.classList.toggle("active", nav.getAttribute("data-view") === viewId);
        });

        const sidebar = document.getElementById("sidebarNav");
        if (sidebar && window.innerWidth < 992) sidebar.classList.remove("show");
        window.scrollTo({ top: 0, behavior: "smooth" });
    }

    function showToastAlert(message, type = "info") {
        const container = document.getElementById("liveAlertContainer");
        if (!container) return;
        const icon = type === "danger" ? "bi-exclamation-triangle-fill" : type === "success" ? "bi-check-circle-fill" : "bi-info-circle-fill";
        container.innerHTML = `
            <div class="alert alert-${type} alert-dismissible fade show d-flex align-items-center mb-4 shadow-sm" role="alert">
                <i class="bi ${icon} me-2"></i>
                <div>${escapeHtml(message)}</div>
                <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
            </div>`;
    }

    function escapeHtml(str) {
        return String(str ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function severityBadgeHtml(sev) {
        const map = {
            Critical: "bg-danger bg-opacity-25 text-danger border border-danger",
            High: "bg-warning bg-opacity-25 text-warning border border-warning",
            Medium: "bg-info bg-opacity-25 text-info border border-info",
            Low: "bg-success bg-opacity-25 text-success border border-success"
        };
        return `<span class="badge ${map[sev] || map.Low} px-2 py-1">${escapeHtml(sev)}</span>`;
    }

    // =========================================================================
    // DASHBOARD RENDERING
    // =========================================================================
    function computeMetrics() {
        const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
        let totalVulns = 0;
        let sumRisk = 0;

        state.scans.forEach((s) => {
            sumRisk += s.riskScore;
            s.findings.forEach((f) => {
                if (counts[f.severity] !== undefined) counts[f.severity]++;
                totalVulns++;
            });
        });

        const avgRisk = state.scans.length ? sumRisk / state.scans.length : 0;
        const securityScore = Math.max(12, Math.min(98, Math.round(100 - avgRisk * 4.5 - counts.Critical * 2)));
        return { counts, totalVulns, totalScans: state.scans.length, securityScore };
    }

    function renderDashboard() {
        const m = computeMetrics();
        document.getElementById("kpiTotalScans").textContent = m.totalScans;
        document.getElementById("kpiTotalVulns").textContent = m.totalVulns;
        document.getElementById("kpiCriticalCount").textContent = m.counts.Critical;
        document.getElementById("kpiSecurityScore").textContent = m.securityScore;
        document.getElementById("donutTotalCount").textContent = m.totalVulns;
        document.getElementById("securityGaugeVal").textContent = `${m.securityScore}%`;
        document.getElementById("owaspRiskBadge").textContent = `${m.counts.Critical + m.counts.High} High/Crit Risks`;

        const postureEl = document.getElementById("securityPostureLabel");
        postureEl.textContent = m.securityScore >= 80 ? "Strong Posture" : m.securityScore >= 60 ? "Moderate Posture" : "Action Required";
        postureEl.className = `small fw-semibold ${m.securityScore >= 80 ? "text-success" : m.securityScore >= 60 ? "text-warning" : "text-danger"}`;

        const gauge = document.getElementById("securityGaugeCircle");
        if (gauge) gauge.style.strokeDashoffset = (188 - (188 * m.securityScore) / 100).toFixed(2);

        // Severity legend
        const legendColors = { Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#10b981" };
        const legendList = document.getElementById("severityLegendList");
        legendList.innerHTML = ["Critical", "High", "Medium", "Low"].map((sev) => {
            const val = m.counts[sev];
            const pct = m.totalVulns ? Math.round((val / m.totalVulns) * 100) : 0;
            return `
                <div class="vuln-legend-item">
                    <div class="d-flex align-items-center">
                        <span class="vuln-legend-dot" style="background-color: ${legendColors[sev]};"></span>
                        <span class="text-secondary small">${sev}</span>
                    </div>
                    <span class="legend-stat-value">${val} (${pct}%)</span>
                </div>`;
        }).join("");

        // Donut chart
        const donutCtx = document.getElementById("mockupDonutChart");
        if (donutCtx && typeof Chart !== "undefined") {
            const dataArr = [m.counts.Critical, m.counts.High, m.counts.Medium, m.counts.Low];
            if (donutChart) donutChart.destroy();
            donutChart = new Chart(donutCtx, {
                type: "doughnut",
                data: {
                    labels: ["Critical", "High", "Medium", "Low"],
                    datasets: [{
                        data: m.totalVulns ? dataArr : [1, 1, 1, 1],
                        backgroundColor: ["#ef4444", "#f97316", "#eab308", "#10b981"],
                        borderColor: "#0d1424",
                        borderWidth: 3,
                        hoverOffset: 6
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: "75%",
                    plugins: { legend: { display: false } }
                }
            });
        }

        renderAreaChart();

        // Recent Activity Feed
        const actEl = document.getElementById("recentActivityList");
        actEl.innerHTML = state.scans.slice(0, 5).map((s) => {
            const icon = s.type === "website" ? "bi-globe text-info" : "bi-code-slash text-warning";
            const badgeCls = s.riskScore >= 7 ? "badge-activity-critical" : s.riskScore >= 4 ? "badge-activity-pdf" : "badge-activity-success";
            return `
                <div class="activity-item-row" style="cursor:pointer;" onclick="window.__openScanModal(${s.id})">
                    <div class="activity-left-block">
                        <div class="activity-icon-wrap"><i class="bi ${icon}"></i></div>
                        <div class="activity-text-info">${escapeHtml(s.target)} (${s.findings.length} findings)</div>
                    </div>
                    <div class="activity-right-block">
                        <span class="activity-time-str">${escapeHtml(s.timestamp)}</span>
                        <span class="badge-activity-pill ${badgeCls}">${s.riskScore.toFixed(1)} CVSS</span>
                    </div>
                </div>`;
        }).join("");
    }

    function renderAreaChart() {
        const canvas = document.getElementById("scanStatisticsAreaChart");
        if (!canvas || typeof Chart === "undefined") return;
        const webCount = state.scans.filter((s) => s.type === "website").length;
        const codeCount = state.scans.filter((s) => s.type === "code").length;

        const periodSeries = {
            this_month: { labels: ["Week 1", "Week 2", "Week 3", "Week 4"], website: [2, 4, 3, webCount + 2], code: [1, 3, 5, codeCount + 2] },
            last_3_months: { labels: ["September", "October", "November"], website: [7, 11, webCount + 8], code: [5, 9, codeCount + 10] },
            last_year: { labels: ["Q1", "Q2", "Q3", "Q4"], website: [14, 21, 19, webCount + 24], code: [11, 18, 25, codeCount + 28] }
        };
        const series = periodSeries[currentStatsPeriod];
        const ctx = canvas.getContext("2d");
        const blueGrad = ctx.createLinearGradient(0, 0, 0, 180);
        blueGrad.addColorStop(0, "rgba(14, 165, 233, 0.35)");
        blueGrad.addColorStop(1, "rgba(14, 165, 233, 0)");
        const greenGrad = ctx.createLinearGradient(0, 0, 0, 180);
        greenGrad.addColorStop(0, "rgba(16, 185, 129, 0.3)");
        greenGrad.addColorStop(1, "rgba(16, 185, 129, 0)");

        if (areaChart) areaChart.destroy();
        areaChart = new Chart(canvas, {
            type: "line",
            data: {
                labels: series.labels,
                datasets: [
                    { label: "Website Scans", data: series.website, borderColor: "#0ea5e9", backgroundColor: blueGrad, fill: true, tension: 0.4, pointRadius: 4 },
                    { label: "Code Analysis", data: series.code, borderColor: "#10b981", backgroundColor: greenGrad, fill: true, tension: 0.4, pointRadius: 4 }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    y: { beginAtZero: true, grid: { color: "rgba(255,255,255,0.05)" }, ticks: { color: "#64748b" } },
                    x: { grid: { display: false }, ticks: { color: "#94a3b8" } }
                }
            }
        });
    }

    // =========================================================================
    // INTERACTIVE WEBSITE SCANNER (WITH SSRF GUARD)
    // =========================================================================
    function isSsrfBlocked(url) {
        const lower = url.toLowerCase();
        return /(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.|10\.\d+\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(lower);
    }

    function runDemoWebsiteScan(url) {
        if (!document.getElementById("demoAuthConfirm").checked) {
            showToastAlert("Please confirm the Authorized Scanning Affirmation checkbox before scanning.", "warning");
            return;
        }
        if (isSsrfBlocked(url)) {
            document.getElementById("websiteScanResultBox").innerHTML = `
                <div class="alert alert-danger border-danger shadow-sm">
                    <h5 class="fw-bold mb-1"><i class="bi bi-shield-fill-exclamation me-2"></i>SSRF Boundary Guard Triggered</h5>
                    <p class="mb-0 small">Target <code>${escapeHtml(url)}</code> resolves to a restricted loopback, RFC1918 private subnet, or cloud metadata range (<code>169.254.169.254</code>). Scan aborted safely.</p>
                </div>`;
            return;
        }

        const isHardened = url.includes("hardened") || url.includes("bank");
        const isModerate = url.includes("api");
        const findings = isHardened
            ? [{ cwe: "CWE-200", title: "Minor Server Version Header", severity: "Low", cvss: 2.4, line: null, confidence: 0.91, evidence: "Server: nginx", desc: "Server header reveals web server vendor.", insecure: "Server: nginx/1.24", secure: "server_tokens off;" }]
            : isModerate
            ? [
                { cwe: "CWE-693", title: "Missing Content-Security-Policy (CSP)", severity: "High", cvss: 7.1, line: null, confidence: 0.92, evidence: "CSP header absent in HTTP response", desc: "Missing CSP increases XSS impact.", insecure: "# Missing CSP", secure: "Content-Security-Policy: default-src 'self'" },
                { cwe: "CWE-1021", title: "Missing X-Frame-Options Header", severity: "Medium", cvss: 4.8, line: null, confidence: 0.89, evidence: "X-Frame-Options not returned", desc: "Vulnerable to UI redressing / clickjacking.", insecure: "# Missing X-Frame-Options", secure: "X-Frame-Options: DENY" }
              ]
            : [
                { cwe: "CWE-693", title: "Missing Content-Security-Policy (CSP) Header", severity: "High", cvss: 7.4, line: null, confidence: 0.93, evidence: "Content-Security-Policy header absent", desc: "Missing CSP exposes client DOM to script injection.", insecure: "# No CSP", secure: "Content-Security-Policy: default-src 'self'" },
                { cwe: "CWE-319", title: "Missing Strict-Transport-Security (HSTS)", severity: "Medium", cvss: 5.9, line: null, confidence: 0.90, evidence: "HSTS header absent", desc: "TLS downgrade exposure on first connection.", insecure: "# Missing HSTS", secure: "Strict-Transport-Security: max-age=31536000; includeSubDomains" },
                { cwe: "CWE-614", title: "Cookie Missing Secure & HttpOnly Flags", severity: "Medium", cvss: 5.4, line: null, confidence: 0.88, evidence: "Set-Cookie: sid=demo; Path=/", desc: "Session token accessible to document.cookie.", insecure: "Set-Cookie: sid=demo; Path=/", secure: "Set-Cookie: sid=demo; Path=/; Secure; HttpOnly; SameSite=Lax" }
              ];

        const maxCvss = Math.max(...findings.map((f) => f.cvss));
        const newScan = {
            id: state.nextId++,
            target: url,
            type: "website",
            language: "HTTP/TLS",
            riskScore: maxCvss,
            posture: maxCvss >= 7 ? "High Risk" : maxCvss >= 4 ? "Moderate Risk" : "Low Risk",
            timestamp: new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC",
            findings
        };
        state.scans.unshift(newScan);
        saveState();
        refreshAllViews();
        renderScanInlineResult("websiteScanResultBox", newScan);
        showToastAlert(`Website audit completed for ${url} (${findings.length} findings).`, "success");
    }

    // =========================================================================
    // INTERACTIVE CLIENT-SIDE SAST CODE ANALYZER
    // =========================================================================
    function runDemoCodeScan(targetName, lang, codeText) {
        const lines = codeText.split(/\r?\n/);
        const findings = [];

        lines.forEach((lineText, idx) => {
            SAST_RULES.forEach((rule) => {
                if (rule.regex.test(lineText)) {
                    findings.push({
                        cwe: rule.id,
                        title: rule.title,
                        severity: rule.severity,
                        cvss: rule.cvss,
                        line: idx + 1,
                        confidence: rule.confidence,
                        evidence: lineText.trim(),
                        desc: rule.desc,
                        insecure: rule.insecure,
                        secure: rule.secure
                    });
                }
            });
        });

        const maxCvss = findings.length ? Math.max(...findings.map((f) => f.cvss)) : 0.0;
        const newScan = {
            id: state.nextId++,
            target: targetName || `snippet.${lang}`,
            type: "code",
            language: lang.charAt(0).toUpperCase() + lang.slice(1),
            riskScore: maxCvss,
            posture: maxCvss >= 9 ? "Critical Risk" : maxCvss >= 7 ? "High Risk" : maxCvss >= 4 ? "Moderate Risk" : "Clean / Low Risk",
            timestamp: new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC",
            findings
        };
        state.scans.unshift(newScan);
        saveState();
        refreshAllViews();
        renderScanInlineResult("codeScanResultBox", newScan);
        showToastAlert(`SAST analysis finished on ${newScan.target}: ${findings.length} vulnerabilities detected.`, findings.length ? "warning" : "success");
    }

    function renderScanInlineResult(containerId, scan) {
        const box = document.getElementById(containerId);
        if (!box) return;
        const findingsHtml = scan.findings.length
            ? scan.findings.map((f) => `
                <div class="p-3 rounded bg-dark border border-secondary mb-3">
                    <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mb-2">
                        <div>
                            ${severityBadgeHtml(f.severity)}
                            <span class="badge bg-dark border border-secondary text-cyan ms-1">${escapeHtml(f.cwe)}</span>
                            <strong class="text-light ms-2">${escapeHtml(f.title)}</strong>
                        </div>
                        <span class="font-monospace small text-secondary">CVSS ${f.cvss.toFixed(1)} &bull; ML Conf ${(f.confidence * 100).toFixed(0)}%${f.line ? ` &bull; Line ${f.line}` : ""}</span>
                    </div>
                    <p class="small text-secondary mb-2">${escapeHtml(f.desc)}</p>
                    <div class="p-2 rounded bg-darkest border border-secondary font-monospace small text-warning mb-2">${escapeHtml(f.evidence)}</div>
                    <div class="row g-2 small font-monospace">
                        <div class="col-md-6"><div class="p-2 rounded border border-danger bg-danger bg-opacity-10 text-danger"><strong># INSECURE:</strong><br>${escapeHtml(f.insecure)}</div></div>
                        <div class="col-md-6"><div class="p-2 rounded border border-success bg-success bg-opacity-10 text-success"><strong># SECURE:</strong><br>${escapeHtml(f.secure)}</div></div>
                    </div>
                </div>`).join("")
            : `<div class="alert alert-success mb-0"><i class="bi bi-check-circle-fill me-2"></i>No security vulnerabilities detected by SAST rules.</div>`;

        box.innerHTML = `
            <div class="card card-cyber p-4">
                <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mb-3">
                    <h5 class="fw-bold text-light mb-0"><i class="bi bi-clipboard2-pulse text-cyan me-2"></i>Scan #${scan.id} Results: ${escapeHtml(scan.target)}</h5>
                    <div class="d-flex gap-2">
                        <button class="btn btn-outline-cyan btn-sm" onclick="window.__exportScanJson(${scan.id})"><i class="bi bi-filetype-json me-1"></i>JSON</button>
                        <button class="btn btn-outline-success btn-sm" onclick="window.__openPrintableReport(${scan.id})"><i class="bi bi-printer me-1"></i>Executive Report</button>
                    </div>
                </div>
                ${findingsHtml}
            </div>`;
    }

    // =========================================================================
    // REPORTS, HISTORY & DIFF
    // =========================================================================
    function renderReportsAndHistory(filterText = "") {
        const q = filterText.trim().toLowerCase();
        const filtered = state.scans.filter((s) =>
            !q || s.target.toLowerCase().includes(q) || s.findings.some((f) => f.cwe.toLowerCase().includes(q) || f.title.toLowerCase().includes(q))
        );

        document.getElementById("reportsTableBody").innerHTML = filtered.map((s) => `
            <tr>
                <td class="font-monospace text-cyan">#RPT-${String(s.id).padStart(3, "0")}</td>
                <td class="fw-semibold text-light">${escapeHtml(s.target)}</td>
                <td><span class="badge bg-dark border border-secondary text-secondary">${s.type === "website" ? "Web DAST" : "Code SAST"}</span></td>
                <td>${s.findings.length}</td>
                <td class="font-monospace fw-bold ${s.riskScore >= 7 ? "text-danger" : s.riskScore >= 4 ? "text-warning" : "text-success"}">${s.riskScore.toFixed(1)}</td>
                <td class="text-secondary">${escapeHtml(s.timestamp)}</td>
                <td class="text-end">
                    <button class="btn btn-outline-cyan btn-sm me-1" onclick="window.__openPrintableReport(${s.id})"><i class="bi bi-file-earmark-pdf me-1"></i>Report</button>
                    <button class="btn btn-outline-secondary btn-sm me-1" onclick="window.__exportScanJson(${s.id})">JSON</button>
                    <button class="btn btn-outline-success btn-sm" onclick="window.__exportScanCsv(${s.id})">CSV</button>
                </td>
            </tr>`).join("");

        document.getElementById("historyTableBody").innerHTML = filtered.map((s) => `
            <tr>
                <td class="font-monospace text-secondary">#${s.id}</td>
                <td class="fw-semibold text-light">${escapeHtml(s.target)}</td>
                <td>${escapeHtml(s.language)}</td>
                <td class="font-monospace fw-bold">${s.riskScore.toFixed(1)}</td>
                <td>${severityBadgeHtml(s.riskScore >= 9 ? "Critical" : s.riskScore >= 7 ? "High" : s.riskScore >= 4 ? "Medium" : "Low")}</td>
                <td>${s.findings.length}</td>
                <td class="text-secondary">${escapeHtml(s.timestamp)}</td>
                <td class="text-end"><button class="btn btn-outline-cyan btn-sm" onclick="window.__openScanModal(${s.id})">Inspect</button></td>
            </tr>`).join("");

        // Diff dropdowns
        const opts = state.scans.map((s) => `<option value="${s.id}">#${s.id} — ${escapeHtml(s.target)} (${s.findings.length} findings)</option>`).join("");
        const selA = document.getElementById("diffScanA");
        const selB = document.getElementById("diffScanB");
        if (selA && selB) {
            selA.innerHTML = opts;
            selB.innerHTML = opts;
            if (state.scans.length > 1) selA.selectedIndex = 1;
        }
    }

    function runDiffCompare() {
        const idA = Number(document.getElementById("diffScanA").value);
        const idB = Number(document.getElementById("diffScanB").value);
        const scanA = state.scans.find((s) => s.id === idA);
        const scanB = state.scans.find((s) => s.id === idB);
        if (!scanA || !scanB) return;

        const keysA = new Set(scanA.findings.map((f) => `${f.cwe}:${f.title}`));
        const keysB = new Set(scanB.findings.map((f) => `${f.cwe}:${f.title}`));
        const resolved = scanA.findings.filter((f) => !keysB.has(`${f.cwe}:${f.title}`));
        const introduced = scanB.findings.filter((f) => !keysA.has(`${f.cwe}:${f.title}`));

        document.getElementById("diffOutputBox").innerHTML = `
            <div class="row g-3 small">
                <div class="col-md-6">
                    <div class="p-3 rounded bg-dark border border-success">
                        <div class="fw-bold text-success mb-2"><i class="bi bi-check-circle me-1"></i>Resolved Since Baseline (${resolved.length})</div>
                        ${resolved.length ? resolved.map((f) => `<div>&bull; <code>${escapeHtml(f.cwe)}</code> ${escapeHtml(f.title)}</div>`).join("") : '<div class="text-secondary">No resolved items between selected scans.</div>'}
                    </div>
                </div>
                <div class="col-md-6">
                    <div class="p-3 rounded bg-dark border border-danger">
                        <div class="fw-bold text-danger mb-2"><i class="bi bi-exclamation-circle me-1"></i>New / Unresolved in Current (${introduced.length})</div>
                        ${introduced.length ? introduced.map((f) => `<div>&bull; <code>${escapeHtml(f.cwe)}</code> ${escapeHtml(f.title)}</div>`).join("") : '<div class="text-secondary">No new vulnerabilities introduced.</div>'}
                    </div>
                </div>
            </div>`;
    }

    // =========================================================================
    // AI/ML INTELLIGENCE CONSOLE
    // =========================================================================
    function renderMlConsole() {
        const tbody = document.getElementById("mlBenchmarkBody");
        tbody.innerHTML = ML_BENCHMARKS.map((m) => `
            <tr class="${m.active ? "table-active" : ""}">
                <td class="fw-bold text-light">${m.active ? '<i class="bi bi-star-fill text-warning me-1"></i>' : ""}${m.name}</td>
                <td class="font-monospace text-secondary">${m.cv}</td>
                <td class="font-monospace text-light fw-semibold">${m.acc}</td>
                <td class="font-monospace text-cyan">${m.prec}</td>
                <td class="font-monospace text-cyan">${m.rec}</td>
                <td class="font-monospace text-warning fw-bold">${m.f1}</td>
            </tr>`).join("");

        const canvas = document.getElementById("mlBenchmarkChart");
        if (canvas && typeof Chart !== "undefined") {
            if (mlBenchChart) mlBenchChart.destroy();
            mlBenchChart = new Chart(canvas, {
                type: "bar",
                data: {
                    labels: ML_BENCHMARKS.map((m) => m.name),
                    datasets: [
                        { label: "Test Accuracy (%)", data: ML_BENCHMARKS.map((m) => m.accNum), backgroundColor: "#06b6d4", borderRadius: 6 },
                        { label: "Macro F1 (%)", data: ML_BENCHMARKS.map((m) => m.f1Num), backgroundColor: "#10b981", borderRadius: 6 }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: { min: 80, max: 100, grid: { color: "rgba(255,255,255,0.06)" }, ticks: { color: "#94a3b8" } },
                        x: { grid: { display: false }, ticks: { color: "#94a3b8", font: { size: 11 } } }
                    },
                    plugins: { legend: { labels: { color: "#cbd5e1" } } }
                }
            });
        }
        runMlInference();
    }

    function runMlInference() {
        const title = document.getElementById("mlInputTitle").value;
        const cat = document.getElementById("mlInputCategory").value;
        const evidence = document.getElementById("mlInputEvidence").value;
        const text = `${title} ${cat} ${evidence}`.toLowerCase();

        let probs = { Critical: 0.08, High: 0.14, Medium: 0.48, Low: 0.30 };
        const tokens = [];

        if (/(shell=true|remote code|command injection|pickle|deserializ|os\.system|rce)/.test(text)) {
            probs = { Critical: 0.87, High: 0.10, Medium: 0.02, Low: 0.01 };
            tokens.push(["shell=True / exec", 0.38], ["command injection", 0.31], ["remote execution", 0.22]);
        } else if (/(sql injection|select|cursor\.execute|hardcoded|secret|password)/.test(text)) {
            probs = { Critical: 0.16, High: 0.76, Medium: 0.06, Low: 0.02 };
            tokens.push(["sql / secret", 0.34], ["unparameterized", 0.27], ["credential leak", 0.19]);
        } else if (/(xss|csp|hsts|cookie|x-frame|innerhtml)/.test(text)) {
            probs = { Critical: 0.04, High: 0.21, Medium: 0.67, Low: 0.08 };
            tokens.push(["missing header / xss", 0.31], ["security policy", 0.22], ["client exposure", 0.15]);
        } else {
            probs = { Critical: 0.02, High: 0.08, Medium: 0.24, Low: 0.66 };
            tokens.push(["banner disclosure", 0.28], ["information leak", 0.19], ["low impact", 0.12]);
        }

        const predicted = Object.entries(probs).sort((a, b) => b[1] - a[1])[0][0];
        const conf = Math.round(probs[predicted] * 100);

        document.getElementById("mlInferenceOutput").innerHTML = `
            <h5 class="fw-bold text-light mb-2"><i class="bi bi-lightning-charge-fill text-warning me-2"></i>Inference Results &amp; Explainability</h5>
            <p class="text-secondary small mb-3">Simulated Random Forest probability calibration &amp; TF-IDF feature attributions:</p>
            <div class="p-3 bg-darkest border border-secondary rounded mb-3">
                <div class="d-flex justify-content-between align-items-center mb-2">
                    <span class="text-secondary small text-uppercase">Predicted Severity</span>
                    ${severityBadgeHtml(predicted)}
                </div>
                <div class="d-flex justify-content-between align-items-center small text-secondary">
                    <span>Model Confidence Score:</span>
                    <span class="text-cyan fw-bold font-monospace fs-6">${conf}.0%</span>
                </div>
            </div>
            <div class="mb-3">
                <div class="small fw-bold text-light mb-2">Class Probability Distribution</div>
                ${Object.entries(probs).map(([cls, p]) => `
                    <div class="mb-2 small">
                        <div class="d-flex justify-content-between text-secondary mb-1"><span>${cls}</span><span class="font-monospace">${(p * 100).toFixed(1)}%</span></div>
                        <div class="token-bar-track"><div class="token-bar-fill" style="width:${(p * 100).toFixed(1)}%"></div></div>
                    </div>`).join("")}
            </div>
            <div>
                <div class="small fw-bold text-light mb-2">Top Attributed Lexical Tokens</div>
                ${tokens.map(([tok, w]) => `
                    <div class="d-flex justify-content-between align-items-center small py-1 border-bottom border-secondary border-opacity-25">
                        <code class="text-cyan">${escapeHtml(tok)}</code>
                        <span class="font-monospace text-warning">+${w.toFixed(2)} importance</span>
                    </div>`).join("")}
            </div>`;
    }

    // =========================================================================
    // DOWNLOAD & MODAL HELPERS
    // =========================================================================
    function downloadBlob(filename, content, mime) {
        const blob = new Blob([content], { type: mime });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    }

    window.__exportScanJson = function (id) {
        const scan = state.scans.find((s) => s.id === id);
        if (scan) downloadBlob(`securescan_report_${id}.json`, JSON.stringify(scan, null, 2), "application/json");
    };

    window.__exportScanCsv = function (id) {
        const scan = state.scans.find((s) => s.id === id);
        if (!scan) return;
        const rows = [["ScanID", "Target", "CWE", "Title", "Severity", "CVSS", "Confidence", "Line", "Evidence"]];
        scan.findings.forEach((f) => rows.push([scan.id, scan.target, f.cwe, f.title, f.severity, f.cvss, f.confidence, f.line ?? "", f.evidence]));
        const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
        downloadBlob(`securescan_report_${id}.csv`, csv, "text/csv");
    };

    window.__openPrintableReport = function (id) {
        const scan = state.scans.find((s) => s.id === id);
        if (!scan) return;
        const w = window.open("", "_blank");
        if (!w) {
            showToastAlert("Popup blocked — please allow popups to preview the printable Executive Audit Report.", "warning");
            return;
        }
        w.document.write(`<!DOCTYPE html><html><head><title>SecureScan AI Audit Report #${scan.id}</title>
            <style>body{font-family:Segoe UI,Arial,sans-serif;margin:40px;color:#0f172a;}h1{color:#0e7490;margin-bottom:4px;}
            .meta{color:#475569;margin-bottom:24px;border-bottom:2px solid #e2e8f0;padding-bottom:12px;}
            .card{border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin-bottom:14px;}
            .sev{font-weight:bold;padding:2px 8px;border-radius:4px;background:#fee2e2;color:#b91c1c;}
            pre{background:#f1f5f9;padding:10px;border-radius:6px;overflow-x:auto;font-size:12px;}
            </style></head><body>
            <h1>SecureScan AI — Executive Security Audit Report</h1>
            <div class="meta"><strong>Target:</strong> ${escapeHtml(scan.target)} | <strong>Type:</strong> ${escapeHtml(scan.language)} | <strong>Max CVSS:</strong> ${scan.riskScore.toFixed(1)} | <strong>Date:</strong> ${escapeHtml(scan.timestamp)}</div>
            ${scan.findings.map((f) => `<div class="card"><div><span class="sev">${escapeHtml(f.severity)}</span> <strong>${escapeHtml(f.cwe)} — ${escapeHtml(f.title)}</strong> (CVSS ${f.cvss})</div><p>${escapeHtml(f.desc)}</p><pre>${escapeHtml(f.evidence)}</pre><p><strong>Remediation:</strong> <code>${escapeHtml(f.secure)}</code></p></div>`).join("")}
            <script>window.print();<\/script></body></html>`);
        w.document.close();
    };

    window.__openScanModal = function (id) {
        const scan = state.scans.find((s) => s.id === id);
        if (!scan) return;
        document.getElementById("modalScanTitle").textContent = `Scan #${scan.id} — ${scan.target}`;
        document.getElementById("modalScanBody").innerHTML = `
            <div class="d-flex justify-content-between align-items-center mb-3">
                <span class="text-secondary small">Engine: <strong>${escapeHtml(scan.language)}</strong> &bull; Timestamp: ${escapeHtml(scan.timestamp)}</span>
                <span class="fw-bold text-cyan font-monospace">Risk Score: ${scan.riskScore.toFixed(1)} / 10.0</span>
            </div>
            ${scan.findings.map((f) => `
                <div class="p-3 rounded bg-darkest border border-secondary mb-3">
                    <div class="d-flex justify-content-between mb-2">
                        <div>${severityBadgeHtml(f.severity)} <strong class="ms-2">${escapeHtml(f.cwe)}: ${escapeHtml(f.title)}</strong></div>
                        <span class="font-monospace small text-secondary">CVSS ${f.cvss.toFixed(1)}</span>
                    </div>
                    <p class="small text-secondary mb-2">${escapeHtml(f.desc)}</p>
                    <pre class="p-2 rounded bg-dark border border-secondary text-warning small mb-2">${escapeHtml(f.evidence)}</pre>
                    <div class="small text-success font-monospace">Fix: ${escapeHtml(f.secure)}</div>
                </div>`).join("")}`;
        new bootstrap.Modal(document.getElementById("scanDetailModal")).show();
    };

    function refreshAllViews() {
        renderDashboard();
        renderReportsAndHistory(document.getElementById("topbarSearchInput")?.value || "");
    }

    // =========================================================================
    // INITIALIZATION & EVENT LISTENERS
    // =========================================================================
    document.addEventListener("DOMContentLoaded", function () {
        // Pre-populate code editor with Python preset
        document.getElementById("demoCodeTargetName").value = CODE_PRESETS.python.filename;
        document.getElementById("demoCodeSnippet").value = CODE_PRESETS.python.code;

        // Sidebar & view navigation
        document.querySelectorAll("[data-view]").forEach((el) => {
            el.addEventListener("click", function (e) {
                e.preventDefault();
                switchView(this.getAttribute("data-view"));
            });
        });

        document.getElementById("sidebarToggle")?.addEventListener("click", function () {
            document.getElementById("sidebarNav").classList.toggle("show");
        });

        // Timeframe toggles
        document.querySelectorAll("#statsTimeframeToggles .timeframe-pill-btn").forEach((btn) => {
            btn.addEventListener("click", function () {
                document.querySelectorAll("#statsTimeframeToggles .timeframe-pill-btn").forEach((b) => b.classList.remove("active"));
                this.classList.add("active");
                currentStatsPeriod = this.getAttribute("data-period");
                renderAreaChart();
            });
        });

        // Website scanner presets & submit
        document.querySelectorAll(".web-preset").forEach((chip) => {
            chip.addEventListener("click", () => {
                document.getElementById("demoTargetUrl").value = chip.getAttribute("data-url");
            });
        });

        document.getElementById("demoWebsiteScanForm").addEventListener("submit", function (e) {
            e.preventDefault();
            runDemoWebsiteScan(document.getElementById("demoTargetUrl").value.trim());
        });

        // Code scanner presets & submit
        document.querySelectorAll(".code-preset").forEach((chip) => {
            chip.addEventListener("click", () => {
                const lang = chip.getAttribute("data-lang");
                const p = CODE_PRESETS[lang];
                document.getElementById("demoCodeLanguage").value = lang;
                document.getElementById("demoCodeTargetName").value = p.filename;
                document.getElementById("demoCodeSnippet").value = p.code;
            });
        });

        document.getElementById("demoCodeScanForm").addEventListener("submit", function (e) {
            e.preventDefault();
            runDemoCodeScan(
                document.getElementById("demoCodeTargetName").value.trim(),
                document.getElementById("demoCodeLanguage").value,
                document.getElementById("demoCodeSnippet").value
            );
        });

        // ML predictor
        document.getElementById("demoMlPredictForm").addEventListener("submit", function (e) {
            e.preventDefault();
            runMlInference();
        });

        // Search filter
        document.getElementById("topbarSearchInput")?.addEventListener("input", function () {
            renderReportsAndHistory(this.value);
        });

        // Export all buttons
        document.getElementById("exportAllJsonBtn")?.addEventListener("click", () => {
            downloadBlob("securescan_all_scans.json", JSON.stringify(state.scans, null, 2), "application/json");
        });

        document.getElementById("exportAllCsvBtn")?.addEventListener("click", () => {
            const rows = [["ScanID", "Target", "Type", "RiskScore", "FindingsCount", "Timestamp"]];
            state.scans.forEach((s) => rows.push([s.id, s.target, s.type, s.riskScore, s.findings.length, s.timestamp]));
            const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
            downloadBlob("securescan_all_scans.csv", csv, "text/csv");
        });

        // Diff button
        document.getElementById("runDiffBtn")?.addEventListener("click", runDiffCompare);

        // Reset demo
        document.getElementById("resetDemoBtn")?.addEventListener("click", () => {
            state = getDefaultState();
            saveState();
            refreshAllViews();
            document.getElementById("websiteScanResultBox").innerHTML = "";
            document.getElementById("codeScanResultBox").innerHTML = "";
            showToastAlert("Demo workspace reset to default baseline scans.", "info");
        });

        refreshAllViews();
        renderMlConsole();
        runDiffCompare();
    });
})();

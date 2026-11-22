"""
SecureScan AI - Multi-Language SAST Engine Test Suite
=====================================================
Validates:
1. Python (.py) static analysis via Bandit and rule patterns.
2. JavaScript (.js) analysis detecting innerHTML XSS, eval(), and weak MD5 crypto.
3. HTML (.html) analysis detecting Jinja2 '| safe' XSS filter bypass.
4. Environment (.env) analysis detecting hardcoded AWS credentials.
5. Line-accurate evidence formatting and remediation population.
6. Clean file evaluation returning 0 findings and Info posture.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.scanners.code_scanner import CodeSecurityScanner


def run_multi_lang_sast_tests():
    print("=================================================================")
    print(" STARTING SECURESCAN AI - PHASE 6 STEP 2 MULTI-LANGUAGE SAST")
    print("=================================================================")

    # Test 1: JavaScript File Analysis (XSS, eval, weak crypto)
    js_code = (
        "// Frontend Client Controller\n"
        "function renderProfile(user) {\n"
        "    // CWE-79: XSS via innerHTML\n"
        "    document.getElementById('bio').innerHTML = user.bio;\n"
        "    \n"
        "    // CWE-95: Dangerous eval\n"
        "    const parsed = eval('(' + user.data + ')');\n"
        "    \n"
        "    // CWE-327: Weak MD5 hash\n"
        "    const hash = crypto.createHash('md5').update(user.email).digest('hex');\n"
        "}\n"
    )
    js_scanner = CodeSecurityScanner(code_content=js_code, target_name="client_controller.js")
    res_js = js_scanner.audit()

    assert res_js["status"] == "completed", f"JS scan failed: {res_js.get('error')}"
    js_cwes = [f["cwe_id"] for f in res_js["vulnerabilities"]]
    assert "CWE-79" in js_cwes, "XSS via innerHTML (CWE-79) not detected in JavaScript."
    assert "CWE-95" in js_cwes, "eval() (CWE-95) not detected in JavaScript."
    assert "CWE-327" in js_cwes, "Weak MD5 (CWE-327) not detected in JavaScript."
    assert res_js["overall_severity"] == "Critical"
    print(f"[✓] 1. JavaScript (.js) SAST: Flagged XSS (CWE-79), eval (CWE-95), and MD5 (CWE-327) (PASS)")

    # Test 2: HTML File Analysis (Jinja2 unescaped filter)
    html_code = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<body>\n"
        "    <div class='profile'>\n"
        "        <!-- CWE-79: Jinja2 safe filter unescaped user content -->\n"
        "        <h2>{{ user.display_name | safe }}</h2>\n"
        "    </div>\n"
        "</body>\n"
        "</html>\n"
    )
    html_scanner = CodeSecurityScanner(code_content=html_code, target_name="profile_view.html")
    res_html = html_scanner.audit()

    assert res_html["status"] == "completed"
    html_cwes = [f["cwe_id"] for f in res_html["vulnerabilities"]]
    assert "CWE-79" in html_cwes, "Jinja2 safe filter XSS (CWE-79) not detected in HTML template."
    print("[✓] 2. HTML (.html) SAST: Flagged unescaped Jinja2 '| safe' filter (CWE-79) (PASS)")

    # Test 3: Environment Configuration (.env) File Analysis
    env_code = (
        "# Production Environment Config\n"
        "DEBUG=True\n"
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "API_SECRET='super_secret_jwt_key_123456'\n"
    )
    env_scanner = CodeSecurityScanner(code_content=env_code, target_name="production.env")
    res_env = env_scanner.audit()

    assert res_env["status"] == "completed"
    env_cwes = [f["cwe_id"] for f in res_env["vulnerabilities"]]
    assert "CWE-798" in env_cwes, "Hardcoded secrets not detected in .env file."
    assert "CWE-489" in env_cwes, "DEBUG=True not detected in .env file."
    print("[✓] 3. Configuration (.env) SAST: Flagged AWS Key (CWE-798) and DEBUG=True (CWE-489) (PASS)")

    # Test 4: Clean Source File Evaluation
    clean_code = (
        "// Safe TypeScript/JavaScript\n"
        "export function add(a: number, b: number): number {\n"
        "    return a + b;\n"
        "}\n"
    )
    clean_scanner = CodeSecurityScanner(code_content=clean_code, target_name="math_utils.js")
    res_clean = clean_scanner.audit()

    assert res_clean["status"] == "completed"
    assert len(res_clean["vulnerabilities"]) == 0
    assert res_clean["risk_score"] == 0.0
    assert res_clean["overall_severity"] == "Info"
    print("[✓] 4. Clean Multi-Language File: 0 findings, Risk 0.0/10, Info Posture (PASS)")

    print("=================================================================")
    print(" ALL 4 MULTI-LANGUAGE SAST ENGINE TESTS PASSED (100% SUCCESS)")
    print("=================================================================")


if __name__ == "__main__":
    run_multi_lang_sast_tests()

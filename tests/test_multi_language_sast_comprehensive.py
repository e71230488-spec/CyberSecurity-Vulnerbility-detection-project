"""
SecureScan AI - Comprehensive Multi-Language SAST Test Suite
============================================================
Validates line-accurate static analysis across:
1. Python (.py) - Bandit AST and regex checks.
2. JavaScript (.js) - DOM XSS, eval, child_process, localStorage tokens, prototype pollution, crypto.
3. PHP (.php) - SQLi (mysqli/pdo), command injection, unserialize, LFI/RFI, XSS.
4. Java (.java) - Runtime.exec, JDBC SQLi, XXE DocumentBuilderFactory, ObjectInputStream, weak crypto.
5. Context window formatting and certainty tiers.
"""

import pytest
from app.scanners.code_scanner import CodeSecurityScanner


def test_javascript_sast_comprehensive():
    """Verify JavaScript static security auditing."""
    js_source = """
    // Client API Controller
    const express = require('express');
    const app = express();
    const { exec } = require('child_process');

    app.post('/api/run', (req, res) => {
        // CWE-78: Command Injection
        exec("ping -c 1 " + req.body.host);

        // CWE-95: Dangerous eval
        eval(req.body.code);

        // CWE-79: DOM XSS
        document.getElementById('output').innerHTML = req.body.msg;

        // CWE-312: Sensitive token in localStorage
        localStorage.setItem('auth_token', req.body.token);

        // CWE-1321: Prototype Pollution
        target['__proto__'] = req.body.payload;

        // CWE-327: Weak MD5
        const h = crypto.createHash('md5').update(req.body.pwd).digest('hex');
    });
    """
    scanner = CodeSecurityScanner(code_content=js_source, target_name="ApiController.js")
    result = scanner.audit()

    assert result["status"] == "completed"
    assert result["summary"]["language_detected"] == "JavaScript"
    findings = result["vulnerabilities"]
    cwes = [f["cwe_id"] for f in findings]

    assert "CWE-78" in cwes, "Command Injection (child_process) not detected in JS."
    assert "CWE-95" in cwes, "Dangerous eval not detected in JS."
    assert "CWE-79" in cwes, "DOM XSS (innerHTML) not detected in JS."
    assert "CWE-312" in cwes, "Sensitive token in localStorage not detected in JS."
    assert "CWE-1321" in cwes, "Prototype pollution not detected in JS."
    assert "CWE-327" in cwes, "Weak MD5 not detected in JS."
    assert result["overall_severity"] == "Critical"
    assert result["risk_score"] >= 9.0


def test_php_sast_comprehensive():
    """Verify PHP static security auditing."""
    php_source = """<?php
    // User Profile Service
    $id = $_GET['id'];
    $cmd = $_POST['cmd'];

    // CWE-89: SQL Injection via mysqli_query
    $res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);

    // CWE-78: Command Injection via shell_exec
    $out = shell_exec("ping " . $cmd);

    // CWE-502: Insecure Deserialization
    $obj = unserialize($_COOKIE['session']);

    // CWE-98: Local File Inclusion
    include($_GET['page'] . '.php');

    // CWE-79: Reflected XSS
    echo $_GET['message'];

    // CWE-95: PHP eval
    eval($_POST['dynamic_code']);
    ?>"""

    scanner = CodeSecurityScanner(code_content=php_source, target_name="profile.php")
    result = scanner.audit()

    assert result["status"] == "completed"
    assert result["summary"]["language_detected"] == "PHP"
    findings = result["vulnerabilities"]
    cwes = [f["cwe_id"] for f in findings]

    assert "CWE-89" in cwes, "SQLi (mysqli_query) not detected in PHP."
    assert "CWE-78" in cwes, "Command Injection (shell_exec) not detected in PHP."
    assert "CWE-502" in cwes, "Insecure Deserialization (unserialize) not detected in PHP."
    assert "CWE-98" in cwes, "File Inclusion (include) not detected in PHP."
    assert "CWE-79" in cwes, "Reflected XSS (echo $_GET) not detected in PHP."
    assert "CWE-95" in cwes, "Dangerous eval() not detected in PHP."
    assert result["overall_severity"] == "Critical"


def test_java_sast_comprehensive():
    """Verify Java static security auditing."""
    java_source = """
    package com.securescan.app;

    import java.io.*;
    import java.sql.*;
    import javax.xml.parsers.*;
    import java.security.MessageDigest;
    import javax.crypto.Cipher;

    public class PaymentHandler {
        public void process(String userInput, InputStream xmlStream) throws Exception {
            // CWE-78: Command Injection
            Runtime.getRuntime().exec("sh -c " + userInput);

            // CWE-89: SQL Injection in JDBC
            Statement stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM tx WHERE id = '" + userInput + "'");

            // CWE-611: XXE Injection
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.parse(xmlStream);

            // CWE-502: Insecure Deserialization
            ObjectInputStream ois = new ObjectInputStream(new FileInputStream("data.ser"));
            Object data = ois.readObject();

            // CWE-327: Weak Cryptography (DES)
            Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");

            // CWE-327: Broken MD5
            MessageDigest md = MessageDigest.getInstance("MD5");
        }
    }
    """

    scanner = CodeSecurityScanner(code_content=java_source, target_name="PaymentHandler.java")
    result = scanner.audit()

    assert result["status"] == "completed"
    assert result["summary"]["language_detected"] == "Java"
    findings = result["vulnerabilities"]
    cwes = [f["cwe_id"] for f in findings]

    assert "CWE-78" in cwes, "Command Injection (Runtime.exec) not detected in Java."
    assert "CWE-89" in cwes, "SQLi (Statement.executeQuery) not detected in Java."
    assert "CWE-611" in cwes, "XXE (DocumentBuilderFactory) not detected in Java."
    assert "CWE-502" in cwes, "Insecure Deserialization (ObjectInputStream) not detected in Java."
    assert "CWE-327" in cwes, "Weak Cryptography (DES/MD5) not detected in Java."
    assert result["overall_severity"] == "Critical"


def test_context_window_and_line_accuracy():
    """Verify context snippet formatting with line numbers."""
    snippet = "line1 = 1\nline2 = 2\nAKIAIOSFODNN7EXAMPLE = 'exposed_aws_key'\nline4 = 4"
    scanner = CodeSecurityScanner(code_content=snippet, target_name="aws_config.py")
    result = scanner.audit()

    assert result["status"] == "completed"
    aws_findings = [f for f in result["vulnerabilities"] if f["cwe_id"] == "CWE-798"]
    assert len(aws_findings) >= 1
    evidence = aws_findings[0]["evidence"]
    assert "Line 3" in evidence
    assert ">    3 | AKIAIOSFODNN7EXAMPLE" in evidence

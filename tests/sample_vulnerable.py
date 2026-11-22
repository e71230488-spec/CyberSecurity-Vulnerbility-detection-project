"""
SecureScan AI - Intentionally Vulnerable Sample Script (For SAST Auditing)
========================================================================
SAFE BENCHMARK ONLY - NOT FOR EXECUTION OR PRODUCTION ENVIRONMENTS.
Contains classic Common Weakness Enumeration (CWE) code flaws:
1. CWE-89: SQL Injection via query formatting
2. CWE-78: OS Command Injection via shell=True
3. CWE-798: Hardcoded cloud credentials and passwords
4. CWE-502: Insecure pickle deserialization
5. CWE-95: Dynamic code execution via eval()
6. CWE-327: Weak MD5 cryptographic hashing
7. CWE-489: Insecure production debug flags
"""

import os
import subprocess
import sqlite3
import pickle
import hashlib

# CWE-489: Production Debug Mode Enabled
DEBUG = True

# CWE-798: Hardcoded Cloud Credentials and API Keys
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DATABASE_PASSWORD = "SuperSecretHardcodedPassword2026!"
API_TOKEN = "ghp_984572938475928347592834759283475928"


def fetch_user_record(user_id):
    # CWE-89: SQL Injection via string interpolation
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    cursor.execute(query)
    return cursor.fetchall()


def ping_diagnostics(target_host):
    # CWE-78: OS Command Injection via shell=True
    command = "ping " + target_host
    subprocess.call(command, shell=True)


def parse_user_session(serialized_blob):
    # CWE-502: Insecure Deserialization of untrusted byte stream
    return pickle.loads(serialized_blob)


def evaluate_expression(user_math):
    # CWE-95: Dynamic Code Execution via eval()
    return eval(user_math)


def generate_user_hash(email):
    # CWE-327: Use of broken MD5 cryptographic hash
    return hashlib.md5(email.encode("utf-8")).hexdigest()

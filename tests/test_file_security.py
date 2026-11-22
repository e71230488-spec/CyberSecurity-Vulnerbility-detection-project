"""
SecureScan AI - File Upload Security Validation Test Suite
==========================================================
Validates:
1. Permitted extensions (.py, .js, .html, .sql, .env, .yaml) accepted.
2. Disallowed extensions (.exe, .sh, .bin) strictly rejected.
3. Binary executables disguised as .py (MZ, ELF headers, null bytes) rejected.
4. Oversized files (> 2 MB) rejected.
5. Ephemeral sandbox context manager guarantees immediate unlinking in finally:.
"""

import io
import sys
import os
from werkzeug.datastructures import FileStorage

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.scanners.file_security import (
    validate_file_upload,
    secure_upload_sandbox,
    ALLOWED_EXTENSIONS,
)


def make_storage(filename: str, content: bytes) -> FileStorage:
    """Helper to construct in-memory FileStorage instances."""
    stream = io.BytesIO(content)
    return FileStorage(stream=stream, filename=filename)


def run_file_security_tests():
    print("=================================================================")
    print(" STARTING SECURESCAN AI - PHASE 6 STEP 1 FILE SECURITY AUDIT")
    print("=================================================================")

    # Test 1: Permitted Multi-Language Source Code Extensions
    supported_cases = [
        ("auth_controller.py", b"import os\ndef login(): pass\n"),
        ("app_client.js", b"const api = 'https://api.test';\n"),
        ("template.html", b"<html><body><h1>SecureScan</h1></body></html>\n"),
        ("schema.sql", b"CREATE TABLE users (id INT PRIMARY KEY);\n"),
        ("config.env", b"ENVIRONMENT=production\nPORT=5000\n"),
        ("pipeline.yml", b"version: '3'\nservices:\n  web:\n    image: nginx\n"),
    ]

    for fname, data in supported_cases:
        storage = make_storage(fname, data)
        valid, err, meta = validate_file_upload(storage)
        assert valid, f"Expected valid upload for {fname}, rejected with: {err}"
        assert meta["original_filename"] == fname
        assert meta["size_bytes"] == len(data)
    print(f"[✓] 1. Permitted Extensions Verified: All {len(supported_cases)} language formats accepted (PASS)")

    # Test 2: Disallowed Extensions Rejection
    blocked_cases = ["payload.exe", "exploit.sh", "firmware.bin", "library.dll", "macro.vbs"]
    for fname in blocked_cases:
        storage = make_storage(fname, b"print('malicious')")
        valid, err, _ = validate_file_upload(storage)
        assert not valid, f"Disallowed extension {fname} was not rejected!"
        assert "disallowed" in err.lower()
    print(f"[✓] 2. Extension Whitelist Enforcement: Blocked {len(blocked_cases)} forbidden file types (PASS)")

    # Test 3: Disguised Binary PE Executable (MZ Header)
    fake_py_pe = make_storage("trojan.py", b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff")
    valid, err, _ = validate_file_upload(fake_py_pe)
    assert not valid, "Failed to detect Windows PE binary header disguised as .py!"
    assert "binary executable" in err.lower()
    print("[✓] 3. Polyglot Defense (Windows PE): Blocked MZ executable disguised as .py (PASS)")

    # Test 4: Disguised Linux ELF Binary Header
    fake_py_elf = make_storage("exploit.py", b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00")
    valid, err, _ = validate_file_upload(fake_py_elf)
    assert not valid, "Failed to detect Linux ELF binary header disguised as .py!"
    assert "binary executable" in err.lower()
    print("[✓] 4. Polyglot Defense (Linux ELF): Blocked ELF binary disguised as .py (PASS)")

    # Test 5: Binary Null Byte Injection
    fake_py_nulls = make_storage("corrupted.py", b"print('hello')\x00\x00\x00some_shellcode")
    valid, err, _ = validate_file_upload(fake_py_nulls)
    assert not valid, "Failed to reject file containing binary null bytes!"
    assert "null bytes" in err.lower()
    print("[✓] 5. Null Byte Detection: Blocked shellcode binary bytes in source file (PASS)")

    # Test 6: Oversized File (> 2 MB)
    oversized_data = b"A" * (2 * 1024 * 1024 + 10)  # 2MB + 10 bytes
    oversized_storage = make_storage("large_script.py", oversized_data)
    valid, err, _ = validate_file_upload(oversized_storage)
    assert not valid, "Failed to reject oversized file!"
    assert "exceeds" in err.lower()
    print("[✓] 6. Maximum Size Guard: Blocked oversized upload exceeding 2 MB limit (PASS)")

    # Test 7: Ephemeral Sandbox Context Manager with Guaranteed Cleanup
    valid_storage = make_storage("temp_test.py", b"def test_func():\n    return 42\n")
    created_path = None
    with secure_upload_sandbox(valid_storage) as (fpath, fname, content):
        created_path = fpath
        assert os.path.exists(created_path), "Sandbox file was not created in uploads directory."
        assert "temp_test.py" in fname
        assert "def test_func():" in content

    # Verify guaranteed deletion immediately upon exiting the with block
    assert not os.path.exists(created_path), f"Sandbox file {created_path} was NOT deleted in finally: block!"
    print("[✓] 7. Ephemeral Sandbox Teardown: File created, evaluated, and unlinked in finally: (PASS)")

    print("=================================================================")
    print(" ALL 7 FILE UPLOAD SECURITY TESTS PASSED (100% SUCCESS)")
    print("=================================================================")


if __name__ == "__main__":
    run_file_security_tests()

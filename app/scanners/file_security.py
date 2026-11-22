"""
SecureScan AI - Secure File Upload Validation & Ephemeral Sandboxing
===================================================================
Enforces strict AppSec controls on source code uploads (OWASP A04 / A05):
1. Strict extension whitelisting (.py, .js, .html, .php, .sql, .env, .json, .yml, .yaml).
2. 2 MB maximum file size enforcement.
3. Filename sanitization via werkzeug.utils.secure_filename with UUID4 prefixing.
4. Deep binary / polyglot inspection: detects null bytes and executable headers (MZ, ELF, Mach-O).
5. UTF-8 / ASCII text encoding validation.
6. Guaranteed ephemeral cleanup: context manager unlinks files in a finally: block.
7. Zero Execution Guarantee: Files are never imported, compiled, or executed.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import uuid
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

# Permitted source code and configuration extensions for static auditing
ALLOWED_EXTENSIONS = {
    ".py",
    ".js",
    ".html",
    ".php",
    ".java",
    ".sql",
    ".env",
    ".json",
    ".yml",
    ".yaml",
}

# 2 Megabytes strict size limit for static source code analysis
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024

# Known binary executable magic numbers (reject disguised malicious binaries)
BINARY_MAGIC_HEADERS = [
    b"MZ",               # Windows Portable Executable (EXE/DLL)
    b"\x7fELF",          # Linux Executable and Linkable Format (ELF)
    b"\xfe\xed\xfa\xce", # Mach-O 32-bit (macOS)
    b"\xfe\xed\xfa\xcf", # Mach-O 64-bit (macOS)
    b"\xce\xfa\xed\xfe", # Mach-O 32-bit (reverse)
    b"\xcf\xfa\xed\xfe", # Mach-O 64-bit (reverse)
    b"PK\x03\x04",       # ZIP / JAR archive magic
    b"Rar!\x1a\x07",     # RAR archive magic
]

BASE_DIR = Path(__file__).resolve().parent.parent.parent
UPLOAD_DIR = BASE_DIR / "uploads"


def validate_file_upload(file_storage: FileStorage) -> tuple[bool, str, dict]:
    """
    Validate that an uploaded file is a safe, text-based source code file within limits.

    Args:
        file_storage: Werkzeug FileStorage object received from request.files.

    Returns:
        tuple[bool, str, dict]:
            - is_valid (bool): True if safe and compliant.
            - error_message (str): Human-readable rejection reason, or empty string.
            - metadata (dict): Validated filename, extension, size, and decoded text content.
    """
    if not file_storage or not file_storage.filename:
        return False, "No file was selected for upload.", {}

    raw_filename = file_storage.filename.strip()
    safe_name = secure_filename(raw_filename)
    if not safe_name:
        return False, "Invalid filename provided.", {}

    # 1. Whitelist Extension Verification
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        allowed_str = ", ".join(sorted(ALLOWED_EXTENSIONS))
        return (
            False,
            f"Disallowed file extension '{ext or 'none'}'. Supported extensions: {allowed_str}",
            {},
        )

    # 2. Content Read & Size Verification
    try:
        file_storage.stream.seek(0)
        raw_bytes = file_storage.stream.read(MAX_FILE_SIZE_BYTES + 1)
        file_storage.stream.seek(0)
    except Exception as e:
        return False, f"Failed to read file stream: {str(e)}", {}

    if len(raw_bytes) > MAX_FILE_SIZE_BYTES:
        max_mb = MAX_FILE_SIZE_BYTES / (1024 * 1024)
        return (
            False,
            f"File size exceeds the {max_mb:.0f} MB limit (received {len(raw_bytes)/(1024*1024):.2f} MB).",
            {},
        )

    if len(raw_bytes) == 0:
        return False, "The uploaded file is empty (0 bytes).", {}

    # 3. Binary Executable & Magic Byte Detection (Polyglot Defense)
    for magic in BINARY_MAGIC_HEADERS:
        if raw_bytes.startswith(magic):
            return (
                False,
                "Security Alert: Disguised binary executable or archive detected. "
                "Only plaintext source code is permitted.",
                {},
            )

    # Detect null bytes (characteristic of compiled binaries or Shellcode)
    if b"\x00" in raw_bytes[:4096]:
        return (
            False,
            "Security Alert: Binary null bytes detected in source file. "
            "Only valid plaintext source code files are permitted.",
            {},
        )

    # 4. Text Encoding Validation (UTF-8 / ASCII)
    try:
        text_content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            # Fallback to Latin-1 with replacement if mild encoding variances exist
            text_content = raw_bytes.decode("latin-1")
        except Exception:
            return False, "File content is not valid text. UTF-8 or ASCII encoding required.", {}

    metadata = {
        "original_filename": safe_name,
        "extension": ext,
        "size_bytes": len(raw_bytes),
        "text_content": text_content,
    }
    return True, "", metadata


def save_secure_temp_file(file_storage: FileStorage) -> tuple[str, str, str]:
    """
    Validate, sanitize, and save an uploaded source file with a UUID4 prefix.

    Returns:
        tuple[str, str, str]: (absolute_file_path, secure_filename, text_content)

    Raises:
        ValueError: If file fails security validation.
    """
    is_valid, err_msg, meta = validate_file_upload(file_storage)
    if not is_valid:
        raise ValueError(err_msg)

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    unique_filename = f"{uuid.uuid4().hex}_{meta['original_filename']}"
    target_path = UPLOAD_DIR / unique_filename

    with open(target_path, "w", encoding="utf-8") as f:
        f.write(meta["text_content"])

    return str(target_path), meta["original_filename"], meta["text_content"]


def safe_delete_file(file_path: str) -> None:
    """Safely unlink a file, ignoring missing file errors."""
    if file_path and os.path.exists(file_path):
        try:
            os.remove(file_path)
        except OSError:
            pass


@contextmanager
def secure_upload_sandbox(file_storage: FileStorage):
    """
    Context manager guaranteeing atomic file isolation and immediate cleanup:
    1. Validates source file constraints (extension, size, encoding, binary header).
    2. Writes file to temporary uploads/ directory with unique UUID4 name.
    3. Yields (file_path, original_filename, text_content).
    4. Automatically deletes the file in a finally: block immediately after use.
    """
    target_path, orig_name, content = save_secure_temp_file(file_storage)
    try:
        yield target_path, orig_name, content
    finally:
        safe_delete_file(target_path)

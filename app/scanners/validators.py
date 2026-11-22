"""
SecureScan AI - Target URL & SSRF Validation Security Guard
===========================================================
Defensive controls mitigating Server-Side Request Forgery (SSRF) (CWE-918):
1. Strict protocol scheme enforcement (HTTP/HTTPS only).
2. Deep DNS resolution of hostnames via socket.getaddrinfo().
3. Comprehensive IP range filtering (blocking loopback, private RFC 1918,
   link-local, multicast, cloud metadata, and reserved networks).
4. Dual-layer integration: Standalone utility function & WTForms validator.
"""

from urllib.parse import urlparse
import socket
import ipaddress
from wtforms.validators import ValidationError

# Prohibited hostnames commonly targeted in SSRF cloud exploitation
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "instance-data",
}

# Carrier-grade NAT network (RFC 6598: 100.64.0.0/10)
CARRIER_GRADE_NAT = ipaddress.ip_network("100.64.0.0/10")


def validate_target_url(raw_url: str) -> tuple[bool, str, dict]:
    """
    Validate target URL syntax and enforce strict SSRF defenses.

    Args:
        raw_url: Input target URL string from analyst form submission.

    Returns:
        tuple[bool, str, dict]:
            - is_valid (bool): True if URL is public, authorized, and safe to scan.
            - error_message (str): Human-readable security failure reason, or empty string.
            - metadata (dict): Normalized URL, scheme, hostname, and resolved public IP addresses.
    """
    if not raw_url or not isinstance(raw_url, str):
        return False, "Target URL must not be empty.", {}

    target = raw_url.strip()

    # Prepend https:// if user provided a bare domain (e.g., "example.com")
    if not target.startswith(("http://", "https://")):
        if "://" in target:
            return False, "Unsupported protocol scheme. Only HTTP and HTTPS are permitted.", {}
        target = f"https://{target}"

    try:
        parsed = urlparse(target)
    except Exception as e:
        return False, f"Malformed URL syntax: {str(e)}", {}

    # 1. Scheme Validation
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Forbidden URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted.", {}

    # 2. Hostname Validation
    hostname = parsed.hostname
    if not hostname:
        return False, "Invalid URL: missing target hostname.", {}

    hostname = hostname.lower()

    if hostname in BLOCKED_HOSTNAMES:
        return False, f"Target hostname '{hostname}' is reserved/internal and blocked for SSRF defense (CWE-918).", {}

    # Reject embedded userinfo (e.g., user:pass@host) to prevent credential leaks or parser confusion
    if parsed.username or parsed.password:
        return False, "Embedded authentication credentials in URL are prohibited.", {}

    # 3. Port Validation
    port = parsed.port
    if port is not None:
        if port < 1 or port > 65535:
            return False, f"Invalid TCP port '{port}'. Must be between 1 and 65535.", {}
        # Block common internal management ports frequently probed during SSRF
        if port in (22, 25, 3306, 5432, 6379, 11211, 27017):
            return False, f"TCP port {port} is a restricted non-web service port.", {}

    # 4. Deep DNS Resolution & IP Range SSRF Inspection
    try:
        # Resolve all IPv4 and IPv6 addresses associated with the target hostname
        resolved_info = socket.getaddrinfo(hostname, port or 80, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return False, f"DNS resolution failed: unable to resolve target hostname '{hostname}'.", {}
    except Exception as e:
        return False, f"DNS lookup encountered an unexpected error: {str(e)}", {}

    resolved_ips = []
    for entry in resolved_info:
        sockaddr = entry[4]
        ip_str = sockaddr[0]

        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"Failed to parse resolved IP address: {ip_str}", {}

        # 5. Security Boundaries Check
        # Loopback defense (127.0.0.0/8, ::1)
        if ip_obj.is_loopback:
            return False, f"Target resolves to loopback IP '{ip_str}' (SSRF defense: localhost access blocked).", {}

        # Link-local defense (169.254.0.0/16, fe80::/10 - includes AWS/cloud metadata 169.254.169.254)
        if ip_obj.is_link_local:
            return False, f"Target resolves to link-local IP '{ip_str}' (SSRF defense: cloud metadata service blocked).", {}

        # Private RFC 1918 / RFC 4193 network defense (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7)
        if ip_obj.is_private:
            return False, f"Target resolves to private network IP '{ip_str}' (SSRF defense: internal networks blocked).", {}

        # Carrier-grade NAT (100.64.0.0/10)
        if ip_obj.version == 4 and ip_obj in CARRIER_GRADE_NAT:
            return False, f"Target resolves to carrier-grade NAT IP '{ip_str}' (SSRF defense).", {}

        # Reserved / Multicast / Unspecified addresses (0.0.0.0, 224.0.0.0/4, etc.)
        if ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_unspecified:
            return False, f"Target resolves to reserved/multicast IP '{ip_str}' (SSRF defense).", {}

        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        return False, f"No valid IP addresses could be resolved for target '{hostname}'.", {}

    # Target successfully passed all SSRF boundary checks
    metadata = {
        "normalized_url": target,
        "scheme": parsed.scheme.lower(),
        "hostname": hostname,
        "port": port or (443 if parsed.scheme.lower() == "https" else 80),
        "path": parsed.path or "/",
        "resolved_ips": resolved_ips,
    }
    return True, "", metadata


class SafeTargetURL:
    """
    WTForms custom field validator enforcing SSRF boundaries.
    Raises wtforms.validators.ValidationError if URL is unsafe or invalid.
    """

    def __init__(self, message: str = None):
        self.message = message

    def __call__(self, form, field):
        is_valid, err_msg, _ = validate_target_url(field.data)
        if not is_valid:
            raise ValidationError(self.message or err_msg)

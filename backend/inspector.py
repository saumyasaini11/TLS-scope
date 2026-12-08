"""
HTTPS/TLS Certificate Inspector - Core Inspection Logic
OS, Application and Cloud Security PBL
Cross-platform compatible: Windows, macOS, Linux
"""

import socket
import ssl
import ipaddress
import re
from datetime import datetime, timezone
from typing import Dict, Any, List

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, dsa, ed25519, ed448
from cryptography.x509.oid import NameOID, ExtensionOID
import httpx
from scoring import calculate_tls_security_score, build_group13_assessment, build_plaintext_http_assessment

# Try importing certifi as a fallback CA bundle for environments with minimal OS trust stores
try:
    import certifi
    DEFAULT_CA_FILE = certifi.where()
except ImportError:
    DEFAULT_CA_FILE = None


class InspectionError(Exception):
    """Custom exception for TLS inspection failures with a clean user-facing message."""
    def __init__(self, error_type: str, message: str):
        super().__init__(message)
        self.error_type = error_type
        self.message = message


def create_verified_context() -> ssl.SSLContext:
    """
    Create a verified SSL context across Windows, macOS, and Linux.
    Falls back to certifi CA bundle if system trust store is empty or unavailable.
    """
    try:
        ctx = ssl.create_default_context()
        return ctx
    except Exception:
        if DEFAULT_CA_FILE:
            return ssl.create_default_context(cafile=DEFAULT_CA_FILE)
        raise


LOOPBACK_HOSTS = {"localhost", "localhost.localdomain", "127.0.0.1", "::1"}


def parse_target_input(raw_input: str, default_port: int = 443) -> tuple[str, int, str]:
    """
    Parse user input into (validated_hostname, target_port, scheme).
    Permits public hostnames and explicit localhost/loopback targets for lab testing,
    while still blocking private LAN/metadata IP ranges.
    """
    if not raw_input or not isinstance(raw_input, str):
        raise InspectionError("invalid_domain", "Domain cannot be empty.")

    cleaned = raw_input.strip().lower()
    scheme_match = re.match(r'^([a-zA-Z]+)://', cleaned)
    scheme = scheme_match.group(1) if scheme_match else "https"
    if scheme not in ("http", "https"):
        raise InspectionError("invalid_domain", "Only http:// and https:// URLs or bare hostnames are supported.")

    cleaned = re.sub(r'^[a-zA-Z]+://', '', cleaned)
    cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0]

    target_port = default_port
    host_part = cleaned

    if host_part.startswith('['):
        # IPv6 bracketed host e.g. [::1]:8443
        end_bracket = host_part.find(']')
        if end_bracket == -1:
            raise InspectionError("invalid_domain", "Invalid IPv6 host syntax.")
        inside = host_part[1:end_bracket]
        remainder = host_part[end_bracket + 1:]
        if remainder.startswith(':'):
            port_str = remainder[1:]
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                raise InspectionError("invalid_domain", "Port number must be between 1 and 65535.")
            target_port = int(port_str)
        host_part = inside
    elif ':' in host_part:
        parts = host_part.rsplit(':', 1)
        # Only treat as host:port if suffix is numeric (avoids breaking bare IPv6 ::1)
        if parts[1].isdigit():
            port_val = int(parts[1])
            if not (1 <= port_val <= 65535):
                raise InspectionError("invalid_domain", "Port number must be between 1 and 65535.")
            target_port = port_val
            host_part = parts[0]

    validated_host = clean_and_validate_hostname(host_part)
    return validated_host, target_port, scheme


def clean_and_validate_hostname(raw_input: str) -> str:
    """
    Sanitize and validate user-supplied hostname.
    Permits public hosts and localhost/loopback addresses for lab testing while
    blocking private LAN ranges, link-local metadata IPs, and internal domain suffixes.
    """
    if not raw_input or not isinstance(raw_input, str):
        raise InspectionError("invalid_domain", "Domain cannot be empty.")

    cleaned = raw_input.strip().lower()

    # Strip protocol prefix if provided (e.g. https://, http://)
    cleaned = re.sub(r'^[a-zA-Z]+://', '', cleaned)

    # Strip path, query parameters, fragments
    cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0]

    # Strip explicit port if user specified (e.g., domain.com:443 or [::1]:8443)
    if cleaned.startswith('[') and ']' in cleaned:
        cleaned = cleaned[1:cleaned.index(']')]
    elif ':' in cleaned:
        maybe_host, maybe_port = cleaned.rsplit(':', 1)
        if maybe_port.isdigit():
            cleaned = maybe_host

    # Strip trailing periods
    cleaned = cleaned.strip('.')

    if not cleaned:
        raise InspectionError("invalid_domain", "Unable to resolve the specified domain.")

    # Reject unspecified/special local identifiers
    if cleaned in {"0.0.0.0", "ip6-localhost", "ip6-loopback"}:
        raise InspectionError("forbidden_target", f"Target address '{cleaned}' is not permitted.")

    # Explicitly allow localhost / loopback for faculty-approved local lab testing
    if cleaned in {"localhost", "localhost.localdomain"}:
        return cleaned

    # Reject private domain extensions
    blocked_suffixes = (
        ".local", ".internal", ".localhost", ".test", ".example", ".invalid", ".corp", ".home"
    )
    if any(cleaned.endswith(suffix) for suffix in blocked_suffixes):
        raise InspectionError("forbidden_target", "Inspection of internal or private domain names is not permitted.")

    # Check if raw input is an IP address
    try:
        ip = ipaddress.ip_address(cleaned)
        if ip.is_loopback:
            return str(ip)
        if (
            ip.is_private
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise InspectionError("forbidden_target", f"Target IP address {cleaned} is private or non-public.")
        return str(ip)
    except ValueError:
        # Not a raw IP address; continue with hostname validation
        pass

    # Hostname syntax validation (RFC 1123 compliant)
    hostname_regex = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    if not re.match(hostname_regex, cleaned):
        raise InspectionError("invalid_domain", "Invalid domain format. Please enter a public hostname or localhost address (e.g., google.com, localhost:8443).")

    # Resolve hostname to verify DNS and guard against SSRF to private/internal IPs
    try:
        addrinfo = socket.getaddrinfo(cleaned, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for _, _, _, _, sockaddr in addrinfo:
            ip_str = sockaddr[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if (
                    ip_obj.is_private
                    or ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_reserved
                    or ip_obj.is_unspecified
                ):
                    raise InspectionError(
                        "forbidden_target",
                        f"Domain resolves to private or restricted IP ({ip_str}), inspection rejected."
                    )
            except ValueError:
                continue
    except socket.gaierror:
        raise InspectionError("invalid_domain", "Unable to resolve the specified domain.")
    except InspectionError:
        raise
    except Exception:
        raise InspectionError("invalid_domain", "Unable to resolve the specified domain.")

    return cleaned


def match_wildcard_hostname(pattern: str, hostname: str) -> bool:
    """
    Check if a hostname matches a certificate pattern (supporting standard wildcard '*.domain.com').
    """
    pattern = pattern.strip().lower()
    hostname = hostname.strip().lower()

    if pattern == hostname:
        return True

    if pattern.startswith("*."):
        suffix = pattern[2:]
        # Wildcard matches only a single subdomain level (e.g., sub.example.com, not sub.sub.example.com)
        parts = hostname.split(".", 1)
        if len(parts) == 2 and parts[1] == suffix:
            return True

    return False


def _describe_public_key(cert: x509.Certificate) -> str:
    """Return a concise human-readable summary of the certificate's public key."""
    try:
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            return f"RSA {pub.key_size}-bit"
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return f"ECDSA ({pub.curve.name})"
        if isinstance(pub, dsa.DSAPublicKey):
            return f"DSA {pub.key_size}-bit"
        if isinstance(pub, ed25519.Ed25519PublicKey):
            return "Ed25519"
        if isinstance(pub, ed448.Ed448PublicKey):
            return "Ed448"
        return type(pub).__name__
    except Exception:
        return "Unknown"


def _extract_chain_info(ssock: ssl.SSLSocket, verified: bool) -> List[Dict[str, Any]]:
    """Extract certificate chain entries from an active SSLSocket when supported."""
    raw_chain = []
    try:
        if verified and hasattr(ssock, "get_verified_chain"):
            raw_chain = ssock.get_verified_chain() or []
        elif hasattr(ssock, "get_unverified_chain"):
            raw_chain = ssock.get_unverified_chain() or []
    except Exception:
        raw_chain = []

    chain_items: List[Dict[str, Any]] = []
    total = len(raw_chain)
    for idx, der_bytes in enumerate(raw_chain):
        try:
            c = x509.load_der_x509_certificate(der_bytes)
            subj_cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            iss_cn = c.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
            subj_label = str(subj_cn[0].value) if subj_cn else c.subject.rfc4514_string()
            iss_label = str(iss_cn[0].value) if iss_cn else c.issuer.rfc4514_string()
            is_self_issued = c.subject == c.issuer
            if idx == 0:
                role = "Leaf (Server)"
            elif is_self_issued or (idx == total - 1 and is_self_issued):
                role = "Root CA"
            else:
                role = "Intermediate CA"

            chain_items.append({
                "position": idx,
                "role": role,
                "subject": subj_label,
                "issuer": iss_label,
                "valid_from": c.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "valid_until": c.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "serial_number": format(c.serial_number, "X"),
                "sha256_fingerprint": c.fingerprint(hashes.SHA256()).hex(":").upper(),
            })
        except Exception:
            continue
    return chain_items


BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


def check_http_to_https_redirect(domain: str, trust_passed: bool, timeout: float = 4.0) -> Dict[str, Any]:
    """
    Check whether plain HTTP (port 80) redirects to HTTPS, tracing safe public redirect hops
    (e.g., http://domain -> http://www.domain -> https://www.domain), and observe HSTS on HTTPS.
    Uses follow_redirects=False so every hop's status code and Location header is recorded verbatim.
    """
    tested_url = f"http://{domain}/"
    port_80_reachable = False
    status_code = None
    location = None
    redirects_to_https = False
    direct_https_redirect = False
    is_permanent_redirect = False
    redirect_hops: List[Dict[str, Any]] = []
    summary = ""

    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, headers=BROWSER_HEADERS) as client:
            current_url = tested_url
            for hop_idx in range(5):
                resp = client.get(current_url)
                port_80_reachable = True
                hop_status = resp.status_code
                hop_loc = resp.headers.get("location")
                redirect_hops.append({
                    "hop": hop_idx + 1,
                    "url": current_url,
                    "status_code": hop_status,
                    "location": hop_loc,
                })
                if hop_idx == 0:
                    status_code = hop_status
                    location = hop_loc

                if hop_status in (301, 302, 303, 307, 308) and hop_loc:
                    resolved_loc = str(httpx.URL(current_url).join(hop_loc))
                    if resolved_loc.lower().startswith("https://"):
                        redirects_to_https = True
                        direct_https_redirect = hop_idx == 0
                        is_permanent_redirect = all(
                            h["status_code"] in (301, 308) for h in redirect_hops
                        )
                        location = resolved_loc
                        break
                    # Validate next redirect hop hostname to prevent SSRF to private targets
                    next_host = httpx.URL(resolved_loc).host
                    if not next_host:
                        break
                    clean_and_validate_hostname(next_host)
                    current_url = resolved_loc
                else:
                    break

            if redirects_to_https and direct_https_redirect:
                kind = "permanent" if is_permanent_redirect else "temporary"
                summary = f"HTTP (port 80) returned {status_code} ({kind} redirect) directly to {location}."
            elif redirects_to_https:
                hop_chain = " -> ".join(
                    f"{h['status_code']} {h['location']}" for h in redirect_hops if h.get("location")
                )
                summary = (
                    f"HTTP (port 80) redirected to HTTPS across {len(redirect_hops)} hops ({hop_chain})."
                )
            elif status_code in (301, 302, 303, 307, 308) and location:
                summary = f"HTTP (port 80) redirected ({status_code}) to non-HTTPS target: {location}."
            else:
                summary = f"HTTP (port 80) responded with status {status_code} without redirecting to HTTPS."
    except InspectionError:
        summary = "HTTP redirect pointed to a restricted/private host and was blocked."
    except httpx.TimeoutException:
        port_80_reachable = False
        summary = "HTTP (port 80) timed out / no plaintext HTTP redirect response received."
    except httpx.ConnectError:
        port_80_reachable = False
        summary = "HTTP (port 80) connection refused or unreachable (no plaintext HTTP service exposed)."
    except Exception as exc:
        port_80_reachable = False
        summary = f"HTTP (port 80) check could not complete: {type(exc).__name__}."

    hsts_present = False
    hsts_value = None
    https_status_code = None
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, verify=trust_passed, headers=BROWSER_HEADERS) as client:
            https_url = f"https://{domain}/"
            for _ in range(3):
                hresp = client.get(https_url)
                https_status_code = hresp.status_code
                hsts_hdr = hresp.headers.get("strict-transport-security")
                if hsts_hdr:
                    hsts_present = True
                    hsts_value = hsts_hdr
                    break
                hloc = hresp.headers.get("location")
                if hresp.status_code in (301, 302, 303, 307, 308) and hloc:
                    next_https = str(httpx.URL(https_url).join(hloc))
                    next_host = httpx.URL(next_https).host
                    if not next_host or not next_https.lower().startswith("https://"):
                        break
                    clean_and_validate_hostname(next_host)
                    https_url = next_https
                else:
                    break
    except Exception:
        pass

    return {
        "tested_url": tested_url,
        "port_80_reachable": port_80_reachable,
        "status_code": status_code,
        "location": location,
        "redirect_hops": redirect_hops,
        "redirects_to_https": redirects_to_https,
        "direct_https_redirect": direct_https_redirect,
        "is_permanent_redirect": is_permanent_redirect,
        "hsts_present": hsts_present,
        "hsts_value": hsts_value,
        "https_status_code": https_status_code,
        "summary": summary,
    }


def inspect_tls_certificate(raw_domain: str, port: int = 443, timeout: float = 5.0) -> Dict[str, Any]:
    """
    Perform a live TLS connection to domain:443 using Python socket and ssl.
    Extracts certificate information and performs key security verification checks.
    Fully cross-platform across Windows, macOS, and Linux.
    """
    # 1. Clean and validate hostname
    domain = clean_and_validate_hostname(raw_domain)

    trust_passed = False
    trust_message = ""
    tls_version = None
    cipher_suite = None
    cert_der = None
    chain_info: List[Dict[str, Any]] = []

    # 2. Attempt standard verified TLS connection
    try:
        context = create_verified_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                tls_version = ssock.version()
                cipher_info = ssock.cipher()
                cipher_suite = cipher_info[0] if cipher_info else "Unknown"
                cert_der = ssock.getpeercert(binary_form=True)
                chain_info = _extract_chain_info(ssock, verified=True)
                trust_passed = True
                trust_message = "PASS — Certificate trusted"
    except ssl.SSLCertVerificationError as e:
        trust_passed = False
        reason = getattr(e, "verify_message", None) or getattr(e, "reason", "Untrusted or self-signed certificate")
        trust_message = f"FAIL — Certificate verification failed: {reason}"
    except (socket.timeout, TimeoutError):
        raise InspectionError("timeout", "Connection timed out.")
    except socket.gaierror:
        raise InspectionError("invalid_domain", "Unable to resolve the specified domain.")
    except (ConnectionRefusedError, socket.error, OSError):
        raise InspectionError("connection_failed", "Unable to establish a connection to the server.")

    # 3. If standard verification failed or cert_der was not captured, connect with unverified context
    # so we can still extract and inspect certificate details (dates, issuer, SANs) for educational analysis.
    if cert_der is None:
        try:
            unverified_ctx = ssl._create_unverified_context()
            with socket.create_connection((domain, port), timeout=timeout) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    if tls_version is None:
                        tls_version = ssock.version()
                    if cipher_suite is None:
                        cipher_info = ssock.cipher()
                        cipher_suite = cipher_info[0] if cipher_info else "Unknown"
                    cert_der = ssock.getpeercert(binary_form=True)
                    if not chain_info:
                        chain_info = _extract_chain_info(ssock, verified=False)
        except (socket.timeout, TimeoutError):
            raise InspectionError("timeout", "Connection timed out.")
        except Exception:
            raise InspectionError("connection_failed", "Unable to establish a connection to the server.")

    if not cert_der:
        raise InspectionError("connection_failed", "No certificate was returned by the remote server.")

    # 4. Parse the X.509 certificate
    try:
        cert = x509.load_der_x509_certificate(cert_der)
    except Exception:
        raise InspectionError("invalid_cert", "Failed to parse the remote TLS certificate.")

    # Subject Common Name
    subject_cn = "Unknown"
    subject_cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if subject_cn_attrs:
        subject_cn = str(subject_cn_attrs[0].value)

    # Issuer (Organization + Common Name)
    issuer_o_attrs = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    issuer_cn_attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer_parts = []
    if issuer_o_attrs:
        issuer_parts.append(str(issuer_o_attrs[0].value))
    if issuer_cn_attrs:
        issuer_parts.append(str(issuer_cn_attrs[0].value))
    issuer_display = " / ".join(issuer_parts) if issuer_parts else cert.issuer.rfc4514_string()

    # Certificate Validity Dates
    valid_from_utc = cert.not_valid_before_utc
    valid_until_utc = cert.not_valid_after_utc
    now_utc = datetime.now(timezone.utc)
    inspected_at_utc = now_utc.strftime("%Y-%m-%d %H:%M:%S UTC")

    # Expiration Check (using platform-independent integer math and standard strftime)
    days_remaining = (valid_until_utc - now_utc).days
    if valid_from_utc <= now_utc <= valid_until_utc:
        expiration_passed = True
        expiration_message = f"PASS — Certificate is currently valid ({days_remaining} days remaining)"
    else:
        expiration_passed = False
        if now_utc > valid_until_utc:
            days_ago = abs(days_remaining)
            expiration_message = f"FAIL — Certificate expired {days_ago} days ago"
        else:
            expiration_message = "FAIL — Certificate not yet valid (future validity date)"

    # Subject Alternative Names (SAN)
    sans: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except Exception:
        sans = []

    # Hostname Verification Check
    candidate_names = sans if sans else ([subject_cn] if subject_cn != "Unknown" else [])
    hostname_matched = False
    for candidate in candidate_names:
        if match_wildcard_hostname(candidate, domain):
            hostname_matched = True
            break

    if hostname_matched:
        hostname_message = "PASS — Hostname matches certificate"
    else:
        hostname_message = f"FAIL — Hostname verification failed (Domain '{domain}' does not match certificate)"

    # Signature & key metadata
    try:
        sig_alg = cert.signature_algorithm_oid._name or str(cert.signature_algorithm_oid.dotted_string)
    except Exception:
        sig_alg = "Unknown"
    serial_hex = format(cert.serial_number, "X")
    sha256_fp = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    public_key_desc = _describe_public_key(cert)

    # 5. HTTP-to-HTTPS Redirect & HSTS observation
    http_redirect = check_http_to_https_redirect(domain, trust_passed=trust_passed, timeout=timeout)

    result = {
        "status": "success",
        "domain": domain,
        "port": port,
        "inspected_at_utc": inspected_at_utc,
        "connection": {
            "status": "Successful",
            "tls_version": tls_version or "Unknown",
            "cipher_suite": cipher_suite or "Unknown",
        },
        "certificate": {
            "subject": subject_cn,
            "subject_full": cert.subject.rfc4514_string(),
            "issuer": issuer_display,
            "issuer_full": cert.issuer.rfc4514_string(),
            "serial_number": serial_hex,
            "signature_algorithm": sig_alg,
            "public_key": public_key_desc,
            "sha256_fingerprint": sha256_fp,
            "valid_from": valid_from_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "valid_until": valid_until_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "days_remaining": days_remaining,
            "subject_alt_names": sans,
            "chain": chain_info,
        },
        "http_redirect": http_redirect,
        "security_checks": {
            "certificate_trust": {
                "passed": trust_passed,
                "status_text": "PASS — Certificate trusted" if trust_passed else "FAIL — Certificate verification failed",
                "message": trust_message,
            },
            "expiration": {
                "passed": expiration_passed,
                "status_text": "PASS — Certificate is currently valid" if expiration_passed else "FAIL — Certificate expired/not yet valid",
                "message": expiration_message,
                "days_remaining": days_remaining,
            },
            "hostname_verification": {
                "passed": hostname_matched,
                "status_text": "PASS — Hostname matches certificate" if hostname_matched else "FAIL — Hostname verification failed",
                "message": hostname_message,
            },
            "tls_version": {
                "passed": (tls_version or "").upper().replace(" ", "") in {"TLSV1.3", "TLSV1.2"},
                "status_text": tls_version or "Unknown",
                "version": tls_version or "Unknown",
            },
            "http_to_https": {
                "passed": bool(http_redirect["redirects_to_https"] or http_redirect["port_80_reachable"] is False),
                "status_text": (
                    f"PASS — Redirects ({http_redirect['status_code']}) to HTTPS"
                    if http_redirect["redirects_to_https"]
                    else (
                        "INFO — Port 80 unreachable (no HTTP listener)"
                        if http_redirect["port_80_reachable"] is False
                        else f"WARN — HTTP {http_redirect['status_code']} without HTTPS redirect"
                    )
                ),
                "message": http_redirect["summary"],
            },
        },
    }

    result["tls_security_score"] = calculate_tls_security_score(
        certificate_trusted=trust_passed,
        certificate_valid=expiration_passed,
        days_remaining=days_remaining,
        hostname_matches=hostname_matched,
        tls_version=tls_version or "Unknown",
        cipher_suite=cipher_suite or "Unknown",
        http_redirect=http_redirect,
    )

    result["assessment"] = build_group13_assessment(
        domain=domain,
        port=port,
        inspected_at_utc=inspected_at_utc,
        connection=result["connection"],
        certificate=result["certificate"],
        security_checks=result["security_checks"],
        http_redirect=http_redirect,
        tls_security_score=result["tls_security_score"],
    )
    return result

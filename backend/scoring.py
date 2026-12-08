"""Transparent TLScope scoring, structured findings, and evidence builder based only on observed data.

This is not a general website, CMS, malware, or reputation score.
"""
from typing import Any, Dict, List


def calculate_tls_security_score(
    *,
    certificate_trusted: bool,
    certificate_valid: bool,
    days_remaining: int,
    hostname_matches: bool,
    tls_version: str,
    cipher_suite: str = "Unknown",
    http_redirect: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def add(name: str, earned: int, maximum: int, passed: bool, detail: str) -> None:
        checks.append({
            "name": name,
            "earned": earned,
            "maximum": maximum,
            "passed": passed,
            "detail": detail,
        })

    # 100-point baseline distributed across checks that this inspector actually measures.
    trust = 25 if certificate_trusted else 0
    add(
        "Certificate trust",
        trust,
        25,
        certificate_trusted,
        "Certificate chain is trusted by the local CA store."
        if certificate_trusted
        else "Certificate chain failed local trust verification.",
    )

    if not certificate_valid:
        validity, validity_detail = 0, "Certificate is expired or not yet valid."
    elif days_remaining <= 7:
        validity, validity_detail = 8, f"Valid, but expires in {days_remaining} day(s)."
    elif days_remaining <= 30:
        validity, validity_detail = 15, f"Valid, but expires soon ({days_remaining} days remaining)."
    else:
        validity, validity_detail = 20, f"Valid with {days_remaining} days remaining."
    add(
        "Certificate validity and lifetime",
        validity,
        20,
        certificate_valid and days_remaining > 30,
        validity_detail,
    )

    hostname = 20 if hostname_matches else 0
    add(
        "Hostname identity",
        hostname,
        20,
        hostname_matches,
        "Certificate identity matches the requested hostname."
        if hostname_matches
        else "Certificate identity does not match the requested hostname.",
    )

    version = (tls_version or "").upper().replace(" ", "")
    protocol_points = {
        "TLSV1.3": 15,
        "TLSV1.2": 12,
        "TLSV1.1": 3,
        "TLSV1.0": 1,
        "TLSV1": 1,
    }.get(version, 0)
    protocol_ok = version in {"TLSV1.3", "TLSV1.2"}
    add(
        "Negotiated TLS protocol",
        protocol_points,
        15,
        protocol_ok,
        f"{tls_version} is a modern TLS version."
        if protocol_ok
        else f"{tls_version or 'Unknown'} is obsolete, weak, or could not be identified.",
    )

    cipher = (cipher_suite or "").upper()
    if any(x in cipher for x in ("_NULL_", "_RC4_", "_3DES_", "_DES_", "_EXPORT_", "_MD5")):
        cipher_points, cipher_ok = 0, False
        cipher_detail = f"Weak or obsolete cipher indicated by {cipher_suite}."
    elif any(x in cipher for x in ("AES_128_GCM", "AES_256_GCM", "CHACHA20_POLY1305", "AES_128_CCM")):
        cipher_points, cipher_ok = 10, True
        cipher_detail = f"Modern authenticated-encryption cipher: {cipher_suite}."
    elif cipher and cipher != "UNKNOWN":
        cipher_points, cipher_ok = 6, False
        cipher_detail = f"Cipher identified ({cipher_suite}); strength is not fully classified by this heuristic."
    else:
        cipher_points, cipher_ok = 0, False
        cipher_detail = "Cipher suite could not be identified."
    add("Negotiated cipher suite", cipher_points, 10, cipher_ok, cipher_detail)

    # HTTP-to-HTTPS redirect check (10 points)
    redirect_info = http_redirect or {}
    if redirect_info.get("redirects_to_https"):
        if redirect_info.get("direct_https_redirect") and redirect_info.get("is_permanent_redirect"):
            redir_points, redir_ok = 10, True
            redir_detail = f"HTTP port 80 returns {redirect_info.get('status_code')} permanent redirect directly to HTTPS."
        elif redirect_info.get("direct_https_redirect"):
            redir_points, redir_ok = 8, True
            redir_detail = f"HTTP port 80 returns {redirect_info.get('status_code')} temporary redirect to HTTPS (prefer 301/308)."
        else:
            redir_points, redir_ok = 8, True
            redir_detail = "HTTP port 80 redirects to HTTPS via a multi-hop chain (prefer a single direct 301/308 hop to https://)."
    elif redirect_info.get("port_80_reachable") is False:
        redir_points, redir_ok = 8, True
        redir_detail = "Port 80 is closed or unreachable; plaintext HTTP is not exposed."
    elif redirect_info.get("port_80_reachable"):
        redir_points, redir_ok = 0, False
        redir_detail = f"HTTP port 80 returned status {redirect_info.get('status_code')} without redirecting to HTTPS."
    else:
        redir_points, redir_ok = 5, False
        redir_detail = "HTTP-to-HTTPS redirect status could not be determined."
    add("HTTP-to-HTTPS redirection", redir_points, 10, redir_ok, redir_detail)

    raw_score = max(0, min(100, sum(c["earned"] for c in checks)))

    # Map to severity scale: Critical / High / Medium / Low (with explicit contextual reasoning)
    weak_crypto = (not protocol_ok) or (cipher_points == 0)
    if not certificate_valid and not certificate_trusted:
        risk = "Critical"
        severity_cap = 20
        severity_reason = "Certificate is both invalid/expired and untrusted, breaking core transport authentication."
    elif not certificate_valid or (not certificate_trusted and not hostname_matches):
        risk = "Critical"
        severity_cap = 25
        severity_reason = "Core certificate validity or multiple identity/trust checks failed, exposing users to interception."
    elif not certificate_trusted or not hostname_matches or weak_crypto:
        risk = "High"
        severity_cap = 49
        severity_reason = "Trust chain, hostname verification, or cryptographic protocol/cipher check failed."
    elif raw_score < 70 or (redirect_info.get("port_80_reachable") and not redirect_info.get("redirects_to_https")):
        risk = "Medium"
        severity_cap = 69
        severity_reason = "Core TLS checks passed, but transport hardening (such as HTTP-to-HTTPS redirect or certificate lifetime) has moderate gaps."
    else:
        risk = "Low"
        severity_cap = 100
        severity_reason = "Certificate trust, validity, hostname match, modern TLS protocol/cipher, and HTTPS enforcement checks passed with no major weaknesses observed."

    # Normalize final score so severity rating, numeric score (0-100), and letter grade never contradict each other
    score = min(raw_score, severity_cap)
    cap_applied = score < raw_score

    if score >= 90 and risk == "Low":
        grade, label = "A", "Strong TLS & HTTPS configuration"
    elif score >= 80 and risk == "Low":
        grade, label = "A-", "Good TLS & HTTPS configuration"
    elif score >= 70 and risk == "Low":
        grade, label = "B+", "Generally good TLS configuration"
    elif score >= 60:
        grade, label = "B", "TLS configuration could be improved"
    elif score >= 50:
        grade, label = "B-", "TLS configuration needs improvement"
    elif score >= 35:
        grade, label = "C", "Weak TLS configuration"
    elif score >= 25:
        grade, label = "D", "High-risk TLS configuration"
    else:
        grade, label = "F", "Critical TLS configuration failure"

    return {
        "score": score,
        "raw_score": raw_score,
        "cap_applied": cap_applied,
        "maximum": 100,
        "grade": grade,
        "risk_level": risk,
        "severity_reason": severity_reason,
        "label": label,
        "checks": checks,
        "scope": (
            "Measures observed X.509 certificate trust, validity, hostname match, negotiated TLS protocol/cipher, "
            "and HTTP-to-HTTPS redirection on ports 80/443. Does not enumerate all legacy server ciphers or assess application logic, CMS, or phishing."
        ),
    }


def build_group13_assessment(
    *,
    domain: str,
    port: int,
    inspected_at_utc: str,
    connection: Dict[str, Any],
    certificate: Dict[str, Any],
    security_checks: Dict[str, Any],
    http_redirect: Dict[str, Any],
    tls_security_score: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Generate structured Findings (F-01..), Evidence Register (E-01..),
    Risk Explanation, and TLS Remediation Checklist strictly from observed data.
    """
    trust_ok = security_checks["certificate_trust"]["passed"]
    expiry_ok = security_checks["expiration"]["passed"]
    hostname_ok = security_checks["hostname_verification"]["passed"]
    days_remaining = certificate.get("days_remaining", 0)
    tls_version = connection.get("tls_version", "Unknown")
    cipher_suite = connection.get("cipher_suite", "Unknown")
    chain = certificate.get("chain") or []

    # --- Evidence Register (E-01 .. E-04) ---
    chain_lines = "\n".join(
        f"  [{item['position']}] {item['role']}: Subject={item['subject']} | Issuer={item['issuer']} | Valid={item['valid_from']} to {item['valid_until']}"
        for item in chain
    ) or "  Chain details not exposed by local TLS socket; leaf certificate parsed directly."

    e01_raw = (
        f"Target: {domain}:{port}\n"
        f"Verification Result: {security_checks['certificate_trust']['message']}\n"
        f"Observed Certificate Chain ({len(chain)} cert(s)):\n{chain_lines}"
    )

    sans_preview = ", ".join(certificate.get("subject_alt_names") or []) or "None"
    e02_raw = (
        f"Subject CN: {certificate.get('subject')}\n"
        f"Subject DN: {certificate.get('subject_full', certificate.get('subject'))}\n"
        f"Issuer: {certificate.get('issuer')}\n"
        f"Serial Number: {certificate.get('serial_number', 'N/A')}\n"
        f"Signature Algorithm: {certificate.get('signature_algorithm', 'N/A')}\n"
        f"Public Key: {certificate.get('public_key', 'N/A')}\n"
        f"Valid From: {certificate.get('valid_from')}\n"
        f"Valid Until: {certificate.get('valid_until')} ({days_remaining} days remaining)\n"
        f"SANs: {sans_preview}\n"
        f"Expiration Check: {security_checks['expiration']['message']}\n"
        f"Hostname Check: {security_checks['hostname_verification']['message']}"
    )

    e03_raw = (
        f"Target: {domain}:{port}\n"
        f"Connection Status: {connection.get('status')}\n"
        f"Negotiated Protocol: {tls_version}\n"
        f"Negotiated Cipher Suite: {cipher_suite}\n"
        f"Note: Python ssl client negotiates the strongest mutually supported TLS version; "
        f"run OpenSSL/testssl.sh locally to enumerate whether legacy TLS 1.0/1.1 remain enabled."
    )

    hop_lines = "\n".join(
        f"  Hop {h['hop']}: {h['url']} -> HTTP {h['status_code']} (Location: {h.get('location') or 'None'})"
        for h in (http_redirect.get("redirect_hops") or [])
    )
    hsts_line = (
        f"Strict-Transport-Security: {http_redirect.get('hsts_value')}"
        if http_redirect.get("hsts_present")
        else "Strict-Transport-Security: Not observed on HTTPS response"
    )
    e04_raw = (
        f"HTTP Probe URL: {http_redirect.get('tested_url', f'http://{domain}/')}\n"
        f"Port 80 Reachable: {http_redirect.get('port_80_reachable')}\n"
        f"HTTP Status Code: {http_redirect.get('status_code') if http_redirect.get('status_code') is not None else 'N/A'}\n"
        f"Final Redirect Location: {http_redirect.get('location') or 'None'}\n"
        f"Redirects to HTTPS: {http_redirect.get('redirects_to_https')}\n"
        + (f"Redirect Trace:\n{hop_lines}\n" if hop_lines else "")
        + f"Observation: {http_redirect.get('summary')}\n"
        + f"HTTPS Status Code: {http_redirect.get('https_status_code') if http_redirect.get('https_status_code') is not None else 'N/A'}\n"
        + f"{hsts_line}"
    )

    # --- Findings (exact 9-field structured format) ---
    findings: List[Dict[str, Any]] = []

    # F-01: Certificate Trust & Chain
    findings.append({
        "id": "F-01",
        "title": "F-01: Certificate Trust and CA Chain Verification" if trust_ok else "F-01: Untrusted or Incomplete Certificate Chain",
        "affected_asset": f"{domain}:{port} (X.509 Trust Chain)",
        "severity": "Informational" if trust_ok else ("Critical" if not expiry_ok or not hostname_ok else "High"),
        "severity_reason": (
            "Informational – The certificate chains cleanly to a trusted root CA in the local store; recorded as a clean verification result."
            if trust_ok
            else "High/Critical – Clients cannot verify the server's cryptographic identity against a trusted Certificate Authority, enabling man-in-the-middle interception."
        ),
        "description": (
            f"The server certificate presented by {domain}:{port} successfully chained to a trusted Certificate Authority ({certificate.get('issuer')})."
            if trust_ok
            else f"TLS trust verification failed for {domain}:{port}: {security_checks['certificate_trust']['message']}."
        ),
        "evidence_ids": ["E-01"],
        "evidence": f"E-01: TLS handshake trust verification and certificate chain inspection for {domain}:{port}.",
        "validation": [
            f"Run: openssl s_client -connect {domain}:{port} -servername {domain} -showcerts",
            "Inspect the 'Verify return code' line at the bottom of the OpenSSL output (0 (ok) indicates a valid trusted chain).",
            "Compare the issuer and intermediate/root hierarchy against the browser certificate viewer.",
        ],
        "impact": (
            "No immediate trust-chain risk observed; clients authenticate the server without security warnings."
            if trust_ok
            else "Browsers display blocking security warnings, automated API clients fail TLS validation, and attackers can impersonate the server if users bypass warnings."
        ),
        "recommendation": (
            "Maintain automated certificate chain bundling on the web server so intermediate certificates are always served alongside the leaf certificate."
            if trust_ok
            else "Install a certificate signed by a publicly or organizationally trusted CA and configure the server to send the full intermediate certificate chain."
        ),
        "reference": "RFC 5280 (Internet X.509 PKI Certificate and CRL Profile); OWASP Transport Layer Security Cheat Sheet",
        "linked_evidence": ["E-01"],
    })

    # F-02: Certificate Expiry & Validity Period
    if not expiry_ok:
        f02_sev = "Critical"
        f02_reason = "Critical – An expired or not-yet-valid certificate immediately breaks TLS trust for all compliant clients."
    elif days_remaining <= 7:
        f02_sev = "High"
        f02_reason = f"High – Certificate expires in {days_remaining} day(s), creating imminent outage and trust-failure risk."
    elif days_remaining <= 30:
        f02_sev = "Medium"
        f02_reason = f"Medium – Certificate expires within {days_remaining} days; renewal should be scheduled promptly."
    else:
        f02_sev = "Informational"
        f02_reason = f"Informational – Certificate is valid with {days_remaining} days remaining; recorded as a clean check."

    findings.append({
        "id": "F-02",
        "title": "F-02: Certificate Validity Period and Expiry Status" if expiry_ok and days_remaining > 30 else "F-02: Certificate Expired or Nearing Expiration",
        "affected_asset": f"{domain}:{port} (Leaf X.509 Certificate)",
        "severity": f02_sev,
        "severity_reason": f02_reason,
        "description": (
            f"The X.509 certificate for {certificate.get('subject')} is valid from {certificate.get('valid_from')} to {certificate.get('valid_until')} ({days_remaining} days remaining)."
        ),
        "evidence_ids": ["E-02"],
        "evidence": f"E-02: X.509 validity timestamps and expiration calculation ({security_checks['expiration']['message']}).",
        "validation": [
            f"Run: openssl s_client -connect {domain}:{port} -servername {domain} < /dev/null 2>/dev/null | openssl x509 -noout -dates -subject -issuer",
            "Verify notBefore and notAfter UTC timestamps against the current UTC clock.",
        ],
        "impact": (
            "No expiry-related availability or trust risk at this time."
            if expiry_ok and days_remaining > 30
            else "Expired certificates cause service outages, browser block screens, and habituate users to clicking through TLS warnings."
        ),
        "recommendation": (
            "Continue monitoring certificate expiry (alerting at <= 30 days) and automate renewal (e.g., ACME/Certbot)."
            if expiry_ok and days_remaining > 30
            else "Renew and deploy the updated X.509 certificate immediately and enable automated renewal with expiry alerts."
        ),
        "reference": "RFC 5280 Section 4.1.2.5 (Validity); CA/Browser Forum Baseline Requirements",
        "linked_evidence": ["E-02"],
    })

    # F-03: Hostname Verification
    findings.append({
        "id": "F-03",
        "title": "F-03: Hostname Match (Subject CN & SAN)" if hostname_ok else "F-03: Certificate Hostname Mismatch",
        "affected_asset": f"{domain}:{port} (SAN / Subject CN)",
        "severity": "Informational" if hostname_ok else "High",
        "severity_reason": (
            "Informational – Queried hostname matches the certificate's Subject Alternative Name (SAN) or Common Name."
            if hostname_ok
            else "High – Hostname mismatch invalidates server identity verification and triggers client connection errors."
        ),
        "description": (
            f"Hostname verification succeeded for '{domain}' against the certificate's SAN/CN entries."
            if hostname_ok
            else f"Hostname verification failed: '{domain}' does not match Subject CN '{certificate.get('subject')}' or any SAN entry."
        ),
        "evidence_ids": ["E-02"],
        "evidence": f"E-02: Parsed Subject CN and Subject Alternative Names (SAN) list for {domain}.",
        "validation": [
            f"Run: openssl s_client -connect {domain}:{port} -servername {domain} < /dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName",
            f"Confirm that '{domain}' matches an exact DNS entry or single-level wildcard entry.",
        ],
        "impact": (
            "Clients can reliably confirm they are communicating with the intended host."
            if hostname_ok
            else "Clients cannot confirm server identity, causing connection failures or risking acceptance of misissued/misconfigured certificates."
        ),
        "recommendation": (
            "Ensure all future certificates continue to include every active hostname in the Subject Alternative Name (SAN) extension."
            if hostname_ok
            else f"Reissue the certificate with '{domain}' explicitly included in the Subject Alternative Name (SAN) extension."
        ),
        "reference": "RFC 6125 (Server Identity Verification in TLS); RFC 2818",
        "linked_evidence": ["E-02"],
    })

    # F-04: TLS Protocol & Cipher Suite Configuration
    version_norm = (tls_version or "").upper().replace(" ", "")
    cipher_norm = (cipher_suite or "").upper()
    weak_protocol = version_norm in {"TLSV1.0", "TLSV1.1", "TLSV1", "SSLV3", "SSLV2", "UNKNOWN", ""}
    weak_cipher = any(x in cipher_norm for x in ("_NULL_", "_RC4_", "_3DES_", "_DES_", "_EXPORT_", "_MD5"))
    modern_aead = any(x in cipher_norm for x in ("AES_128_GCM", "AES_256_GCM", "CHACHA20_POLY1305", "AES_128_CCM"))

    if weak_protocol or weak_cipher:
        f04_sev = "High"
        f04_reason = "High – Legacy TLS protocol or weak cipher negotiated, risking cryptographic downgrade or decryption attacks."
    elif version_norm == "TLSV1.2" and not modern_aead:
        f04_sev = "Medium"
        f04_reason = "Medium – TLS 1.2 negotiated with a non-AEAD or unclassified cipher; prefer AEAD suites (GCM/ChaCha20) and TLS 1.3."
    else:
        f04_sev = "Informational"
        f04_reason = f"Informational – Modern protocol ({tls_version}) and AEAD cipher ({cipher_suite}) negotiated; legacy protocol disabling should still be confirmed with OpenSSL/testssl.sh."

    findings.append({
        "id": "F-04",
        "title": "F-04: TLS Protocol and Cipher Suite Configuration" if f04_sev == "Informational" else "F-04: Weak TLS Protocol or Cipher Suite Observed",
        "affected_asset": f"{domain}:{port} (TLS Handshake Parameters)",
        "severity": f04_sev,
        "severity_reason": f04_reason,
        "description": (
            f"The live TLS handshake negotiated {tls_version} using cipher suite {cipher_suite}. "
            "Note: Single-handshake inspection observes the strongest negotiated suite and does not prove legacy TLS 1.0/1.1 are disabled server-side."
        ),
        "evidence_ids": ["E-03"],
        "evidence": f"E-03: Live TLS socket negotiation details ({tls_version} / {cipher_suite}).",
        "validation": [
            f"Verify modern handshake: openssl s_client -connect {domain}:{port} -servername {domain} -tls1_3",
            f"Verify legacy TLS 1.0/1.1 rejection: openssl s_client -connect {domain}:{port} -tls1 and -tls1_1 (both should fail handshake).",
            "Optionally run testssl.sh against the approved lab host to enumerate all supported ciphers.",
        ],
        "impact": (
            "Strong confidentiality, integrity, and forward secrecy are provided for the negotiated session."
            if f04_sev == "Informational"
            else "Outdated protocols (TLS 1.0/1.1) and weak ciphers (RC4, 3DES, CBC without AEAD) are vulnerable to downgrade, BEAST/POODLE, and padding/plaintext recovery attacks."
        ),
        "recommendation": (
            "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; enable only TLS 1.2 and TLS 1.3 with ECDHE forward secrecy and AEAD ciphers (AES-GCM / ChaCha20-Poly1305)."
        ),
        "reference": "RFC 8446 (TLS 1.3); RFC 8996 (Deprecating TLS 1.0 and TLS 1.1); Mozilla Server Side TLS Guidelines",
        "linked_evidence": ["E-03"],
    })

    # F-05: HTTP-to-HTTPS Redirection & HSTS
    port_80_open = http_redirect.get("port_80_reachable")
    redirects_https = http_redirect.get("redirects_to_https")
    perm_redirect = http_redirect.get("is_permanent_redirect")
    hsts_present = http_redirect.get("hsts_present")

    if port_80_open and not redirects_https:
        f05_sev = "Medium"
        f05_reason = "Medium – Plaintext HTTP on port 80 responds without redirecting to HTTPS, exposing unencrypted traffic and enabling SSL stripping."
    elif port_80_open and redirects_https and (not perm_redirect or not hsts_present):
        f05_sev = "Low"
        f05_reason = "Low – HTTP redirects to HTTPS, but uses a temporary redirect and/or lacks HSTS (Strict-Transport-Security), leaving first-request downgrade exposure."
    elif not port_80_open and not hsts_present and port_80_open is not None:
        f05_sev = "Low"
        f05_reason = "Low – Plaintext HTTP port 80 is not exposed, though HSTS header was not observed on the HTTPS response."
    else:
        f05_sev = "Informational"
        f05_reason = "Informational – HTTP-to-HTTPS enforcement and transport security posture verified cleanly."

    findings.append({
        "id": "F-05",
        "title": "F-05: HTTP-to-HTTPS Redirection and HSTS Observation",
        "affected_asset": f"http://{domain}:80 -> https://{domain}:{port}",
        "severity": f05_sev,
        "severity_reason": f05_reason,
        "description": http_redirect.get("summary") or "HTTP-to-HTTPS redirection check completed.",
        "evidence_ids": ["E-04"],
        "evidence": f"E-04: Non-following HTTP probe on port 80 and HTTPS HSTS header inspection for {domain}.",
        "validation": [
            f"Run: curl -I -s http://{domain}/",
            "Check that the HTTP status code is 301 or 308 and the Location header points to https://<domain>/.",
            f"Run: curl -I -s https://{domain}/ | grep -i strict-transport-security",
        ],
        "impact": (
            "Users typing the bare domain name are automatically upgraded to encrypted HTTPS."
            if (redirects_https or port_80_open is False) and hsts_present
            else "Without a permanent HTTP->HTTPS redirect and HSTS, initial plaintext HTTP requests can be intercepted or downgraded by an on-path attacker (SSL stripping)."
        ),
        "recommendation": (
            "Configure port 80 to issue a permanent 301 or 308 redirect to https://<host>/ and add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses."
        ),
        "reference": "RFC 6797 (HTTP Strict Transport Security); OWASP HTTP Strict Transport Security Cheat Sheet",
        "linked_evidence": ["E-04"],
    })

    # Link evidence items back to findings
    evidence_register = [
        {
            "evidence_id": "E-01",
            "title": "TLS Trust Verification & Certificate Chain",
            "target": f"{domain}:{port}",
            "timestamp_utc": inspected_at_utc,
            "what_was_tested": "CA trust-store verification and presented X.509 certificate chain.",
            "what_it_proves": security_checks["certificate_trust"]["message"],
            "raw_output": e01_raw,
            "linked_findings": ["F-01"],
        },
        {
            "evidence_id": "E-02",
            "title": "X.509 Leaf Certificate Metadata & SANs",
            "target": f"{domain}:{port}",
            "timestamp_utc": inspected_at_utc,
            "what_was_tested": "Subject CN, Issuer, validity dates, key/signature metadata, and SAN hostname match.",
            "what_it_proves": f"{security_checks['expiration']['message']} | {security_checks['hostname_verification']['message']}",
            "raw_output": e02_raw,
            "linked_findings": ["F-02", "F-03"],
        },
        {
            "evidence_id": "E-03",
            "title": "Negotiated TLS Protocol & Cipher Suite",
            "target": f"{domain}:{port}",
            "timestamp_utc": inspected_at_utc,
            "what_was_tested": "Live TLS handshake protocol version and cipher suite selection.",
            "what_it_proves": f"Server negotiated {tls_version} with {cipher_suite}.",
            "raw_output": e03_raw,
            "linked_findings": ["F-04"],
        },
        {
            "evidence_id": "E-04",
            "title": "HTTP-to-HTTPS Redirect & HSTS Header Probe",
            "target": f"http://{domain}:80 / https://{domain}:{port}",
            "timestamp_utc": inspected_at_utc,
            "what_was_tested": "Non-following HTTP request on port 80 and Strict-Transport-Security header check on HTTPS.",
            "what_it_proves": http_redirect.get("summary") or "HTTP-to-HTTPS check output recorded.",
            "raw_output": e04_raw,
            "linked_findings": ["F-05"],
        },
    ]

    remediation_checklist = [
        {
            "priority": "High" if (not expiry_ok or days_remaining <= 7) else ("Medium" if days_remaining <= 30 else "Ongoing"),
            "item": "Certificate Renewal & Expiry Monitoring",
            "status": "Compliant" if (expiry_ok and days_remaining > 30) else "Action Required",
            "detail": "Ensure the certificate is valid, renewed at least 30 days before expiry, and automated via ACME/CA lifecycle tooling.",
            "verification": f"openssl s_client -connect {domain}:{port} -servername {domain} | openssl x509 -noout -dates",
        },
        {
            "priority": "Critical" if not trust_ok or not hostname_ok else "Ongoing",
            "item": "Trusted CA Chain & Exact SAN Coverage",
            "status": "Compliant" if (trust_ok and hostname_ok) else "Action Required",
            "detail": "Serve a trusted CA-signed leaf certificate bundled with all intermediate CA certificates and matching SAN entries.",
            "verification": f"openssl s_client -connect {domain}:{port} -servername {domain} -showcerts",
        },
        {
            "priority": "High" if (weak_protocol or weak_cipher) else "Recommended",
            "item": "Modern TLS Settings (TLS 1.2 / 1.3 & AEAD Ciphers)",
            "status": "Verify Legacy Protocols Disabled" if not (weak_protocol or weak_cipher) else "Action Required",
            "detail": "Disable SSLv3, TLS 1.0, and TLS 1.1. Enforce TLS 1.3 and TLS 1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305.",
            "verification": f"openssl s_client -connect {domain}:{port} -tls1_1 (confirm handshake failure)",
        },
        {
            "priority": "Medium" if (port_80_open and not redirects_https) else ("Low" if not hsts_present or not perm_redirect else "Ongoing"),
            "item": "HTTP-to-HTTPS Permanent Redirect (301/308) & HSTS Header",
            "status": "Compliant" if ((redirects_https and perm_redirect or port_80_open is False) and hsts_present) else "Action Required",
            "detail": "Redirect all HTTP (port 80) traffic permanently (301/308) to HTTPS and send Strict-Transport-Security (max-age>=31536000).",
            "verification": f"curl -I http://{domain}/ && curl -I https://{domain}/",
        },
    ]

    risk_explanation = {
        "purpose_of_tls": (
            "Transport Layer Security (TLS) protects web traffic by providing confidentiality (encryption against eavesdropping), "
            "integrity (detecting tampering via authenticated encryption), and server authentication (verifying the host's X.509 certificate chain)."
        ),
        "why_weak_configs_are_risky": (
            "Outdated protocols such as SSLv3, TLS 1.0, and TLS 1.1 suffer from structural cryptographic weaknesses and enable downgrade attacks. "
            "Weak ciphers (RC4, 3DES, export ciphers) weaken encryption, untrusted or expired certificates expose users to Man-in-the-Middle (MITM) impersonation, "
            "and missing HTTP-to-HTTPS redirects allow initial unencrypted requests to be intercepted via SSL stripping."
        ),
        "overall_risk_summary": tls_security_score.get("severity_reason", ""),
    }

    return {
        "findings": findings,
        "evidence_register": evidence_register,
        "remediation_checklist": remediation_checklist,
        "risk_explanation": risk_explanation,
    }


def build_plaintext_http_assessment(
    *,
    domain: str,
    port: int,
    inspected_at_utc: str,
    http_redirect: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Build a complete structured report when a reachable target port serves plaintext HTTP without TLS.
    """
    score_checks = [
        {"name": "Certificate trust", "earned": 0, "maximum": 25, "passed": False,
         "detail": "No TLS handshake or X.509 certificate was presented by this port."},
        {"name": "Certificate validity and lifetime", "earned": 0, "maximum": 20, "passed": False,
         "detail": "Not applicable — endpoint does not serve TLS/X.509."},
        {"name": "Hostname identity", "earned": 0, "maximum": 20, "passed": False,
         "detail": "No certificate identity available to verify hostname."},
        {"name": "Negotiated TLS protocol", "earned": 0, "maximum": 15, "passed": False,
         "detail": f"Port {port} speaks plaintext HTTP rather than TLS 1.2/1.3."},
        {"name": "Negotiated cipher suite", "earned": 0, "maximum": 10, "passed": False,
         "detail": "No encryption cipher negotiated (unencrypted HTTP)."},
        {"name": "HTTP-to-HTTPS redirection",
         "earned": 8 if http_redirect.get("redirects_to_https") else 0,
         "maximum": 10,
         "passed": bool(http_redirect.get("redirects_to_https")),
         "detail": http_redirect.get("summary") or "No HTTP-to-HTTPS redirection observed."},
    ]
    raw_score = sum(c["earned"] for c in score_checks)
    tls_security_score = {
        "score": 0,
        "raw_score": raw_score,
        "cap_applied": raw_score > 0,
        "maximum": 100,
        "grade": "F",
        "risk_level": "Critical",
        "severity_reason": (
            f"Critical – Target {domain}:{port} responded over unencrypted HTTP without TLS/HTTPS support."
        ),
        "label": "No TLS / Unencrypted HTTP Service",
        "checks": score_checks,
        "scope": (
            "Measures observed X.509 certificate trust, validity, hostname match, negotiated TLS protocol/cipher, "
            "and HTTP-to-HTTPS redirection. This port served plaintext HTTP with no TLS handshake."
        ),
    }

    e01_raw = (
        f"Target: {domain}:{port}\n"
        f"TLS Handshake Attempt: FAILED (Server responded with non-TLS / plaintext HTTP data)\n"
        f"HTTP Probe Status: {http_redirect.get('status_code')}\n"
        f"Redirect Location: {http_redirect.get('location') or 'None'}\n"
        f"Observation: {http_redirect.get('summary')}"
    )
    findings = [
        {
            "id": "F-01",
            "title": "F-01: Unencrypted HTTP Service Exposed Without TLS/HTTPS",
            "affected_asset": f"http://{domain}:{port}",
            "severity": "Critical",
            "severity_reason": (
                "Critical – Traffic on this endpoint is transmitted in plaintext without TLS encryption or certificate authentication."
            ),
            "description": (
                f"Connecting to {domain}:{port} failed TLS negotiation while succeeding over plain HTTP "
                f"(status {http_redirect.get('status_code')}). No X.509 certificate or TLS session was established."
            ),
            "evidence_ids": ["E-01"],
            "evidence": f"E-01: Failed TLS handshake and plaintext HTTP response on {domain}:{port}.",
            "validation": [
                f"Run: openssl s_client -connect {domain}:{port} (fails TLS handshake with wrong version / plaintext response).",
                f"Run: curl -I http://{domain}:{port}/ (observes plain HTTP response).",
            ],
            "impact": (
                "All data, credentials, tokens, and responses on this port can be eavesdropped or altered in transit without server authentication."
            ),
            "recommendation": (
                "Enable HTTPS/TLS 1.2+ with a valid X.509 certificate (or terminate TLS via a reverse proxy) and redirect plaintext HTTP permanently (301/308) to HTTPS."
            ),
            "reference": "RFC 8446 (TLS 1.3); OWASP Transport Layer Security Cheat Sheet",
            "linked_evidence": ["E-01"],
        }
    ]
    evidence_register = [
        {
            "evidence_id": "E-01",
            "title": "TLS Handshake Failure & Plaintext HTTP Probe",
            "target": f"{domain}:{port}",
            "timestamp_utc": inspected_at_utc,
            "what_was_tested": f"TLS handshake attempt and HTTP probe on {domain}:{port}.",
            "what_it_proves": f"Endpoint {domain}:{port} serves plaintext HTTP without TLS.",
            "raw_output": e01_raw,
            "linked_findings": ["F-01"],
        }
    ]
    remediation_checklist = [
        {
            "priority": "Critical",
            "item": "Enable TLS 1.2 / 1.3 and Provision X.509 Certificate",
            "status": "Action Required",
            "detail": f"Configure {domain}:{port} (or an HTTPS reverse proxy) to serve TLS 1.3/1.2 with a valid certificate.",
            "verification": f"openssl s_client -connect {domain}:{port} -tls1_3",
        },
        {
            "priority": "High",
            "item": "Redirect Plaintext HTTP to HTTPS & Enable HSTS",
            "status": "Action Required",
            "detail": "Issue permanent 301/308 redirects from HTTP to HTTPS and configure Strict-Transport-Security.",
            "verification": f"curl -I http://{domain}:{port}/",
        },
    ]
    risk_explanation = {
        "purpose_of_tls": (
            "Transport Layer Security (TLS) protects web traffic with encryption, integrity verification, and X.509 server authentication."
        ),
        "why_weak_configs_are_risky": (
            "Serving an application over unencrypted HTTP without TLS exposes all traffic to passive sniffing and active tampering."
        ),
        "overall_risk_summary": tls_security_score["severity_reason"],
    }

    return {
        "status": "success",
        "domain": domain,
        "port": port,
        "inspected_at_utc": inspected_at_utc,
        "connection": {
            "status": "Plaintext HTTP Only (No TLS)",
            "tls_version": "None (HTTP Only)",
            "cipher_suite": "None",
        },
        "certificate": {
            "subject": "None (No TLS Certificate)",
            "subject_full": "N/A — Endpoint served plaintext HTTP without TLS",
            "issuer": "None (Unencrypted HTTP)",
            "issuer_full": "N/A",
            "serial_number": "N/A",
            "signature_algorithm": "N/A",
            "public_key": "N/A",
            "sha256_fingerprint": "N/A",
            "valid_from": "N/A",
            "valid_until": "N/A",
            "days_remaining": 0,
            "subject_alt_names": [],
            "chain": [],
        },
        "http_redirect": http_redirect,
        "security_checks": {
            "certificate_trust": {
                "passed": False,
                "status_text": "FAIL — No TLS certificate presented",
                "message": f"Port {port} responded with plaintext HTTP instead of TLS.",
            },
            "expiration": {
                "passed": False,
                "status_text": "FAIL — No certificate available",
                "message": "No X.509 certificate exists on an unencrypted HTTP endpoint.",
                "days_remaining": 0,
            },
            "hostname_verification": {
                "passed": False,
                "status_text": "FAIL — Hostname not verified (No TLS)",
                "message": "Server identity cannot be cryptographically verified without TLS.",
            },
            "tls_version": {
                "passed": False,
                "status_text": "None (Plaintext HTTP)",
                "version": "None",
            },
            "http_to_https": {
                "passed": bool(http_redirect.get("redirects_to_https")),
                "status_text": (
                    f"PASS — Redirects ({http_redirect.get('status_code')}) to HTTPS"
                    if http_redirect.get("redirects_to_https")
                    else f"WARN — HTTP {http_redirect.get('status_code')} without HTTPS redirect"
                ),
                "message": http_redirect.get("summary") or "HTTP probe completed.",
            },
        },
        "tls_security_score": tls_security_score,
        "assessment": {
            "findings": findings,
            "evidence_register": evidence_register,
            "remediation_checklist": remediation_checklist,
            "risk_explanation": risk_explanation,
        },
    }

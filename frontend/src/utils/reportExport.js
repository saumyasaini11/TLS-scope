/**
 * Report Export Utilities (Markdown & Printable HTML)
 * Generates submission-ready reports strictly from observed inspection data.
 */

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function buildAssessmentMarkdownReport(report) {
  const {
    domain,
    port,
    inspected_at_utc: inspectedAt,
    connection,
    certificate,
    security_checks: checks,
    http_redirect: httpRedir = {},
    tls_security_score: score,
    assessment = {},
  } = report;

  const findings = assessment.findings || [];
  const evidence = assessment.evidence_register || [];
  const checklist = assessment.remediation_checklist || [];
  const riskExpl = assessment.risk_explanation || {};
  const chain = certificate.chain || [];
  const sans = certificate.subject_alt_names || [];

  const chainRows = chain.length
    ? chain
        .map(
          (c) =>
            `| ${c.position} | ${c.role} | ${c.subject} | ${c.issuer} | ${c.valid_from} to ${c.valid_until} |`
        )
        .join('\n')
    : `| 0 | Leaf (Server) | ${certificate.subject} | ${certificate.issuer} | ${certificate.valid_from} to ${certificate.valid_until} |`;

  const findingsMarkdown = findings
    .map((f) => {
      const valSteps = (f.validation || []).map((s, i) => `${i + 1}. ${s}`).join('\n');
      return `### ${f.title}

| Field | Details |
| :--- | :--- |
| **Finding ID and title** | ${f.title} |
| **Affected asset** | \`${f.affected_asset}\` |
| **Severity** | **${f.severity}** — ${f.severity_reason} |
| **Description** | ${f.description} |
| **Evidence** | ${f.evidence} |
| **Validation** | ${(f.validation || []).map((s, i) => `${i + 1}) ${s}`).join(' ')} |
| **Impact** | ${f.impact} |
| **Recommendation** | ${f.recommendation} |
| **Reference** | ${f.reference} |

**Reproducible Validation Steps:**
${valSteps}
`;
    })
    .join('\n---\n\n');

  const riskPriorityRows = findings
    .map(
      (f, idx) =>
        `| ${f.id} | ${f.affected_asset} | **${f.severity}** | ${f.severity_reason} | P${
          f.severity === 'Critical' ? 1 : f.severity === 'High' ? 2 : f.severity === 'Medium' ? 3 : 4
        } (${idx + 1}) |`
    )
    .join('\n');

  const checklistRows = checklist
    .map(
      (item) =>
        `| ${item.priority} | ${item.item} | ${item.status} | ${item.detail} | \`${item.verification}\` |`
    )
    .join('\n');

  const evidenceRegisterRows = evidence
    .map(
      (e) =>
        `| ${e.evidence_id} | ${e.title} | \`${e.target}\` | ${e.timestamp_utc} | ${(e.linked_findings || []).join(', ')} |`
    )
    .join('\n');

  const evidenceBlocks = evidence
    .map(
      (e) => `#### ${e.evidence_id}: ${e.title}
- **Target:** \`${e.target}\`
- **Tested At:** ${e.timestamp_utc}
- **What Was Tested:** ${e.what_was_tested}
- **What It Proves:** ${e.what_it_proves}
- **Linked Findings:** ${(e.linked_findings || []).join(', ')}

\`\`\`text
${e.raw_output}
\`\`\`
`
    )
    .join('\n');

  return `# HTTPS, TLS and Certificate Configuration Assessment

---

## 1. Cover Page

| Field | Value |
| :--- | :--- |
| **Course** | OS, Application and Cloud Security (PBL) |
| **Project Title** | HTTPS, TLS and Certificate Configuration Assessment |
| **Prepared By** | Saumya Saini |
| **Approved Target Assessed** | \`${domain}\` (TCP/${port} & HTTP/${80}) |
| **Student Name / Email ID** | Saumya Saini — _[Add University Email]_ |
| **Faculty Name** | _[Add Faculty Guide Name]_ |
| **Assessment Timestamp (UTC)** | ${inspectedAt || 'N/A'} |
| **Submission Date** | ${(inspectedAt || '').slice(0, 10) || new Date().toISOString().slice(0, 10)} |

---

## 2. Executive Summary

This report documents the transport-layer security (TLS) and HTTPS configuration assessment conducted for the approved target **\`${domain}\`** using **TLScope** (Python \`ssl\`, \`socket\`, \`cryptography\`, and non-following HTTP probing).

- **Overall TLS Security Score:** **${score ? `${score.score}/100 (Grade ${score.grade})` : 'N/A'}**
- **Overall Risk Rating:** **${score ? score.risk_level : 'N/A'}** — ${score?.severity_reason || ''}
- **Certificate Trust & Identity:** ${checks.certificate_trust?.status_text} | ${checks.hostname_verification?.status_text}
- **Certificate Validity:** ${checks.expiration?.status_text}
- **Negotiated TLS & Cipher:** \`${connection.tls_version}\` / \`${connection.cipher_suite}\`
- **HTTP-to-HTTPS Observation:** ${httpRedir.summary || 'Not tested'}

**Top Recommendations:**
${checklist.map((c) => `- **[${c.priority}] ${c.item}:** ${c.detail}`).join('\n')}

---

## 3. Scope and Rules of Engagement

- **Approved Target:** \`${domain}\` on TCP port ${port} (HTTPS/TLS) and TCP port 80 (HTTP redirect check).
- **Exclusions:** No denial-of-service testing, no brute-force attacks, no application-layer exploitation, and no submission of private/internal university hosts to third-party public scanning sites.
- **Assessment Date (UTC):** ${inspectedAt || 'N/A'}
- **Permitted Methods:** Passive/non-intrusive TLS handshake inspection, X.509 certificate parsing, and a single non-following HTTP GET/HEAD request to observe redirect and HSTS headers.

---

## 4. System Description

The assessed endpoint serves HTTPS over TCP/${port} (and was probed for HTTP redirection on TCP/80).

### Observed Certificate & Chain Details (Table 1)

| Property | Observed Value |
| :--- | :--- |
| **Subject Common Name (CN)** | \`${certificate.subject}\` |
| **Subject Distinguished Name** | \`${certificate.subject_full || certificate.subject}\` |
| **Issuer** | \`${certificate.issuer}\` |
| **Serial Number** | \`${certificate.serial_number || 'N/A'}\` |
| **Signature Algorithm** | \`${certificate.signature_algorithm || 'N/A'}\` |
| **Public Key** | \`${certificate.public_key || 'N/A'}\` |
| **Valid From (UTC)** | ${certificate.valid_from} |
| **Valid Until (UTC)** | ${certificate.valid_until} |
| **Days Remaining** | ${certificate.days_remaining} days |
| **SHA-256 Fingerprint** | \`${certificate.sha256_fingerprint || 'N/A'}\` |
| **Subject Alternative Names (${sans.length})** | ${sans.length ? sans.slice(0, 15).map((s) => `\`${s}\``).join(', ') + (sans.length > 15 ? ` ... (+${sans.length - 15} more)` : '') : 'None'} |

### Certificate Chain Hierarchy (Table 2)

| Position | Role | Subject | Issuer | Validity Window |
| :--- | :--- | :--- | :--- | :--- |
${chainRows}

### HTTP-to-HTTPS Observation (Table 3)

| Check Item | Observed Value |
| :--- | :--- |
| **HTTP Probe URL** | \`${httpRedir.tested_url || `http://${domain}/`}\` |
| **Port 80 Reachable** | ${httpRedir.port_80_reachable ? 'Yes' : 'No'} |
| **HTTP Status Code** | ${httpRedir.status_code ?? 'N/A'} |
| **Redirect Location Header** | ${httpRedir.location ? `\`${httpRedir.location}\`` : 'None'} |
| **Redirects to HTTPS** | ${httpRedir.redirects_to_https ? (httpRedir.is_permanent_redirect ? 'Yes (Permanent)' : 'Yes (Temporary)') : 'No'} |
| **HSTS Header (HTTPS)** | ${httpRedir.hsts_present ? `Present (\`${httpRedir.hsts_value}\`)` : 'Not observed'} |
| **Summary** | ${httpRedir.summary || 'N/A'} |

---

## 5. Methodology

1. **Input Sanitization & Target Validation:** Verified hostname format and public DNS resolution to prevent scanning unauthorized internal/loopback networks.
2. **Live TLS Handshake & Chain Capture (Port ${port}):** Executed a standard verified TLS handshake using Python \`ssl\`/\`socket\`, capturing negotiated TLS protocol version, cipher suite, and presented X.509 chain (with unverified fallback only for metadata extraction when trust failed).
3. **X.509 Certificate Analysis:** Parsed ASN.1 certificate fields using Python \`cryptography\` to verify trust chain, validity window, and CN/SAN hostname matching.
4. **HTTP-to-HTTPS Redirect & HSTS Probe (Port 80 / 443):** Sent a non-following HTTP request (\`follow_redirects=False\`) via \`httpx\` to record exact status codes, \`Location\` headers, and \`Strict-Transport-Security\`.
5. **Risk & Evidence Documentation:** Mapped every check honestly to a standard severity scale (\`Critical\`, \`High\`, \`Medium\`, \`Low\`, \`Informational\`) with contextual reasoning and linked Evidence IDs (\`E-01\`–\`E-04\`).

### Purpose of TLS & Risk Explanation
- **Purpose of TLS:** ${riskExpl.purpose_of_tls || ''}
- **Why Outdated Protocols & Weak Configurations Are Risky:** ${riskExpl.why_weak_configs_are_risky || ''}

---

## 6. Results and Findings

${findingsMarkdown}

---

## 7. Risk Prioritisation

| Finding ID | Affected Asset | Severity | Rationale | Recommended Priority |
| :--- | :--- | :--- | :--- | :--- |
${riskPriorityRows}

---

## 8. Remediation Plan (TLS Remediation Checklist)

| Priority | Control / Action Item | Current Status | Specific Fix | Verification Method |
| :--- | :--- | :--- | :--- | :--- |
${checklistRows}

---

## 9. Conclusion and Limitations

- **What Was Observed:** Target \`${domain}\` was assessed with an overall score of **${score?.score ?? 'N/A'}/100** (**${score?.risk_level ?? 'N/A'}** risk). All clean checks and gaps are recorded transparently in Section 6.
- **Limitations:** This automated inspection performs a single live TLS handshake (observing the strongest mutually negotiated protocol and cipher) rather than exhaustive legacy cipher enumeration. Therefore, it does not claim the system is completely secure; lab validation using \`openssl s_client -tls1\`, \`openssl s_client -tls1_1\`, or an approved local \`testssl.sh\` run should be included to confirm legacy protocol rejection.

---

## 10. References

1. Rescorla, E. (2018). *The Transport Layer Security (TLS) Protocol Version 1.3* (RFC 8446). IETF.
2. Cooper, D., et al. (2008). *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile* (RFC 5280). IETF.
3. Hodges, J., Jackson, C., & Barth, A. (2012). *HTTP Strict Transport Security (HSTS)* (RFC 6797). IETF.
4. Moriarty, K., & Farrell, S. (2021). *Deprecating TLS 1.0 and TLS 1.1* (RFC 8996). IETF.
5. OWASP Foundation. *Transport Layer Security Cheat Sheet* and *HTTP Strict Transport Security Cheat Sheet*.

---

## Appendices

### Appendix A: Evidence Register

| Evidence ID | Title | Target | Timestamp (UTC) | Linked Findings |
| :--- | :--- | :--- | :--- | :--- |
${evidenceRegisterRows}

### Appendix B: Verbatim Evidence Outputs

${evidenceBlocks}

### Appendix C: Individual Contribution Log & Meeting Notes

| Member Name | Role / Task Completed | Date | Notes |
| :--- | :--- | :--- | :--- |
| _[Member 1]_ | TLS handshake & certificate inspection | ${(inspectedAt || '').slice(0, 10)} | Completed using TLScope & OpenSSL |
| _[Member 2]_ | HTTP-to-HTTPS redirect & report review | ${(inspectedAt || '').slice(0, 10)} | Verified findings & evidence register |
`;
}

export function downloadAssessmentMarkdown(report) {
  const md = buildAssessmentMarkdownReport(report);
  const safeHost = (report.domain || 'target').replace(/[^a-zA-Z0-9.-]/g, '_');
  triggerDownload(`TLS_Assessment_${safeHost}.md`, md, 'text/markdown;charset=utf-8');
}

export function downloadAssessmentHtml(report) {
  const {
    domain,
    port,
    inspected_at_utc: inspectedAt,
    connection,
    certificate,
    http_redirect: httpRedir = {},
    tls_security_score: score,
    assessment = {},
  } = report;

  const findings = assessment.findings || [];
  const evidence = assessment.evidence_register || [];
  const checklist = assessment.remediation_checklist || [];
  const riskExpl = assessment.risk_explanation || {};
  const chain = certificate.chain || [];

  const sevBadgeClass = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'badge critical';
    if (s === 'high') return 'badge high';
    if (s === 'medium') return 'badge medium';
    if (s === 'low') return 'badge low';
    return 'badge info';
  };

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>TLS Assessment - ${escapeHtml(domain)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; max-width: 960px; margin: 32px auto; padding: 0 20px; line-height: 1.55; }
    h1 { font-size: 24px; border-bottom: 2px solid #1e293b; padding-bottom: 8px; }
    h2 { font-size: 18px; margin-top: 28px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; color: #1e293b; }
    h3 { font-size: 15px; margin-top: 20px; color: #0f172a; }
    table { width: 100%; border-collapse: collapse; margin: 12px 0 18px; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; width: 220px; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    pre { background: #f8fafc; border: 1px solid #cbd5e1; padding: 10px; border-radius: 6px; white-space: pre-wrap; word-break: break-word; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .critical { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
    .high { background: #ffedd5; color: #9a3412; border: 1px solid #fdba74; }
    .medium { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
    .low { background: #dbeafe; color: #1e40af; border: 1px solid #93c5fd; }
    .info { background: #e2e8f0; color: #334155; border: 1px solid #cbd5e1; }
    .summary-box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px 16px; margin: 14px 0; }
    @media print { body { margin: 12px; } .no-print { display: none; } }
  </style>
</head>
<body>
  <div class="no-print" style="margin-bottom:16px;padding:10px 14px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:6px;font-size:13px;">
    <strong>Tip:</strong> Use your browser's Print dialog (Ctrl+P / Cmd+P) and choose <em>Save as PDF</em> to submit this report as a PDF.
    <button onclick="window.print()" style="margin-left:12px;padding:4px 10px;cursor:pointer;">Print / Save PDF</button>
  </div>

  <h1>HTTPS, TLS and Certificate Configuration Assessment</h1>

  <h2>1. Cover Details &amp; Executive Summary</h2>
  <table>
    <tr><th>Course / Project</th><td>OS, Application &amp; Cloud Security (PBL) — TLS Assessment</td></tr>
    <tr><th>Approved Target</th><td><code>${escapeHtml(domain)}</code> (Port ${escapeHtml(port)} HTTPS / Port 80 HTTP)</td></tr>
    <tr><th>Assessment Timestamp</th><td>${escapeHtml(inspectedAt || 'N/A')}</td></tr>
    <tr><th>TLS Security Score</th><td><strong>${escapeHtml(score?.score ?? 'N/A')}/100</strong> (Grade ${escapeHtml(score?.grade ?? 'N/A')}) &mdash; <span class="${sevBadgeClass(score?.risk_level)}">${escapeHtml(score?.risk_level ?? 'N/A')} Risk</span></td></tr>
    <tr><th>Severity Rationale</th><td>${escapeHtml(score?.severity_reason || '')}</td></tr>
    <tr><th>Student / Faculty Info</th><td>Saumya Saini — <em>[Fill in university email, faculty name, and submission date]</em></td></tr>
  </table>

  <div class="summary-box">
    <strong>Purpose of TLS &amp; Risk Context:</strong> ${escapeHtml(riskExpl.purpose_of_tls || '')}<br/><br/>
    <strong>Why Weak Configurations Are Risky:</strong> ${escapeHtml(riskExpl.why_weak_configs_are_risky || '')}
  </div>

  <h2>2. Certificate, Chain &amp; HTTP-to-HTTPS Observations</h2>
  <table>
    <tr><th>Subject CN / DN</th><td><code>${escapeHtml(certificate.subject)}</code> (${escapeHtml(certificate.subject_full || '')})</td></tr>
    <tr><th>Issuer</th><td>${escapeHtml(certificate.issuer)}</td></tr>
    <tr><th>Validity Window</th><td>${escapeHtml(certificate.valid_from)} &rarr; ${escapeHtml(certificate.valid_until)} (${escapeHtml(certificate.days_remaining)} days remaining)</td></tr>
    <tr><th>Negotiated TLS / Cipher</th><td><code>${escapeHtml(connection.tls_version)}</code> / <code>${escapeHtml(connection.cipher_suite)}</code></td></tr>
    <tr><th>Serial / Public Key / Sig</th><td><code>${escapeHtml(certificate.serial_number || 'N/A')}</code> | ${escapeHtml(certificate.public_key || 'N/A')} | ${escapeHtml(certificate.signature_algorithm || 'N/A')}</td></tr>
    <tr><th>HTTP-to-HTTPS Redirect</th><td>${escapeHtml(httpRedir.summary || 'N/A')} (Status: ${escapeHtml(httpRedir.status_code ?? 'N/A')}, Location: <code>${escapeHtml(httpRedir.location || 'None')}</code>)</td></tr>
    <tr><th>HSTS Header</th><td>${httpRedir.hsts_present ? `<code>${escapeHtml(httpRedir.hsts_value)}</code>` : 'Not observed on HTTPS response'}</td></tr>
  </table>

  ${chain.length ? `
  <h3>Certificate Chain (${chain.length} certificate(s))</h3>
  <table>
    <tr><th style="width:60px">#</th><th style="width:130px">Role</th><th>Subject</th><th>Issuer</th><th>Valid Until</th></tr>
    ${chain.map(c => `<tr><td>${c.position}</td><td>${escapeHtml(c.role)}</td><td>${escapeHtml(c.subject)}</td><td>${escapeHtml(c.issuer)}</td><td>${escapeHtml(c.valid_until)}</td></tr>`).join('')}
  </table>` : ''}

  <h2>3. Findings (Structured Documentation Format)</h2>
  ${findings.map(f => `
    <h3>${escapeHtml(f.title)} <span class="${sevBadgeClass(f.severity)}">${escapeHtml(f.severity)}</span></h3>
    <table>
      <tr><th>Affected asset</th><td><code>${escapeHtml(f.affected_asset)}</code></td></tr>
      <tr><th>Severity &amp; reason</th><td><strong>${escapeHtml(f.severity)}</strong> &mdash; ${escapeHtml(f.severity_reason)}</td></tr>
      <tr><th>Description</th><td>${escapeHtml(f.description)}</td></tr>
      <tr><th>Evidence</th><td>${escapeHtml(f.evidence)}</td></tr>
      <tr><th>Validation</th><td><ol style="margin:0;padding-left:18px;">${(f.validation || []).map(v => `<li><code>${escapeHtml(v)}</code></li>`).join('')}</ol></td></tr>
      <tr><th>Impact</th><td>${escapeHtml(f.impact)}</td></tr>
      <tr><th>Recommendation</th><td>${escapeHtml(f.recommendation)}</td></tr>
      <tr><th>Reference</th><td>${escapeHtml(f.reference)}</td></tr>
    </table>
  `).join('')}

  <h2>4. TLS Remediation Checklist</h2>
  <table>
    <tr><th style="width:100px">Priority</th><th style="width:200px">Control</th><th style="width:130px">Status</th><th>Action &amp; Verification</th></tr>
    ${checklist.map(c => `<tr><td><strong>${escapeHtml(c.priority)}</strong></td><td>${escapeHtml(c.item)}</td><td>${escapeHtml(c.status)}</td><td>${escapeHtml(c.detail)}<br/><code>${escapeHtml(c.verification)}</code></td></tr>`).join('')}
  </table>

  <h2>5. Evidence Register &amp; Raw Outputs</h2>
  <table>
    <tr><th style="width:90px">ID</th><th style="width:210px">Title</th><th>Target &amp; Linked Findings</th><th>What It Proves</th></tr>
    ${evidence.map(e => `<tr><td><strong>${escapeHtml(e.evidence_id)}</strong></td><td>${escapeHtml(e.title)}</td><td><code>${escapeHtml(e.target)}</code><br/>Findings: ${escapeHtml((e.linked_findings || []).join(', '))}</td><td>${escapeHtml(e.what_it_proves)}</td></tr>`).join('')}
  </table>
  ${evidence.map(e => `
    <h3>${escapeHtml(e.evidence_id)}: ${escapeHtml(e.title)}</h3>
    <p style="font-size:12px;color:#475569;"><strong>Caption:</strong> Tested ${escapeHtml(e.what_was_tested)} Target: <code>${escapeHtml(e.target)}</code> at ${escapeHtml(e.timestamp_utc)}.</p>
    <pre>${escapeHtml(e.raw_output)}</pre>
  `).join('')}

  <h2>6. Scope Limits &amp; References</h2>
  <p style="font-size:13px;">${escapeHtml(score?.scope || '')}</p>
  <ul style="font-size:13px;">
    <li>RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3</li>
    <li>RFC 5280 — Internet X.509 Public Key Infrastructure Certificate and CRL Profile</li>
    <li>RFC 6797 — HTTP Strict Transport Security (HSTS)</li>
    <li>OWASP Transport Layer Security Cheat Sheet &amp; HSTS Cheat Sheet</li>
  </ul>
</body>
</html>`;

  const safeHost = (domain || 'target').replace(/[^a-zA-Z0-9.-]/g, '_');
  triggerDownload(`TLS_Assessment_${safeHost}.html`, html, 'text/html;charset=utf-8');
}

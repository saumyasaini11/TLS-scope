import React, { useState } from 'react';
import { 
  ShieldCheck, 
  Lock, 
  Server, 
  Calendar, 
  Clock, 
  CheckCircle2, 
  XCircle, 
  Copy, 
  Check, 
  ChevronDown, 
  ChevronUp, 
  Layers, 
  Globe,
  Download,
  FileText,
  ArrowRightLeft,
  AlertTriangle,
  ClipboardCheck,
  FileCode2
} from 'lucide-react';
import { downloadAssessmentMarkdown, downloadAssessmentHtml } from '../utils/reportExport';

const SEVERITY_BADGES = {
  Critical: 'bg-red-950/80 text-red-300 border-red-700/80',
  High: 'bg-orange-950/80 text-orange-300 border-orange-700/80',
  Medium: 'bg-amber-950/80 text-amber-300 border-amber-700/80',
  Low: 'bg-blue-950/80 text-blue-300 border-blue-700/80',
  Informational: 'bg-slate-800 text-slate-300 border-slate-700',
};

export default function CertificateReport({ report }) {
  const [copied, setCopied] = useState(false);
  const [showAllSans, setShowAllSans] = useState(false);
  const [expandedEvidence, setExpandedEvidence] = useState({ 'E-01': true, 'E-04': true });

  if (!report) return null;

  const {
    domain,
    port,
    inspected_at_utc: inspectedAt,
    connection,
    certificate,
    security_checks,
    http_redirect: httpRedirect = {},
    assessment = {},
  } = report;
  const scoreReport = report.tls_security_score;
  const findings = assessment.findings || [];
  const evidenceRegister = assessment.evidence_register || [];
  const remediationChecklist = assessment.remediation_checklist || [];
  const riskExplanation = assessment.risk_explanation || {};
  const chain = certificate.chain || [];

  const scoreTone = !scoreReport
    ? "slate"
    : scoreReport.risk_level === "Low"
      ? "emerald"
      : scoreReport.risk_level === "Medium"
        ? "amber"
        : "red";
  const scoreStyles = {
    emerald: { text: "text-emerald-400", bar: "bg-emerald-500", border: "border-emerald-900/60", panel: "bg-emerald-950/20" },
    blue: { text: "text-blue-400", bar: "bg-blue-500", border: "border-blue-900/60", panel: "bg-blue-950/20" },
    amber: { text: "text-amber-400", bar: "bg-amber-500", border: "border-amber-900/60", panel: "bg-amber-950/20" },
    red: { text: "text-red-400", bar: "bg-red-500", border: "border-red-900/60", panel: "bg-red-950/20" },
    slate: { text: "text-slate-300", bar: "bg-slate-500", border: "border-slate-800", panel: "bg-slate-950/30" },
  };
  const scoreStyle = scoreStyles[scoreTone];

  const toggleEvidence = (id) => {
    setExpandedEvidence((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleCopyReport = () => {
    const summary = `TLS & HTTPS Assessment Report for ${domain}:${port}
Inspected At (UTC): ${inspectedAt || "N/A"}
---------------------------------
Status: ${connection.status}
TLS Security Score: ${scoreReport ? `${scoreReport.score}/100 (Grade ${scoreReport.grade}, ${scoreReport.risk_level} risk)` : "Not available"}
Severity Reason: ${scoreReport?.severity_reason || "N/A"}
TLS Version: ${connection.tls_version}
Cipher Suite: ${connection.cipher_suite}

Certificate Details:
Subject (CN): ${certificate.subject}
Issuer: ${certificate.issuer}
Valid From: ${certificate.valid_from}
Valid Until: ${certificate.valid_until}
Days Remaining: ${certificate.days_remaining}

Security Checks:
- Trust: ${security_checks.certificate_trust.status_text}
- Expiration: ${security_checks.expiration.status_text}
- Hostname: ${security_checks.hostname_verification.status_text}
- TLS Version: ${security_checks.tls_version.status_text}
- HTTP-to-HTTPS: ${security_checks.http_to_https?.status_text || httpRedirect.summary || "Not checked"}
- HSTS Header: ${httpRedirect.hsts_present ? httpRedirect.hsts_value : "Not observed"}
`;
    if (navigator?.clipboard?.writeText) {
      navigator.clipboard.writeText(summary)
        .then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 2000);
        })
        .catch(() => {});
    }
  };

  const sans = certificate.subject_alt_names || [];
  const displaySans = showAllSans ? sans : sans.slice(0, 10);

  return (
    <div className="space-y-5">
      {/* Report Header Panel */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-slate-400 mb-1">
              <span>TLS ASSESSMENT REPORT</span>
              <span>/</span>
              <span>PORT {port} &amp; 80</span>
              <span>/</span>
              <span>{inspectedAt || 'TLS HANDSHAKE'}</span>
            </div>
            <h3 className="text-xl sm:text-2xl font-bold text-white font-mono flex items-center gap-2">
              <Globe className="w-5 h-5 text-blue-400" />
              <span>{domain}</span>
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium bg-emerald-950/60 text-emerald-400 border border-emerald-800/60">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              Connection: {connection.status}
            </span>

            <button
              type="button"
              onClick={() => downloadAssessmentMarkdown(report)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 border border-blue-500/40 rounded-lg transition"
              title="Download Assessment Report (.md)"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download Report (.md)</span>
            </button>

            <button
              type="button"
              onClick={() => downloadAssessmentHtml(report)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition"
              title="Download Printable HTML Report (Save as PDF)"
            >
              <FileText className="w-3.5 h-3.5 text-blue-400" />
              <span>Printable (.html)</span>
            </button>

            <button
              type="button"
              onClick={handleCopyReport}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition"
              title="Copy Summary to Clipboard"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Transparent TLS Security Score */}
      {scoreReport && (
        <section className={`rounded-xl border ${scoreStyle.border} ${scoreStyle.panel} p-5 shadow-sm space-y-4`}>
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <ShieldCheck className={`w-4 h-4 ${scoreStyle.text}`} />
                <h4 className="text-sm font-semibold text-slate-100">TLS Security Score &amp; Severity Assessment</h4>
                <span className={`text-[10px] uppercase tracking-wider font-semibold border rounded px-2 py-0.5 ${SEVERITY_BADGES[scoreReport.risk_level] || SEVERITY_BADGES.Informational}`}>
                  {scoreReport.risk_level} Risk
                </span>
              </div>
              <p className="text-xs text-slate-300 mt-1">
                {scoreReport.label} · Grade {scoreReport.grade}
                {scoreReport.cap_applied ? ` · Normalized from ${scoreReport.raw_score}/100 (${scoreReport.risk_level} cap)` : ''}
              </p>
              {scoreReport.severity_reason && (
                <p className="text-xs text-slate-400 mt-1">{scoreReport.severity_reason}</p>
              )}
            </div>
            <div className="flex items-end gap-2">
              <span className={`text-4xl font-bold font-mono ${scoreStyle.text}`}>{scoreReport.score}</span>
              <span className="text-sm text-slate-500 mb-1">/ 100</span>
            </div>
          </div>
          <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
            <div className={`h-full rounded-full ${scoreStyle.bar} transition-all`} style={{ width: `${scoreReport.score}%` }} />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {scoreReport.checks.map((item) => (
              <div key={item.name} className="rounded-lg bg-slate-950/60 border border-slate-800 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-200">{item.name}</span>
                  <span className={`text-xs font-mono ${item.passed ? "text-emerald-400" : "text-amber-400"}`}>{item.earned}/{item.maximum}</span>
                </div>
                <p className="text-[11px] leading-relaxed text-slate-400 mt-1">{item.detail}</p>
              </div>
            ))}
          </div>
          <p className="text-[11px] leading-relaxed text-slate-500 border-t border-slate-800 pt-3">
            Scope: {scoreReport.scope} A high TLS score does not prove that a website is completely secure or safe from phishing.
          </p>
        </section>
      )}

      {/* Security Verifications (including HTTP-to-HTTPS Redirect) */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h4 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-400" />
            <span>Cryptographic &amp; Transport Verifications</span>
          </h4>
          <span className="text-[11px] text-slate-400 font-mono">Security Checks</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
          {/* Check 1: Trust */}
          <div className={`p-3.5 rounded-lg border text-xs ${
            security_checks.certificate_trust.passed 
              ? 'bg-slate-950/60 border-emerald-900/60' 
              : 'bg-red-950/20 border-red-900/60'
          }`}>
            <div className="flex items-start gap-2.5">
              {security_checks.certificate_trust.passed ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              ) : (
                <XCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              )}
              <div>
                <span className="font-semibold text-slate-300 uppercase tracking-wider text-[10px] block">
                  1. Certificate Trust
                </span>
                <p className={`font-semibold text-sm mt-0.5 ${
                  security_checks.certificate_trust.passed ? 'text-emerald-400' : 'text-red-400'
                }`}>
                  {security_checks.certificate_trust.status_text}
                </p>
                <p className="text-slate-400 text-xs mt-1">
                  {security_checks.certificate_trust.message}
                </p>
              </div>
            </div>
          </div>

          {/* Check 2: Expiration */}
          <div className={`p-3.5 rounded-lg border text-xs ${
            security_checks.expiration.passed 
              ? 'bg-slate-950/60 border-emerald-900/60' 
              : 'bg-red-950/20 border-red-900/60'
          }`}>
            <div className="flex items-start gap-2.5">
              {security_checks.expiration.passed ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              ) : (
                <XCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              )}
              <div>
                <span className="font-semibold text-slate-300 uppercase tracking-wider text-[10px] block">
                  2. Certificate Validity
                </span>
                <p className={`font-semibold text-sm mt-0.5 ${
                  security_checks.expiration.passed ? 'text-emerald-400' : 'text-red-400'
                }`}>
                  {security_checks.expiration.status_text}
                </p>
                <p className="text-slate-400 text-xs mt-1">
                  {security_checks.expiration.message}
                </p>
              </div>
            </div>
          </div>

          {/* Check 3: Hostname */}
          <div className={`p-3.5 rounded-lg border text-xs ${
            security_checks.hostname_verification.passed 
              ? 'bg-slate-950/60 border-emerald-900/60' 
              : 'bg-red-950/20 border-red-900/60'
          }`}>
            <div className="flex items-start gap-2.5">
              {security_checks.hostname_verification.passed ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              ) : (
                <XCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              )}
              <div>
                <span className="font-semibold text-slate-300 uppercase tracking-wider text-[10px] block">
                  3. Hostname Verification
                </span>
                <p className={`font-semibold text-sm mt-0.5 ${
                  security_checks.hostname_verification.passed ? 'text-emerald-400' : 'text-red-400'
                }`}>
                  {security_checks.hostname_verification.status_text}
                </p>
                <p className="text-slate-400 text-xs mt-1">
                  {security_checks.hostname_verification.message}
                </p>
              </div>
            </div>
          </div>

          {/* Check 4: TLS Version */}
          <div className={`p-3.5 rounded-lg border text-xs ${
            security_checks.tls_version.passed
              ? 'border-slate-800 bg-slate-950/60'
              : 'bg-red-950/20 border-red-900/60'
          }`}>
            <div className="flex items-start gap-2.5">
              {security_checks.tls_version.passed ? (
                <CheckCircle2 className="w-4 h-4 text-blue-400 flex-shrink-0 mt-0.5" />
              ) : (
                <XCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              )}
              <div>
                <span className="font-semibold text-slate-300 uppercase tracking-wider text-[10px] block">
                  4. Protocol Security
                </span>
                <p className="font-semibold text-sm text-blue-300 mt-0.5 font-mono">
                  {connection.tls_version} Negotiated
                </p>
                <p className="text-slate-400 text-xs mt-1">
                  Cipher: <span className="font-mono text-slate-300">{connection.cipher_suite}</span>
                </p>
              </div>
            </div>
          </div>

          {/* Check 5: HTTP-to-HTTPS Redirect Observation */}
          {security_checks.http_to_https && (
            <div className={`md:col-span-2 p-3.5 rounded-lg border text-xs ${
              security_checks.http_to_https.passed
                ? 'bg-slate-950/60 border-emerald-900/60'
                : 'bg-amber-950/20 border-amber-800/60'
            }`}>
              <div className="flex items-start gap-2.5">
                <ArrowRightLeft className={`w-4 h-4 flex-shrink-0 mt-0.5 ${
                  security_checks.http_to_https.passed ? 'text-emerald-400' : 'text-amber-400'
                }`} />
                <div className="flex-1 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-300 uppercase tracking-wider text-[10px]">
                      5. HTTP-to-HTTPS Redirect &amp; HSTS Observation
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      HSTS: {httpRedirect.hsts_present ? 'Present' : 'Not observed'}
                    </span>
                  </div>
                  <p className={`font-semibold text-sm ${
                    security_checks.http_to_https.passed ? 'text-emerald-400' : 'text-amber-300'
                  }`}>
                    {security_checks.http_to_https.status_text}
                  </p>
                  <p className="text-slate-400 text-xs">
                    {httpRedirect.summary}
                    {httpRedirect.location ? (
                      <> Location: <code className="text-slate-200">{httpRedirect.location}</code></>
                    ) : null}
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Grid: Connection Parameters & Certificate Data */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        
        {/* Card: Connection Information */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
            <Server className="w-4 h-4 text-slate-400" />
            <h4 className="text-sm font-semibold text-slate-200">Connection &amp; Redirect Details</h4>
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <span className="text-slate-400 block mb-0.5">Host Target</span>
              <span className="font-mono text-slate-200 font-medium">{domain}</span>
            </div>

            <div>
              <span className="text-slate-400 block mb-0.5">TLS Protocol</span>
              <span className="font-mono px-2 py-0.5 rounded bg-slate-800 text-blue-300 border border-slate-700">
                {connection.tls_version}
              </span>
            </div>

            <div>
              <span className="text-slate-400 block mb-0.5">Cipher Suite</span>
              <span className="font-mono text-[11px] text-slate-300 bg-slate-950 p-2 rounded border border-slate-800 block break-all">
                {connection.cipher_suite}
              </span>
            </div>

            <div>
              <span className="text-slate-400 block mb-0.5">HTTP Port 80 Status</span>
              <span className="font-mono text-[11px] text-slate-300 bg-slate-950 p-2 rounded border border-slate-800 block">
                {httpRedirect.port_80_reachable
                  ? `HTTP ${httpRedirect.status_code} ${httpRedirect.redirects_to_https ? '-> HTTPS' : '(No HTTPS Redirect)'}`
                  : 'Port 80 unreachable / closed'}
              </span>
            </div>

            <div>
              <span className="text-slate-400 block mb-0.5">Strict-Transport-Security (HSTS)</span>
              <span className="font-mono text-[11px] text-slate-300 bg-slate-950 p-2 rounded border border-slate-800 block break-all">
                {httpRedirect.hsts_present ? httpRedirect.hsts_value : 'Not observed on HTTPS response'}
              </span>
            </div>
          </div>
        </div>

        {/* Card: Certificate Details (X.509) */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
            <Lock className="w-4 h-4 text-slate-400" />
            <h4 className="text-sm font-semibold text-slate-200">Certificate (X.509) &amp; Chain Info</h4>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <span className="text-slate-400 block mb-1">Subject / Common Name (CN)</span>
              <div className="font-mono text-blue-300 bg-slate-950 p-2.5 rounded border border-slate-800 break-all">
                {certificate.subject}
              </div>
            </div>

            <div>
              <span className="text-slate-400 block mb-1">Certificate Issuer</span>
              <div className="font-mono text-slate-200 bg-slate-950 p-2.5 rounded border border-slate-800 break-all">
                {certificate.issuer}
              </div>
            </div>

            <div>
              <span className="text-slate-400 block mb-1 flex items-center gap-1">
                <Calendar className="w-3.5 h-3.5 text-slate-400" />
                <span>Valid From</span>
              </span>
              <div className="font-mono text-slate-300 bg-slate-950 p-2.5 rounded border border-slate-800">
                {certificate.valid_from}
              </div>
            </div>

            <div>
              <span className="text-slate-400 block mb-1 flex items-center gap-1">
                <Calendar className="w-3.5 h-3.5 text-slate-400" />
                <span>Valid Until</span>
              </span>
              <div className="font-mono text-slate-300 bg-slate-950 p-2.5 rounded border border-slate-800">
                {certificate.valid_until}
              </div>
            </div>

            {certificate.public_key && (
              <div>
                <span className="text-slate-400 block mb-1">Public Key &amp; Signature</span>
                <div className="font-mono text-slate-300 bg-slate-950 p-2.5 rounded border border-slate-800 text-[11px]">
                  {certificate.public_key} &bull; {certificate.signature_algorithm}
                </div>
              </div>
            )}

            {certificate.serial_number && (
              <div>
                <span className="text-slate-400 block mb-1">Serial Number</span>
                <div className="font-mono text-slate-300 bg-slate-950 p-2.5 rounded border border-slate-800 text-[11px] break-all">
                  {certificate.serial_number}
                </div>
              </div>
            )}
          </div>

          {/* Days Remaining Banner */}
          <div className="pt-1">
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
              <span className="text-xs text-slate-400 flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-slate-400" />
                <span>Validity Remaining:</span>
                <strong className="text-slate-200 font-mono text-sm">{certificate.days_remaining} Days</strong>
              </span>

              <span className={`text-[11px] px-2 py-0.5 rounded font-medium ${
                certificate.days_remaining > 30 
                  ? 'bg-emerald-950 text-emerald-400 border border-emerald-800/80' 
                  : certificate.days_remaining > 0 
                    ? 'bg-amber-950 text-amber-400 border border-amber-800/80' 
                    : 'bg-red-950 text-red-400 border border-red-800/80'
              }`}>
                {certificate.days_remaining > 30 ? 'Active & Valid' : certificate.days_remaining > 0 ? 'Expiring Soon' : 'Expired'}
              </span>
            </div>
          </div>

          {/* Certificate Chain Hierarchy */}
          {chain.length > 0 && (
            <div className="pt-2 border-t border-slate-800 space-y-2">
              <span className="text-xs text-slate-400 font-medium block">
                Certificate Chain ({chain.length} level{chain.length > 1 ? 's' : ''})
              </span>
              <div className="space-y-1.5">
                {chain.map((entry) => (
                  <div key={entry.position} className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                    <div>
                      <span className="font-mono text-blue-400 mr-2">[{entry.position}] {entry.role}</span>
                      <span className="font-mono text-slate-200">{entry.subject}</span>
                    </div>
                    <span className="text-slate-400 font-mono">Issued by: {entry.issuer}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* SAN List */}
          <div className="pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs text-slate-400 font-medium flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-slate-400" />
                <span>Subject Alternative Names ({sans.length})</span>
              </span>

              {sans.length > 10 && (
                <button
                  type="button"
                  onClick={() => setShowAllSans(!showAllSans)}
                  className="text-xs text-blue-400 hover:text-blue-300 transition flex items-center gap-1"
                >
                  <span>{showAllSans ? 'Show Fewer' : `View All ${sans.length}`}</span>
                  {showAllSans ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                </button>
              )}
            </div>

            {sans.length === 0 ? (
              <p className="text-xs text-slate-500 italic">No Subject Alternative Names present.</p>
            ) : (
              <div className="flex flex-wrap gap-1.5 max-h-40 overflow-y-auto p-2.5 rounded bg-slate-950 border border-slate-800">
                {displaySans.map((san, idx) => (
                  <span
                    key={idx}
                    className="px-2 py-0.5 rounded bg-slate-900 text-slate-300 font-mono text-[11px] border border-slate-800"
                  >
                    {san}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Structured Findings Section (Exact 9-Field Format) */}
      {findings.length > 0 && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <h4 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              <span>Security Findings &amp; Observations</span>
            </h4>
            <div className="flex flex-wrap gap-1.5 text-[10px] font-semibold">
              {['Critical', 'High', 'Medium', 'Low', 'Informational'].map((sev) => {
                const count = findings.filter((f) => f.severity === sev).length;
                if (!count) return null;
                return (
                  <span key={sev} className={`px-2 py-0.5 rounded border ${SEVERITY_BADGES[sev]}`}>
                    {sev}: {count}
                  </span>
                );
              })}
            </div>
          </div>

          <div className="space-y-4">
            {findings.map((f) => (
              <div key={f.id} className="rounded-lg bg-slate-950/70 border border-slate-800 overflow-hidden">
                <div className="px-4 py-3 bg-slate-900/80 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <h5 className="text-xs sm:text-sm font-semibold text-slate-100">{f.title}</h5>
                  <span className={`self-start sm:self-auto text-[10px] uppercase tracking-wider font-semibold px-2.5 py-0.5 rounded border ${SEVERITY_BADGES[f.severity] || SEVERITY_BADGES.Informational}`}>
                    {f.severity}
                  </span>
                </div>
                <div className="p-4 grid grid-cols-1 gap-2.5 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Affected asset</span>
                    <span className="sm:col-span-3 font-mono text-slate-200">{f.affected_asset}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Severity &amp; reason</span>
                    <span className="sm:col-span-3 text-slate-300">{f.severity_reason}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Description</span>
                    <span className="sm:col-span-3 text-slate-300">{f.description}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Evidence</span>
                    <span className="sm:col-span-3 text-blue-300 font-mono">{f.evidence}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Validation</span>
                    <ol className="sm:col-span-3 list-decimal list-inside space-y-1 text-slate-300">
                      {(f.validation || []).map((step, i) => (
                        <li key={i} className="font-mono text-[11px]">{step}</li>
                      ))}
                    </ol>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Impact</span>
                    <span className="sm:col-span-3 text-slate-300">{f.impact}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Recommendation</span>
                    <span className="sm:col-span-3 text-emerald-300/90">{f.recommendation}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-1">
                    <span className="text-slate-400 font-medium">Reference</span>
                    <span className="sm:col-span-3 text-slate-400">{f.reference}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Evidence Register Section */}
      {evidenceRegister.length > 0 && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h4 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-blue-400" />
              <span>Evidence Register &amp; Raw Outputs</span>
            </h4>
            <span className="text-[11px] text-slate-400 font-mono">E-01 to E-0{evidenceRegister.length}</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3 font-medium">Evidence ID</th>
                  <th className="py-2 pr-3 font-medium">Title</th>
                  <th className="py-2 pr-3 font-medium">Target</th>
                  <th className="py-2 pr-3 font-medium">Linked Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {evidenceRegister.map((ev) => (
                  <tr key={ev.evidence_id} className="text-slate-300">
                    <td className="py-2 pr-3 font-mono text-blue-400 font-semibold">{ev.evidence_id}</td>
                    <td className="py-2 pr-3">{ev.title}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">{ev.target}</td>
                    <td className="py-2 pr-3 font-mono text-[11px]">{(ev.linked_findings || []).join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="space-y-2.5">
            {evidenceRegister.map((ev) => {
              const isOpen = !!expandedEvidence[ev.evidence_id];
              return (
                <div key={ev.evidence_id} className="rounded-lg bg-slate-950 border border-slate-800">
                  <button
                    type="button"
                    onClick={() => toggleEvidence(ev.evidence_id)}
                    className="w-full px-3.5 py-2.5 flex items-center justify-between text-left text-xs hover:bg-slate-900/50 transition"
                  >
                    <div>
                      <span className="font-mono font-semibold text-blue-400 mr-2">{ev.evidence_id}</span>
                      <span className="font-medium text-slate-200">{ev.title}</span>
                      <span className="text-slate-500 ml-2 font-mono text-[11px]">({ev.timestamp_utc})</span>
                    </div>
                    {isOpen ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
                  </button>
                  {isOpen && (
                    <div className="px-3.5 pb-3.5 pt-1 border-t border-slate-800/80 space-y-2 text-xs">
                      <p className="text-slate-400">
                        <strong className="text-slate-300">Caption:</strong> Tested {ev.what_was_tested} Target: <code className="text-slate-200">{ev.target}</code>. Proves: {ev.what_it_proves}
                      </p>
                      <pre className="p-3 rounded bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-words overflow-x-auto">
                        {ev.raw_output}
                      </pre>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* TLS Risk Explanation & Remediation Checklist */}
      {remediationChecklist.length > 0 && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h4 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <ClipboardCheck className="w-4 h-4 text-emerald-400" />
              <span>Risk Explanation &amp; TLS Remediation Checklist</span>
            </h4>
          </div>

          {riskExplanation.purpose_of_tls && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <span className="font-semibold text-slate-200 block">Why TLS Matters</span>
                <p className="text-slate-400 leading-relaxed">{riskExplanation.purpose_of_tls}</p>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <span className="font-semibold text-slate-200 block">Why Outdated Protocols &amp; Weak Configs Are Risky</span>
                <p className="text-slate-400 leading-relaxed">{riskExplanation.why_weak_configs_are_risky}</p>
              </div>
            </div>
          )}

          <div className="space-y-2">
            {remediationChecklist.map((item, idx) => (
              <div key={idx} className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs flex flex-col gap-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className={`text-[10px] font-semibold uppercase px-2 py-0.5 rounded border ${
                      item.priority === 'Critical'
                        ? SEVERITY_BADGES.Critical
                        : item.priority === 'High'
                          ? SEVERITY_BADGES.High
                          : item.priority === 'Medium'
                            ? SEVERITY_BADGES.Medium
                            : SEVERITY_BADGES.Informational
                    }`}>
                      {item.priority}
                    </span>
                    <span className="font-semibold text-slate-200">{item.item}</span>
                  </div>
                  <span className={`font-mono text-[11px] ${
                    item.status === 'Compliant' ? 'text-emerald-400' : 'text-amber-400'
                  }`}>
                    {item.status}
                  </span>
                </div>
                <p className="text-slate-400">{item.detail}</p>
                <code className="text-[11px] font-mono text-slate-300 bg-slate-900 px-2 py-1 rounded border border-slate-800/80 block break-all">
                  Verify: {item.verification}
                </code>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

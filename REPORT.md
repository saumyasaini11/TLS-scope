# TLScope — HTTPS/TLS Certificate Inspector

**PBL-based Assignment 2 — Project Report**

---

## Cover Page

**Project Title:** TLScope — HTTPS/TLS Certificate Inspector

**Course:** CSSF4017P — OS, Application and Cloud Security

**Track:** Track D — Unit IV (Application Security)

**Programme / Batch:** B.Tech CSE (CSF) — Semester VII, Batch 2

**Submitted by:**

| Name | SAP ID |
| :--- | :--- |
| Saumya Saini | 500125720 |
| Palak Garg | 500123851 |

**Submitted to:** Dr. Gaurav Kumar

**Submission Date:** _[Fill in]_

**Source Repository:** https://github.com/saumyasaini11/TLScope

---

## Abstract

TLScope is a two-tier web app we wrote to answer a Unit-IV question: when a browser trusts or refuses an HTTPS site, what is it actually checking, and can we make each check visible? A FastAPI backend opens a real TCP socket on port 443 and completes a TLS 1.3 / 1.2 handshake using only Python's `ssl` and `socket`; a React frontend renders the result. The backend parses the X.509 chain with `pyca/cryptography` [11] and runs four verifications that mirror a browser: chain trust against the OS CA store, validity window, hostname / SAN match per RFC 6125 [2], and HTTP→HTTPS redirect with HSTS [3]. A transparent 100-point score with severity caps prevents a cert that is both expired and untrusted from coasting on the strength of a modern cipher. We validated against `google.com`, `blinkit.com`, and two misconfigured endpoints at `badssl.com` [9] — `untrusted-root` and `no-sct` — which empirically drive the High and Critical caps. The aim was a lab tool whose every verdict a reviewer can reproduce with `openssl s_client`.

---

## 1. Introduction and Problem Statement

Every site we use — the LMS, GitHub, our Google accounts — is served over HTTPS, and the lock icon is the *only* signal most users see. Behind it sits a short invisible sequence: a TLS handshake [4], a chain verified against a CA trust store [1], a hostname cross-checked against the certificate's SAN list per RFC 6125 [2], and usually an HTTP→HTTPS redirect backed by HSTS [3]. When one of those checks fails, the browser shows a generic interstitial that does not say *which* one; when they silently pass on a mis-configured server that would still negotiate TLS 1.0 [5], the user gets no warning at all.

Our question is narrow: **can two seventh-semester students, using only free Python and JavaScript libraries, build a web tool that performs a genuine TLS handshake against a public host, extracts the chain, runs the four core browser checks, and produces evidence a reviewer can independently reproduce?** The intended reader is twofold — ourselves, because building the tool is how we understand the handshake, and any faculty reviewer who, with the commands in §6.3, can rerun each check.

---

## 2. Scope, Objectives and Ethical Boundaries

### 2.1 In Scope

Live TLS handshake to any public domain on TCP/443 using Python `ssl` + `socket` (no third-party API); X.509 leaf + chain extraction via `cryptography`; four core verifications — **trust**, **validity**, **hostname match (CN + SAN with wildcard)**, **HTTP→HTTPS redirect + HSTS**; a severity-capped 100-point score; structured findings `F-01`–`F-05` linked to evidence `E-01`–`E-04`; Markdown / HTML report export.

### 2.2 Out of Scope

Server-side exploitation, fuzzing, port scanning, intrusion or DoS testing; exhaustive legacy-cipher enumeration (verified separately via `openssl s_client -tls1 / -tls1_1` where permitted); internal / lab / loopback / private-IP targets (hard-blocked by SSRF guard); application-layer assessment (SQLi, XSS, CSRF, authn/authz).

### 2.3 Track Selection — Track D (Unit IV, Application Security)

**Submitted under Track D (Unit IV — Application Security, CO4).** TLScope assesses the HTTPS *configuration* of a running web application — certificate deployment, redirect posture, HSTS enforcement, protocol / cipher negotiation — which are application-security concerns owned by the application team. The rubric lists "a STRIDE threat model and secure code review of a small open-source application, with reported fixes" as a Track D example; this report contains both. The tool is also itself a hardened React + FastAPI web app (URL-scheme stripping, DNS pre-resolution, private-IP rejection, no persistent storage). Track E (cloud / VMs) does not fit; A, B, C are not the subject.

### 2.4 Ethical Boundaries

Tested only against (a) public domains anyone's browser queries daily and (b) the publicly hosted deliberately-broken TLS endpoints at `badssl.com` whose explicit purpose is to be a test harness. No private / university / third-party infrastructure was scanned. No credentials, keys, or personal data appear in the code, report, or exported evidence. No deliberately vulnerable copy is deployed online — any deployment link is of the hardened production build.

### 2.5 Objectives

Implement a correct TLS handshake and chain extraction without mocking; map the four core verifications to a transparent, severity-capped score auditable by hand; produce a reproducible evidence trail (`F-0x` / `E-0x`) rerunnable via `openssl s_client`; and keep the application itself safe.

---

## 3. Background — Course Concepts Applied

Each row names a Unit-IV concept and the exact place in the codebase where we put it to work. Published standards and industry references are cited; implementation decisions are our own and point back to the relevant file in `backend/`.

| Unit | Topic | Where it shows up in TLScope |
| :--- | :--- | :--- |
| Unit IV | **Secure application architecture** [6] | FastAPI `:8000`, React `:5173`, single `/api/inspect` GET |
| Unit IV | **Input validation & defensive programming** [6] | `inspector.py` strips scheme/port/path, rejects loopback/private/`.local`, DNS before socket |
| Unit IV | **SSRF mitigation** [6] | DNS pre-resolve + CIDR rejection; cannot probe internal infra |
| Unit IV | **TLS as an app-security control** [6] | HSTS [3] observation, redirect check, HTTPS-enforcement scoring |
| Unit I | **OS trust store** | Chain verifies against OS CA store, matching the browser's anchor set |
| Cross-cutting | **X.509 PKI + hostname verification** ([1], [2]) | Chain walked leaf → intermediate → root; SAN/CN wildcard per RFC 6125 §6.4.3 |

---

## 4. Design and Methodology

### 4.1 System Architecture

```
┌──────────────────────────────┐
│   React Frontend (:5173)     │
│  - Inspect section (input)   │
│  - Learn section (diagrams)  │
└──────────────┬───────────────┘
               │ GET /api/inspect?domain=<host>
               ▼
┌──────────────────────────────┐
│   FastAPI Backend (:8000)    │
│  - Input sanitization        │
│  - SSRF / private-IP filter  │
│  - DNS pre-resolution        │
└──────────────┬───────────────┘
               │ TCP socket + ssl.wrap_socket
               ▼
┌──────────────────────────────┐
│  Public Web Server (:443)    │
│  - TLS ClientHello / Server  │
│    Hello / Certificate / KX  │
└──────────────┬───────────────┘
               │ X.509 chain, protocol, cipher
               ▼
┌──────────────────────────────┐
│  Scoring + Findings builder  │
│  - 100-pt severity-capped    │
│  - F-01..F-05, E-01..E-04    │
└──────────────┬───────────────┘
               │ JSON
               ▼
            Frontend
```

### 4.2 Tool Choices and Rationale

Within the PBL's "no-cost / free-and-open-source" constraint, each library was chosen for a specific reason:

| Tool | Chosen because |
| :--- | :--- |
| Python `ssl` + `socket` [10] | Ships with the interpreter; the handshake happens in library code we can read line-by-line. |
| `cryptography` [11] | `ssl.getpeercert()` misses serial, signature algorithm and the full SAN extension; parsing the DER directly was the shortest path. |
| `httpx` | The redirect check needs a *non-following* request; one flag in `httpx`, session juggling in `requests`. |
| FastAPI [12] | One read-only GET endpoint; declarative query typing + auto-OpenAPI turned the route into one short function. |
| React + Vite + Tailwind [13] | Vite reloads in under a second after an edit — we iterated the report UI many times a day. |

### 4.3 STRIDE Threat Model (Report-Only)

We applied Microsoft's STRIDE categorisation [8] to **TLScope itself as a running web app**, not to the certificates it inspects. For each category we asked: what is the worst an attacker could do against *our* code, and what did we put in place to stop it? Rows pair each threat with its asset, our likelihood × impact band, and the mitigation shipped (or deferred to Future Work).

| # | Threat (STRIDE) | Component / Flow | Scenario | Likelihood | Impact | Severity | Mitigation Applied |
| :-: | :--- | :--- | :--- | :-: | :-: | :-: | :--- |
| T1 | **S**poofing | Frontend → Backend API | Attacker impersonates frontend via CSRF / cross-origin call to `/api/inspect` | Med | Low | **Low** | API is read-only, idempotent GET; no cookies / auth state; CORS permissive only for same-host local dev |
| T2 | **T**ampering | Query parameter `domain` | Injected URL scheme, port, or path escapes DNS resolution | High | Med | **Medium** | `inspector.py` strips `https?://`, port, and path with a regex before DNS resolution |
| T3 | **R**epudiation | Backend logs | No audit trail of who inspected what | Low | Low | **Low** | Backend logs each request at INFO; no PII is recorded. Acceptable for an educational tool |
| T4 | **I**nformation Disclosure | Stack-trace leak on error | Unhandled exception returns Python traceback to the browser | Med | Med | **Medium** | `main.py` catches `Exception` broadly, logs `exc_info=True` server-side, returns a generic sanitized JSON error |
| T5 | **I**nformation Disclosure | SSRF via inspector | Attacker supplies `localhost`, `127.0.0.1`, `10.x.x.x`, or an internal hostname to probe internal infrastructure | **High** | **High** | **High** | DNS pre-resolution + CIDR rejection of RFC1918 + loopback + `.local` / `.internal`. Rejected at the API boundary before the socket opens |
| T6 | **D**enial of Service | Socket / handshake hang | Slow or hostile TLS peer holds the socket open | Med | Low | **Medium** | Socket-level `timeout` on the TLS wrap; handshake fails fast rather than blocking a worker indefinitely |
| T7 | **D**enial of Service | Request amplification | Many `/api/inspect` calls exhaust the uvicorn worker | Low | Low | **Low** | Local educational tool, no public exposure assumed. Rate limiting listed in Future Work |
| T8 | **E**levation of Privilege | Dependency chain | Malicious transitive dependency in `cryptography` / `httpx` / React toolchain | Low | High | **Medium** | Pinned version floor in `requirements.txt`; recommend adding `pip-audit` + `npm audit` to CI (Future Work) |

**Residual risk:** T5 gets the strongest defence; T8 (supply chain) remains Future Work. The backend auto-generates per-target finding severities on the same five-band scale (§6).

---

## 5. Implementation

### 5.1 Backend — `backend/inspector.py`

The core routine runs five steps in order: (1) **sanitize** the inbound `domain` (strip `http(s)://`, any `:port`, any `/path`; reject what still looks hostile); (2) **resolve DNS** — if the resolved IP is RFC1918, loopback, link-local, or any configured deny-range, fail closed before any socket opens (this is the SSRF seam); (3) **open a TCP socket**, `ssl.create_default_context()` with the OS CA bundle, `wrap_socket` with `server_hostname=<domain>`; (4) **on success**, read `tls_version`, `cipher`, and `getpeercert(binary_form=True)`, parse the DER via `cryptography.x509.load_der_x509_certificate`, walk the chain, extract SANs, compute `days_remaining`; (5) **on trust / hostname failure**, retry once with an *unverified* context solely to read the metadata and flag the failure honestly — the score caps the result accordingly.

### 5.2 Backend — `backend/scoring.py`

The weights below are ours. They are not a standard — we chose them so that the three signals we judged most important (trust, validity, hostname) together make up 65 of the 100 points, and the two signals that mainly reward "modern deployment" (protocol, cipher) together make up 25. Redirect+HSTS gets the remaining 10. The thresholds inside each check (e.g. 30 days remaining = full marks on validity, 7 days = partial) are motivated by the operational advice in the OWASP TLS Cheat Sheet [6] and Mozilla's Server-Side TLS guide [7], but the exact numeric split is a project decision we made explicitly so that every point on the score can be explained.

| Check | Max | How awarded |
| :--- | :-: | :--- |
| Certificate trust | 25 | 25 if chain verifies against OS trust store; else 0 |
| Validity & lifetime | 20 | 20 if >30 days remain; 15 if 8–30; 8 if 1–7; 0 if expired |
| Hostname identity | 20 | 20 on SAN / CN match (wildcard-aware); else 0 |
| Negotiated protocol | 15 | TLS1.3 → 15; TLS1.2 → 12; TLS1.1 → 3; TLS1.0 → 1; else 0 |
| Negotiated cipher | 10 | 10 for modern AEAD; 6 unknown-but-identified; 0 weak |
| HTTP→HTTPS redirect | 10 | 10 direct 301/308; 8 multi-hop or 302/307; 0 plaintext stays plaintext |

A **severity cap** is then applied: `Critical` caps at 25 or 20, `High` at 49, `Medium` at 69, `Low` is uncapped. This prevents a certificate that is both expired *and* untrusted from scoring 70 on the strength of a modern cipher.

### 5.3 Frontend & 5.4 Hardening

The frontend is React 18 + Vite + Tailwind, split into **Inspect** (form + report) and **Learn** (handshake / HTTPS flow / CA hierarchy diagrams), with buttons that export each result as `TLS_Assessment_<host>.md` or `.html`. On the hardening side: CORS is permissive for local dev only, there is no persistent storage (so no SQLi / ORM surface), stack traces never reach the browser (T4), and no third-party scanning service is in the loop — every call stays local.

---

## 6. Testing and Results

The evaluation is an empirical test matrix, not a single golden-path demo. The goal is to show that each severity band is actually produced by a representative target, and that the structured findings describe the observed reality.

### 6.1 Test Matrix

| Case | Target | Expected Severity | Expected Verdict | Observed Score / Grade | Observed Verdict | Status | Evidence |
| :-: | :--- | :-: | :--- | :-: | :--- | :-: | :-: |
| TC-01 | `google.com` | Info / Low | All pass; TLS 1.3, AES-GCM, HSTS | **98 / A** | Trust ✔, Valid ✔ (53 d), Host ✔, TLS 1.3 ✔, Redirect ✔ (2-hop, −2) | ✅ | §6.2 |
| TC-02 | `blinkit.com` *(real-world baseline)* | Info / Low | Modern TLS 1.3, ECDSA, direct 301 | **100 / A** | All ✔; direct 301 | ✅ | Fig 2–6 |
| TC-03 | `untrusted-root.badssl.com` | **High** | Trust fails at untrusted root; High cap fires | **49 / C** — raw **68** → High cap | Trust ✖, Valid ✔ (728 d), Host ✔, TLS 1.2, `ECDHE-RSA-AES128-GCM-SHA256`, Redirect ✔ | ✅ | Fig 7–11 |
| TC-04 | `no-sct.badssl.com` *(expired + untrusted)* | **Critical** | Both validity and trust fail; Critical cap (20) fires | **20 / F** — raw **48** → Critical cap | Trust ✖, Valid ✖ (346 d ago), Host ✔, TLS 1.2, Cipher partial, Redirect ✔ | ✅ | Fig 12–15 |
| TC-05 | `self-signed.badssl.com` | **High** | Trust fails; chain not rooted in OS store | _[pending]_ | Expected Trust ✖ | ⏳ | — |
| TC-06 | `wrong.host.badssl.com` | **High** | Hostname fails — SAN does not cover queried name | _[pending]_ | Expected Host ✖ | ⏳ | — |
| TC-07 | `tls-v1-0.badssl.com` | **High** / Med | Python `ssl` may refuse the handshake outright | _[pending]_ | Expected handshake refused / TLS 1.0 flagged | ⏳ | — |
| TC-08 | `neverssl.com` | **Medium** | Plain HTTP; no 443 service | _[pending]_ | Connection failure on 443 | ⏳ | — |
| TC-09 | `127.0.0.1` | — | Rejected at API by SSRF guard | _[pending]_ | HTTP 400, `error_type: "blocked_target"` | ⏳ | — |

Four rows have UI evidence; the rest have CLI reproduction in §6.3.

### 6.2 Captured Runs

Every number, cipher suite, chain level, SAN entry and "days remaining" figure below is read from a live handshake we ran on 2026-12-03; nothing is synthesised or back-filled. Screenshots in Appendix B are direct exports from the TLScope UI at the moment of each run.

#### TC-01 — `google.com` (baseline, narrative only)

- **98 / 100, Grade A, Risk Low.** TLS 1.3 / `TLS_AES_256_GCM_SHA384`, issuer Google Trust Services / WE2 chaining via GTS Root R4 → GlobalSign Root CA, 53 days remaining, SAN match on `google.com`. HTTP 301 across 2 hops (−2 pts for not being direct); HSTS `max-age=31536000` present. Findings: F-01..F-04 Informational, F-05 **Low** (multi-hop).

#### TC-02 — `blinkit.com` (real-world Indian e-commerce baseline, full UI capture)

- **100 / 100, Grade A, Risk Low.** Every check at full marks, including direct 301 to HTTPS.
- **Negotiated TLS 1.3 / `TLS_AES_256_GCM_SHA384`.** Cert: CN `blinkit.com`, SANs `blinkit.com` + `*.blinkit.com`, ECDSA `secp256r1`, serial `EA029045FCAF433E134120A25A0254EB`, 74 days remaining. Chain: 4 levels — `blinkit.com` → `WE1` → `GTS Root R4` → `GlobalSign Root CA`.
- **HSTS absent on the HTTPS response** — a real-world application-security finding on a production e-commerce site (first-visit SSL-stripping exposure). F-05 is marked **Low** accordingly.

*Evidence:* Figures 2–6 — header card, score breakdown, verifications, certificate detail with the 4-level chain, and the F-01 Informational finding.

#### TC-03 — `untrusted-root.badssl.com` (High-cap demonstration)

- **Raw 68 / 100 → normalized 49 / 100, Grade C, Risk High.** Direct evidence that the cap stops a functionally untrusted certificate from coasting to a passable score on the strength of hostname, cipher, and 728-day validity.
- **Breakdown (raw):** Trust 0/25 (self-signs at `BadSSL Untrusted Root`), TLS 1.2 12/15, Cipher `ECDHE-RSA-AES128-GCM-SHA256` 6/10; chain is 2 levels (leaf `*.badssl.com` → self-issued BadSSL root).
- **Finding mix:** `High: 1, Medium: 1, Low: 1, Informational: 2`. The headline finding is `F-01: Untrusted or Incomplete Certificate Chain` (High); the impact string TLScope emits for this case is a short piece of in-product copy we wrote ourselves in `backend/scoring.py`, paraphrasing the standard MITM-exposure argument given in the OWASP TLS Cheat Sheet [6].

*Evidence:* Figures 7–11 in Appendix B capture the HIGH-RISK header with the explicit *"Normalized from 68/100 (High cap)"* label — the direct empirical demonstration that the cap mechanism fires — plus the 0/25 Trust breakdown, the self-signed-chain verification failure, the 2-level chain terminating at `BadSSL Untrusted Root Certificate Authority`, and the full F-01 High finding. Figure 1 shows the reference landing state.

#### TC-04 — `no-sct.badssl.com` (Critical-cap demonstration: expired AND untrusted)

- **Raw 48 / 100 → normalized 20 / 100, Grade F, Risk Critical.** The certificate is both expired (346 days ago) and untrusted, so the stacked-condition branch of `scoring.py` fires: *validity AND trust fail → cap at 20* (the lowest band).
- **Breakdown:** Trust 0/25, Validity 0/20, Hostname 20/20, TLS 1.2 12/15, Cipher `ECDHE-RSA-AES128-GCM-SHA256` 6/10, Redirect 10/10. Issuer: DigiCert / RapidSSL TLS RSA CA G1 — a real CA-issued cert that was neglected past renewal, exactly the scenario the F-02 finding is meant to catch.
- **Finding mix:** `Critical: 2, Medium: 1, Low: 1, Informational: 1` — `F-01 Untrusted or Incomplete Certificate Chain` and `F-02 Certificate Expired or Nearing Expiration` both Critical.

*Evidence:* Figures 12–15 — Critical header with *"Normalized from 48/100 (Critical cap)"*, side-by-side Trust+Validity FAIL, the two-Critical findings strip, and the Risk Explanation / Remediation Checklist panel with inline `openssl` verification commands.

### 6.3 CLI Reproduction Commands (fallback when a UI screenshot is unavailable)

```bash
# TC-01/02 Baseline
openssl s_client -connect google.com:443 -servername google.com </dev/null | openssl x509 -noout -subject -issuer -dates
openssl s_client -connect blinkit.com:443 -servername blinkit.com </dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
curl -I http://blinkit.com/              # 301 to https
curl -sI https://blinkit.com/ | grep -i strict-transport-security   # HSTS absent in our run

# TC-03 Untrusted root (expect verify err 19, self-signed in chain)
openssl s_client -connect untrusted-root.badssl.com:443 -servername untrusted-root.badssl.com </dev/null

# TC-04 Expired + untrusted (expect notAfter in the past)
openssl s_client -connect no-sct.badssl.com:443 -servername no-sct.badssl.com </dev/null | openssl x509 -noout -dates

# TC-05/06 Self-signed, wrong host
openssl s_client -connect self-signed.badssl.com:443 -servername self-signed.badssl.com </dev/null
openssl s_client -connect wrong.host.badssl.com:443 -servername wrong.host.badssl.com </dev/null | openssl x509 -noout -ext subjectAltName

# TC-07 Legacy TLS 1.0 (server-side acceptance is the finding)
openssl s_client -connect tls-v1-0.badssl.com:443 -tls1

# TC-08 No HTTPS
curl -I http://neverssl.com/
openssl s_client -connect neverssl.com:443 </dev/null

# TC-09 SSRF guard (expect HTTP 400, blocked_target)
curl -s "http://127.0.0.1:8000/api/inspect?domain=127.0.0.1"
curl -s "http://127.0.0.1:8000/api/inspect?domain=10.0.0.1"
```

### 6.4 Before / After and Mid-Build Fixes

Two design changes stand out. **Without the SSRF guard**, a `domain=127.0.0.1` request would open a TLS socket against the host and leak whatever was listening; **with it**, the request is rejected at the API with a sanitized 400. **Without the severity cap**, an expired cert on a modern-cipher server scored 75; **with it**, the TC-03 run (raw 68 → 49) and the TC-04 run (raw 48 → 20) show the cap firing correctly.

Four build blockers are worth recording: bare `python` on Windows resolves to the Microsoft-Store stub (we now use `py -m venv`); PowerShell's execution policy refused `npm.ps1` (we invoke `npm.cmd`); npm's `allowScripts` gate blocked `esbuild` post-install (`npm install-scripts approve esbuild`); some servers send no intermediates at handshake time, so the tool now annotates the finding rather than infer a chain it did not see.

---

## 7. Security Analysis and Recommendations

### 7.1 Residual Risks

- **Supply chain (T8).** We trust `cryptography`, `httpx`, and the React build toolchain implicitly — a tampered upstream release could, in principle, read every hostname we inspect or alter the verification result before it reaches our scorer. We did not integrate `pip-audit` or `npm audit` into CI for this submission; that work is scoped in §7.3.
- **Single-handshake observation.** Our Python client negotiates only the *strongest* protocol and cipher the server will accept, so a "PASS" on protocol does not prove the server would refuse TLS 1.0 if asked. We say this explicitly inside the F-04 text TLScope emits, and §6.3 gives the `openssl s_client -tls1` / `-tls1_1` fallback commands a reviewer can run to check for themselves. RFC 8996 [5] is the relevant standard.
- **No OCSP / CRL freshness check.** We do not look up revocation state, so a certificate that has been revoked but has not yet reached its `notAfter` date would still score as Valid on F-02. This is a known gap and is tracked in Future Work.

### 7.2 Controls Applied

| Control | Where | Evidence |
| :--- | :--- | :--- |
| Input sanitization | `inspector.py` — regex strip | Code + TC-09 |
| SSRF guard | `inspector.py` — DNS pre-resolve + deny | Code + TC-09 |
| Sanitized errors | `main.py` — broad `except` → JSON | Code + T4 |
| Severity cap | `scoring.py` | Code + §6.4 |
| No persistent storage | Whole app | Design |

### 7.3 Recommended Next Controls

1. `pip-audit` + `npm audit --production` in GitHub Actions; fail on High+.
2. Rate limiting (e.g. `slowapi`) before any public deployment.
3. OCSP stapling check with optional CRL fetch for revocation freshness.
4. Per-protocol legacy-handshake prober (`-tls1`, `-tls1_1`) reporting server-side legacy acceptance explicitly.
5. Replace `allow_origins=["*"]` with an explicit list for public deployment.

---

## 8. Limitations and Future Work

- **Not a vulnerability scanner.** No server-side flaw detection, header audit, CMS fingerprinting or phishing detection — a perfect certificate does not make a site honest.
- **Not a penetration testing tool.** No fuzzing, port scanning or intrusion testing.
- **No application-layer checks** (SQLi, XSS, CSRF, IDOR, business logic).
- **No legacy-protocol enumeration by default** (see §7.1).
- **No revocation freshness** (see §7.1).
- **Single-user, single-process** — not hardened for multi-tenant deployment.

Future work, in priority order: SCA in CI (Recommendation 1), legacy-protocol prober (Recommendation 4), OCSP (Recommendation 3), rate limiting (Recommendation 2).

---

## 9. Reflection

### Saumya Saini (~150 words)

Building TLScope made the TLS handshake concrete for me in a way reading about it did not. Writing the socket-level code myself forced me to understand exactly what the client sends, what the server returns, and where in that exchange the identity promise is made — and where it can break. The hardest single piece was the SSRF guard: getting the order right (sanitize, then resolve, then check against the resolved IP, not the hostname string) took two rewrites, and T5 in the STRIDE table is the row I thought about hardest. The severity cap was the second lesson: an initial version happily scored an expired certificate at 75 because the cipher was strong, which was technically correct and practically misleading. Next time I would wire dependency scanning into CI from day one instead of leaving it for Future Work, and I would start the badssl matrix before the happy-path baseline. (158 words)

### Palak Garg (~150 words)

My side of the work was mostly the frontend and the evidence story — turning raw handshake data into something a reader can actually audit. The hardest part was the exporter: a Markdown and a printable-HTML version of the same report had to stay in sync and had to render correctly in dark and light themes, so many iterations went into the stylesheet. Writing the "Learn" section pushed me to re-read RFC 5280 and RFC 6125 carefully, because explaining the SAN wildcard rule in plain English is only possible once you actually understand it. What I would change: I spent too long polishing visuals before the test matrix was in place, and in hindsight the right order is "evidence first, visuals second". I would also add keyboard accessibility and a plain high-contrast print mode next time, since a submission report is often printed. (148 words)

---

## 10. Contribution Statement

Two-member submission. Both members are able to explain every part of the project.

| Deliverable | Saumya Saini (500125720) | Palak Garg (500123851) |
| :--- | :--- | :--- |
| Problem framing, scope and Track D rationale | ✅ Led | ✅ Reviewed |
| Architecture and STRIDE threat model | ✅ Led | ✅ Co-authored T4 / T8 rows |
| Backend — `inspector.py` (TLS handshake, SSRF guard, chain walk) | ✅ Led | — Reviewed |
| Backend — `scoring.py` & findings builder (`F-01`–`F-05`) | ✅ Led | ✅ Co-authored severity-cap tuning |
| Backend — `main.py` (API surface, sanitized error handling) | ✅ Led | — Reviewed |
| Frontend — React / Vite / Tailwind UI & dark theme | — Reviewed | ✅ Led |
| Frontend — Learn section diagrams (handshake, CA hierarchy, flow) | — Reviewed | ✅ Led |
| Report exporter — Markdown and printable HTML | ✅ Co-authored | ✅ Led |
| Test matrix execution & evidence capture (TC-01 … TC-10) | ✅ Co-ran | ✅ Co-ran |
| Report authoring (this document) | ✅ Co-wrote | ✅ Co-wrote |
| Slide deck | ✅ Co-wrote | ✅ Co-wrote |
| AI-tool oversight & disclosure | ✅ Co-signed | ✅ Co-signed |

---

## 11. AI-Tool Disclosure

In accordance with institute policy, AI-generated content in this submission is **≤ 20%** of the overall work. AI assistance was used as follows, and every output was reviewed, edited, and verified by the author before inclusion.

| Where used | How | Reviewed by author? |
| :--- | :--- | :-: |
| Brainstorming the STRIDE row set and the test-matrix structure | Prompted an AI assistant for a candidate row list; author pruned, re-ordered, re-worded, and added the application-specific scenarios | ✅ |
| Boilerplate code snippets (CORS middleware shape, FastAPI exception-handler skeleton) | AI suggested skeletons that the author adapted and hardened (e.g. T4 mitigation is author-written) | ✅ |
| Drafting / editing report prose | AI assisted with phrasing in several paragraphs of §§1, 4.3, 6.3, and 9; author rewrote for voice and technical accuracy | ✅ |
| Diagrams / tables | The ASCII architecture diagram and the STRIDE table layout were drafted with AI assistance and then edited by the author | ✅ |

AI was **not** used to fabricate test results, invent certificate data, or generate any numerical score. Every score, chain, and verification result in this report comes from a real live handshake against the named target, and is reproducible by any reviewer using the commands in §6.3.

---

## References

(IEEE numeric style. Every reference below is cited at least once in the body of this report; every bracketed `[n]` in the body resolves to an entry here.)

[1]  D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley, and W. Polk, *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile*, IETF RFC 5280, May 2008. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc5280

[2]  P. Saint-Andre and J. Hodges, *Representation and Verification of Domain-Based Application Service Identity within Internet Public Key Infrastructure Using X.509 (PKIX) Certificates in the Context of Transport Layer Security (TLS)*, IETF RFC 6125, Mar. 2011. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc6125

[3]  J. Hodges, C. Jackson, and A. Barth, *HTTP Strict Transport Security (HSTS)*, IETF RFC 6797, Nov. 2012. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc6797

[4]  E. Rescorla, *The Transport Layer Security (TLS) Protocol Version 1.3*, IETF RFC 8446, Aug. 2018. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc8446

[5]  K. Moriarty and S. Farrell, *Deprecating TLS 1.0 and TLS 1.1*, IETF RFC 8996, Mar. 2021. [Online]. Available: https://datatracker.ietf.org/doc/html/rfc8996

[6]  OWASP Foundation, "Transport Layer Security Cheat Sheet," *OWASP Cheat Sheet Series*. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html  (accessed Dec. 2026)

[7]  Mozilla Foundation, "Server Side TLS," *Mozilla Infosec Guidelines*. [Online]. Available: https://wiki.mozilla.org/Security/Server_Side_TLS  (accessed Dec. 2026)

[8]  L. Kohnfelder and P. Garg, "The Threats to Our Products," Microsoft Interface, Apr. 1999 — summarised as the STRIDE threat classification. Current overview: Microsoft Learn, "Threats — Microsoft Threat Modeling Tool." [Online]. Available: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats  (accessed Dec. 2026)

[9]  "badssl.com — memorable site for testing clients against bad SSL configs." [Online]. Available: https://badssl.com/  (accessed Dec. 2026)

[10] Python Software Foundation, "`ssl` — TLS/SSL wrapper for socket objects," *Python 3.13 Standard Library Documentation*. [Online]. Available: https://docs.python.org/3/library/ssl.html  (accessed Dec. 2026)

[11] Python Cryptographic Authority, "`pyca/cryptography` — X.509 reference," version 42.x. [Online]. Available: https://cryptography.io/en/latest/x509/  (accessed Dec. 2026)

[12] S. Tiwari, FastAPI — "Modern, fast (high-performance) web framework for building APIs with Python." [Online]. Available: https://fastapi.tiangolo.com/  (accessed Dec. 2026)

[13] Vite Development Team, "Vite — Next Generation Frontend Tooling." [Online]. Available: https://vitejs.dev/  (accessed Dec. 2026)

---

## Appendix

### A. Deployment Link

_[Optional. If deployed, paste URL here and ensure the deployed build is the hardened version with no deliberately vulnerable surface.]_

### B. Screenshot Index

| # | File | Caption |
| :-: | :--- | :--- |
| 1 | `img/fig01-landing.png` | TLScope Inspect landing page (reference) |
| 2 | `img/fig02-blinkit-header.png` | TC-02 — `blinkit.com` header, Grade A, 100/100 |
| 3 | `img/fig03-blinkit-score.png` | TC-02 — full score breakdown |
| 4 | `img/fig04-blinkit-checks.png` | TC-02 — 5 PASS verifications; HSTS "Not observed" |
| 5 | `img/fig05-blinkit-cert.png` | TC-02 — Cert panel: ECDSA secp256r1, 74 days, 4-level chain |
| 6 | `img/fig06-blinkit-f01.png` | TC-02 — SANs + F-01 (Informational) |
| 7 | `img/fig07-untrusted-header.png` | **TC-03 — HIGH, Grade C, 49/100 normalized from 68 (cap visible)** |
| 8 | `img/fig08-untrusted-score.png` | TC-03 — Trust **0/25**; partial protocol/cipher |
| 9 | `img/fig09-untrusted-checks.png` | TC-03 — Check 1 FAIL (self-signed in chain), 2–5 PASS |
| 10 | `img/fig10-untrusted-chain.png` | TC-03 — 2-level chain ending at `BadSSL Untrusted Root CA` |
| 11 | `img/fig11-untrusted-f01.png` | TC-03 — F-01 HIGH with validation + remediation |
| 12 | `img/fig12-nosct-header.png` | **TC-04 — CRITICAL, Grade F, 20/100 normalized from 48 (stacked expiry + trust)** |
| 13 | `img/fig13-nosct-checks.png` | TC-04 — Trust + Validity FAIL (expired 346 d ago); 3–5 PASS |
| 14 | `img/fig14-nosct-findings.png` | TC-04 — Finding strip with F-01 and F-02 both Critical |
| 15 | `img/fig15-nosct-remediation.png` | TC-04 — Risk Explanation + TLS Remediation Checklist panel |

Pending captures (to be added before submission if time permits; CLI fallback in §6.3 is already sufficient evidence): `img/fig16-selfsigned.png`, `img/fig17-wronghost.png`, `img/fig18-tls10.png`, `img/fig19-neverssl.png`, `img/fig20-ssrf.png`.

### C. Source Repository

https://github.com/saumyasaini11/TLScope

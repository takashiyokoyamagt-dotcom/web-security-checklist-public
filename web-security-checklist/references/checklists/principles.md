# Security check items (language-independent principles)

> **Reference version for this file: OWASP ASVS v5.0.0 (released 2025-05-30, 17 chapters), confirmed on: 2026-09-02**
> The ASVS chapter numbers and chapter names in each category's "References:" line have been checked against the
> actual file contents of the official OWASP repository
> (https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en) and updated to the v5.0.0 baseline.
> If a new major version of ASVS (v5.1, v6.0, etc.) is released, re-check this file against the
> "1. references/checklists/principles.md" section of `docs/SOURCES.md` and decide whether an update is needed.

This file is a language- and framework-independent set of check items that combines IPA "How to Secure Your Website"
(安全なウェブサイトの作り方), OWASP ASVS (Application Security Verification Standard), the OWASP Cheat Sheet Series
and the CWE Top 25. Every mode uses the categories and items listed here as its criteria.

When you need concrete implementation code examples, see `references/lang/<language>.md` (for a language that has no
file, decide from the principles in this file alone).

Each item carries an indicative severity (Critical / High / Medium / Low). It is only indicative; adjust it to the
actual impact (whether credentials leak, whether it stays at DoS, etc.).

---

## 1. Input Validation
References: IPA §1 (SQL injection (SQLインジェクション) / OS command injection (OSコマンドインジェクション) / unchecked path name parameters (パス名パラメータの未検証), etc.), OWASP ASVS v5.0 chapter 1 (V1: Encoding and Sanitization) and chapter 2 (V2: Validation and Business Logic) (corresponds to V5: Validation, Sanitization and Encoding in the former v4.0 series), OWASP Cheat Sheet "Input Validation", CWE-20/78/79/89/94

- [ ] All external input (query parameters, form values, headers, cookies, file names, JSON body, etc.) is validated on the server side (not relying on client-side validation alone) (Critical)
- [ ] SQL statements are built only with placeholders / parameterized queries or through an ORM, never by string concatenation (Critical) → details in `references/checklists/database/sqli.md`
- [ ] External input is not passed directly to OS command execution or shell calls (if it must be passed, it is strictly validated with an allowlist) (Critical)
- [ ] Output to HTML goes through a template engine with automatic escaping, or is escaped explicitly (XSS countermeasure) (High)
- [ ] When a file path is built from external input, directory traversal (`../` etc.) is validated and normalized (High)
- [ ] Numbers, enumerated values, dates, etc. are validated for type and range (logic does not break on unexpected values) (Medium)
- [ ] The allowlist approach is the default; a denylist alone is not relied on (Medium)
- [ ] Processing that fetches or accesses external URLs (webhook registration, image/PDF fetching, URL previews, etc.) restricts access to the internal network and cloud metadata endpoints (169.254.169.254 etc.) with an allowlist (High)
- [ ] When XML is parsed, external entity references (DTD) are disabled (High)
- [ ] Untrusted data is not deserialized directly (pickle, unserialize, etc.); safe formats (JSON etc.) are preferred (High)

## 2. Authentication
References: IPA §1 (authentication and password weaknesses), OWASP ASVS v5.0 chapter 6 (V6: Authentication), chapter 9 (V9: Self-contained Tokens), chapter 10 (V10: OAuth and OIDC) and chapter 11 (V11: Cryptography; §11.4 Hashing and Hash-based Functions contains the password hashing requirements) (corresponds to V2: Authentication / V6: Stored Cryptography in the former v4.0 series), OWASP Cheat Sheet "Authentication", "Password Storage", CWE-287/307/521, NIST SP 800-63B-4 (§2.2 AAL2, §3.1.1.2 Password Verifiers, §3.2.2 Rate Limiting (Throttling), §3.2.12 Random Values, §4.2 Account Recovery, §5.2 Reauthentication; `references/sources/nist-sp800-63b-4.md`)

- [ ] Passwords are stored with an irreversible hash function (bcrypt / scrypt / Argon2, etc.) plus a salt, not in plaintext or with reversible encryption [NIST SP 800-63B-4 §3.1.1.2] (Critical)
- [ ] Login attempts are limited (rate limiting, account lockout, etc.) and the login resists brute force [NIST SP 800-63B-4 §3.2.2] (High)
- [ ] There is a minimum password strength policy (without forcing overly complex custom rules) [NIST SP 800-63B-4 §3.1.1.2: length, blocklist, no composition rules] (Medium)
- [ ] There is room for multi-factor authentication (MFA), or re-authentication is required for important operations [NIST SP 800-63B-4 §2.2, §5.2] (Medium)
- [ ] Password reset and token issuance use unpredictable random values and have an expiry [NIST SP 800-63B-4 §3.2.12, §4.2] (High)
- [ ] The response / error message on login success or failure does not reveal whether an account exists (user enumeration countermeasure) (Medium)
- [ ] When tokens such as JWTs are verified, the allowed algorithms are fixed explicitly (prevents algorithm confusion attacks and `alg: none`) (High)
- [ ] When OAuth/OIDC is used, redirect_uri is strictly validated, state/PKCE parameters are used, and the destination to which tokens are passed is properly validated (High)

## 3. Session Management
References: IPA §1 (improper session management (セッション管理の不備)), OWASP ASVS v5.0 chapter 7 (V7: Session Management) (the detailed requirements for cookie attributes (HttpOnly/Secure/SameSite) moved to chapter 3 V3: Web Frontend Security in v5.0, so see that as well) (corresponds to V3: Session Management in the former v4.0 series), OWASP Cheat Sheet "Session Management", CWE-384/613, NIST SP 800-63B-4 (§5.1 Session Bindings, §5.1.1 Browser Cookies, §5.2 Reauthentication, timeouts per AAL in §2.1.3 / §2.2.3 / §2.3.3; `references/sources/nist-sp800-63b-4.md`)

- [ ] Session IDs are values with sufficient entropy generated on the server side (no predictable self-generated IDs) [NIST SP 800-63B-4 §5.1] (Critical)
- [ ] The session ID is regenerated on successful login (session fixation countermeasure) [NIST SP 800-63B-4 §5.1] (High)
- [ ] Cookies have the `HttpOnly`, `Secure` and `SameSite` attributes set [NIST SP 800-63B-4 §5.1.1] (High) → when tagging sources, use OWASP ASVS
  **chapter 3 (V3: Web Frontend Security)** (the chapter specific to this item, not chapter 7 from the
  category-wide references line)
- [ ] Sessions have an expiry (idle timeout and absolute timeout) and are also invalidated on the server side at logout [NIST SP 800-63B-4 §5.2, §2.1.3 / §2.2.3 / §2.3.3, §5.1] (Medium)
- [ ] Before important operations (password change, account deletion, etc.) the validity of the session is re-checked [NIST SP 800-63B-4 §5.2] (Medium)

## 4. Access Control / Authorization
References: IPA §1 (one of the 11 vulnerabilities in chapter 1 "Security implementation of web applications" (ウェブアプリケーションのセキュリティ実装): "missing or improper access control and authorization control" (アクセス制御や認可制御の不備)), OWASP ASVS v5.0 chapter 8 (V8: Authorization; §8.2 contains the IDOR/BOLA/BOPLA countermeasure requirements) (corresponds to V4: Access Control in the former v4.0 series), OWASP Cheat Sheet "Authorization", OWASP API Security Top 10:2023 API1 / API3 / API5 (object, object property and function level authorization), CWE-284/285/639 (IDOR)

- [ ] Everywhere an object ID is taken from the request, the server checks "whether this user is authorized to access this resource" (IDOR countermeasure) (Critical)
- [ ] Admin-only and internal-only endpoints have proper authorization checks (they are not reachable just by knowing the URL) (Critical)
- [ ] Role and permission decisions are made on the server side; role/permission flags sent by the client are not trusted (Critical)
- [ ] Least privilege is the default (deny by default) (Medium)

## 5. Database
References: IPA §1 (SQL injection (SQLインジェクション); overlaps with category 1. Input Validation), OWASP ASVS v5.0 chapter 1 (V1: Encoding and Sanitization, SQLi countermeasures), chapter 11 (V11: Cryptography, encryption of stored data) and chapter 13 (V13: Configuration, §13.3 Secret Management, management of connection information), OWASP Cheat Sheet "SQL Injection Prevention", "Database Security", CWE-89/798

See `references/checklists/database/_index.md` for details. Only an overview is given here.

- [ ] SQL injection countermeasures (overlaps with 1. Input Validation, but also checked at the DB connection layer) (Critical)
- [ ] The application's DB account has least privilege (no unnecessary DROP/ALTER/administrator rights) (High)
- [ ] DB connection information (host, user, password) is not hard-coded in the code but comes from environment variables or a secrets manager (Critical)
- [ ] The DB connection is encrypted with TLS (especially in production and cloud environments) (High)
- [ ] Sensitive data (personal information, etc.) is encrypted or hashed at rest (High)
- [ ] SQL error messages and stack traces are not exposed to the client (Medium)
- [ ] Migrations and seed data contain no production secrets and no weak test credentials (Medium)

## 6. Cryptography & Secrets Management
References: OWASP ASVS v5.0 chapter 11 (V11: Cryptography) and chapter 13 (V13: Configuration, §13.3 Secret Management) (corresponds to V6: Stored Cryptography / V9: Communications in the former v4.0 series. V9 was reorganized into chapter 12 Secure Communication in v5.0; for this category (secrets management), chapter 13 §13.3 is the closer match), OWASP Cheat Sheet "Cryptographic Storage", "Secrets Management", CWE-259/321/798

- [ ] API keys, tokens, private keys and passwords are not hard-coded in the source code / repository (Critical)
- [ ] Secret files such as `.env` are in `.gitignore` (prevents accidental commits) (High)
- [ ] No custom cryptographic algorithm is implemented; the standard library / proven cryptographic libraries are used (High)
- [ ] Where random numbers are needed (token generation, etc.), a cryptographically secure random number generator is used (no non-cryptographic PRNG such as `Math.random()`) (High)

## 7. Error Handling & Logging
References: IPA §1 (information leakage through error messages), OWASP ASVS v5.0 chapter 16 (V16: Security Logging and Error Handling) (corresponds to V7: Error Handling and Logging in the former v4.0 series), CWE-209/532

- [ ] In production, responses do not include detailed information such as stack traces, internal paths or DB errors (High)
- [ ] Sensitive information such as passwords, tokens and personal information is not written to logs (High)
- [ ] Audit logs are kept for important operations (login, permission changes, deletion, etc.) (Medium)

## 8. Transport & Configuration
References: IPA §2 (HTTPS adoption, security misconfiguration), OWASP ASVS v5.0 chapter 3 (V3: Web Frontend Security; §3.4 contains the security header requirements such as CSP/HSTS/X-Content-Type-Options, §3.5 the CORS/CSRF countermeasure requirements), chapter 12 (V12: Secure Communication, enforcing TLS) and chapter 13 (V13: Configuration; §13.4 contains requirements such as disabling debug mode) (corresponds to V9: Communications / V14: Configuration in the former v4.0 series. Note that in v5.0 the requirements related to security headers, CORS and CSRF were reorganized into the new chapter 3 (Web Frontend Security)), OWASP Cheat Sheet "HTTP Security Response Headers", CWE-319

- [ ] HTTPS is enforced for communication (HTTP→HTTPS redirect, HSTS) (High)
- [ ] Security-related response headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, etc.) are set (Medium)
- [ ] The CORS configuration is not looser than necessary (`*` is not allowed carelessly, especially for requests with credentials) (High)
- [ ] Endpoints that change state have CSRF countermeasures (token validation, SameSite cookies, etc.) (High)
- [ ] Debug mode and detailed error display are OFF in the production configuration (Medium)

## 9. File Handling
References: IPA §1 (file upload vulnerabilities), OWASP ASVS v5.0 chapter 5 (V5: File Handling; covers upload validation,
storage location, path handling, handling of files passed to and from users, etc.; a reorganized and new chapter replacing V12: Files and Resources of the v4.0 series),
OWASP Cheat Sheet "File Upload" and "Server Side Document and Media Rendering", CWE-434/22

- [ ] The extension, MIME type and size of uploaded files are validated (High)
- [ ] Uploaded files are not stored in an executable location, or the web server is configured so they are not executed as scripts (Critical)
- [ ] Uploaded file names are not used as given from external input but converted to safe names (Medium)

## 10. Dependency / SCA
References: OWASP Cheat Sheet "Vulnerable Dependency Management", CWE-1104 (IPA and OWASP ASVS have no dedicated chapter on
dependency management, so these two are the only basis. For actual known-vulnerability detection, the execution results of the
SCA scanning tool itself are the primary information)

See `references/checklists/dependency-sca.md` for details.

- [ ] Dependency packages are checked for known vulnerabilities (`npm audit`/`pip-audit`/`osv-scanner`, etc.) (High–Critical, depending on the CVE severity)
- [ ] Dependency package versions are not extremely old or unmaintained (Medium)
- [ ] Packages with unknown licenses or origin are not added carelessly (Low–Medium)

## 11. Business Logic & API
References: OWASP API Security Top 10:2023 (`references/sources/owasp-api-top10-2023.md`; the `OWASP_API` tag is assigned by script), CWE-841

- [ ] There is rate limiting / throttling at an appropriate granularity (per IP, per account, per endpoint, etc.), and the application resists resource exhaustion (mass requests, mass data retrieval, credential stuffing) (Medium)
- [ ] Mass assignment countermeasures (extra fields in the request body cannot update unintended model attributes) (High)
- [ ] Pagination and list APIs do not mix in other users' data (High)

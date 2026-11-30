<!-- web-security-checklist (quick check) start. Paste at the end of .github/copilot-instructions.md in the target repository -->
## Web application security (quick check)

Apply this section when asked to check or advise on the security of web application code, and when generating code for login, DB operations, APIs, file handling and the like. The bases for judgement are IPA "How to Secure Your Web Site", OWASP ASVS, OWASP Cheat Sheet Series, CWE Top 25 and OWASP Top 10:2025.

### Rules

- Write the answer in the language of the user's request unless the user says otherwise.
- Begin the answer with "Quick check (not a multi-agent audit; CVSS not calculated)".
- Do not write as if scripts or scanners had been run. For known vulnerabilities in dependencies, write "to be checked with an SCA tool"; do not name CVE numbers or versions by guesswork.
- Do not write CVSS vectors or scores (the LLM does not compute them mentally). Give severity only as "high / medium / low (indicative)".
- Cite only bases you are sure of (IPA chapter number, ASVS item number, Cheat Sheet name, CWE number, OWASP Top 10 category). If you are not sure, do not cite it. In an English answer, cite the OWASP Top 10:2025 category instead of the IPA chapter.
- Separate points that cannot be confirmed from the code as "to be confirmed" and do not state them as fact. Write "unknown" for what you do not know.
- If asked for an audit of the whole repository or for a report, do not do it in this environment; point to the web-security-checklist in Claude Code (mode 3).
- When generating code, leave a short comment near the code for each countermeasure it satisfies (for example: "parameterized query against SQLi").

### Points to check (summary of the 11 categories)

1. Input validation: validate on the server side. Use parameterized SQL or an ORM, do not pass external input to OS commands, escape output (XSS), normalize paths, disable XML external entities, do not deserialize untrusted data, protect against SSRF when fetching external URLs.
2. Authentication: store passwords with bcrypt, scrypt or Argon2, limit the number of attempts, use unguessable reset tokens with an expiry, prevent user enumeration, fix the JWT algorithm, use redirect_uri, state and PKCE correctly in OAuth/OIDC.
3. Session management: unguessable session IDs, regeneration at login, HttpOnly, Secure and SameSite on cookies, timeouts and server-side invalidation at logout.
4. Access control and authorization: server-side permission checks per object (IDOR), permission checks on admin endpoints, do not trust permissions sent by the client, deny by default.
5. Database: protection against SQLi, least-privilege DB accounts, no connection credentials in code, TLS for the connection (including certificate verification), protection of sensitive data at rest, do not return DB errors.
6. Cryptography and secrets: do not keep secrets in the repository, keep .env out of git, do not invent your own cryptography, use cryptographically secure random numbers.
7. Error handling and logging: do not return stack traces and the like in production, do not log sensitive information, keep audit logs of important operations.
8. Communication and configuration: HTTPS and HSTS, security headers, no overly permissive CORS, CSRF protection for state-changing operations, debugging disabled in production.
9. File handling: validate the extension, type and size of uploads, do not store them where they can be executed, do not use file names as given.
10. Dependencies: treat the results of an SCA tool as the primary source for known vulnerabilities. Avoid unmaintained dependencies.
11. Business logic and APIs: rate limits at an appropriate granularity, prevention of mass assignment, no other users' data mixed into list results.

### How to write a finding

Write, in this order: file and line, problem, basis, direction of the fix, severity (indicative). The checklist is material for judgement; do not demand every item mechanically, for example in prototype code.
<!-- web-security-checklist (quick check) end -->

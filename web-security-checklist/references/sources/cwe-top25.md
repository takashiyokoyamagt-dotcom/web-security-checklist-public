# CWE Top 25 mapping table

Source: CWE Top 25 Most Dangerous Software Weaknesses (MITRE)
https://cwe.mitre.org/top25/
Baseline: CWE Top 25 2025 edition (confirmed on 2026-10-10. Source https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html )

When reporting a finding, add the matching CWE number where possible (example: "CWE-89 (SQL Injection)").
Below are representative CWEs and their mapping to the categories of `principles.md`. The Top 25 table is the official full list of 25 entries of the baseline edition (in rank order);
the supplementary table lists CWEs that are not in the Top 25 but that this skill uses (when a new edition is published, review the classification. You may check it with WebSearch, etc.).

## Top 25 (all 25 entries of the baseline edition)

| CWE | Description | Category |
| --- | --- | --- |
| CWE-79 | Cross-site Scripting (XSS) | Input Validation |
| CWE-89 | SQL Injection | Input Validation, Database |
| CWE-352 | Cross-Site Request Forgery (CSRF) | Transport & Configuration |
| CWE-862 | Missing Authorization | Access Control / Authorization |
| CWE-787 | Out-of-bounds Write | Dependency / SCA (memory safety) |
| CWE-22 | Path Traversal | Input Validation, File Handling |
| CWE-416 | Use After Free | Dependency / SCA (memory safety) |
| CWE-125 | Out-of-bounds Read | Dependency / SCA (memory safety) |
| CWE-78 | OS Command Injection | Input Validation |
| CWE-94 | Code Injection | Input Validation |
| CWE-120 | Classic Buffer Overflow | Dependency / SCA (memory safety) |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | File Handling |
| CWE-476 | NULL Pointer Dereference | Dependency / SCA (memory safety) |
| CWE-121 | Stack-based Buffer Overflow | Dependency / SCA (memory safety) |
| CWE-502 | Deserialization of Untrusted Data | Input Validation |
| CWE-122 | Heap-based Buffer Overflow | Dependency / SCA (memory safety) |
| CWE-863 | Incorrect Authorization | Access Control / Authorization |
| CWE-20 | Improper Input Validation | Input Validation |
| CWE-284 | Improper Access Control | Access Control / Authorization |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | Error Handling & Logging, Access Control / Authorization |
| CWE-306 | Missing Authentication for Critical Function | Authentication, Access Control / Authorization |
| CWE-918 | Server-Side Request Forgery (SSRF) | Input Validation, Transport & Configuration |
| CWE-77 | Command Injection | Input Validation |
| CWE-639 | Authorization Bypass Through User-Controlled Key (IDOR) | Access Control / Authorization |
| CWE-770 | Allocation of Resources Without Limits or Throttling | Business Logic & API |

## Supplementary (not in the Top 25, but used by this skill)

| CWE | Description | Category |
| --- | --- | --- |
| CWE-287 | Improper Authentication | Authentication |
| CWE-798 | Use of Hard-coded Credentials | Cryptography & Secrets Management, Database |
| CWE-259 | Use of Hard-coded Password | Cryptography & Secrets Management |
| CWE-321 | Use of Hard-coded Cryptographic Key | Cryptography & Secrets Management |
| CWE-285 | Improper Authorization | Access Control / Authorization |
| CWE-611 | Improper Restriction of XML External Entity Reference (XXE) | Input Validation |
| CWE-209 | Generation of Error Message Containing Sensitive Information | Error Handling & Logging |
| CWE-532 | Insertion of Sensitive Information into Log File | Error Handling & Logging |
| CWE-319 | Cleartext Transmission of Sensitive Information | Transport & Configuration |
| CWE-613 | Insufficient Session Expiration | Session Management |
| CWE-384 | Session Fixation | Session Management |
| CWE-1104 | Use of Unmaintained Third Party Components | Dependency / SCA |
| CWE-117 | Improper Output Neutralization for Logs | Database |
| CWE-213 | Exposure of Sensitive Information Due to Incompatible Policies | Database |
| CWE-250 | Execution with Unnecessary Privileges | Database |
| CWE-256 | Plaintext Storage of a Password | Database |
| CWE-269 | Improper Privilege Management | Database |
| CWE-295 | Improper Certificate Validation | Database |
| CWE-311 | Missing Encryption of Sensitive Data | Database |
| CWE-312 | Cleartext Storage of Sensitive Information | Database |
| CWE-359 | Exposure of Private Personal Information to an Unauthorized Actor | Database |
| CWE-400 | Uncontrolled Resource Consumption | Database |
| CWE-521 | Weak Password Requirements | Database |
| CWE-540 | Inclusion of Sensitive Information in Source Code | Database |
| CWE-564 | Use of Hibernate with HQL/SQL Query String Containing External Input | Database |
| CWE-653 | Improper Isolation or Compartmentalization | Database |
| CWE-732 | Incorrect Permission Assignment for Critical Resource | Database |
| CWE-778 | Insufficient Logging | Database |
| CWE-916 | Use of Password Hash With Insufficient Computational Effort | Database |
| CWE-943 | Improper Neutralization of Special Elements in Data Query Logic | Database |
| CWE-1327 | Binding to an Unrestricted IP Address | Database |
| CWE-1392 | Use of Default Credentials | Database |
| CWE-1395 | Dependency on Vulnerable Third-Party Component | Database |

## How to use
- In the `category` field of mode 2/3 findings, adding the CWE number to the `principles.md` category name makes the
  report more convincing and easier to search.
- **The `CWE` tag in `sources` (it does not mean "listed in the Top 25") is assigned only when the CWE number given to the finding actually appears in a table of this file (either the Top 25 or the supplementary table).**
  A CWE number that is not in the tables (example: CWE-841 in category 11 of `principles.md`) may be written as a CWE number
  in the `category` field, but it does not get the `CWE` tag (it is not included in the CWE tab/file of the by-source
  report). This is because "it is a valid CWE number" and "it appears in this table" are different claims,
  and the only primary information supporting the latter is this table. The CWEs of the supplementary table are also used for the CWE-number groups of the by-source report.
- Places that say "listed in the Top 25" (tie-break ② of `finding-arbiter.md` 5c(a), etc.) refer only to the Top 25 table.

# OWASP API Security Top 10:2023 risk-to-CWE mapping

Source: OWASP API Security Top 10, https://owasp.org/API-Security/editions/2023/en/0x11-t10/ (redirects to https://api-security.owasp.org/editions/2023/en/0x11-t10); the "External" references of each risk page API1–API10
Version: OWASP API Security Top 10, edition 2023 (the current edition)
Confirmed: 2026-11-27 (introduced into `VERSIONS.json` on this date; read from the official risk pages, `confirmed_basis: introduced`)

The by-source report assigns the `OWASP_API` tag **by script**: a finding gets risk APIn when one of its CWE numbers is in that risk's CWE list below. No LLM judgement is involved. The tag is assigned **only when the target exposes an HTTP API**. The pipeline has no route or framework detection (`detect_stack.sh` reports languages and DB use only), so the script uses this rule: the target is treated as exposing an HTTP API when **at least one final finding is in the category "Business Logic & API"** (category 11 of `references/checklists/principles.md`; the category recorded by the agents, also in the Japanese form ビジネスロジック・API設計). Otherwise no finding gets an `OWASP_API` tag and no OWASP API by-source report is made. Do not edit the lists by hand except to follow the official pages; the IDs, names and CWE lists are copied from the official pages.

| ID | Name | Mapped CWEs |
| --- | --- | --- |
| API1 | Broken Object Level Authorization | CWE-285, CWE-639 |
| API2 | Broken Authentication | CWE-204, CWE-307 |
| API3 | Broken Object Property Level Authorization | CWE-213, CWE-915 |
| API4 | Unrestricted Resource Consumption | CWE-770, CWE-400, CWE-799 |
| API5 | Broken Function Level Authorization | CWE-285 |
| API6 | Unrestricted Access to Sensitive Business Flows | (none listed) |
| API7 | Server Side Request Forgery | CWE-918 |
| API8 | Security Misconfiguration | CWE-2, CWE-16, CWE-209, CWE-319, CWE-388, CWE-444, CWE-942 |
| API9 | Improper Inventory Management | CWE-1059 |
| API10 | Unsafe Consumption of APIs | CWE-20, CWE-200, CWE-319 |

Notes:
- API6 lists no CWE on its page (its references are "OWASP Automated Threats to Web Applications" and "API10:2019 Insufficient Logging & Monitoring"), so no finding is tagged API6 by script.
- CWE-285 is listed by both API1 and API5, and CWE-319 by both API8 and API10; a finding with such a CWE gets both risks.
- The citation form is `APIn:2023 <name>` (for example `API1:2023 Broken Object Level Authorization`); the by-source report groups findings by API1–API10 in this order. Findings whose CWEs map to no risk are listed at the end of section 2 of that report.
- Pages read (2026-11-27): 0xa1-broken-object-level-authorization, 0xa2-broken-authentication, 0xa3-broken-object-property-level-authorization, 0xa4-unrestricted-resource-consumption, 0xa5-broken-function-level-authorization, 0xa6-unrestricted-access-to-sensitive-business-flows, 0xa7-server-side-request-forgery, 0xa8-security-misconfiguration, 0xa9-improper-inventory-management, 0xaa-unsafe-consumption-of-apis (under https://owasp.org/API-Security/editions/2023/en/).

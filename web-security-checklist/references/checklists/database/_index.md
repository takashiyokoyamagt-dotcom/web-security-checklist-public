# Database security (language-independent; index)

These are the items to check when a web application uses a database. They detail "5. Database" in `principles.md`; code examples per ORM and driver are in the "Database" section of `references/lang/<language>.md`.

## How to read

| File | Contents | When to read |
| --- | --- | --- |
| `sqli.md` | SQL and NoSQL injection, dynamic SQL, stored procedures | Always when a DB is used (the input validation Red Team may also read it) |
| `access.md` | DB account privileges, restriction by duty and need to know | Always when a DB is used |
| `data-protection.md` | Connection information, encryption of stored data, seed and production data, file permissions | Always when a DB is used |
| `network-tls.md` | TLS for DB connections, connection target settings, placement, listening and separation of the DB server | Always when a DB is used |
| `logging.md` | Handling of DB errors, audit logs | Always when a DB is used |
| `ops-requests.md` | Operational verification requests that cannot be confirmed from the repository | At the end of the audit (when writing the verification requests in the report) |

## Item format

The table in each file has 6 columns: `ID | Evidence | Indicative severity | What to check | Detection hints | Basis`.

- **Evidence**: SRC = source code, CFG = configuration, IaC, migrations, OPS = can only be confirmed in operation. For items with several values such as `SRC+OPS`, report as findings only what is visible in SRC and CFG.
- **Handling OPS**: The running state (actual listening, applied firewall rules, file permissions, log aggregation) cannot be proven from the repository. Items that are OPS only, or items whose only basis is the absence of a configuration entry, are not reported as findings but as verification requests in `ops-requests.md`.
- **Detection hints**: They only show the "presence" of a setting or entry, not proof of the running state. In the finding text, stay within the facts, e.g. "the configuration file says this".
- **Indicative severity**: The final severity is decided by CVSS (`references/cvss/cvss.md`).
- **Basis**: ISM is the control ID in the Australian Government's Information Security Manual (2026-09 edition, Guidelines for Database Systems. Confirmed on: 2026-11-07). CWE entries carry only specific numbers.

## Review focus (examples from the Red Team viewpoint)

- "What happens if I put `' OR '1'='1` into this parameter of this query?" "Is a stored value concatenated into another query (second-order SQLi)?"
- "If I pass an array or object (`{"$ne": null}` etc.) to this ORM method, does it produce an unintended condition or update target?"
- "If I rewrite this ID to another user's ID, can I retrieve or update that record?"
- "Are connection strings or passwords left in `git log`, configuration files or CI definitions?"

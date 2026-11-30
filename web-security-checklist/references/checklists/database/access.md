# DB privileges and restriction

| ID | Evidence | Indicative severity | What to check | Detection hints | Basis |
| --- | --- | --- | --- | --- | --- |
| DB-ACC-01 | SRC+CFG | High | Do not give the application's connection account anything beyond the CRUD it needs (DROP, ALTER, GRANT, SUPERUSER, etc.) | Connection user is `postgres`, `root` or `sa`, `GRANT ALL` in migrations, `SUPERUSER`/`CREATEROLE`, connecting as the DB owner | CWE-250, CWE-269. ISM-1255 |
| DB-ACC-02 | CFG | Medium | Separate the accounts for migrations, for application runtime and for read-only processing (aggregation, reports) | All processing uses one set of connection information, batch jobs and the application use the same user | CWE-250. ISM-1255 |
| DB-ACC-03 | SRC+CFG+OPS | Medium | Restrict by duty what users (people, roles) can read, add, change and delete. In particular, limit deletion and bulk updates to a few duties | Migrations without role definitions, `DELETE` granted to all roles, no authorization check on bulk deletion in admin screens | CWE-269. ISM-1255 |
| DB-ACC-04 | SRC+CFG | Medium | Return only what is within the need to know (narrow sensitive columns with views, column-level privileges, roles, tokenization) | `SELECT *` results returned as is in the response, returning all columns including password hashes or personal information, no column-level `GRANT` | CWE-213. ISM-1268 |
| DB-ACC-05 | SRC | Critical | Put the record-level owner check into the query condition (do not retrieve or update by ID alone) | Retrieving, updating or deleting other people's rows with only `WHERE id = ?`, no tenant ID condition | CWE-639. OWASP Authorization CS |
| DB-ACC-06 | SRC+CFG | Medium | When row-level security (RLS) is used, the application's connection user does not bypass it | `BYPASSRLS`, connecting as the table owner, `SET row_security = off` | OWASP Database Security CS |

Note: The operational side of ISM-1255 and 1268 (whether the privileges actually granted in the real DB match the duties) cannot be confirmed from the repository. When the definitions are not visible, do not report a finding; make it a verification request in `ops-requests.md`.

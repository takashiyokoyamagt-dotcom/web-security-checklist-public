# DB connection encryption and DB server placement

| ID | Evidence | Indicative severity | What to check | Detection hints | Basis |
| --- | --- | --- | --- | --- | --- |
| DB-NET-01 | SRC+CFG | High | Encrypt the traffic between web and DB with TLS, and verify the certificate and host name (for Postgres `sslmode=verify-full`; some implementations do not verify with `require`) | `sslmode=disable` or `require`, `ssl: false`, `useSSL=false`, `rejectUnauthorized: false`, `ssl=off` on the DB side | CWE-319, CWE-295. ISM-1277 |
| DB-NET-02 | CFG | High | Do not expose the DB directly to the internet (place it on a private network) | `ports: "5432:5432"` in compose, `publicly_accessible = true` in Terraform, `0.0.0.0/0` to the DB port | CWE-1327. ISM-1271 |
| DB-NET-03 | CFG | High | Restrict the sources allowed to connect to the DB to the parties that need it (application servers, etc.) | `host all all 0.0.0.0/0` in `pg_hba.conf`, `bind-address = 0.0.0.0` with an allow-all firewall, security groups fully open | CWE-1327. ISM-1271 |
| DB-NET-04 | CFG | Medium | A DB used only locally stops network listening or listens only on localhost | `listen_addresses = '*'`, `bind_ip_all`, `ports` present in a setup that does not need the port published | CWE-1327. ISM-1272 |
| DB-NET-05 | CFG+OPS | Medium | Separate the DB server and the web server functionally (do not co-locate them on the same host or container) | Application and DB started in one container or by supervisord, definitions on the same instance | CWE-653. ISM-1269 |
| DB-NET-06 | CFG+OPS | Medium | Separate the development, test, staging and production DBs from each other | The same connection host, DB name or credentials in per-environment settings, shared tfvars | CWE-653. ISM-1273 |
| DB-NET-07 | CFG+OPS | Low | Place the DB server in a network segment separate from users' workstations | Workstation and DB subnets with the same CIDR in IaC | CWE-653. ISM-1270 |
| DB-NET-08 | SRC+CFG | Low | Read the DB connection target (host, port, DB name; for SQLite, the file location) from per-environment settings (environment variables, configuration files), not hard-coded in the code | Hard-coded connection targets or DB file paths, code that does not read the connection target entries declared in `.env.example` etc. | ISM-1273 (precondition for DB-NET-06) |

Note: DB-NET-08 is a hardening item that prevents mixing up environments (production using the development DB, etc.); not being reachable from the web is not a reason to refute it. The severity is decided by CVSS.
Note: A configuration file only shows "what is written"; actual listening, applied firewall rules and network separation cannot be confirmed. Do not report a finding based only on the absence of a setting; make it a verification request in `ops-requests.md`. Compliance of ISM-1277 with "ASD-approved cryptography" is also confirmed in operation.

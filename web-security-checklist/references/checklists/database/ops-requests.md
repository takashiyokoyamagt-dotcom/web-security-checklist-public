# Operational verification requests (OPS)

Put matters that cannot be confirmed from the repository into the report as verification requests, not findings. Include them only when the target application uses a DB, and include at most 10 (when many apply, in descending order of indicative severity). Combine duplicates of the same content into one. Do not repeat here matters that were reported as findings (section 5).

| ID | Verification request | Example of how to verify | Basis |
| --- | --- | --- | --- |
| DB-OPS-01 | Is there a database register (name, owner, location, classification of stored data), and is it reviewed regularly? | The register document and its last update date | ISM-1243 |
| DB-OPS-02 | Do the privileges actually held by the production DB connection users match the duties and least privilege? | Compare the output of `\du` / `SHOW GRANTS` with the privilege design document | ISM-1255, ISM-1268 |
| DB-OPS-03 | Do the DB server's actual listening addresses and the applied firewall / security group rules match the configuration files? | `ss -ltnp`, the list of cloud rules | ISM-1271, ISM-1272 |
| DB-OPS-04 | Is the DB server on a host and network separate from the web server and users' workstations, and separated per environment (production, staging, development)? | Network diagram, list of hosts | ISM-1269, ISM-1270, ISM-1273 |
| DB-OPS-05 | Do the TLS version and cipher suites of DB connections meet the organization's cryptography standard? | `pg_stat_ssl`, `SHOW STATUS LIKE 'Ssl_cipher'` | ISM-1277 |
| DB-OPS-06 | The actual file permissions and storage locations of data files, dumps and backups | Permissions of the data directory with `ls -l`, backup storage location | ISM-1256 |
| DB-OPS-07 | Is there no production data in non-production environments? If there is, is it protected to the production level and masked? | Records of where the staging data came from | ISM-1274 |
| DB-OPS-08 | Are DB audit logs actually collected and aggregated centrally, with a defined retention period? | Search for recent DB events in the logging platform | ISM-1537 |
| DB-OPS-09 | Is a classification (sensitivity) of stored data defined, and is protection applied according to the classification? | Data classification document | ISM-0393 |
| DB-OPS-10 | Are there no default, shared or unused accounts (`postgres`, `root`, `sa`, etc.) left in the running DB, and have default passwords been changed? | List of users and their last login times | CWE-1392 |
| DB-OPS-11 | Are the versions of the DB server and DB software supported, with security fixes applied? | `SELECT version()`, patch application records | CWE-1395 |

How to write: In the verification request table of the report, write one row each with the ID, the verification request, and the reason the request was made (what was seen in the repository; example: "compose publishes 5432"). Do not include requests without a reason (requests based only on general statements). However, DB-OPS-01 may be included without a reason.

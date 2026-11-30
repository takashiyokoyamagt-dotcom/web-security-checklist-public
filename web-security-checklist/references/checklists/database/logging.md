# DB error handling and audit logs

| ID | Evidence | Indicative severity | What to check | Detection hints | Basis |
| --- | --- | --- | --- | --- | --- |
| DB-LOG-01 | SRC | Medium | Do not return DB errors (syntax errors, constraint violations, column names) or stack traces to the client | `res.send(err.message)`, `no such column` or `syntax error` in the response, returning the exception body | CWE-209 |
| DB-LOG-02 | SRC | Medium | Do not leave queries or parameters containing passwords, tokens or personal information in logs | Logging full queries with bound values, ORM or driver query logging enabled by default or by configuration (no `logging: false` in Sequelize, Prisma `log: ['query']`, SQLAlchemy `echo=True`), recording parameters with `log_statement = 'all'` | CWE-532 |
| DB-LOG-03 | SRC+CFG+OPS | Medium | Record security-relevant DB events. These are: access to and changes of important data, creation of users (especially privileged ones), changes of roles and privileges and attempts at escalation, structural (schema) changes, administrator operations, logon and logoff, and failures | No audit configuration (`pgaudit`, `log_connections`, MySQL audit plugin), no recording in the code that changes privileges or roles | CWE-778. ISM-1537 |
| DB-LOG-04 | SRC+CFG | Low | Record anomalous queries (containing comments, with multiple embedded queries, using executable commands) so they can be detected | No recording of query failures or errors, use of `xp_cmdshell` or `COPY ... PROGRAM` | CWE-778. ISM-1537 |
| DB-LOG-05 | CFG+OPS | Low | Aggregate DB logs centrally and keep them in a place where they cannot be tampered with | No log forwarding configuration, logs stored only on the same host as the DB | CWE-778. ISM-1537 |
| DB-LOG-06 | SRC | Low | Neutralize line breaks and control characters in external input written to logs | Query strings or input values concatenated as is into one log line | CWE-117 |

Note: Whether logs are actually collected and aggregated cannot be confirmed from the repository. Do not assign a high severity based only on the absence of a setting; send the operational check to `ops-requests.md`.

# SQL and NoSQL injection

| ID | Evidence | Indicative severity | What to check | Detection hints | Basis |
| --- | --- | --- | --- | --- | --- |
| DB-SQLI-01 | SRC | Critical | Do not build SQL by string concatenation or template strings; use placeholders (`?`, `$1`, named) or a query builder | `"SELECT ... " + x`, `` `...${x}` ``, SQL built with `format`, `%` or `f"..."`, an already-concatenated string passed to `query(sql)` | CWE-89. OWASP SQL Injection Prevention CS |
| DB-SQLI-02 | SRC | High | For parts that cannot be placeholders, such as table names, column names, ORDER BY and LIMIT, convert external input through an allowlist (enum, map) before use | `ORDER BY ${sort}`, `sortBy` concatenated as is, implementations that rely only on an identifier escaping function | CWE-89 |
| DB-SQLI-03 | SRC | High | Do not pass external input to an ORM's raw SQL or escape-bypassing APIs | `sequelize.query`, `knex.raw`, `$queryRawUnsafe`, `createQuery(str)` (concatenated HQL/JPQL), `extra()`, `RawSQL` | CWE-89, CWE-564 |
| DB-SQLI-04 | SRC | High | Do not concatenate dynamic SQL inside stored procedures and functions either | `EXECUTE 'SELECT ...' \|\| param`, `EXEC(@sql)`, `PREPARE stmt FROM CONCAT(...)` | CWE-89 |
| DB-SQLI-05 | SRC | High | Do not later concatenate values stored in the DB into another query (second-order SQLi) | Names, settings or report conditions read back and concatenated into SQL, queries in batch jobs and admin screens | CWE-89 |
| DB-SQLI-06 | SRC | High | Do not pass objects or arrays from the request directly into NoSQL queries (fix the type to string or number) | `find({user: req.body.user})`, `$where`, external input in `$regex`, passing a `JSON.parse`d condition directly | CWE-943 |
| DB-SQLI-07 | SRC | Medium | Do not enable driver settings that allow executing multiple statements | `multipleStatements: true`, implementations that send multiple queries in one string | CWE-89 |
| DB-SQLI-08 | SRC | Medium | Escape `%` and `_` in LIKE searches, and set limits on result count and length | Unprocessed input in `LIKE '%' \|\| ? \|\| '%'`, searches with no limit | CWE-89, CWE-400 |

Note: Input validation (type, length, format) is defense in depth and is not a substitute for parameterization. Countermeasures that consist only of an escaping function are easily broken in character-encoding or identifier contexts, so do not treat them as "mitigated".

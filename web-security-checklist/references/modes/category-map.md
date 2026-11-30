# Changed files → check categories mapping (for narrowing the scope in mode 2)

In mode 2 (audit review), estimate the relevant categories from the files in the diff with this table,
and launch only the Red/Blue Team pairs of the applicable categories. When in doubt, or when a change spans several categories,
decide broadly (in the direction of including anything that may be relevant), because a miss does more harm than a false positive.

| Features of the change (file name and content patterns) | Categories to launch |
| --- | --- |
| SQL strings, ORM query/repository layer, `*.sql`, migration files, DB connection settings | Input Validation, Database |
| Login, sign-up, password reset, authentication middleware, JWT/session handling | Authentication, Session Management |
| Route definitions, permission checks/middleware, `role`/`permission`-related code, admin screens | Access Control / Authorization |
| Form input handling, API request parsing, file upload handling | Input Validation, File Handling |
| Encryption, token generation, references to API keys/secrets, added environment variables | Cryptography & Secrets Management |
| Error handlers, exception handling, logging configuration | Error Handling & Logging |
| CORS settings, security headers, HTTPS/TLS settings, `.env`/configuration files | Transport & Configuration |
| Added or updated dependencies in `package.json`/`requirements.txt`/`pom.xml` etc. | Dependency / SCA |
| Pagination, list APIs, code that updates a model from the request body | Business Logic & API, Access Control / Authorization |

## Guidance when in doubt
- Even when the diff is small and the category is not obvious, **input validation and access control are involved in many features, so
  as a rule launch them as well whenever at least one other category applies** (these two have cross-cutting effects).
- For a purely visual UI change (CSS, wording fixes only, etc.) with no change to logic or data flow,
  you may skip launching categories and judge it immediately as "no security impact" (cost saving).
- When in doubt, you may ask the user "Should this category be included as well?".

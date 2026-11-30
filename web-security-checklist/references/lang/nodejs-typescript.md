# Implementation examples for Node.js / TypeScript (Express, Next.js, etc.)

These are concrete implementation patterns for this stack, corresponding to each category of `principles.md`. The ideas
carry over even with a different framework.

## Database
```ts
// NG: vulnerable to SQLi through string concatenation
await db.query(`SELECT * FROM users WHERE email = '${email}'`);

// OK: placeholder (node-postgres example)
await db.query('SELECT * FROM users WHERE email = $1', [email]);

// OK: through an ORM (Prisma example; always parameterized)
await prisma.user.findUnique({ where: { email } });

// When building the sort column dynamically, convert it through an allowlist
const SORTABLE_COLUMNS = new Set(['created_at', 'name']);
const sortBy = SORTABLE_COLUMNS.has(input.sortBy) ? input.sortBy : 'created_at';
```
Read connection information from `process.env.DATABASE_URL` etc., and include `.env` in `.gitignore`.
TLS is required in production (for Postgres, `sslmode=verify-full` also verifies the certificate).

## Input validation
- Define the request schema with `zod` / `yup` / `class-validator`, etc., and validate at the start of the handler.
- In template engines (EJS/Pug/JSX), use the forms that HTML-escape by default (`<%= %>` in EJS,
  `#{}` in Pug, ordinary JSX expressions in React), and keep `dangerouslySetInnerHTML` and `<%- %>` to the minimum necessary.

## Authentication and passwords
```ts
import bcrypt from 'bcrypt';
const hash = await bcrypt.hash(password, 12); // saltRounds of about 10-12
const ok = await bcrypt.compare(inputPassword, hash);
```
When using JWTs, always set an expiry (`exp`) and verify with settings that do not allow `alg: 'none'`.

## Sessions
- When using `express-session`, set `cookie: { httpOnly: true, secure: true, sameSite: 'lax' }`.
- In production, use a persistent session store such as Redis instead of `MemoryStore`.

## CSRF / security headers
- Set the security headers together with the `helmet` middleware.
- For APIs that change state, validate a CSRF token equivalent to `csurf`, or use SameSite cookies plus a custom header check.

## Secrets management
- API keys and secrets go through `process.env`. When using `dotenv`, always put `.env` in `.gitignore`.
- Check that no secrets were accidentally committed to the repository with `git log -p` or tools such as git-secrets.
- **When an environment variable is not set, do not silently fall back to a known fixed string (fail fast).**
  A guard that depends only on the value of a specific environment variable, such as `NODE_ENV === 'production'`, lets the known
  fixed value be used in environments where that value is not guaranteed to be set (staging, etc.).
  It is safe to throw an exception and stop at startup whenever it is not set, in any environment:
  ```ts
  const jwtSecret = process.env.JWT_SECRET;
  if (!jwtSecret) {
    throw new Error('JWT_SECRET is not set'); // Always stop, in any environment. Never fall back to a known fixed value
  }
  ```
  If you want to make local development easier, instead of falling back to a fixed string, generate a one-off random value
  when it is not set, e.g. with `crypto.randomBytes(32).toString('hex')`, and state in the log that
  the value changes on every start (the purpose is to avoid a guessable known value).

## Dependencies
```bash
npm audit --audit-level=high
```

## Error handling
```ts
app.use((err, req, res, next) => {
  logger.error(err); // details go to the log
  res.status(500).json({ message: 'Internal Server Error' }); // do not return details to the client
});
```

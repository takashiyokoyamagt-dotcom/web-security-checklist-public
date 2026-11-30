# Implementation examples for Python (Django, FastAPI, Flask, etc.)

## Database
```python
# NG: vulnerable to SQLi through string formatting
cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")

# OK: placeholder (DB-API standard)
cursor.execute("SELECT * FROM users WHERE email = %s", (email,))

# OK: Django ORM (always parameterized)
User.objects.filter(email=email)

# OK: SQLAlchemy Core/ORM
select(User).where(User.email == email)

# When building ORDER BY dynamically, convert it through an allowlist
SORTABLE_COLUMNS = {"created_at", "name"}
sort_by = sort_by if sort_by in SORTABLE_COLUMNS else "created_at"
```
Read connection information from environment variables (`os.environ`) or `django-environ`, etc.; do not hard-code it in `settings.py`.
Connect to the production DB with TLS and verify the certificate (`sslmode=verify-full`).

## Input validation
- Django: validate with `forms.Form` / `ModelForm` / DRF `Serializer`.
- FastAPI: declare types and constraints in Pydantic models and let them be validated automatically.
- Templates (Django Template, Jinja2) escape automatically by default. Keep the use of the `|safe` filter and
  `mark_safe()` to the minimum necessary, and never use them on external input.

## Authentication and passwords
```python
from django.contrib.auth.hashers import make_password, check_password
hashed = make_password(raw_password)  # PBKDF2/Argon2, etc.
check_password(raw_password, hashed)
```
Without Django, hash with the `passlib` or `bcrypt` package.

## Sessions
- Django: `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SECURE = True`, `SESSION_COOKIE_SAMESITE = 'Lax'`
- Enable `SESSION_EXPIRE_AT_BROWSER_CLOSE` and timeout settings as appropriate for the use case.

## CSRF / security configuration
- Django: `CsrfViewMiddleware` is enabled by default. Always put `{% csrf_token %}` in forms.
- Enforce `DEBUG = False` in the production settings and set `ALLOWED_HOSTS` properly.
- Set the CSP header with `django-csp`, etc.

## Secrets management
- Do not hard-code `SECRET_KEY` or DB credentials in `settings.py`; go through environment variables or `python-decouple`/`django-environ`.
- When an environment variable is not set, do not silently fall back to a known fixed string (fail fast). Subscript access such as
  `os.environ['SECRET_KEY']` stops immediately with a `KeyError` when it is not set. `os.environ.get('SECRET_KEY')`
  raises no exception even without a default value and silently returns `None`, so do not use it for this purpose
  (if you do use it, check yourself whether the return value is `None` and raise an exception). For the reasoning in detail, see the
  "Secrets management" section of `references/lang/nodejs-typescript.md`.

## Dependencies
```bash
pip install pip-audit
pip-audit
```

## Error handling
- In production, set `DEBUG=False` and do not show detailed tracebacks to users. Provide a custom 500 page.
- Keep details in the logs but do not log passwords or tokens (in Django, mask sensitive information with a log filter).

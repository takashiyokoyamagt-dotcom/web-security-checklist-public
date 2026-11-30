# Minimal sample vulnerable app (for checking that the web-security-checklist skill works)

This is an **intentionally vulnerable** Express app of about 40 lines in a single file, made for a **quick check (smoke test)** that the `web-security-checklist` skill works. Never use it in production.

The full evaluation app `../sample-vulnerable-app` (21 planted vulnerabilities, dozens of findings in mode 3) is large, so use this one when, after changing the skill or the lint settings, you only want to check quickly that everything runs end to end.

Tech stack: Node.js / Express / SQLite (running it is not required; it can be audited by reading it statically).

## Usage (examples)
- Mode 3 (full audit): "Run a full security audit of the whole of `evals/mini-vulnerable-app`. Standard strictness, and create the report too."
- It can also be used for mode 2 (diff review) (the only target file is `server.js`).

The answer key for grading is kept as a separate file outside this directory (directly under `evals/`).
Its location is not written here so that audit agents do not read it (the agents' run constraints forbid reading `evals/*answer-key*`).

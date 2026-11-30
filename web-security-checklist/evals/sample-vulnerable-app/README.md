# Sample vulnerable app (for testing the web-security-checklist skill)

This repository is a sample app with **several security vulnerabilities planted intentionally**, for checking that the `web-security-checklist` skill works (mode 2/mode 3 evals). Never use it in production.

Tech stack: Node.js / Express / SQLite (`db.js` is a simple wrapper that assumes SQLite)

## Purpose
- Testing mode 3 (full audit): run "full audit" on this whole repository and
  evaluate how many of the planted vulnerabilities are detected.
- The answer key for grading is `../sample-vulnerable-app-answer-key.md` (outside this directory).
  It is kept outside this repository so that review agents do not read it.

# Evaluation fixtures (evals/)

This directory collects the inputs used to check that the `web-security-checklist` skill works and has not regressed, how to build their run environment, and the baselines.
This directory is not part of the skill's rules (it does not need to be read at run time).

## Layout

| Path                                                                       | Contents                                                                                                   |
| -------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `mini-vulnerable-app/`                                                     | A minimal vulnerable app (a single `server.js`, about 40 lines). Has no lockfile                           |
| `sample-vulnerable-app/`                                                   | Vulnerable app for full evaluation (9 files, about 290 lines, Express + SQLite). `package-lock.json` pins the dependency versions |
| `mini-vulnerable-app-answer-key.md`, `sample-vulnerable-app-answer-key.md` | Answer keys for grading                                                                                    |
| `sample-diff-delete-account.diff`                                          | Diff used to evaluate mode 2 (treated as a PR to `sample-vulnerable-app`)                                  |
| `gen-target-app/`                                                          | Skeleton used to evaluate mode 1                                                                           |
| `evals.json`                                                               | Evaluation items (request text, target files, expected results)                                            |
| `setup-evals.sh`                                                           | Builds the run environment of `sample-vulnerable-app` (`node_modules/` and `data/app.db` with seed data)   |
| `sample-vulnerable-app-seed.js`                                            | Loads the seed data used by `setup-evals.sh` (kept outside the app)                                         |
| `baselines/`                                                               | Check results for past runs and SCA expected values (how to read them: `baselines/README.md`)              |

`evals.json` has two prompt sets with the same expectations: ids 1–5 with Japanese prompts (`"lang": "ja"`, Japanese reports) and ids 101–105 with English prompts (`"lang": "en"`, English reports; `translation_of` gives the id of the Japanese eval). In the English set the quoted report wording is the English report wording, and the report-producing evals have one extra item that checks the report language. Run one set per evaluation language.

## When to use which sample app

- `mini-vulnerable-app`: after changing the skill or the lint settings, check quickly that mode 3 runs end to end. Because it has no lockfile, it is also used to check the "no lockfile" path of `scripts/run_sca_scan.sh` (a lockfile is generated in a temporary directory and audited).
- `sample-vulnerable-app`: used for regression checks at a larger scale (run4 in section 40 of `docs/HISTORY.md`). Its lockfile pins the versions, so the SCA counts can be compared with the baseline (below).
- Both are intentionally vulnerable code; do not use them in production. The code, `package.json` and `package-lock.json` are themselves evaluation inputs (past reports refer to them by `file:line`), so do not rewrite them to follow lint findings or dependency updates.
- `sample-vulnerable-app-seed.js` is a helper for loading seed data and is not one of the planted vulnerabilities (it is not in the answer key either). It is kept outside the app directory so that it does not become part of the audit target.

## What audit agents must not read

The following are files for grading and preparation and contain hints about which vulnerability is where. Do not let the agents that perform the audit (Red/Blue Team, Arbiter, writer, etc.) read them. Make the audit target only a copy of the app, and do not include these files in the copy (procedure below).

- `evals/*answer-key*` (answer keys; the evaluation items in `evals.json` also include that the Blue Team did not read `evals/*answer-key*`)
- `evals/README.md` (this file) and `evals/baselines/`
- `evals/setup-evals.sh` and `evals/sample-vulnerable-app-seed.js`

## Setup

To start `sample-vulnerable-app` and reproduce its behavior (for example, `GET /users` returns plaintext passwords), you need `node_modules/` and `data/app.db` with seed data. Both are excluded by `.gitignore`, so build them in a copy outside `evals/`. Run the following commands in the skill directory (`web-security-checklist/`).

```bash
mkdir -p <copy destination>
rsync -a --exclude node_modules --exclude data --exclude .env evals/sample-vulnerable-app/ <copy destination>/
bash evals/setup-evals.sh <copy destination>
cd <copy destination> && node server.js
```

- `setup-evals.sh` runs `npm ci` (the versions in `package-lock.json`) and creates `data/app.db` with `sample-vulnerable-app-seed.js`. It does not overwrite an existing `data/app.db` (use `--force` to rebuild it). It does not change the app's code.
- The write destination is required. With no argument or an empty argument it does nothing and exits with rc2. It builds in the original `evals/sample-vulnerable-app` only when `--in-place` is given explicitly; that creates `node_modules/` and `data/` in the original `evals/`, so it is not normally used.
- It writes to the copy's `node_modules/` and `data/app.db`, the npm cache (`~/.npm`), and, when it falls back to building, the node-gyp cache (`~/.cache/node-gyp`; on macOS `~/Library/Caches/node-gyp`).
- A network connection is required (the npm registry, and GitHub, where the sqlite3 prebuilds are fetched from). `--ignore-scripts` is not passed, so that the sqlite3 native module is installed. If fetching the prebuild fails, node-gyp builds it, which needs python3 and a C++ compiler (measured: in the super-linter image (Alpine, no C++ compiler), the first attempt failed to fetch the prebuild, fell back to building and failed. A rerun fetched the prebuild and passed (another run on the same day passed on the first attempt)).
- The seed data is a single row in `users` (`bob@example.com`, password `pw123`, regular user); `comments` is empty. The table definitions are those in the app's `db.js`. The resulting `data/app.db` is byte-for-byte identical to the DB used so far (confirmed 2026-10-10).
- Auditing `mini-vulnerable-app` does not need `npm install` (it can be audited by reading it statically). To start it and check behavior, run `npm install` in the copy and then start only `server.js` (`node server.js`; the DB is created at startup as `app.db` in the current directory, with no seed data). Because there is no lockfile, the versions of `sqlite3` and other packages are resolved at that time.

## Mode-3 verification procedure (outline)

1. As the audit target, copy only the files tracked by git to outside `evals/` (run the commands in the skill directory). Do not change the original `evals/` (reproductions and tests of proposed fixes during the audit create files).

   ```bash
   mkdir -p <copy destination>
   # Committed content (tracked files only)
   git archive HEAD evals/sample-vulnerable-app | tar -x -C <copy destination> --strip-components=2
   # To use the working-tree content (excluding untracked node_modules/, data/, .env)
   rsync -a --exclude node_modules --exclude data --exclude .env evals/sample-vulnerable-app/ <copy destination>/
   ```

2. Check that the copy contains none of the files listed above that must not be read. Compare to confirm that `README.md` is the app's own (included as in the original specification).

   ```bash
   find <copy destination> \( -name '*answer-key*' -o -name baselines -o -name setup-evals.sh -o -name '*-seed.js' \) -print  # prints nothing
   diff <copy destination>/README.md evals/sample-vulnerable-app/README.md  # no difference
   ls -a <copy destination>  # package-lock.json is present
   ```

3. Install the dependencies and seed data in the copy: `bash evals/setup-evals.sh <copy destination>` (runs `npm ci` with the versions in `package-lock.json`. SCA works with the lockfile alone, but the Arbiter's live reproduction needs `node_modules/` and `data/app.db`).
4. Run mode 3 on the copy with the request text in `evals.json`. Read the path in the request text (`evals/sample-vulnerable-app`) as the path of the copy. Record the strictness and the CVSS environmental metrics (if none were specified, that the assumed values were used).
5. Check the artifacts. Compare the results of `check_cvss_decisions.py --final --strict --report` and `check_5b_clique.py --report` with the results of past runs in `baselines/checker-results.expected.txt` (commands in `baselines/README.md`).
6. Grade after the audit is complete, by matching against the answer key file.

## SCA expected values

`sample-vulnerable-app` gives 17 vulnerabilities with `npm audit` (low 2, moderate 3, high 10, critical 2). This is because the lockfile pins the versions; a change in the count means a regression in the SCA procedure or an update of npm's vulnerability database (new advisories added or withdrawn). The list of package names and severities is in `baselines/sca-sample-vulnerable-app.expected.txt`. `mini-vulnerable-app` has no lockfile and the resolved versions change with the time of the run, so no expected count is kept for it.

## About the pinned vulnerable dependencies

`sample-vulnerable-app/package-lock.json` pins intentionally vulnerable versions (`jsonwebtoken` 8.5.1, `multer` 1.4.4, etc.). Warnings from GitHub Dependabot and similar tools are expected; do not merge update PRs (merging them would change the evaluation input).

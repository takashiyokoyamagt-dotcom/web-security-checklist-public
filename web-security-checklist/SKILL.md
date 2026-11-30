---
name: web-security-checklist
description: >-
  Runs security checks on web application repositories based on IPA "How to Secure Your Web Site",
  OWASP Top 10:2025, OWASP ASVS, the OWASP Cheat Sheet Series, the CWE Top 25 and dependency SCA (known
  vulnerabilities). Three modes:
  (1) Code generation mode — after confirming with the user, proposes and generates code that follows the checklist.
  (2) Audit review mode — reviews a diff/PR strictly with multiple agents, Red Team (attacker view) and Blue Team
  (verification and refutation), and presents the confirmed findings with fix diffs.
  (3) Full audit mode — audits the whole repository with per-category multiple agents (Red/Blue/Arbiter) and
  produces both a Markdown report and an HTML Artifact report. In modes 2 and 3, each finding gets CVSS v3.1/v4.0
  scores, and severity follows the quantitative CVSS v3.1 rating. Reports are written in English or Japanese
  (the language of the request by default).
  Use this skill proactively whenever the user says things about web application code such as "security check
  this", "check for vulnerabilities", "review this code", "review this from a security perspective", "run a full
  audit / final check", "make a security report", "is the DB / authentication code safe", "give me CVSS scores" or
  "do a risk analysis", and whenever new code for web application login, DB operations, APIs, file upload and
  similar is implemented or added, even if "security" is not said explicitly. Japanese requests trigger it too,
  e.g. 「セキュリティチェックして」「脆弱性がないか確認して」「このコードレビューして」「セキュリティ観点でレビューして」
  「総合監査して」「最終確認して」「セキュリティレポート作って」「DBまわり/認証まわりが安全か見て」「CVSSスコアを出して」
  「リスク分析して」.
---

# Web application security checklist SKILL

Built around a checklist that combines IPA, OWASP Top 10, OWASP ASVS, the OWASP Cheat Sheet Series, the CWE Top 25 and dependency SCA, this skill provides three modes: code generation, audit review and full audit.
The actual criteria are kept in one place, `references/checklists/principles.md`. In modes 1 and 2, read that file first (mode 3 follows the required reading and gates below).

## Before you start: read the checklist that sets the criteria

In modes 1 and 2, always read `references/checklists/principles.md` when you start work. If the task involves a database,
also read `references/checklists/database/_index.md` and the item files it points to. If a dependency check is needed, refer to
`references/checklists/dependency-sca.md`. Once the target repository's stack is known, run
`scripts/detect_stack.sh <target directory>` and read the matching `references/lang/*.md`
(for unsupported languages, judge by the principles in `principles.md`).

<!--split:add-->
Mode 3 exception: `scripts/detect_stack.sh` is run before step 1 in mode 3 too (R1), but the orchestrator does not read principles/database/lang/dependency-sca at startup (paths are passed to subagents; principles etc. at G3; details in the mode 3 section).
<!--split:end-->
## Mode selection

Decide from the request as follows; if unsure, confirm the desired mode with AskUserQuestion (do not decide silently).

- A request to **write or add new code**, such as "implement ..." or "add a ... feature", where the target is web application
  login, DB operations, APIs, file handling or anything else this checklist covers → **mode 1**
- A request to **check existing changes**, such as a diff, a PR, or "review this code / this change" → **mode 2**
- **An exhaustive check of the whole repository**, such as "run a full audit", "do a final check", "check the whole repository"
  or "make a security report" → **mode 3**
- A request about **one functional area only**, such as "is the DB code safe", is mode 2 if it concerns part of the existing code
  and leans toward mode 3 if it spans the repository; if unsure, confirm with AskUserQuestion.

## Step 0 (all modes): report language

Set `report_lang` (`en` or `ja`) to the language of the user's request unless the user says otherwise. All report prose and the prose that agents write for reports is in `report_lang`; these instructions stay in English. Mode 3 confirms it in step 0 together with strictness and environment metrics and records it in `work/run-config.json` (`{"report_lang": "en"}`); pass `--lang <report_lang>` to report scripts. G5 also reads the style file for that language only: `references/modes/report-style-<report_lang>.md`.

---

## Mode 1: checklist-compliant code generation

Do not apply it automatically: **always confirm with the user before generating** (strict application increases the amount of generated code and the review points,
so confirm whether the intent is a prototype or production before applying it).

1. Confirm with AskUserQuestion (for example: "Generate the code following the IPA/OWASP ASVS-based security checklist?" —
   "Yes (recommended)" / "No, generate as usual").
2. If "Yes":
   - Check the relevant categories of `principles.md` (only those involved in this implementation; for example, for a login feature:
     authentication, session management, input validation) and the `lang/*.md` for the detected stack.
   - List the items to satisfy briefly before implementing, then generate.
   - At the relevant places, leave a short comment on which item was satisfied and how (for example: "SQLi prevented with a parameterized query"; avoid long lists, it is enough that the rationale can be traced).
3. If "No", generate as usual, and add a one-line caution if an obviously serious risk (storing plaintext passwords, etc.) is likely to slip in.

---

<!--split:add-->
## Principles common to all modes (summary; the authoritative text is `references/core/common-principles.md`)

The following four principles apply to all of modes 1, 2 and 3. Details, exceptions and reasons are in `references/core/common-principles.md`
(required reading in modes 2 and 3; in mode 1, read it when in doubt or when a decision touches a principle).
- **Honest reporting**: when a tool was not run, a scan is incomplete or you cannot judge, write "unknown/not performed" and do not fabricate results.
- **Do not work around a tool refusal by other means**: if Write etc. is refused, do not bypass it with a Bash heredoc or similar; report the refusal.
- **State the basis**: attach the IPA chapter number / OWASP ASVS item number / Cheat Sheet name / CWE number to each finding.
- **Do not make it an excessive burden**: the checklist is input for judgement, not mechanical enforcement of every item (severity is adjusted with CVSS environmental metrics).

---

## Mode 2: multi-agent audit review (per diff) — overview

For each relevant category, findings are narrowed down in the order Red Team (attacker view) → Blue Team (verification and refutation against the whole real code) → Arbiter (you yourself),
and each adopted finding gets source tags (sources), layered explanations (5d), an audit review of the proposed fix (5e) and CVSS v3.1/v4.0 (5f, `scripts/calculate_cvss.py`);
severity follows the CVSS v3.1 rating. **The procedure itself is not in this file.**

**Required files (mode 2: before starting mode 2, and before category selection and agent launch, `Read` all of the following 6 files. The mode 3 gates (G0–G7, R1) do not apply)**:
1. `references/modes/mode2-audit-review.md` — steps 1 and 2, step 6, output format
2. `references/pipeline/finding-pipeline.md` — step 3 (Red/Blue launch and skeletons, structured output, immediate persistence of results to files)
3. `references/pipeline/fix-audit-strictness.md` — 5e (strictness of the proposed-fix audit review)
4. `references/cvss/cvss.md` — overview of CVSS scoring and confirmation of environmental metrics
5. `references/core/common-principles.md` — principles common to all modes
6. `references/core/agent-roles.md` — agent type, model and execution constraints when delegating Red/Blue/5e dedicated audit etc. (read it even if you do not delegate)

**Deferred load (gate M4; mode 2 only)**: **before** entering step 4 (Arbiter aggregation), Read `references/pipeline/finding-arbiter.md` (steps 4 and 5: aggregation, 5a, 5b), `references/pipeline/finding-5c.md` (5b supplement 4, 5c), `references/pipeline/finding-final.md` (5d–5f), `references/pipeline/finding-5d-notes.md` (5d supplements), `references/cvss/cvss-scoring.md` (5f criteria, judgement principles, reference vectors) and `references/cvss/cvss-checks.md` (preconditions, consistency check, score calculation, reflection in the risk analysis chapter, decision record), and quote the `GATE-TOKEN:` lines of the 6 files in the first output after passing. Do not start aggregation, 5a–5f or CVSS scoring without having read them, and do not substitute your own method. If mode 2 ends at step 2 because no category is affected, do not read them. If you have proceeded past step 4 without reading them, stop, read the 6 files and check the existing aggregation and 5a–5f.

**Conditional required reading (mode 2 only)**: (a) 5 or more applicable categories → `references/modes/mode3-full-audit.md` (apply the batch processing of steps 0 and 1 mutatis mutandis. R1/G3 etc. in that file are mode 3 only and ignored; read principles.md etc. as usual for mode 2).
(b) saving the report to a file is requested, or you fill in the run metadata → in addition to (a), `references/modes/mode3-report.md`, `references/modes/mode3-report-checks.md` and `references/modes/report-style-<report_lang>.md` (step 5 only; the HTML of step 6 is not needed).
(c) additional by-source files are requested → in addition to (a), `references/modes/mode3-html.md` (refer only to the criteria for sources with 0 findings; G6 etc. in that file are mode 3 only and ignored), `references/modes/mode3-by-source.md` and `assets/templates/<report_lang>/report_template_by_source.md` (step 7).
Reason: mode 2's step 2, output format and step 3 refer to these mode 3 steps by name, and without reading them the references point to nothing.
(d) Search once in step 1 for design document candidates (apply only the candidate line of G2 in `mode3-full-audit.md`; if not read, refer to that line only); if there is at least one → `references/design/design-intent.md` (not part of the required 6 or M4). Even with 0 candidates or no design information, pass Red/Blue "no design document" and the path of `references/design/design-fields.md` (the search stays once, in step 1)

If you proceed without reading them, 5d, 5e, 5f (CVSS scoring and script execution) and the output format are **not performed**, and the deliverable is incomplete: severity is not based on CVSS,
proposed fixes are unverified, required chapters are missing, and so on. Do not substitute files you cannot read; report them to the user.
**In the final response, report in one line the names of the references files you actually `Read`** (for example: "Read: mode2-audit-review, finding-pipeline, ..."). Then state the design document search result as "Design documents: N candidates / none (searched: …)".
If you delegated (launched Agents), also state in one line in the final response the type, the model (specified value / not specified) and any fallback used, per role (the only record when mode 2 does not save).

## Mode 3: multi-agent full audit (whole repository) — overview

Applies the same Red/Blue/Arbiter setup as mode 2 to all 11 categories and produces a Markdown report, an HTML Artifact and by-source Markdown reports (up to 22 agents). **The procedure itself is not in this file.**

**Required files (G0: before starting mode 3, and before step 0, `Read` all of the following 5 files)**:
1. `references/modes/mode3-full-audit.md` — steps 0–4. The content of steps 5–7 is in separate files (gates below)
2. `references/pipeline/finding-pipeline.md` — step 3 (Red/Blue launch, skeletons, immediate persistence of results to files)
3. `references/pipeline/fix-audit-strictness.md` — 5e strictness (confirmed in step 0)
4. `references/cvss/cvss.md` — confirmation of CVSS environmental metrics (confirmed in step 0)
5. `references/core/common-principles.md` — principles common to all modes

**Deferred load (gates; mode 3 only)**: Read the following **before** entering the step shown. Do not start the work of that step without having read them, and do not substitute your own method. In the first output after passing, quote the `GATE-TOKEN:` line at the top of the newly read file. If a file cannot be read, do not substitute it; report it.
- G1 (before step 1): `references/core/agent-roles.md`, `references/core/handoff-files.md` (before launching Agents. Quote the `GATE-TOKEN:` line in the first output after passing)
- G2 (before the Red launch in step 1; conditional): `references/design/design-intent.md` if there is at least one design document candidate. The candidate list and what to record when there are none: G2 in `mode3-full-audit.md` (not needed when there are none)
- G3 (before step 3): `references/pipeline/finding-arbiter.md`, `references/pipeline/finding-5c.md`, `references/pipeline/finding-final.md`, `references/pipeline/finding-5d-notes.md`, `references/cvss/cvss-scoring.md`, `references/cvss/cvss-checks.md`, `references/checklists/principles.md`, `references/sources/ipa-secure-website.md`, `references/sources/cwe-top25.md`, `references/sources/owasp-cheatsheets.md`, `references/checklists/dependency-sca.md`
- G5 (before step 5): `references/modes/mode3-report.md`, `references/modes/mode3-report-checks.md`, `assets/templates/<report_lang>/report_template.md`, `assets/templates/<report_lang>/report_template_details.md`, `assets/templates/<report_lang>/report_template_appendix.md`, `references/modes/report-style-<report_lang>.md`
- G6 (before step 6): `references/modes/mode3-html.md`
- G7 (before step 7): `references/modes/mode3-by-source.md`, `assets/templates/<report_lang>/report_template_by_source.md`
**Pass to subagents (the orchestrator does not Read them in full in step 1)**: the relevant section of `principles.md`, `database/`, the `lang/*.md` that `detect_stack.sh` reports, `dependency-sca.md` (R1).
If the G0 required files cannot be read, do not substitute them; report that to the user.
**In the final response, report the names of the references/assets files you actually Read, one line per gate** (gates not passed: "not read". For G2 with no design document: "G2: no design document (searched: …)").

## Split layout of references/

- 17 files (agent-roles, mode2, pipeline, arbiter, 5c, final, 5d-notes, mode3, mode3-report, mode3-report-checks, mode3-html, mode3-by-source, fix-audit, cvss, cvss-scoring, cvss-checks, common)

<!--split:end-->
## Supplementary documents (`docs/`)

- `docs/HISTORY.md`: how the current design (three modes, the Red/Blue/Arbiter setup, etc.) came about. Read it when the reason for a specification change is unclear, or when handing the background over to another Agent.
- `docs/USAGE_GUIDE.md`: a usage guide for people without background knowledge (concrete examples of the three modes, plain explanations of every item in `principles.md`). Read it when explaining usage or the meaning of check items to a general audience.
- `docs/SOURCES.md`: an overview of the external standards (IPA/OWASP ASVS/Cheat Sheet Series/CWE Top 25) that each file in `references/` is based on, and where to check for updates. Read it before updating or reviewing `references/`.
- `docs/OPERATIONS.md`: an operations guide for when a long mode 2/3 run is interrupted (failure patterns and recovery procedures, preventive measures), and ways to keep results without filling up the context (structured format, immediate persistence to files, batch processing, reconstruction from logs). Read it when mode 3 is interrupted, when context consumption is a concern, or for a prior check.

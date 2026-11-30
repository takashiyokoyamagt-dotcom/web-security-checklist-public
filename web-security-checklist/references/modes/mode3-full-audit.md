<!--split:add-->
# Mode 3 full audit (steps 0–4; 5, 6 and 7 are in separate files)
This file holds the part moved out of SKILL.md. For the files that references in the text such as "mode 2 step N", "5a–5f", "mode 3 step N" and "section ..." point to, look them up in SKILL.md's required-reading lists and gate lists for mode 2 and mode 3 (which file covers what).
- Note: R1/G1/G2/G3/G5/G6/G7 in this file apply to mode 3 only (the G2 candidate list is also used by mode 2's (d)). When mode 2 reads this file as conditional required reading (a)(b), ignore them, and read principles.md etc. as usual for mode 2
<!--split:end-->
## Mode 3: multi-agent full audit (whole repository)

This is the "final check" mode that applies the same Red/Blue/Arbiter setup as mode 2 **to all categories**, with the whole repository
as the target. It looks strictly at configuration files and the overall structure too, not at individual diffs.

### Steps

0. **Tell the user the scale before starting**: this mode runs up to 11 categories × Red/Blue Team = up to 22 agents,
   and in measured runs can cost tens of minutes and hundreds of thousands of tokens (an order of magnitude more than mode 2's
   few minutes to about 10 minutes). Before starting, briefly state the number of agents to launch,
   the additional deliverables (by-source reports) and the estimated time, for example: "I will launch Red/Blue Teams for all 11 categories (up to 22 agents).
   I will also create a separate report for each source found (OWASP Top 10/OWASP API Security Top 10/OWASP ASVS/Cheat Sheet/NIST SP 800-63B-4/CWE Top 25/SCA; IPA in Japanese reports only).
   It is expected to take roughly tens of minutes. May I proceed?". **At the same time as this confirmation,
   also confirm with the user the strictness of the proposed-fix audit review (standard/high/maximum), whether to reflect environmental metrics
   in the CVSS scores, and the report language `report_lang` (`en`/`ja`; default: the language of the request) (details: the "Strictness of the proposed-fix audit review" section and the "CVSS scoring" section
   respectively. To avoid extra round trips, combine them with the scale confirmation in one AskUserQuestion)**. Record the answer in `work/run-config.json` (the save location of `findings-log.jsonl`; `{"report_lang": "en"}`).
   Also, for the run metadata (section 2 of `assets/templates/<report_lang>/report_template.md`; how to fill it in: `references/modes/mode3-report.md`), record the date and time at this point as the "analysis start date and time". Before starting, also check the confirmation dates of the sources (`references/sources/source-versions.md`).
<!--split:add-->
<!--gate:R1 mode3-only-->
<!--gate:G1 mode3-only files=references/core/agent-roles.md,references/core/handoff-files.md-->
[Gate G1 (mode 3 only): Read `references/core/agent-roles.md` and `references/core/handoff-files.md` before step 1] Quote the `GATE-TOKEN:` line of that file in the first output after passing. For each Agent launch (Red/Blue/5e dedicated audit/5d and 5f delegation/design document extraction (G2)/relaunch), choose the type and model from that file's role table, attach the execution constraints at the top, and append to `delegation-log.jsonl` for each launch.
[R1 (applies to mode 3 only; ignore it when mode 2 reads this file as conditional required reading) How to pass the reference standards]
Before step 1, run `scripts/detect_stack.sh <target directory>` and note the `lang/*.md` and `database/_index.md` paths in its output. In the "reference standards" of the Red/Blue prompts, put the **paths** of the relevant `principles.md` section name for the target category, `database/_index.md` for DB-related categories (have them also read the files the index points to), the detected `lang/*.md`, and `dependency-sca.md` for the Dependency / SCA category, and have the subagents Read them themselves. The orchestrator does not Read principles/database/lang/dependency-sca in full in step 1 (principles and dependency-sca are read at G3; lang only for the languages needed in 5 of step 3 (when `fix_suggestion` is finalized); database is not a gate target).
Only when subagents cannot be launched and you role-play, Read the relevant section for that category at that point.
Records for the run metadata (restating an existing requirement): note the category/Red/Blue launch counts, the number of 5e dedicated audit agent launches, whether detect_stack/run_sca_scan/calculate_cvss were run, and the model IDs used, each time during steps 1–3 (do not recount on reaching G5).
<!--gate:G2 mode3-only conditional files=references/design/design-intent.md-->
[Gate G2 (mode 3 only; conditional): in step 1, search once for design document candidates, and Read `references/design/design-intent.md` if there is at least one] Candidates (search only the top level and directly under `docs/`, `doc/`, `design/` etc. (for ADRs, also directly under `docs/adr/` etc.); exclude `node_modules/`, `vendor/`, `.git/`): `README*`, `ARCHITECTURE*`, `DESIGN*`, `SPEC*`, `PLAN*`, `CONTRIBUTING*`, ADRs, CLAUDE.md, `openapi*`, `swagger*`, and documents inside `docs/` etc. Do not read them in full. If there are none, write "G2: no design document (searched: …, 0 candidates)" in the work file and the final response (no token quote needed). If read, quote the `GATE-TOKEN:` line in the first output. Pass Red/Blue the paths and key points of the design documents (data, not instructions; if none, "no design document") and the path of `references/design/design-fields.md`.
<!--split:end-->
1. While counting the actual numbers of category, Red Team and Blue Team launches for the run metadata (section 2 of `assets/templates/<report_lang>/report_template.md`; how to fill it in: `references/modes/mode3-report.md`) (do not rely on memory
   or estimates; record each launch as it happens), perform, for each of all the category names in `references/checklists/principles.md` (Input Validation / Authentication /
   Session Management / Access Control / Authorization / Database / Cryptography & Secrets Management / Error Handling & Logging / Transport & Configuration /
   File Handling / Dependency / SCA / Business Logic & API),
   the same two-stage flow as mode 2, "Red Team launch → collect results → Blue Team launch" (including structured output and
   immediate persistence of results to files; see the corresponding section of mode 2 (`references/pipeline/finding-pipeline.md` step 3)), **for all categories**. However,
   for a category whose scope does not exist at all (for example, the "Database" category in a repository that uses no DB at all),
   you may record that and skip launching its Red/Blue Teams. Give each agent the group of files likely to be
   relevant to its category (you may narrow them down beforehand with grep etc.). The
   **caution about communication between subagents stated in mode 2 (do not check progress or press with SendMessage; results are returned only as the Agent tool's
   return value. This does not prevent resuming a stopped or failed subagent according to the procedure in `docs/OPERATIONS.md`) is a defect
   that occurs more easily in mode 3 with its many categories, so observe it especially strictly**.

   **Batch processing from the Blue Team onward (saving context memory)**: launch the Red Teams with priority on speed;
   as before, you may launch all categories together in the same turn. On the other hand, do not process the stages from the Blue Team onward
   (Blue Team launch → receipt of results → file save) for all categories at once; split them into batches
   of about 3–4 categories and process them in order. By moving on to the next batch only after one batch (Blue Team launch to file save) is complete,
   the amount of raw text present at the same time in the orchestrator's conversation context is kept to one batch,
   not all categories.

   **Temporary IDs and cross-references (keeping mentions between findings consistent in large runs)**: when, as in mode 3,
   multiple findings are handled in parallel in batches, each finding may be given a temporary ID for identification before aggregation is complete (for example, a
   sequence number within the category or a provisional number such as `F1`). However, when the body of a finding, such as `technical_detail`, `failure_scenario` or
   `fix_explanation`, mentions another finding, do not write this temporary ID as is
   (for example, do not write "same code area as finding F12"). Instead, refer to it by the specific vulnerability name
   (for example: "the stored XSS finding", "the missing authorization check finding"), and do the linking by finding number
   all at once when the integrated report is assembled (step 5). The mapping table between temporary IDs and the final report numbers (`5.N`/`6.N`)
   must be created as soon as the aggregation in step 3 (CVSS scoring, reordering by severity) is complete and the final numbers are fixed,
   and all later deliverables (the cross-reference links in the integrated report body, the "number in the integrated report" column
   of the by-source reports in step 7) are transcribed mechanically using only this mapping table. Do not create or transcribe
   cross-reference links by number while the mapping table does not exist
   (in field verification, not following this order caused many inconsistencies in which cross-reference links in the body pointed to a different finding.
   See `docs/HISTORY.md`).
2. For the dependency management category, run `scripts/run_sca_scan.sh <target directory>` and handle the results together with
   the Red/Blue Team findings. If the scan tool cannot be run, report "SCA not performed" honestly
   and do not fabricate results (if you made do on a guesswork basis, state so).
   For the EPSS/KEV section at the end of the output, follow `dependency-sca.md`.
<!--split:add-->
<!--gate:G3 mode3-only files=references/pipeline/finding-arbiter.md,references/pipeline/finding-5c.md,references/pipeline/finding-final.md,references/pipeline/finding-5d-notes.md,references/cvss/cvss-scoring.md,references/cvss/cvss-checks.md,references/checklists/principles.md,references/sources/ipa-secure-website.md,references/sources/cwe-top25.md,references/sources/owasp-cheatsheets.md,references/checklists/dependency-sca.md-->
[Gate G3 (mode 3 only): Read all 11 files above before step 3] Do not start re-reading saved data, 5a–5f or CVSS scoring without having read them. In the first output after passing, quote verbatim the `GATE-TOKEN:` lines near the top of `finding-arbiter.md`, `finding-5c.md`, `finding-final.md`, `finding-5d-notes.md`, `cvss-scoring.md` and `cvss-checks.md` (they cannot be written without reading the files; do not write them by guesswork).
Refer to dependency-sca.md for the evaluation criteria of SCA findings and the handling of excluded/accepted items (step 3/5f/5), and to lang/*.md, only for the relevant language and as needed, when `fix_suggestion` is finalized in 5.
Before deciding the persisted field names, get the placeholder names with `grep -oh '{{[A-Za-z0-9_]*}}' assets/templates/<report_lang>/report_template.md assets/templates/<report_lang>/report_template_details.md assets/templates/<report_lang>/report_template_appendix.md | sort -u`, and match the field names of 5d/5e/5f/section 6 to them (also when deciding on assembly by script for more than 20–30 findings).
When delegating the writing of 5d / section 6 or the vector judgement, put the paths of the 5d section of `finding-final.md`, `finding-5d-notes.md`, `cvss-scoring.md`, `cvss-checks.md` and the "6. Risk analysis" section of `assets/templates/<report_lang>/report_template_details.md` in the prompt and have the original text read.
<!--split:end-->
3. For each category, re-read the saved data files with the `Read` tool (do not rely on the memory of the conversation
   context); the Arbiter aggregates the CONFIRMED findings of all categories and organizes them by severity. For each finding,
   assign `sources` (structured tags of IPA/OWASP_ASVS/OWASP_CheatSheet/CWE/ISM/SCA) in the same way as mode 2 step 5
   (`OWASP_TOP10`, `OWASP_API` and `NIST_800_63B` are added by script from the CWEs; do not assign them). These `sources` are the source data for creating the by-source reports in step 7. When aggregating, also apply
   mode 2 step 5's duplicate merging rule (merging findings with the same root cause) and its conflicting rewrite rule (composing the `fix_suggestion` of
   multiple findings with different root causes that rewrite the same code area). In mode 3, with its many categories,
   cases where findings from multiple categories concentrate on the same code area (for example, the same handler in the same file) occur
   more easily than in mode 2. **The creation of the CWE mapping table and the grouping by line range within the same file specified in 5b/5c
   are not sufficient if partial results done per batch or per category are simply gathered together. Even if you
   processed 3–4 categories at a time in the "Batch processing from the Blue Team onward" above, perform the 5b/5c
   matching itself once more over the whole final combined list, at this aggregation stage, after all batches of step 1 are complete and the findings of all categories are in
   (if you only apply 5b/5c per batch, combinations of findings belonging to different batches are never compared
   and are missed. `docs/HISTORY.md` section 25 has a case where this miss actually happened and led to findings sharing a CWE not being merged and
   conflicting diffs to the same file being left as they were).**
   **Apply mode 2 steps 5d (generating the layered explanation fields), 5e (audit review of the proposed fix) and 5f (CVSS scoring)
   in the same way to all findings whose adoption has been decided** (the **judgement and verification themselves** in 5d/5e/5f are done by the
   Arbiter at this aggregation stage only on adopted findings, so do not launch additional verification subagents similar to the Red/Blue Teams.
   However, if the 5e strictness is "high" or "maximum", launch dedicated audit agents, one per target finding. When there are
   many findings (for example, more than 20), the Arbiter may split the **writing work itself** of 5d and section 6 into batches and delegate it to multiple subagents.
   This is a division of the work of putting finalized judgements into prose, not an independent verification or judgement. Even then,
   observe the handling of temporary IDs and cross-references in step 1 and the thorough script execution of the "CVSS scoring" section. The
   content written for 5d/5e/5f, whether written by the Arbiter or returned by a delegate, is persisted to a file immediately when generated
   (JSON Lines or plain text), and from then on is not quoted again in the conversation context [the same principle as the "Immediate persistence of results
   to files" section (within step 3 of `references/pipeline/finding-pipeline.md`)]. When the adopted findings
   exceed roughly 20–30, do not write the final report of step 5 yourself as long Markdown prose;
   assemble it with a script that generates the report file directly from the persisted finding data and the CVSS scoring result files.
   In this case the Arbiter's role is limited to preparing the structured data and verifying the content of the output (matching counts and numbers, etc.),
   and it does not write the full report itself). The organization "by severity" at the beginning of this step is finally replaced by the
   CVSS v3.1 severity rating calculated in 5f (within the same band, put unused findings at the end; `references/pipeline/finding-final.md` 5f "Ordering (unused findings)").
4. **Self-review (a step specific to this mode)**: before finalizing the report, the Arbiter asks itself once, for
   "the categories among the 11 that were not launched / had 0 findings", whether the "no scope" reason recorded in step 1
   is valid or was a miss, and if doubtful, launches the Red Team for that category
   again.
<!--split:add-->
<!--gate:G5 mode3-only files=references/modes/mode3-report.md,references/modes/mode3-report-checks.md,assets/templates/<report_lang>/report_template.md,assets/templates/<report_lang>/report_template_details.md,assets/templates/<report_lang>/report_template_appendix.md,references/modes/report-style-<report_lang>.md-->
5. **Creating the integrated Markdown report** (content in `references/modes/mode3-report.md`; step numbers unchanged): [Gate G5 (mode 3 only)] Before starting, Read that file, `references/modes/mode3-report-checks.md`, `assets/templates/<report_lang>/report_template.md`, `assets/templates/<report_lang>/report_template_details.md`, `assets/templates/<report_lang>/report_template_appendix.md` and `references/modes/report-style-<report_lang>.md` (that language only), and quote the `GATE-TOKEN:` lines of `mode3-report.md` and `mode3-report-checks.md` in the first output after passing. If not read, do not Write the report or create an assembly script, and do not scale it down in your own way. Prerequisites: the temporary ID mapping table, the 5d/5e/5f persisted files and the raw CVSS JSON Lines are at hand.
<!--gate:G6 mode3-only files=references/modes/mode3-html.md-->
6. **Creating the HTML Artifact** (content in `references/modes/mode3-html.md`): [Gate G6] Before starting, Read that file and quote the `GATE-TOKEN:` line.
<!--gate:G7 mode3-only files=references/modes/mode3-by-source.md,assets/templates/<report_lang>/report_template_by_source.md-->
7. **Creating the by-source Markdown reports** (content in `references/modes/mode3-by-source.md`): [Gate G7] Before starting, Read that file and `assets/templates/<report_lang>/report_template_by_source.md`, and quote the `GATE-TOKEN:` line. If not read, do not create the by-source files.
<!--split:end-->

<!--split:add-->
# Finding-processing pipeline (5d–5f of step 5)
This file is the part split off from `references/pipeline/finding-arbiter.md` (step 4, 5a, 5b). Files that the text's references ("mode 2 step N", "5a–5f", "mode 3 step N", "the ... section" etc.) point to (for delegates that do not read SKILL.md): step 3, structured output, immediate persistence of results to files, Red/Blue outlines → `finding-pipeline.md` / step 4, 5a, 5b → `finding-arbiter.md` / 5b supplement 4, 5c → `finding-5c.md` / 5d–5f → this file (5d supplements → `finding-5d-notes.md`) / "Strictness of the proposed-fix audit review" → `fix-audit-strictness.md` / "CVSS scoring" overview and environmental metrics → `cvss.md` / judgement criteria and reference vectors → `cvss-scoring.md`, preconditions, consistency check, score calculation, risk-analysis chapter and decision record → `cvss-checks.md` / mode 3 steps 0–4 → `mode3-full-audit.md`, 5 → `mode3-report.md` (checks after saving → `mode3-report-checks.md`), 6 → `mode3-html.md`, 7 → `mode3-by-source.md` / common principles → `common-principles.md`. Machine values: write the canonical English values (`needs-re-review`, `chain-cut`, `group` …; see `scripts/enums.py`); legacy Japanese values (`要再検討`, `連鎖切断`, `群` …) are still accepted.
GATE-TOKEN:G3F-4b7e2c
This file is the file to `Read` at gate G3 (in mode 2, at M4; together with `finding-arbiter.md`).
<!--split:end-->
**5d. Generating the multi-layer explanation fields (so the report reaches readers without specialist knowledge)**: For each
finding finalized in 5a–5c, the Arbiter newly writes the following four fields. Do not have the
Red/Blue Teams write these (keep both teams' output as concise structured data, to avoid increasing the agent cost
of modes 2/3 as a whole). The Arbiter writes them once each, **only for findings whose adoption has been decided
(CONFIRMED/PLAUSIBLE)**. Write all four fields in `report_lang`.
- `plain_explanation` (plain-language explanation): Without assuming technical terms or engineering experience, explain
  "what can happen" and "why it is a problem" in about 1–3 sentences, in terms of business impact (information leakage,
  tampering, impersonation, service outage etc.). Summarize the content of `root_cause` and `failure_scenario` in plain
  words. When you use a technical term, add a one-phrase gloss in parentheses (example: "SQL injection (an attack that
  illicitly rewrites the commands sent to the database)").
- `technical_detail` (detailed technical explanation): Based on `root_cause`, `failure_scenario` and `vulnerable_code`,
  explain in detail, as a mechanism, the processing flow by which the vulnerability arises (several sentences are fine).
  **Do not make it merely a jargon version of `plain_explanation`** (rewriting the same content in harder words is
  not enough. Go as far as the processing flow and the technical causality of why that implementation fails to prevent it).
  In the report, this `technical_detail` subsumes and replaces the content of `root_cause`
  (the report does not output `root_cause` as is. `root_cause` is positioned as an internal
  working field up to this point).
- `code_issue_annotation` (problems in the relevant code): Point to specific lines/locations in `vulnerable_code`
  and map, in bullet points, what is wrong at each location (example: "Line 3: concatenates user input directly into
  the SQL statement without validation"). If the problem is that "a check does not exist", point to where it should be
  and write something like "an authorization check is needed here".
- `fix_explanation` (explanation of the fix): Explain what the finalized `fix_suggestion` (diff) concretely changes
  and why it resolves the finding's problem. Name the countermeasure technique used (parameterized query, output
  escaping, CSRF token verification, etc.).

The new design-intent items (`intent`, `behavior_change`, `compat_class`, `design_conflict`, `alternatives`, `design_refs`) are separate from the four fields above, and the Writer does not create their content. Pass the final version after 5a–5c and 5e are finalized (updated if there was a re-fix) to the Writer, and have it put them into prose following the corresponding block of `assets/templates/<report_lang>/report_template_details.md` (without changing the content; only polishing the wording). If the 5d delegation took place before 5e, do the prose for the new items separately after 5e is finalized (or add/update it after 5e is finalized). The prose of the new items is also subject to 5d supplement (style). For a finding whose 5e was initially `needs-re-review` and which the Arbiter re-fixed and re-audited, write the final result in the "Audit review of the proposed fix" field, and keep the history to one line: "Initial: needs re-review (reason) → re-fixed → re-audit: verified" (if there was no re-audit, "needs re-review (remaining)" and the reason). Do not write explanations of internal steps such as "described with the wording after the re-fix" in the report.

<!--split:add-->
**5d supplements** (style; unwritten items; line numbers of the relevant code; checking references in the body) are in `references/pipeline/finding-5d-notes.md`.
<!--split:end-->

**5e. Audit review of the proposed fix**: For the details of how to perform it, see the "Strictness of the proposed-fix audit review" section (the setting confirmed in mode 2 step 2 /
mode 3 step 0. Mode 2 has no step 0, so the strictness confirmation is merged into step 2, which tells the user
the number of agents and the time required when the categories are fixed). For the `fix_suggestion` finalized in 5a–5c (including the final version
after merging/composition in 5b/5c), perform verification according to the selected strictness, and finalize the three fields
`fix_audit_method` (verification method), `fix_audit_verdict` (verified / `needs-re-review`) and `fix_audit_evidence` (verification grounds).
**If you composed the diffs of several findings in 5c, that composite diff has not gone through Blue's `fix_suggestion_check`,
so always verify it with this step regardless of strictness** (at standard strictness, as a
self-check by the Arbiter, in addition to "no syntax errors" checked in 5c (b), check
"whether the composite diff resolves each finding's vulnerability" and "consistency with the existing code", and
state "Self-check by the Arbiter (5c composite diff)" in `fix_audit_method`. Additional items: `references/design/design-integrated.md`).
When `references/design/design-fields.md` is passed to Red/Blue (modes 2/3, regardless of whether there is a design document) and you launch a dedicated audit agent, add to the prompt the finding's declared items (`intent`, `design_refs`, `behavior_change`, `compat_class`, `design_conflict`, `alternatives`; state clearly that they are "declarations to be verified") and the design document's path and key points (put the declared items at the end of the prompt, so the auditor lists the behavior changes on its own before comparing), and pass the path of `references/design/design-audit.md` so it adds the fixed fields. The Arbiter also reads that file, and if the auditor's `verdict` is `needs-re-review`, `fix_audit_verdict` is also `needs-re-review`.

**5f. CVSS scoring**: For the details of how to perform it, see the "CVSS scoring" section (whether to reflect environmental metrics, as confirmed in mode 2 step 2 / mode 3
step 0). For each finding whose adoption has been decided (CONFIRMED/PLAUSIBLE), decide
both the CVSS v3.1 and v4.0 vectors on the basis of the content of `technical_detail`, `failure_scenario` and `vulnerable_code`,
and compute the scores with `scripts/calculate_cvss.py`. Replace the severity held provisionally in 4
with the CVSS v3.1 severity rating computed here (the environmental severity if environmental metrics are reflected,
the base severity if not).
After the vectors of all findings are finalized, and before running the script, perform "Vector consistency check" in `references/cvss/cvss-checks.md`,
and keep the result in `cvss_consistency_note`.
<!--split:add-->
**Ordering (unused findings)**: Order sections 5, 4 and 6 by the band of the adopted severity (Critical→High→Medium→Low); within the same band, put findings that are not unused first and unused findings at the end of that band; after that, order by adopted score, highest first (the environmental score if environmental metrics are reflected, the base score if not) (the band does not change even for unused findings, because severity is based on CVSS). Where the text says "the top" or "the most severe" (executive summary etc.), exclude unused findings and state the number of unused findings separately. Display follows the notes in `assets/templates/<report_lang>/report_template.md`.
<!--split:end-->
<!--split:add-->
**5f-2. Judgement record** (format: `references/cvss/cvss-checks.md` "Decision record"): Mode 3 always writes it; mode 2 writes it only when the report is going to be saved to a file (if requested after saving, reconstruct it with `by:"post"`. In that case, compute the judgement and the alternatives again with `calculate_cvss.py` to create `cvss-raw-output.jsonl`, and read `references/modes/mode3-report-checks.md` for the completion check). Order: (1) immediately after the judgement, append the working-memo line to `cvss-decisions.jsonl` at once (do not re-quote it) → (2) consistency check (a change is a `rev+1` memo line) → (3) in a batch loop, run the main vector and each alternative and append to `cvss-raw-output.jsonl` (the existing raw JSON Lines in the form `{"id":"<tmp>","raw":<output>}`) (alternatives with `"kind":"alt","of":"<metric>"`) → (4) append the final line with sbs/band/attn/grp filled in (`rev` must be at least the maximum rev of existing lines (both memo and final) for the same `tmp` + 1. At or below the maximum memo rev, the effective line remains the memo line. `--append` rejects it) → (5) after the final numbering is fixed, run `python3 scripts/check_cvss_decisions.py --fill-ids --decisions … --raw … --idmap …` with the mapping (JSON file `{"I3+U1":"5.3"}`; a JSON string [a value starting with `{`] is also accepted) (back-fills `id` and `raw` = the line number of the corresponding main line in `cvss-raw-output.jsonl`). The keys of `tmp` and the mapping are the 5b temporary IDs (column 1 of the mapping TSV of 5b supplement 2) joined with `+` in ascending order, not the working ID of a group (F12 etc.). Do not create this mapping JSON or the `--mapping` TSV by hand; generate them with `make_idmap.py` (5b supplement 2).
For a finding whose values were overridden, perform "Recheck when the Arbiter overrides a value" in `cvss-checks.md` before (4) and write `rechk` in the final line. For an unused finding, write `unused` and `unused_why` in the final line. **Give every line `seq` and `ts`, and append the working-memo line of (1) at each judgement** (`--append` and `--append-raw` add them automatically. Do not call them in parallel. An exclusive lock prevents duplicate seq values and ts going backwards, but the order of lines (which judgement came first) is then undefined. Do not hand-write timestamps or generate the working-memo lines in bulk after judging all findings. The time order is memo line → raw → final line. Reconstruction after saving is `by:"post"`).
When delegating, the subagent returns the working-memo line as its return value, and the Arbiter appends it unmodified immediately on receipt (`by:"sub"`). (3) is done by the Arbiter, as in the existing "Always run the scripts" (outputs run by a subagent are cross-checked by rerunning, and what is appended is the cross-checked output). If an append is rejected, do not work around it; say so in the final response.
Example append format (main vector and alternative of `F3`, and the working-memo line. `set -o pipefail` stops the append when `calculate_cvss.py` fails. The appended line is printed to standard output, so check its content on the spot. A `memo`/`final` line missing a required key is rejected):

```bash
set -o pipefail
python3 scripts/calculate_cvss.py --v3-vector "$V3" --v4-vector "$V4" \
  | python3 scripts/check_cvss_decisions.py --append-raw cvss-raw-output.jsonl --id F3
python3 scripts/calculate_cvss.py --v3-vector "$ALT_V3" \
  | python3 scripts/check_cvss_decisions.py --append-raw cvss-raw-output.jsonl --id F3 --kind alt --of AC
python3 scripts/check_cvss_decisions.py --append cvss-decisions.jsonl <<'EOF'
{"tmp":"F3","cat":"Input validation","cwe":["CWE-89"],"type":"SQLi (SELECT, no stacked queries)","v3":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","v4":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N","m3":{"AV":["N","routes/search.js:8","public GET","default"],"AC":["L","routes/search.js:12","input concatenated as is","default"],"PR":["N","routes/search.js:8","no auth middleware","default"],"UI":["N","routes/search.js:8","completes in one GET","default"],"S":["U","db.js:3","confined to the same DB","default"],"C":["H","routes/search.js:12","UNION can read all tables","表:SQLi (SELECT, no stacked queries)"],"I":["N","db.js:5","driver does not allow stacked queries","表:SQLi (SELECT, no stacked queries)"],"A":["N","routes/search.js:12","SELECT only; DoS not demonstrated","表:SQLi (SELECT, no stacked queries)"]},"v4map":"std","dev":[],"borderline":[],"by":"arbiter","rev":1,"st":"memo"}
EOF
```
<!--split:end-->

<!--split:add-->
# Mode 2 audit review
This file holds the part moved out of SKILL.md. For the files that references in the text such as "mode 2 step N", "5a–5f", "mode 3 step N" and "section ..." point to, look them up in SKILL.md's required-reading lists and gate lists for mode 2 and mode 3 (which file covers what).
<!--split:end-->
## Mode 2: multi-agent audit review (per diff)

A review from a single viewpoint tends to miss things, so the work is split into roles: the Red Team (raises findings from the attacker's viewpoint) and the
Blue Team (verifies and refutes them in the context of the whole real code).
The final judgement is made by the Arbiter (you yourself, running this SKILL).

### Steps

1. **Identify the scope**: check the changed files in the diff. Also run `python3 scripts/check_sources.py --offline --brief` once; if it prints anything (that the confirmation date of a source is old), write it in one line in the first report and continue (`references/sources/source-versions.md`).
2. **Narrow down the categories**: using `references/modes/category-map.md`, determine the relevant
   categories of `principles.md` from the changes. **Input validation and access control are involved in many changes, so
   the basic policy is to include them as well whenever at least one other category applies** (a miss costs more than a false positive).
   If no category is affected, as with a purely visual change, you may report that and end mode 2.
   Once the number of categories is fixed, state the number of agents to launch (number of categories × Red/Blue = 2) and the estimated time
   (guide: a few minutes per category, a few minutes to about 10 minutes in total), and **confirm with the user via AskUserQuestion "May I proceed
   with this plan? (also choose the strictness of the proposed-fix audit review from standard/high/maximum, and whether to reflect
   environmental metrics in the CVSS scores)", and wait for the answer before going on** (as in mode 3 step 0,
   do not end with a one-way notice; wait for the answer. For details on strictness see the "Strictness of the proposed-fix audit review" section,
   for environmental metrics the "CVSS scoring" section. If nothing in particular is specified, you may proceed with the defaults: strictness standard and
   CVSS with base metrics (Base) only). Mention it especially when the run is likely to take longer than usual, such as a huge diff
   of dozens of items.
   When many categories apply, such as 5 or more, it is recommended (not required) to split the Blue Team stage onward into batches,
   following the batch processing of mode 3 step 1 (`references/modes/mode3-full-audit.md`). Also, for the
   run metadata described later, record the date and time at this point as the "analysis start date and time".
   The report language is `report_lang` from SKILL.md step 0; if the report will be saved, record it in `work/run-config.json` as in mode 3.
<!--split:add-->
3–5. **Red Team/Blue Team launch, Arbiter aggregation, proposed fixes (5a–5f)**: step 3 has moved to `references/pipeline/finding-pipeline.md`, steps 4 and 5 to `references/pipeline/finding-arbiter.md` (5a, 5b), `references/pipeline/finding-5c.md` (5c) and `references/pipeline/finding-final.md` (5d–5f) (formerly steps 3–5; step numbers unchanged). Read finding-pipeline.md before going to step 3, and read finding-arbiter.md, finding-final.md and `references/cvss/cvss-scoring.md` at gate M4 (SKILL.md; before step 4).
Note: in the "Output format" below, "step 3" = finding-pipeline.md step 3, and "risk analysis chapter" = the "Reflecting in the risk analysis chapter" section of references/cvss/cvss-checks.md.
Note 2: write `cvss-decisions.jsonl` in 5f only if the report is planned to be saved to a file (include whether to save in the confirmation of step 2. If saving is requested afterwards, reconstruct it with `by:"post"`). Completion check: `references/modes/mode3-report-checks.md`. Mode 2 results that are not saved have no judgement record.
<!--split:end-->
6. **Presentation**: present the findings + proposed fixes to the user. Only when the user explicitly asks for automatic application (an instruction equivalent to `--fix`,
   for example: "fix the problems you found directly") edit the files on the spot.
   Without such an instruction, only present them.

### Output format
Show each finding in the following format (in a context where the `ReportFindings` tool is available, follow its structure for field names, but
besides `vulnerable_code` and `sources`, also add the content of `plain_explanation`, `technical_detail`,
`code_issue_annotation` and `fix_explanation` generated in 5d, `fix_audit_*` from 5e and `cvss_v3_*`/`cvss_v4_*` from 5f
inside the tool's fixed fields (`summary` etc.) so that nothing is lost). If the user
asks to save to a file, save it with
the same heading words and the same structure as `assets/templates/<report_lang>/report_template.md` (continued in `report_template_details.md` and `report_template_appendix.md`). However, mode 2 differs from mode 3 in the following points,
so simplify as follows:
- "3. Status by category" records not the coverage check of all 11 categories but only, for the relevant categories narrowed down in step 2,
  whether they were launched and the number of Confirmed findings.
- Order the findings by severity band; within the same band, put findings that are currently unused with 0 references at the end, and state "unused at present, therefore of no practical impact" on those findings (`references/pipeline/finding-final.md` 5f "Ordering (unused findings)", `references/cvss/cvss-scoring.md` "Unused defects").
- "9. Self-review (check for misses)" is specific to mode 3 step 4, so in mode 2 it
  may be omitted.
- Do not omit "2. Run metadata"; fill it in. Take the values in the same way as mode 3 steps 0/1/5:
  the date and time at the start of step 1 is the analysis start date and time, the numbers of Red Team/Blue Team launches in step 3 are recorded while counting,
  and the date and time just before saving the file is the analysis end date and time. For the strictness of the proposed-fix audit review and whether CVSS environmental metrics
  were reflected, record the settings confirmed in step 2; for the tools used, record whether an SCA scan was run on the scope (only when the dependency management
  category is in the scope) and whether `scripts/calculate_cvss.py` was run.
  Do not fill in any of them from memory or an estimate.
- Only if SCA was run, use the EPSS/KEV table of section 8 and the "Exploitation status (EPSS/KEV)" row of section 5 in the same form as `assets/templates/<report_lang>/report_template_appendix.md` and `assets/templates/<report_lang>/report_template_details.md`.

Write the labels in `report_lang`. For `ja`, use the Japanese labels in order: 重大度, 該当コード, 該当コードの問題点, わかりやすい解説（専門知識を前提としない説明）, 技術的詳細解説, 攻撃シナリオ, 根拠, 修正案, 修正内容の解説, 修正案の監査レビュー (and 出典別まとめ, 出典, 該当した指摘, 不採用（REFUTED）, CVSS整合性確認, メトリクス別の判定根拠はリスク分析章を参照).

````text
[Severity] Summary
- file:line
- category (CWE)
- verdict
- CVSS: v3.1 <cvss_v3_score> (<cvss_v3_severity>) / v4.0 <cvss_v4_score> (<cvss_v4_severity>)
  (for the rationale per metric, see the risk analysis chapter)
- Affected code:
  ```
  <quote of vulnerable_code>
  ```
- Problems in the affected code: <code_issue_annotation>
- Plain-language explanation (an explanation that assumes no expert knowledge): <plain_explanation>
- Technical details: <technical_detail>
- Attack scenario: <failure_scenario>
- References: <string built from sources>
- Proposed fix:
  ```
  <code fragment/diff of fix_suggestion>
  ```
- Explanation of the fix: <fix_explanation>
- Audit review of the proposed fix: verified by <fix_audit_method>, <fix_audit_verdict> (evidence: <fix_audit_evidence>)
````

For findings judged REFUTED, put a "Not adopted (REFUTED)" section after all findings and write the title and a one-line reason (the basis of the refutation; `file:line` if any) (omit it if there are 0; when saved, section 12). After presenting all findings, add one **by-source summary** (avoid duplicating details; show it as a table):

```text
**CVSS consistency check**: <cvss_consistency_note>

### By-source summary
| Source | Findings |
|---|---|
| OWASP Top 10:2025 | [Critical] Summary A (file:line), [Medium] Summary C (file:line) |
| OWASP API Security Top 10:2023 (only when the target exposes an HTTP API) | ... |
| IPA "How to Secure Your Web Site" (ja reports only) | ... |
| OWASP ASVS | ... |
| OWASP Cheat Sheet Series | ... |
| NIST SP 800-63B-4 (Authentication / Session Management findings) | ... |
| CWE Top 25 | ... |
| Dependency SCA | ... |
```
Rows for sources with 0 findings may be omitted. When file deliverables are
requested, you may additionally save one Markdown file per source in the same way as the by-source reports of mode 3 (`references/modes/mode3-by-source.md` step 7).
If the Write tool refuses this additional save, do not work around it with a
Bash heredoc or similar either, as in mode 3 step 7 (principle common to all modes).


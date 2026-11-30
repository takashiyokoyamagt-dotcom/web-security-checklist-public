<!--split:add-->
# Mode 3 step 7 (by-source reports)
This file is a part moved out of SKILL.md. For the files that references in the text such as "mode 2 step N", "5a-5f", "mode 3 step N" and "section ..." point to, look them up in the required-reading lists of mode 2 and mode 3 and in the gate list (which file is responsible for what) in SKILL.md.
GATE-TOKEN:G7-c0eee4
This file is the file to `Read` at gate G7. If you had gone ahead with step 7 without passing the gate, stop, read it again and inspect the existing deliverables (only this stop sentence applies to mode 3; the rules in the body are also valid in mode 2)
Report language: the by-source reports are in `report_lang`, like the integrated report (`render_by_source.py --lang <report_lang>`; template `assets/templates/<report_lang>/report_template_by_source.md`). Which sources get a by-source report depends on the language: ja reports: IPA, OWASP Top 10, OWASP API Security Top 10, OWASP ASVS, OWASP Cheat Sheet, NIST SP 800-63B-4, CWE, ISM, SCA; en reports: the same without IPA (IPA citations stay in the checklist rows and in `sources`, but en reports show no IPA file, section or reference).
<!--split:end-->
7. **Creating the by-source Markdown reports**: Re-read the data files saved in step 3 with the `Read` tool
   (do not rely on the conversation context at the time step 5 was created. Some turns have passed since step 5 was run, and
   the harness may have inserted an automatic summary), and, based on the `sources` attached to them,
   for each source that has one or more findings, save an additional individual Markdown file with the structure of `assets/templates/<report_lang>/report_template_by_source.md`
   in the save location agreed in step 5 (e.g. `security-audit-report-owasp-top10.md`, `security-audit-report-owasp-api.md`, `security-audit-report-nist-800-63b.md`, `security-audit-report-ipa.md` (ja only),
   `security-audit-report-owasp-asvs.md`, `security-audit-report-owasp-cheatsheets.md`,
   `security-audit-report-cwe-top25.md`, `security-audit-report-sca.md`. Even when the Markdown save of step 5 itself was
   refused and only a text response was given, the save directory agreed with the user itself does not
   change, so try to save there). For the source part of the file name, use the slugs `ipa` / `owasp-top10` / `owasp-api` / `owasp-asvs` /
   `owasp-cheatsheets` / `nist-800-63b` / `cwe-top25` / `ism` / `sca`. In mode 3,
   create them with `python3 scripts/render_by_source.py --work <save location> --target <target> --mask-file <additional secret values> --out-dir <save location>
   --repo-name <name> --date <date> --sca-raw <SCA output> --lang <report_lang>` (do not write a script), and paste the output lines at the end of the integrated report.

   **How to fill the `{{unified_report_finding_number}}` field**: The `{{unified_report_finding_number}}` field
   (the finding number in the integrated report) of `assets/templates/<report_lang>/report_template_by_source.md` is copied mechanically,
   based only on the values of the mapping table between temporary IDs and final report numbers created in mode 3 step 1, by referring to that table.
   Do not copy the temporary IDs used in step 3 (`F` numbers etc.) as they are, treating them as section numbers of the integrated report. Also,
   for the sources and chapter numbers (`citation`) of IPA/OWASP ASVS/OWASP Cheat Sheet etc., use the values of the `sources`
   tags already fixed in 5a as they are, and do not re-judge sources or chapter numbers independently at this step 7
   (for example, by reinterpreting an OWASP ASVS chapter number as a value different from 5a). The OWASP Top 10 categories are not judged by anyone: the script assigns them from each finding's CWEs with `references/sources/owasp-top10-2025.md`. The same holds for the OWASP API Security Top 10:2023 risks (`references/sources/owasp-api-top10-2023.md`; only when the target exposes an HTTP API, which the script takes to be the case when at least one finding is in the Business Logic & API category; otherwise no OWASP API file is made) and for the NIST SP 800-63B-4 sections (`references/sources/nist-sp800-63b-4.md`; only findings of the Authentication and Session Management categories).
   The order within each source follows the integrated report (within the same severity band, put unused findings last and add " (unused; no practical impact)" (ja: 「（未使用・実質問題なし）」) to the verdict field; `references/pipeline/finding-final.md` 5f "Ordering (unused findings)").
   The grouping method within each source differs by source (see `assets/templates/<report_lang>/report_template_by_source.md`):
   IPA (ja reports only) by the vulnerability names of **chapter 1** of `references/sources/ipa-secure-website.md` (not chapter 3. Chapter 3 is a collection of failure examples and
   is not used for citing the basis in this SKILL. Findings that cite chapter 2 go in the chapter 2 group after chapter 1), OWASP Top 10 by category A01-A10 of 2025 (findings whose CWEs map to no category are listed as unmapped at the end of section 2), OWASP API Security Top 10 by risk API1-API10 of 2023 (unmapped findings listed the same way), OWASP ASVS by chapter number, OWASP Cheat Sheet by sheet name, NIST SP 800-63B-4 by section (unmapped Authentication / Session Management findings listed the same way),
   CWE Top25 by CWE number, and SCA does not use section 2 and is split into 3.1 individual findings and 3.2 raw output (appendix) of section 3. Keep the details of the findings
   (affected code, problems in the affected code, plain-language explanation, technical details, attack scenario, proposed fix,
   explanation of the fix, residual risk and other paths after the fix (if any), audit review of the proposed fix) at the same granularity as the integrated report, and do not cut
   information just because it is by source (SCA is no exception; list the individual dependency vulnerability findings verified by the Red/Blue Teams
   together with the raw output of the scan tool). For a source with 0 findings (the same criterion as step 6 (`references/modes/mode3-html.md`)),
   do not create a file, and record that briefly at the end of the integrated report (described below). Also for the summary table of each by-source
   report, calculate the counts by actually recounting the list of findings that apply to that source, as in step 5
   (do not reuse the overall counts of the integrated report as they are, because the number of applicable findings differs per source.
   The finding headings of `assets/templates/<report_lang>/report_template_by_source.md` are `#### {{sequential number within the group}} [{{severity}}]`
   (e.g. `#### 2.1.1 [Critical]`, heading level 4), which differ in both the numbering scheme and the heading level from
   `### 5.{{n}} [{{severity}}]` (heading level 3) of the integrated report in step 5,
   so when recounting, count with heading level 4 of this by-source report itself (`grep -c '^#### '` etc.). Do not reuse the count of the integrated
   report as it is).

   **New design-intent items**: For each finding, copy without changing the content the rows "Compatibility class" and "Consistency with design intent" and the block "Intent of the original code and behavior change caused by the fix" of 5.N of the integrated report (for findings where `design_conflict` is yes or `alternatives` are written, also the alternatives block including "items for the client's decision"). Do not omit them. Do not add them to the summary table (section 1) (for counts by class etc., see section 4 of the integrated report). Also copy the block "Residual risk and other paths after the fix" with the same content as 5.N of the integrated report right after "Explanation of the fix" (omit it for findings where the integrated report omitted it).

   If the Markdown save is refused, unlike step 5, **do not repeat the full text of the findings in the text response** (they have already been presented on the
   integrated report side, and repeating the same content once per source would make the text response excessive).
   Instead, show only a pointer to the integrated report and a list of the affected locations, such as "The save of the by-source report (<source name>) was refused and is omitted. For the affected findings, see the
   file:line list of the integrated report: <list of file:line>". Finally, append a "By-source reports" section at the end of the integrated report saved in step 5,
   and list the paths of the by-source files that could actually be generated. After saving the by-source reports (after step 7), run `scripts/check_secret_leak.py` as in `references/modes/mode3-report-checks.md` "Check for leaked secret values" and confirm `RESULT: OK`.

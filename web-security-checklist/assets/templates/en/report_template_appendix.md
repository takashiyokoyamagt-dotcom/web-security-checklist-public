<!-- Part 3 of the report template (sections 7 to 12). It continues report_template_details.md; the comment at the top of report_template.md applies to all three files. -->
## 7. Items Requiring Confirmation (PLAUSIBLE Verdicts)

{{! Findings that the Blue Team could not confirm but that cannot be ignored. Findings scored on unused code with zero references are also listed here in one line each, stating "unused at present, therefore of no practical impact" (grouped under the heading "Findings scored on code or settings with zero references") }}
{{! When there are unwritten items, give each item its own section (7.N Unwritten item U1: subject) and write what has been confirmed as fact / what has not been done / how the fix is handled / the chain-cut counterparts / the points that need the user's decision (references/pipeline/finding-5d-notes.md 5d supplement) }}
{{! Claims that could not be reproduced on a running system go under the bold heading "Claims that could not be reproduced on a running system" as bullets (one item per finding) with the finding number (5.N), the input sent and whether there was a positive control. Always list findings whose section 6 rationale refers to non-reproduction (references/core/agent-roles.md "Lowering a rating on the grounds of non-reproduction") }}

{{plausible_items}}

## 8. SCA (Dependency Vulnerability) Scan Results

{{sca_results}}

**EPSS and KEV (exploitation status)**: {{epss_kev_status}} <!-- Write as it is the part of the "EPSS/KEV:" line of run_sca_scan.sh that follows `EPSS/KEV: ` (do not paste the whole line). Values are copied from `epss-kev.json` (references/checklists/dependency-sca.md "EPSS and KEV (supplementary information)"). Therefore the string "EPSS/KEV: " does not appear in the report -->

| Advisory ID | CVE | EPSS (probability) | Percentile | KEV (listed, date added) | Evidence URLs |
| --- | --- | --- | --- | --- | --- |
{{epss_kev_table_rows}}
<!-- One row per advisory ID x CVE (separate rows when there are several CVEs). Example: | GHSA-xxxx-xxxx-xxxx | CVE-2024-0001 | 0.12345 | 0.98765 | listed (added 2026-01-15) | [EPSS](…) [KEV](…) [NVD](…) [Advisory](…) |
     EPSS and percentile columns: the JSON value as it is (a decimal between 0 and 1; no % and no rounding). If `epss_status` is not_found, "not found"; if it could not be retrieved, "not retrieved (reason)".
     KEV column: "listed (added YYYY-MM-DD)" ("listed (date added unknown)" when `kev_date_added` is null) / "not listed" / "not retrieved (reason)". Evidence URLs column: `items[].urls` (EPSS API, KEV catalog, NVD, advisory).
     Rows whose `entries[].status` is no_cve: the CVE column is "No CVE (out of scope)", the EPSS, percentile and KEV columns are "—", and the evidence URLs column has only the advisory URL (for GHSA https://github.com/advisories/ID , otherwise https://osv.dev/vulnerability/ID ).
     Rows with error: the CVE column is "unknown (reason)" (the reason is `entries[].error`), the EPSS, percentile and KEV columns are "not retrieved (same as above)", and the evidence URLs column has only the advisory URL as for no_cve rows.
     The reason takes the same short form as `--status-line` (e.g. CA certificate, OSV: timeout; a long exception text up to before the first " ("). Write `|` in a cell as `\|`. Do not fill anything by guessing. If there are no rows, omit the table -->

Retrieved at: {{retrieved_at}}, KEV catalog version: {{kev_catalog_version}}, EPSS score date: {{epss_score_date}}. EPSS data from FIRST (https://www.first.org/epss/)
{{! When there is no JSON (SCA not performed, SCA_EPSS_KEV=0, retrieval failed), write only the one status line and omit the table, the retrieval line and the notes. When there is JSON but `catalog_version` or `score_date` is null, write "none (reason)" if it is because there is nothing to look up (0 IDs, no CVE, etc.), and "not retrieved (reason)" if it is because retrieval failed (CA certificate failure, etc.) }}
{{! Only when applicable, write notes below as bullets, one item each: IDs excluded by the count limit (`sources.id_limit`), KEV not retrieved (`sources.kev.error`), switch of CA certificate (`sources.tls_ca` is not null) }}

## 9. Self-Review (Omission Check)

{{! The result of the Arbiter's final self-review of "is there any missed category" }}
{{! Write operational deviations as bullets under the heading "Operational deviations in this run" ("none" if there are none). List every non-"none" `deviations:` of all delegated agents from their transcription (references/core/agent-roles.md "Execution constraints"). Supplement omissions by searching only the raw return values of the delegates with `grep -n -e deviations -e 逸脱 -e 誤って -e strings -e sqlite3 -e 'grep -a'` (excluding CVSS "deviation from the baseline") }}
{{! Add one item to the omission check (new design-intent items): whether every finding of section 5 has the new rows and blocks. Whether there is a finding where `design_conflict` is yes (or there are `alternatives`) but no alternatives block, or a finding whose option with the highest recommendation level is not the "Recommended fix" (excluding a provisional diff whose option name contains "provisional"). Whether every "item for the client's decision" of 5e appears in the alternatives block and in the summary of section 4. Whether the counts and numbers of the summary of section 4 match section 5 }}

{{self_review_notes}}

## 10. Next Actions (Recommended Priority)

{{recommended_actions}}
{{! Place the handling of unused findings towards the end as matters to fix before the code is used, and add that they are not urgent }}
{{! When there are items for the client's decision (recorded in 5e; the same numbers as the summary of section 4), add one action item: "Decide the items for the client's decision (5.N, ...)", with what to decide ("Items for the client's decision" in the alternatives block of each finding) and the interim handling until they are decided. If there are none, do not add it (also do not add it when the strictness is standard; write the reason in section 4) }}

## 11. By-Source Reports

{{! A list of links to the by-source Markdown reports generated in mode 3 step 7. If there is a source
    that was not generated because it has 0 findings, also say so briefly here (e.g. "SCA: no by-source report was
    generated because there are no dependency vulnerabilities"). English reports have no IPA by-source report. }}

{{by_source_report_links}}

## 12. Notes on This Report

{{disclaimer_note}}
<!-- For matters that were tried on a running system, give the input sent and whether there was a positive control; write non-reproduction that does not satisfy the conditions of references/core/agent-roles.md "Lowering a rating on the grounds of non-reproduction" as "not verified" (do not use it as grounds for lowering a rating).
Example: This report presents the results of a review of the codebase as of {{date}} and does not guarantee the absence of vulnerabilities
arising from code outside the scope, from future changes or from settings specific to the runtime environment. It is an automated
multi-agent review; the final decisions on adoption and production deployment are the responsibility of the organization that commissioned it.
The proposed fixes are presented as starting points for implementation; after applying them, follow the normal change management
process (testing and review). -->

<!--
Fixed template for the Markdown report of mode 3 (full audit) and of mode 2 (when the user asks for the report to be saved to a file); English edition (report_lang en; the Japanese edition is assets/templates/ja/report_template.md).
Replace the {{ }} parts with the actual content. Build the HTML Artifact version with the same information structure and the same section structure
(when writing the Artifact, always load the artifact-design skill first and follow its conventions.
Do not transcribe this Markdown template into HTML as it is; align only the content and rebuild it as an Artifact).

The writing and presentation conventions for this report are in references/modes/report-style-en.md (read only the style file of report_lang).
The report has cover information, a revision history, a table of contents, a numbering scheme (sequential numbers such as 1. / 1.1) and ruled tables,
and contains no gratuitous decoration (emoji, excessive color, conversational preambles).
-->
# Web Application Security Audit Report

| Item | Details |
| --- | --- |
| Target system / repository | {{repo_name}} |
| Report number | {{report_id}} <!-- Example: SEC-{{date:YYYYMMDD}}-01. If no serial numbering is kept, state "(unnumbered)" so that the report can be identified uniquely from the audit date --> |
| Date of issue | {{date}} |
| Audit organization | {{execution_mode_label}} <!-- Example: Multi-agent audit review (Red Team / Blue Team / Arbiter method, full audit mode). See "About This Report" for the role descriptions --> |
| Classification | Confidential |

## Revision History

| Version | Date | Description | Author |
| --- | --- | --- | --- |
| 1.0 | {{date}} | Initial version | {{author}} <!-- Information on who performed the audit. If no individual name is known, write something that identifies the performer, such as "web-security-checklist SKILL (performed by: {{model_id}})" --> |
{{! When versions are added by a re-audit etc., add rows to this table. Do not delete the content of past versions; keep appending }}

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Audit Metadata](#2-audit-metadata)
3. [Status by Category](#3-status-by-category)
4. [Findings Summary](#4-findings-summary)
5. [Finding Details](#5-finding-details-by-severity)
6. [Risk Analysis (CVSS Metric Details)](#6-risk-analysis-cvss-metric-details)
7. [Items Requiring Confirmation (PLAUSIBLE Verdicts)](#7-items-requiring-confirmation-plausible-verdicts)
8. [SCA (Dependency Vulnerability) Scan Results](#8-sca-dependency-vulnerability-scan-results)
9. [Self-Review (Omission Check)](#9-self-review-omission-check)
10. [Next Actions (Recommended Priority)](#10-next-actions-recommended-priority)
11. [By-Source Reports](#11-by-source-reports)
12. [Notes on This Report](#12-notes-on-this-report)

## About This Report

{{report_intro_note}}
<!-- Example: This report presents the results of a multi-agent audit review performed by the three roles described below,
against the OWASP Top 10:2025, OWASP ASVS, the OWASP Cheat Sheet Series and the CWE Top 25.
Each finding is given both a plain-language explanation that assumes no specialist knowledge and a detailed technical
explanation, so that readers who are not engineers can also understand it. -->

**Audit organization (division of roles)**

This report was produced by a multi-agent audit with the following three roles. Because a review from a single
viewpoint tends to miss issues, the role that raises findings is separated from the role that verifies them,
which reduces false positives.

- **Red Team (detection)**: Identifies vulnerabilities in the code from an attacker's viewpoint and reports each with a concrete attack scenario.
- **Blue Team (verification)**: Verifies whether each Red Team finding is actually exploitable in the context of the real code (callers, middleware,
  existing countermeasures, etc.) and eliminates false positives. The audit review of whether each proposed fix actually works
  (described below) is also performed at this stage.
- **Arbiter (adjudication)**: Consolidates the results of both the Red Team and the Blue Team, resolves duplicates, determines the final severity
  and prepares this report.

---

## 1. Executive Summary

{{! When there are unwritten items (references/pipeline/finding-final.md 5d supplement), state in the first paragraph of overall_summary that they exist and that they are not included in the findings, counts or scores of this report }}
{{! When there are items for the client's decision (recorded in 5e; see the summary in section 4), mention them in one line at the end of overall_summary: "There are N matters that your organization needs to decide (5.N, ...; see section 10)". If there are none, do not write it }}
{{overall_summary}}

| Severity | Count |
| --- | --- |
| Critical | {{count_critical}} |
| High | {{count_high}} |
| Medium | {{count_medium}} |
| Low | {{count_low}} |
| Needs confirmation (PLAUSIBLE / not confirmed by the Blue Team) | {{count_plausible}} |

{{! Count unused findings (those that satisfy all the decision questions of references/cvss/cvss-scoring.md) in the row of their CVSS severity, then add one line below the table: "Of these, unused at present (zero references) and therefore of no practical impact: N (5.x, 5.y)" (omit it when there are none). When the executive summary says "the most severe" or "the highest", exclude unused findings }}
{{! When there are unwritten items, add one line below the table: "The table above does not include the unwritten item(s) U1 (subject) (see section 7)" }}

## 2. Audit Metadata

{{! Do not fill these from memory or estimates; copy the actual values from the run log (number of Agent tool calls launched, start/end times) }}

| Item | Details |
| --- | --- |
| Analysis start | {{start_datetime}} |
| Analysis end | {{end_datetime}} |
| Duration (approximate) | {{duration}} |
| Mode | {{mode_label}} <!-- Example: Mode 3 (multi-agent full audit) --> |
| Scope | {{scope_description}} <!-- The whole repository for mode 3; the target diff/PR name for mode 2 --> |
| Model used | {{model_id}} <!-- The model ID at run time. Example: claude-sonnet-5 --> |
| Delegated agents | {{delegation_summary}} <!-- Per role: type, model (specified / not specified), count, substitutions (type / model / retry). Without delegation (role play), "no delegation" --> |
| Categories launched | {{category_count}} |
| Red Team launches | {{red_team_count}} |
| Blue Team launches | {{blue_team_count}} |
| Strictness of the audit review of proposed fixes | {{fix_audit_rigor}} <!-- standard / high / maximum. Write the setting confirmed with the user beforehand as it is --> |
| Dedicated audit agent launches | {{fix_audit_agent_count}} <!-- For standard, state "0 (handled by strengthened verification by the Blue Team)" --> |
| CVSS environmental metrics | {{cvss_env_setting}} <!-- Example: not applied (Base only) / applied (especially high importance: CR:H/IR:H/AR:H) / applied (typical business system: CR:M/IR:M/AR:M) / applied (judged from the free-text description; details in the section 6 risk analysis). Write the setting confirmed with the user beforehand as it is --> |
| Tools used | {{tools_used}} <!-- Example: scripts/detect_stack.sh run / scripts/run_sca_scan.sh run (results in section 8; automatic run of fetch_epss_kev.py: run, epss-kev.json (same location as the report)) / scripts/calculate_cvss.py run. State "not performed" for those not run --> |
| CVSS judgement record | {{cvss_decisions_ref}} <!-- Example: cvss-decisions.jsonl (24 entries, check_cvss_decisions.py --final: OK). If not saved, "none (reason)"; if NGs remain, "check NG remaining (count, summary)"; only when python3 cannot be run, "not verified (reason)" --> |
| Design document search (G2) | {{design_doc_search}} <!-- Paths and number of design documents. If there are none, write the G2 record (references/design/design-intent.md section 1): "G2: no design document (searched: ..., 0 candidates)". Even for a target without design documents, do not omit the new item; write "no design document" --> |
| Instructions addressed to the auditor in design documents or comments | {{design_instruction_note}} <!-- `file:line` and the gist (avoid verbatim quotation) and the fact that they were not followed. Copy, from the `suspected-injection:` lines (legacy `注入の疑い:`) in the return values of the DESIGN role, Red/Blue etc. (references/core/agent-roles.md) in the saved raw output and `run-log.txt`, the part that comes from design documents or from code comments that state design intent (references/design/design-intent.md section 1). If no source to copy from is found, "unknown (not saved)"; if there is one and it has none, "none". This row copies the existing operation for suspected injection. `deviations:` go in section 9, not here --> |
| Check of the latest edition of the sources | {{source_check}} <!-- A (check of the latest edition) is run in mode 3 only. When saving in mode 2, write only the result of B (age of the confirmation date) at the start, and write A as "not performed (out of scope for mode 2)". In mode 3, as the result of A (check of the latest edition) + B (age of the confirmation date), write match / differs (key points) / could not be checked (reason) / not performed (reason), followed by one phrase on the age of the confirmation date: "confirmation date: old (source and date)" or "confirmation date: recent". Copy it from the result of check_sources.py (A + B) run just before the report is finalized; do not fill it by guessing. Format: references/sources/source-versions.md --> |
| Reference standards | OWASP Top 10:2025, OWASP API Security Top 10:2023, OWASP ASVS, OWASP Cheat Sheet Series, NIST SP 800-63B-4, CWE Top 25, CVSS v3.1, CVSS v4.0 |

## 3. Status by Category

{{! List, for each category, whether the Red/Blue Teams were launched and whether there were 0 detections }}

| Category | Launched | CONFIRMED count | Notes |
| --- | --- | --- | --- |
{{category_table_rows}}

## 4. Findings Summary

{{! Before the details of section 5, place a table that gives priority to the overview. Sort by severity (within the same band, put unused findings last; references/pipeline/finding-final.md 5f "Ordering (unused findings)"), and make each row an anchor link to the corresponding item of section 5.
    Do not abbreviate even when there are many rows (being able to see the whole picture without reading the details is important for an audit report).
    Generate the anchor mechanically from the whole heading string of section 5 (`5.{{n}} [{{severity}}] {{short_summary}}`) with the Markdown
    heading slug rules (lower-case, remove symbols such as `.`/`[`/`]`/`(`/`)`, convert spaces to hyphens;
    non-ASCII letters are kept as they are). The square brackets of `[{{severity}}]` are also removed, but the severity word itself
    (critical etc.) remains in the anchor, so do not drop it by hand.
    In the "File" column, put the `file:line` of the main file first; when there are several, separate them with ", " as `file:line` pairs (do not concatenate them as `a.js,b.js:1 / 2`). }}

| No. | Severity | CVSS v3.1 | CVSS v4.0 | File | Summary | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
{{finding_summary_table_rows}}
<!-- Example row: when the heading is "5.1 [Critical] SQL injection (user search API)",
     | [5.1](#51-critical-sql-injection-user-search-api) | Critical | 9.8 | 9.3 | `routes/users.js:42` | SQL injection is possible in the user search API | CONFIRMED |
     (The severity column matches the CVSS v3.1 rating. When v3.1 is not calculated, put "—" in that cell and note
     "Red/Blue Team judgement (provisional)" in the severity column. For unused findings, the verdict column gets the parenthetical
     " (unused; no practical impact)" after the verdict (for both CONFIRMED and PLAUSIBLE)) -->

**Consistency with design intent (summary)**

{{! Place it right after the findings summary table. Do not add a heading; use a bold label (so that the table of contents and anchors do not change). Recount the counts and numbers from the rows of section 5 and from the "items for the client's decision" of 5e. The rows of this summary table are not counted as rows of the findings summary table and must not start with `[5.N](…)` (the checker would misread them as rows of the findings summary table). Do not omit the table even for a target without design documents }}

| Item | Count | Findings (5.N) |
| --- | --- | --- |
| Compatibility class ① (does not change behavior in normal use) | {{n_c1}} | {{ids_c1}} |
| Compatibility class ② (the API or data format changes) | {{n_c2}} | {{ids_c2}} |
| Compatibility class ③ (an operational change is required) | {{n_c3}} | {{ids_c3}} |
| Conflict with the design policy (the design policy cannot be followed; `design_conflict` yes) | {{n_conflict}} | {{ids_conflict}} |
| Findings whose proposed fix is "needs decision" (cannot be fixed in code alone; a design decision is required. `fix_suggestion`) | {{n_review}} | {{ids_review}} |
| Items for the client's decision | {{n_decision}} | {{ids_decision}} |
| Discrepancy: the design document is outdated | {{n_stale}} | {{ids_stale}} |
| Discrepancy: the code violates the design | {{n_violate}} | {{ids_violate}} |
| Discrepancy: cannot be distinguished | {{n_unclear}} | {{ids_unclear}} |

Items for the client's decision are matters that your organization needs to decide (for example, which option to adopt when following the design policy leaves a vulnerability in place, or when a fix would defeat the intent of the original code). They are described in the alternatives block of each affected finding and in section 10. See section 2 for whether design documents exist.
<!-- Combined classes (②③ etc.) are counted once, under the highest-numbered class (the total of ①-③ is the number of findings). For ②③, confirm that section 5 has the change, the affected users and the migration procedure. The discrepancies are the counts of the distinctions in `design_refs` (0 when there are no design documents). For every row with 0, put "—" in the number column; do not omit the row. Count the "needs decision" row regardless of whether there is a conflict. A finding whose recommended option cannot be fixed in code alone and that has a provisional diff in `fix_suggestion` (the diff of `fix_suggestion` corresponds to an option whose name contains "provisional") is also counted as "needs decision" (do not decide by whether there is a diff; references/design/design-fields.md). With standard strictness there is no 5e record and there are 0 items for the client's decision, so write the number column as "— (no 5e record because the strictness is standard; where the design policy cannot be followed, see the alternatives tables)". Write the sentence on items for the client's decision above as it is -->

## 5. Finding Details (by Severity)

{{! Give each finding a sequential number (5.1, 5.2, ...) and list them in the following format.
    Do not omit the vulnerable_code/root_cause information (when the problem is something missing, quote the surrounding code where the check
    should be and explain what is missing). For CONFIRMED findings, always write fix_suggestion in
    actual unified diff syntax (unchanged lines before and after as they are, a - at the start of removed lines, a + at the start of added lines).
    A single fix_suggestion may show the file name with `// path` etc. (the `---`/`+++`/`@@` headers are optional). Only the combined diffs of 5c (including the diff of the integrated fix (5c supplement 2);
    excluding the full-text presentation of 5c(b)) take the `diff -ruN` form with file headers so that they can be applied with `patch -p1`.
    Do not rewrite the whole content of vulnerable_code.

Write each of the following items so that readers without specialist knowledge can follow them (when using a technical term, add a brief explanation).
The "plain-language explanation" and the "technical details" are different content for different readers; do not make the former
a mere plain rewording of the latter. }}

### 5.{{n}} [{{severity}}] {{short_summary}}

| Item | Details |
| --- | --- |
| File | `{{file}}:{{line}}` |
| Category | {{category}} ({{cwe_id}}) |
| Verdict | {{verdict}} <!-- CONFIRMED / PLAUSIBLE. For unused findings, add " (unused; no practical impact)" after the verdict (e.g. CONFIRMED (unused; no practical impact), PLAUSIBLE (unused; no practical impact)) --> |
| CVSS v3.1 | {{cvss_v3_score}} ({{cvss_v3_severity}}) <!-- Example: 9.8 (Critical). Vector string: {{cvss_v3_vector}}. When environmental metrics are applied, also give that fact and the environmental score (e.g. 8.7 (High, after environmental metrics) / Base: 9.8). If not calculated, write "not calculated (reason)" honestly --> |
| CVSS v4.0 | {{cvss_v4_score}} ({{cvss_v4_severity}}) <!-- Example: 9.3 (Critical). Vector string: {{cvss_v4_vector}}. If not calculated, write "not calculated (reason)" honestly --> |
| References | {{reference}} <!-- Built from the sources tags. Keep it to one line. Example: OWASP Top 10 A05:2025 Injection / OWASP ASVS v5.0 V1 / OWASP Cheat Sheet "SQL Injection Prevention" / CWE-89. IPA citations are not shown in English reports --> |
| Compatibility class | {{compat_class}} <!-- Always give the number with a short explanation: ① (does not change behavior in normal use) / ② (the API or data format changes) / ③ (an operational change is required). Combined: "②③ (...; ...)". Even for ①, a change in the response to attacks or invalid input may be written under "behavior change". Definitions: references/design/design-fields.md. For ②③, write only a summary of the change, the affected users and the migration procedure in this row, and the details in the block "Intent of the original code and behavior change caused by the fix" --> |
| Consistency with design intent | {{design_conflict_summary}} <!-- The stored fields stay `design_conflict` and `design_refs`; this value is composed in the report. It starts with fixed wording: "Conflict (the design policy cannot be followed; alternatives below)" (yes) / "No conflict (follows the design policy)" (no). Do not write only "yes" or "no" (it would be misread as "consistent"). Follow it with a summary of `design_refs` ("no design document" if none), and for discrepancies add "the design document is outdated", "the code violates the design" or "cannot be distinguished". For a conflict, place the alternatives block --> |

{{! Only for findings from SCA that have a CVE, add the row "Exploitation status (EPSS/KEV)" at the end of the table above. Form of the content: `Advisories: GHSA-..., GHSA-.... Max EPSS 0.12345 (CVE-...), KEV-listed 1 (CVE-...). Details in section 8`. List every advisory ID the finding refers to. The KEV-listed count is the number of distinct CVEs (the same as `--status-line`); when it is 0, omit the parentheses. When all CVEs are not_found, "Max EPSS not found"; values that could not be retrieved are written "not retrieved (reason)". Do not change the CVSS severity. Do not add the row for findings without a CVE (do not fill it with blanks or 0) }}

The rationale for each metric is not repeated here; it is given in the corresponding section 6.{{n}} of "6. Risk Analysis"
{{! Generate the anchor of the link mechanically from the corresponding heading of section 6 (`6.{{n}} [{{severity}}] {{short_summary}}`;
    severity and short_summary are identical to this section 5.{{n}}) with the same slug rules as section 4.
    Example: if the heading of 6.1 is "6.1 [Critical] SQL injection (user search API)",
    `[see the risk analysis in 6.1](#61-critical-sql-injection-user-search-api)`. }}
(see the risk analysis in 6.{{n}}).

**Summary**

{{summary}}

{{! Only for unused findings, place right after the summary the heading "**Actual impact (unused defect)**" and the text "Unused at present, therefore of no practical impact." (the checker looks for this heading), and write the grep expression and its zero-reference result, and what would happen if the code were used in the future. The absence of a necessary defense mechanism (no authentication mechanism, no input validation, etc.) is not "unused"; do not give it this heading }}

**Plain-language explanation (no specialist knowledge assumed)**

{{plain_explanation}}
<!-- Without assuming technical terms or engineering experience, explain "what can happen" and "why it is a problem" in terms of
business impact (information leakage, tampering, impersonation, etc.). About 1-3 sentences. Write plainly but in the formal
register of the report (references/modes/report-style-en.md; e.g. "an attacker can read ...", "there is a risk that ..."). -->

**Technical details**

{{technical_detail}}
<!-- Based on root_cause/failure_scenario, explain the processing flow in which the vulnerability arises as a mechanism.
Do not simply reword the "plain-language explanation"; write at a level of detail at which an engineer can understand the implementation. -->

**Affected code**

```{{language}}
{{vulnerable_code}}
```

**Problems in the affected code**

{{code_issue_annotation}}
<!-- Point to specific lines and places in vulnerable_code and map each to what is wrong there, as bullets.
Example:
- Line 3: the user input `req.query.name` is concatenated directly into the SQL string without validation
- Line 5: the result of the concatenation above is passed to `db.query()` as it is and is not parameterized -->

**Attack scenario**

{{failure_scenario}}

**Recommended fix**

```diff
{{fix_suggestion}}
```

**Explanation of the fix**

{{fix_explanation}}
<!-- Explain concretely what the diff of fix_suggestion changes and why that resolves the problem of 5.{{n}}.
State the name of the countermeasure used (parameterized query, output escaping, CSRF token validation, etc.). -->

**Residual risk and other paths after the fix**

{{residual_text}}
<!-- From the 5e record and the re-fix record after 5e is finalized (updated if there was a re-fix), write as bullets the attacks that remain after the fix and the conditions under which they succeed (conditional and factual; neither exaggerate nor omit), and other vulnerable locations (other paths, with `file:line`; whether to treat them as separate findings is the Arbiter's decision. For locations that became separate findings, add 5.N). Residual points that require a design decision (those that become items for the client's decision) are also written here (the matter to decide itself goes in "Items for the client's decision" of the alternatives block; for findings without an alternatives block, the matter to decide is also written here and in section 10). Attacks that remain with the adopted fix must always be written here, even if the same content is in the disadvantages column of the alternatives table (you may refer to the option in the table). Do not duplicate the content of "Intent of the original code and behavior change caused by the fix"; write only the remaining attacks here. This block does not affect the counts or numbers of section 5. When there is nothing, the block may be omitted (writing "none" is also allowed). If it is dropped from the report, the reader will wrongly assume that the code is safe after the fix -->

**Intent of the original code and behavior change caused by the fix**

- Intent of the original code: {{intent}}
- Behavior change caused by the fix: {{behavior_change}}
<!-- Write the final version after 5e is finalized (updated if there was a re-fix), adjusting only the wording without changing the content. "None" only when the behavior does not change at all. If `intent` is unknown, "unknown" (do not guess). For ②③, also write here the details of the change, the affected users and the migration procedure (the table row is a summary). Place it for every finding even without design documents -->

{{! Place the following only for findings where `design_conflict` is yes or `alternatives` are written (`fix_suggestion` is "needs decision"; references/design/design-fields.md) }}
**Alternatives when the design policy cannot be followed**

| Option | Content | Advantages | Disadvantages (compatibility, operations, effort, residual risk) | Possibility of regression | Recommendation |
| --- | --- | --- | --- | --- | --- |
{{alternatives_rows}}

{{alternatives_note}}
<!-- Right after the table: (1) why the policy cannot be followed (the policy of the design document, or if none, the policy that can be read from `intent`. When `fix_suggestion` is "needs decision" and there is no conflict with the design policy, write the points that require a design decision) (2) that the "Recommended fix" is the option with the highest recommendation level (the option number. If there is only one option, why the other options are not adopted. Write the option name that corresponds to the diff, and when several options share the highest level, that the diff's option is one of them) (3) when it cannot be fixed in code, that `fix_suggestion` is "needs decision", the points that require a decision and how the residual risk is handled (if it is handled, also in section 12). When showing a provisional diff, state that the "Recommended fix" is the diff of the option whose name contains "provisional" (not the option with the highest recommendation level), why the recommended option cannot be fixed in code alone, and that it is counted as "needs decision" even with the provisional diff (4) when "items for the client's decision" (references/design/design-audit.md) were recorded in 5e, write "**Items for the client's decision**: " followed by the matters to decide (do not write it when the strictness is standard and there is no 5e record; write the reason in section 4) -->

**Audit review of the proposed fix**

| Item | Details |
| --- | --- |
| Verification method | {{fix_audit_method}} <!-- Example: strengthened verification by the Blue Team / independent verification by a dedicated audit agent / self-check by the Arbiter (for a 5c combined diff) --> |
| Verdict | {{fix_audit_verdict}} <!-- verified (the proposed fix works) / needs re-review (insufficient points; see below) --> |
| Verification evidence | {{fix_audit_evidence}} <!-- What was checked to reach the verdict above (syntactic validity, consistency with the existing code, whether the vulnerability is actually resolved, etc.) --> |

{{! For the finding that holds the base diff of the integrated fix (references/pipeline/finding-arbiter.md 5c supplement 2), use the terms of that supplement for the verdict and write in the verification evidence the number of rounds, the progression of the verdict in each round and the residual risk }}
{{! For findings that were "needs re-review" in the first 5e and that the Arbiter re-fixed and re-audited, write the final verdict in the verdict field, and write the history only as one line in the verification evidence: "First: needs re-review (reason) → re-fixed → re-audit: verified". When no re-audit took place, write the verdict as "needs re-review (remaining)" with the reason. Do not write explanations of internal steps such as "this block is written with the wording after the re-fix" or "points that need a re-fix (pointed out in 5e)" in the report; the reader does not need them }}
{{! Continue with 5.n+1 }}

## 6. Risk Analysis (CVSS Metric Details)

**CVSS consistency check**: {{cvss_consistency_note}}
{{! Write in 1-3 lines the result of the consistency check that the Arbiter performs after the vectors of all findings are fixed
    (references/cvss/cvss-scoring.md "Vector consistency check"). When the vectors differ between findings with the same CWE and the same impact, write the reason.
    When there is no difference, write "no vector differences between findings with the same CWE and the same impact". }}
**Judgement record**: The evidence lines of each finding's metric judgements, the rejected alternatives and whether a review is needed can be looked up by `id` (6.N in this section) in the judgement record file named in section 2 (the rationale text in this section is authoritative).

{{! For each finding of section 5, list the rationale per metric of CVSS v3.1 and v4.0.
    The numbers correspond to section 5 (6.{{n}} is the risk analysis of the same finding as 5.{{n}}). The finding text
    (section 5) gives only the score, severity and vector string; the detailed per-metric rationale is
    collected here so that the finding text is not duplicated. The heading format and anchor rules are the same as section 5
    (generated mechanically from `### 6.{{n}} [{{severity}}] {{short_summary}}`). }}

### 6.{{n}} [{{severity}}] {{short_summary}}

{{! Place the link "Back to finding 5.{{n}}". Generate the anchor mechanically from the corresponding finding heading of section 5
    (`5.{{n}} [{{severity}}] {{short_summary}}`; severity and short_summary are identical to section 6) with the
    same slug rules as section 4. Example: if the heading of 5.1 is
    "5.1 [Critical] SQL injection (user search API)",
    `[Back to finding 5.1](#51-critical-sql-injection-user-search-api)`. }}

**CVSS v3.1**

| Metric | Value | Rationale |
| --- | --- | --- |
| AV (Attack Vector) | {{cvss_v3_AV}} | {{cvss_v3_AV_reason}} |
| AC (Attack Complexity) | {{cvss_v3_AC}} | {{cvss_v3_AC_reason}} |
| PR (Privileges Required) | {{cvss_v3_PR}} | {{cvss_v3_PR_reason}} |
| UI (User Interaction) | {{cvss_v3_UI}} | {{cvss_v3_UI_reason}} |
| S (Scope) | {{cvss_v3_S}} | {{cvss_v3_S_reason}} |
| C (Confidentiality Impact) | {{cvss_v3_C}} | {{cvss_v3_C_reason}} |
| I (Integrity Impact) | {{cvss_v3_I}} | {{cvss_v3_I_reason}} |
| A (Availability Impact) | {{cvss_v3_A}} | {{cvss_v3_A_reason}} |

- Vector string: `{{cvss_v3_vector}}`
- Base score: {{cvss_v3_base_score}} ({{cvss_v3_base_severity}})
{{! Only when environmental metrics are applied, also write the following 2 lines }}
- Environmental metrics: CR={{cvss_cr}} / IR={{cvss_ir}} / AR={{cvss_ar}} (rationale: {{cvss_env_reason}})
- Environmental score: {{cvss_v3_env_score}} ({{cvss_v3_env_severity}}) *The severity in this report uses this score

**CVSS v4.0**

| Metric | Value | Rationale |
| --- | --- | --- |
| AV (Attack Vector) | {{cvss_v4_AV}} | {{cvss_v4_AV_reason}} |
| AC (Attack Complexity) | {{cvss_v4_AC}} | {{cvss_v4_AC_reason}} |
| AT (Attack Requirements) | {{cvss_v4_AT}} | {{cvss_v4_AT_reason}} |
| PR (Privileges Required) | {{cvss_v4_PR}} | {{cvss_v4_PR_reason}} |
| UI (User Interaction) | {{cvss_v4_UI}} | {{cvss_v4_UI_reason}} |
| VC (Vulnerable System Confidentiality) | {{cvss_v4_VC}} | {{cvss_v4_VC_reason}} |
| VI (Vulnerable System Integrity) | {{cvss_v4_VI}} | {{cvss_v4_VI_reason}} |
| VA (Vulnerable System Availability) | {{cvss_v4_VA}} | {{cvss_v4_VA_reason}} |
| SC (Subsequent System Confidentiality) | {{cvss_v4_SC}} | {{cvss_v4_SC_reason}} |
| SI (Subsequent System Integrity) | {{cvss_v4_SI}} | {{cvss_v4_SI_reason}} |
| SA (Subsequent System Availability) | {{cvss_v4_SA}} | {{cvss_v4_SA_reason}} |

- Vector string: `{{cvss_v4_vector}}`
- Score: {{cvss_v4_score}} ({{cvss_v4_severity}})

{{! When a version is not calculated, omit its table and write only the sentence "CVSS vX not calculated (reason)".
    Continue with 6.n+1 }}

## 7. Items Requiring Confirmation (PLAUSIBLE Verdicts)

{{! Findings that the Blue Team could not confirm but that cannot be ignored. Findings scored on unused code with zero references are also listed here in one line each, stating "unused at present, therefore of no practical impact" (grouped under the heading "Findings scored on code or settings with zero references") }}
{{! When there are unwritten items, give each item its own section (7.N Unwritten item U1: subject) and write what has been confirmed as fact / what has not been done / how the fix is handled / the chain-cut counterparts / the points that need the user's decision (references/pipeline/finding-final.md 5d supplement) }}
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

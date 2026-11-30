<!--
Lightweight template for "by-source reports" in mode 2/3; English edition (report_lang en; the Japanese edition is assets/templates/ja/report_template_by_source.md). Replace the {{ }} parts with the actual content.
It filters the list of findings already collected in the integrated report (report_template.md) by the given source (sources tag),
regroups them in the structure of that source itself and outputs the result. There is no need to launch the Red/Blue Teams again.

Like the integrated report, this template follows the conventions of references/modes/report-style-en.md (cover information,
table of contents, numbering scheme, ruled tables, an undecorated formal style; read only the style file of report_lang).

Grouping method and heading word per source (the word that goes into {{group_heading}} is fixed. To avoid variant wording,
always use the word of this table as it is):

| Source (type) | Word for {{group_heading}} | Group unit |
|---|---|---|
| OWASP_TOP10 | Category | The categories A01-A10 of OWASP Top 10:2025, in A01-A10 order (group heading "A0x:2025 <name>"). The tag is assigned by the script from the finding's CWEs with `references/sources/owasp-top10-2025.md`. Findings whose CWEs map to no category are listed after the groups under "**Findings not mapped to an OWASP Top 10:2025 category**" (no finding blocks) |
| OWASP_API | Risk | The risks API1-API10 of OWASP API Security Top 10:2023, in API1-API10 order (group heading "APIn:2023 <name>"). The tag is assigned by the script from the finding's CWEs with `references/sources/owasp-api-top10-2023.md`, only when the target exposes an HTTP API (at least one finding in the Business Logic & API category). Unmapped findings are listed after the groups under "**Findings not mapped to an OWASP API Security Top 10:2023 risk**" |
| OWASP_ASVS | Chapter | The ASVS chapter numbers (V1, V2, ... V17) |
| OWASP_CheatSheet | Cheat Sheet | The Cheat Sheet name ("SQL Injection Prevention" etc.) |
| NIST_800_63B | Section | The sections of NIST SP 800-63B-4 in the order of the table of `references/sources/nist-sp800-63b-4.md` (group heading "§<section> <title>"). The tag is assigned by the script to findings of the Authentication and Session Management categories whose CWEs are in that table. Unmapped findings of the two categories are listed after the groups under "**Findings not mapped to a NIST SP 800-63B-4 section (Authentication / Session Management)**" |
| CWE | CWE Number | The CWE number (only those that exist in the tables of `references/sources/cwe-top25.md` (both Top 25 and supplementary)).
  Group headings for CWEs of the supplementary table get " (outside the Top 25; supplementary)" (e.g. `### 2.4 CWE-209 (outside the Top 25; supplementary)`) |
| ISM | Control ID | ISM-NNNN (only the controls in the "basis" of the tables in `references/checklists/database/`) |
| SCA | (no heading) | Do not use section 2; use only section 3 (individual findings under `### 3.1 Individual Findings`, numbered 3.1.1, 3.1.2, ..., and the raw output under `### 3.2 Raw Scan Tool Output (Appendix)`) |

English reports have no IPA by-source report (IPA is used in Japanese reports only; IPA citations stay in the checklist rows).

Keep the level of detail of the findings the same as in the integrated report for all sources, including SCA (do not omit the summary, plain-language explanation, technical details,
affected code, problems in the affected code, attack scenario, proposed fix, explanation of the fix, audit review of the proposed fix,
or the CVSS v3.1/v4.0 score, severity and vector string. Write fix_suggestion, as in the integrated report,
in actual unified diff syntax (-/+ lines)). However, the detailed per-metric CVSS rationale (the content equivalent to
section 6 "Risk Analysis" of the integrated report) is not duplicated in the by-source reports; only a reference to the corresponding section 6 of the integrated report
(6.N corresponding to the 5.N linked in the "Number in the integrated report" field) is given (as with the audit metadata,
information common to all sources is not duplicated every time). Do not extract only the information that
applies to this source; use the finding itself as it is, with the same content as in the integrated report. Findings from SCA
(the individual vulnerabilities verified by the Red/Blue Teams in the Dependency / SCA category) are listed as individual findings
in 3.1 of section 3, not in section 2, and the raw output of the scan tool is attached in 3.2 as an
appendix (the raw output alone does not replace the details of the individual findings).
The new design-intent items (the rows "Compatibility class" and "Consistency with design intent", the block "Intent of the original code and behavior change caused by the fix",
and the block "Alternatives when the design policy cannot be followed") are also included with the same content and the same format as 5.N of the integrated report (for the format and the writing notes see
assets/templates/en/report_template.md; they are not duplicated here). The alternatives block is placed only for findings where `design_conflict` is yes or `alternatives` are
written. "Items for the client's decision" also go in that block. The block "Residual risk and other paths after the fix" is also included right after "Explanation of the fix", with the same content and the same format as 5.N of the integrated report (omitted for findings where the integrated report omitted it).
Unwritten items (references/pipeline/finding-5d-notes.md 5d supplement) are not included in the by-source reports.
-->
# Security Audit Report ({{source_display_name}} perspective)

| Item | Details |
| --- | --- |
| Target system / repository | {{repo_name}} |
| Position of this report | An extract of only the findings in the integrated report (`{{unified_report_path}}`) that are substantiated from the {{source_display_name}} perspective, rearranged in the structure of {{source_display_name}} itself |
| Date of issue | {{date}} |
| Classification | Confidential |

This report extracts, from the findings detected in the integrated report (`{{unified_report_path}}`), **only those substantiated from the {{source_display_name}} perspective**, and rearranges them in the structure of {{source_display_name}} itself. For the overall picture including the other sources and for the audit metadata (analysis date and time, agent configuration, etc.), refer to the integrated report.

## Table of Contents

1. [Summary from This Perspective](#1-summary-from-this-perspective)
2. Findings by {{group_heading}} <!-- When actually generating, replace {{group_heading}} with the actual word (Category / Chapter / Cheat Sheet / CWE Number / Control ID),
   as in "2. [Findings by Category](#2-findings-by-category)", and generate the anchor mechanically from the actual heading string
   of section 2 (for the rules see the comment in section 4 of the integrated report).
   For source=SCA, omit this item itself from the table of contents (section 2 is not used) -->
3. [SCA (Dependency Vulnerability) Scan Results](#3-sca-dependency-vulnerability-scan-results)

---

## 1. Summary from This Perspective

| Severity | Count |
| --- | --- |
| Critical | {{count_critical}} |
| High | {{count_high}} |
| Medium | {{count_medium}} |
| Low | {{count_low}} |
| Needs confirmation (PLAUSIBLE) | {{count_plausible}} |

## 2. Findings by {{group_heading}}

{{! Use the "word for {{group_heading}}" of the table above. Example: for OWASP Top 10, under the section heading "Findings by Category",
    repeat numbered group subheadings such as "2.1 A01:2025 Broken Access Control" for each category. For ASVS,
    repeat them for each chapter number as in "2.1 V1: Encoding and Sanitization". For SCA, omit this section itself and
    use only section 3. Number in two levels: group numbers (2.1, 2.2, ...) and the individual finding numbers within them (2.1.1, 2.1.2, ...)
    (the numbering may be independent of the finding numbers 5.N of the integrated report, but always link
    each finding to the finding of the integrated report in its "Number in the integrated report" field). }}

### 2.1 {{group_name_1}}

{{! List the findings of this group below, at the same granularity and with the same layered structure as the integrated report }}

#### 2.1.1 [{{severity}}] {{short_summary}}

| Item | Details |
| --- | --- |
| File | `{{file}}:{{line}}` |
| Verdict | {{verdict}} <!-- The same notation as the integrated report. For unused findings, " (unused; no practical impact)" after the verdict --> |
| CVSS v3.1 | {{cvss_v3_score}} ({{cvss_v3_severity}}) / Vector: `{{cvss_v3_vector}}` <!-- If not calculated, write "not calculated (reason)" --> |
| CVSS v4.0 | {{cvss_v4_score}} ({{cvss_v4_severity}}) / Vector: `{{cvss_v4_vector}}` <!-- If not calculated, write "not calculated (reason)" --> |
| Number in the integrated report | {{unified_report_finding_number}} <!-- Example: 5.3. So that the reader can go back to the corresponding finding (5.3) and risk analysis (6.3, the rationale per CVSS metric) of the integrated report --> |
| Basis in this source | {{citation}} <!-- Example: for OWASP Top 10 "A05:2025 Injection", for ASVS "v5.0 Chapter 1 (V1) 2.3": the citation specific to this source --> |
| Compatibility class | {{compat_class}} <!-- The same content as 5.N of the integrated report (always write the number and a short explanation, e.g. ② (the API or data format changes). For ②③, only a summary of the change, the affected users and the migration procedure; the details in the block "Intent of the original code and behavior change caused by the fix" below) --> |
| Consistency with design intent | {{design_conflict_summary}} <!-- The same content as 5.N of the integrated report (the fixed wording "Conflict (the design policy cannot be followed; alternatives below)" or "No conflict (follows the design policy)" + a summary of `design_refs`. "no design documents" if there are none. Do not write only "yes" or "no") --> |

**Summary**

{{summary}}

**Plain-language explanation (no specialist knowledge assumed)**

{{plain_explanation}}

**Technical details**

{{technical_detail}}

**Affected code**

```{{language}}
{{vulnerable_code}}
```

**Problems in the affected code**

{{code_issue_annotation}}

**Attack scenario**

{{failure_scenario}}

**Recommended fix**

```diff
{{fix_suggestion}}
```

**Explanation of the fix**

{{fix_explanation}}

**Residual risk and other paths after the fix**

{{residual_text}}

**Intent of the original code and behavior change caused by the fix**

- Intent of the original code: {{intent}}
- Behavior change caused by the fix: {{behavior_change}}

{{! Place the following heading and block only for findings where `design_conflict` is yes or `alternatives` are written (omit it for the others). The table columns and what is written right after the table (agreement with the recommended option, handling of "needs decision", "items for the client's decision") are the same as 5.N of the integrated report }}
**Alternatives when the design policy cannot be followed**

| Option | Content | Advantages | Disadvantages (compatibility, operations, effort, residual risk) | Possibility of regression | Recommendation |
| --- | --- | --- | --- | --- | --- |
{{alternatives_rows}}

{{alternatives_note}}

**Audit review of the proposed fix**

| Item | Details |
| --- | --- |
| Verification method | {{fix_audit_method}} |
| Verdict | {{fix_audit_verdict}} |
| Verification evidence | {{fix_audit_evidence}} |

{{! Continue with 2.1.2, 2.1.3, ...; when the group changes, continue with 2.2, 2.3, ... }}

## 3. SCA (Dependency Vulnerability) Scan Results

{{! For source=SCA, this section is the main one (section 2 "Findings by {{group_heading}}" is omitted and its item is
    removed from the table of contents). Individual findings go under `### 3.1 Individual Findings` as `#### 3.1.1 [severity] name`, ... (the same level of detail as the other sources; in the finding table, add the row "Exploitation status (EPSS/KEV)", the same as section 5 of the integrated report, only for findings with a CVE), and {{sca_results}} (the raw output) under `### 3.2 Raw Scan Tool Output (Appendix)`, followed by the EPSS/KEV summary (the one status line, the retrieval date and a reference to section 8 of the integrated report). By-source reports for the other sources get neither the row nor the summary.
    For the other sources, this section may optionally be used as a supplement when findings of the Dependency / SCA category also relate to the SCA scan results. }}

{{sca_results}}

---

Links to the integrated report and the other by-source reports: {{other_reports_links}}

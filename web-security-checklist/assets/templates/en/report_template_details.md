<!-- Part 2 of the report template (sections 5 and 6). It continues report_template.md and is followed by report_template_appendix.md; the comment at the top of report_template.md applies to all three files. -->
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

{{! For the finding that holds the base diff of the integrated fix (references/pipeline/finding-5c.md 5c supplement 2), use the terms of that supplement for the verdict and write in the verification evidence the number of rounds, the progression of the verdict in each round and the residual risk }}
{{! For findings that were "needs re-review" in the first 5e and that the Arbiter re-fixed and re-audited, write the final verdict in the verdict field, and write the history only as one line in the verification evidence: "First: needs re-review (reason) → re-fixed → re-audit: verified". When no re-audit took place, write the verdict as "needs re-review (remaining)" with the reason. Do not write explanations of internal steps such as "this block is written with the wording after the re-fix" or "points that need a re-fix (pointed out in 5e)" in the report; the reader does not need them }}
{{! Continue with 5.n+1 }}

## 6. Risk Analysis (CVSS Metric Details)

**CVSS consistency check**: {{cvss_consistency_note}}
{{! Write in 1-3 lines the result of the consistency check that the Arbiter performs after the vectors of all findings are fixed
    (references/cvss/cvss-checks.md "Vector consistency check"). When the vectors differ between findings with the same CWE and the same impact, write the reason.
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


# Report style: English (report_lang en)

Read this file only when `report_lang` is `en` (mode 3 step 5, gate G5; `references/modes/mode3-report.md`). For `ja`, read `references/modes/report-style-ja.md` instead, not this file.
Apply these conventions to all report prose (Arbiter prose in the JSON of prose, WRITER fields, CVSS rationale, SYNTH notes quoted in the report) and to the HTML version. The writing-style supplement for the finding fields is `references/pipeline/finding-5d-notes.md` 5d supplement (style).

## 1. Standard of the document

- The report is a formal security audit report that a client can submit to its management, auditors and business partners as it is. It has cover information (target, report number, date of issue, audit organization, classification "Confidential"), a revision history, a table of contents, sequential section numbering (1. / 1.1) and ruled tables.
- No gratuitous decoration: no emoji, no excessive color, no marketing tone, no conversational preambles or closings ("Great news", "Let's", "I hope this helps").
- The fixed wording (headings, table column names, "Conflict (the design policy cannot be followed; alternatives below)", "No conflict (follows the design policy)", " (unused; no practical impact)", "Classification: Confidential", etc.) is written by the scripts from the en table of `scripts/report_i18n.py`. Do not reword it in prose.

## 2. Structure (NIST SP 800-115, section 8 "Reporting")

The report follows the reporting structure of NIST SP 800-115 (Technical Guide to Information Security Testing and Assessment), section 8: an executive summary for management, a description of scope and method, findings with a risk rating, recommendations, and appendices. The sections of `assets/templates/en/report_template.md` (continued in `report_template_details.md` and `report_template_appendix.md`) map to it as follows; keep the section numbers of the template.

| SP 800-115 section 8 element | Report sections |
| --- | --- |
| Executive summary (purpose, overall result, most significant risks, in non-technical terms) | 1. Executive Summary |
| Scope, method and conditions of the assessment (what was tested, how, when, by whom, with which tools, limitations) | About This Report, 2. Audit Metadata, 3. Status by Category |
| Findings with risk rating (each weakness, its evidence, its rating and its impact) | 4. Findings Summary, 5. Finding Details (by Severity), 6. Risk Analysis (CVSS Metric Details), 7. Items Requiring Confirmation, 8. SCA Scan Results |
| Recommendations / mitigation (prioritized remediation actions) | the "Recommended fix" blocks of section 5, 10. Next Actions (Recommended Priority) |
| Appendices and supporting material (raw tool output, references, quality review, limitations) | 9. Self-Review, 11. By-Source Reports, 12. Notes on This Report |

- Executive summary: state the scope, the overall result, the counts by severity and the most significant risks in two to four short paragraphs that a non-technical reader can follow. When it says "the most severe" or "the highest", exclude unused findings (template section 1).
- Every finding gives the evidence (`file:line`, code excerpt), the rating (CVSS v3.1 band as the severity, CVSS v4.0 alongside) and the business impact. Do not state a rating without the evidence that supports it.
- Recommendations are concrete and actionable, ordered by priority, and say what the client must decide where a decision is needed (items for the client's decision).

## 3. Language and register

- Plain, precise, formal technical English; US spelling. Third person and declarative sentences ("The endpoint accepts ...", "An attacker can ..."). Avoid first person ("we", "I") except in the fixed role description.
- Write facts as facts and conditions as conditions: state the preconditions of an attack and the limits of what was verified; neither exaggerate nor play down a risk. Use "may", "can" and "is likely to" deliberately, not as filler.
- One term per concept, matching the fixed wording: finding, proposed fix, compatibility class, consistency with design intent, item for the client's decision, needs decision, needs re-review, residual risk, plain-language explanation, attack scenario, preconditions, rationale. Verdicts stay CONFIRMED / PLAUSIBLE / REFUTED.
- Plain-language explanation: without assuming technical terms or engineering experience, explain "what can happen" and "why it is a problem" in terms of business impact (information leakage, tampering, impersonation, etc.), in about one to three sentences, in the same formal register (e.g. "an attacker can read other users' messages", "there is a risk that ...").
- Technical terms: introduce each on first use with a brief explanation in parentheses or a short clause; expand abbreviations on first use (e.g. "cross-site request forgery (CSRF)").
- Numbers and dates: ISO 8601 dates (YYYY-MM-DD) and 24-hour times with the time zone; CVSS scores with one decimal place as calculated; counts as numerals.
- Quoted evidence (code, configuration, log lines, sample-application strings, tool output) is quoted as it is, even when it is not in English.

## 4. Classification and handling

- The cover shows "Classification: Confidential". The report contains no secret values (they are masked as `<masked>`; `references/modes/mode3-report-checks.md` "Check for leaked secret values").

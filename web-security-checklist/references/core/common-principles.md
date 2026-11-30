<!--split:add-->
# Principles common to all modes
This file holds the part moved out of SKILL.md. For the files that references in the text such as "mode 2 step N", "5a–5f", "mode 3 step N" and "section ..." point to, look them up in SKILL.md's required-reading lists and gate lists for mode 2 and mode 3 (which file covers what).
<!--split:end-->
## Principles common to all modes

- **Honest reporting**: when a tool cannot be run, a scan is incomplete or you cannot reach a judgement, write "unknown/not performed" honestly
  and do not create results that do not exist. The same applies to run metadata (analysis date and time, number of agents launched, tools used, etc.): if the exact value
  is not known, do not fill it in from memory or an estimate; write "unknown" or measure it (count the launches, record the date and time).
- **Do not work around a tool refusal by other means**: if the Write tool or similar refuses an operation (for example: "deliverable files
  should be returned as the text return value"), do not substitute or bypass it with a Bash heredoc or other means. Report the refusal and its reason as they are to the user / the caller
  (the orchestrator) and follow the constraint (for example: return the content as text, or ask the user how to save it).
  This also applies to the work done under this SKILL, and subagents in modes 2/3 must follow it as well.
- **Subagents do not initiate contact**: the Red/Blue Team subagents in modes 2/3 do not contact the orchestrator or other subagents
  with `SendMessage` or similar to report progress or hand over results. Results are always returned only as the
  return value at task completion (details and background: the "Red Team launch → collect results → Blue Team launch" section of mode 2).
- **State the basis**: attach to each finding, wherever possible, one of IPA chapter number / OWASP ASVS item number / Cheat Sheet name / CWE number
  (see `references/sources/ipa-secure-website.md`, `owasp-cheatsheets.md`, `cwe-top25.md`). In modes 2/3,
  also keep them as the structured tag `sources` (a list of `type`+`citation`), the source data for the by-source summary and the by-source report
  (details: mode 2 step 5, mode 3 steps 3/7). Reports in English omit IPA; the `OWASP_TOP10`, `OWASP_API` (only when the target exposes an HTTP API) and `NIST_800_63B` (Authentication / Session Management findings) tags are added by script from the CWEs.
- **Pair each finding with a quote of the relevant code and a technical explanation**: not only file:line, but quote the actual code at that location as `vulnerable_code`,
  and explain what exactly is wrong (`root_cause`) separately from the attack scenario (`failure_scenario`). CONFIRMED
  findings must always have a proposed fix (`fix_suggestion`) in unified diff format (`-`/`+` lines, changed parts only). It is a diff so that
  readers can see the change at a glance without comparing it with `vulnerable_code` (details: the
  Red/Blue Team prompt skeletons in mode 2). This principle applies to **review** in modes 2/3 (pointing out defects in existing code), and does not apply as-is to
  **generation** in mode 1 (writing new code without defects). In mode 1, step 2's "list the items to satisfy briefly before
  implementing" and "leave the rationale as a comment at the relevant place" are the corresponding application.
- **Layer the explanations by audience, and present proposed fixes only after an audit review**: in addition to the concise technical fields of the Red/Blue Teams
  (`root_cause`/`failure_scenario`), the Arbiter writes for each adopted finding an explanation that assumes no expert knowledge (`plain_explanation`),
  a detailed technical explanation (`technical_detail`), the problems in the relevant code (`code_issue_annotation`) and an explanation of the fix (`fix_explanation`),
  so that both technical and non-technical readers can understand it (details: mode 2 step 5d). A finalized `fix_suggestion` must
  always be verified to work by an audit review (`fix_audit_*`) before it goes into the report (details: mode 2 step 5e and the
  "Strictness of the proposed-fix audit review" section).
- **Severity follows the quantitative CVSS rating**: do not decide it by the Arbiter's subjective view. For each adopted finding, judge the CVSS v3.1 and v4.0 vectors on
  technical grounds and adopt as-is the severity rating of the score calculated with `scripts/calculate_cvss.py` (v3.1 is authoritative, v4.0 is shown alongside)
  (details: mode 2 step 5f and the "CVSS scoring" section). If it cannot be calculated, do not fill it in by guesswork; report that honestly.
- **Proof over guesswork**: a Red Team finding is adopted only after the Blue Team has verified it in the context of the real code (callers, middleware, existing sanitization, etc.);
  do not judge CONFIRMED/REFUTED on guesswork alone. For SCA too, run the actual tools (`npm audit` etc.) wherever possible, and
  only when they cannot be run, state per `dependency-sca.md` that the result is guesswork-based. This corroboration is the biggest difference from a simple checklist
  conformance check. The conditions for lowering a rating on the grounds that "it did not reproduce" follow "Lowering a rating on the grounds of non-reproduction" in `references/core/agent-roles.md`. Reading additional files needed for proof
  is allowed with priority over the "Cost awareness" below (but do not read through the whole repository without limit).
- **Do not make it an excessive burden**: the checklist is input for judgement, not mechanical enforcement of every item. The range and strictness of the items applied
  may be adjusted to the nature of the repository (internal tool / production service handling personal information, etc.) (this does not include severity.
  Severity follows the quantitative CVSS rating, and the nature of the repository and the importance of the system are reflected through the confirmation of environmental metrics
  in the "CVSS scoring" section).
- **Cost awareness**: mode 2 is limited to the relevant categories (`category-map.md`). Mode 3 covers all categories, but each subagent is given
  only the relevant files, not the full repository every time. In both modes 2/3, tell the user the scale (number of agents to launch,
  estimated time) in a sentence before starting.

<!--split:add-->
# CVSS scoring (judgement criteria, principles and reference vectors; continues the "CVSS scoring" section of cvss.md)
This file holds text moved out of SKILL.md. For references in the text such as "mode 2 step N", "5a–5f", "mode 3 step N" or "the ... section", look up the target file in SKILL.md's required-reading list and gate list (which file owns what) for mode 2 and mode 3 (delegates that do not read SKILL.md use the mapping table at the top of `references/pipeline/finding-final.md`).
GATE-TOKEN:G3B-d3e31e
This file is the file to `Read` at gate G3 (mode 3). If you have been working through steps 3–5 without passing the gate, stop, read it again and inspect the artifacts already produced (only this stop sentence applies to mode 3; the rules in the body also apply in mode 2)
<!--split:end-->
## Judgement criteria for CVSS vectors

From the content of `technical_detail`, `failure_scenario`, `vulnerable_code` and `category` already settled by the Red/Blue Teams,
judge each metric of the vector by the criteria below. Record the chosen value and its rationale (which part of the technical
facts it was derived from) in about one line per metric (to match the placeholder names in section 6 of `assets/templates/<report_lang>/report_template_details.md`,
keep them per metric as `cvss_v3_{metric}_reason` (e.g.
`cvss_v3_AV_reason`; the 8 v3.1 metrics) and `cvss_v4_{metric}_reason` (e.g.
`cvss_v4_AV_reason`; the 11 v4.0 metrics), and use them as-is in the risk analysis chapter described below.
Do not combine them into one aggregate field). **Write each rationale per finding, with the LLM reasoning from facts in the code (line, input, result). Do not generate them in bulk with a script or reuse the same sentence across several findings.** **Do not fill values by guesswork; judge from the concrete attack path and
preconditions written in `failure_scenario`.** Write the rationales in `report_lang`.
**No duplicate rationales**: within one finding, do not write the same sentence, or a mere paraphrase, for different metrics. Do not reuse them across findings either
(even when the facts are similar, write from that finding's route, line, input and result. Write C/I/A, VC/VI/VA and SC/SI/SA in terms of the consequence specific to that metric (what does or does not happen)). `check_cvss_decisions.py --report` compares them after removing the rule-tag prefix and "（根拠: …）" (the "(basis: …)" note), and reports as NG: identical/similar text of
40 characters or more within one finding (similarity 0.9 or higher; WARN for pairs such as C/I/A) and fewer than 60% distinct rationales across all of section 6 (when there are 40 lines or more). It reports as WARN: duplicates of short text of 20 characters or more,
the same rationale (whole cell) used in 4 or more findings, the same sentence (one sentence) appearing in 3 or more findings (sentence-level reuse), and fewer than 85% distinct rationales. Duplicates between different metrics in the fact field of `m3`, and identical `v4diff.why` text in findings whose baseline vectors differ under `--final`, are also WARN (rewrite them with the facts).

**CVSS v3.1 (Base)**:

| Metric | Values | Judgement guide |
| --- | --- | --- |
| AV (Attack Vector) | N/A/L/P | N if reachable over the network. A if only within the same network segment. L if a local environment is required. P if physical access is required |
| AC (Attack Complexity) | L/H | L if reproducible with only conditions the attacker can deliberately prepare. H if special conditions beyond the attacker's control (race condition, specific configuration, etc.) are required |
| PR (Privileges Required) | N/L/H | N if reachable without authentication. L if ordinary user privileges are required. H if high privileges such as administrator are required |
| UI (User Interaction) | N/R | N if the attack completes with the attacker's actions alone. R if the victim must take some action (clicking a link, etc.) |
| S (Scope) | U/C | U if the impact stays within the authority of the vulnerable component itself. C if it goes beyond that and affects another component's or another user's resources |
| C/I/A (impact on Confidentiality/Integrity/Availability) | N/L/H | Based on which of reading, tampering or stopping actually occurs in `failure_scenario`, judge no impact (N) / partial (L) / serious (H) |

**CVSS v4.0 (Base)**: much corresponds to v3.1, but the following points differ.

| Metric | Values | Judgement guide |
| --- | --- | --- |
| AV/PR/UI | (same classes as v3.1) | Apply the same criteria as above (in v4.0, UI has the 3 classes N/P/A. P is passive interaction; A is when multiple active actions are required) |
| AC (Attack Complexity) | L/H | In v4.0, AC itself refers only to technical barriers the attacker cannot control (difficulty of evading defense mechanisms, etc.); environmental conditions are separated into AT |
| AT (Attack Requirements) | N/P | N if no additional preconditions (specific timing, specific configuration/state on the victim side, etc.) are needed. P if they are |
| VC/VI/VA (impact on the vulnerable component itself) | H/L/N | Impact on the confidentiality/integrity/availability of the vulnerable component itself |
| SC/SI/SA (impact on subsequent systems) | H/L/N | Impact on confidentiality/integrity/availability when the vulnerable component is used as a stepping stone to affect other components or data (a more detailed expression of the concept corresponding to v3.1 Scope:Changed) |

## Principles for judging impact and privilege metrics

These supplement the "Judgement guide" above. Where they conflict with the existing text, this section takes precedence as the concrete form of the "Judgement guide".

- **Axis of judgement**: judge by "what the attacker can actually do, with the app's own privileges, through a defect path that really exists in the code".
  Do not use chaining with other vulnerabilities, future implementation changes, or operating conditions that do not appear in the code as grounds. The only exceptions are these 3: PR (below), AC/AT (missing defenses; below), and authorization attributes under rule I
  (counted because they exist in column definitions, JWT claims, etc., even if no consuming check uses them).
- **C**: H if the data that reaches the attacker extends to credentials, personal data (including email addresses) or all rows of a table.
  L for versions, paths, existence, or about one non-sensitive record. If all records can be enumerated via sequential IDs or similar, treat it as all records.
- **I**: H if any record can be modified or deleted, or authorization attributes (role/is_admin/owner_id, etc.) can be rewritten.
  L if only one's own records or non-authorization attributes. Decide whether an attribute is an authorization attribute by its meaning in the code: column name, JWT claim, comments, endpoint
  name. The absence in the code of any authorization check that consumes the attribute is not a reason to lower I
  (being unused is a separate defect; the attribute's meaning does exist).
- **A**: H if one attack makes the service or all data unusable (DELETE of all rows, process stop, disk exhaustion).
  L for delay only. However, the default for SELECT-type SQLi is A:N; use L only when DoS is demonstrated.
  If the executed statement is SELECT only and the driver does not allow multiple statements, I/A are N even for SQLi.
- **PR**: N if there is no authentication mechanism. L if there is authentication but no role/owner check. H if administrators only.
  Exception: for an authentication path that is currently unreachable because of another bug (a missing authentication mechanism, etc.), still score PR
  assuming the intended mechanism works. However, always state the current unreachability in the finding body (do not express it through AC or AT).
- **AC/AT**: when source code or secret values are in plaintext in the repository, do not use obtaining them as grounds for H/P. Use AC:H only for a missing defense
  that presupposes another coexisting vulnerability. In v4.0, move it to AT:P as a rule. Set AC to H only when evading a defense mechanism is required.
  A condition the attacker cannot create on their own ((d) in "Checking preconditions" in `cvss-checks.md`) also stays AC:L in v3.1 per this principle;
  write that in the AC rationale, and use AT:P in v4.0 (same section).
- **S**: "another user" in the existing S row applies only when an authority boundary is crossed. Other users within the same authorization realm (IDOR,
  SQLi) are U. C when the boundary is crossed, as with the browser (XSS) or the internal network (SSRF).
- **UI**: R (P in v4.0) if one action by the victim (opening a link, viewing a page) is enough. A in v4.0 (R in v3.1) only when
  multiple active actions are needed, such as distributing or pasting a file.
- **Rule when in doubt**: take "the greatest impact confirmed in the code" (grep, measurement, Blue Team corroboration).
  Do not take higher impacts that cannot be confirmed; write them as possibilities in the relevant `_reason`.
- **Unused defects**: score code and configuration with 0 references by the table and principles as well (do not skip scoring by rounding down to N). Then state "unused at present, therefore of no practical impact" in the finding body and section 7. **Something may be called unused only when no input path or caller through which the defect could occur exists in the current code (unreachable in the code).** The absence of a required defense mechanism (missing authentication mechanism, input validation, authorization check, rate limiting, logging) is not "unused"; score it as an ordinary defect and do not write "no practical impact".
  - Examples of unused: constants or functions that are only defined, with 0 references (for secret values, only when they can be confirmed to be dummy/sample values and not real keys); handlers or routers that are not registered or mounted and have no externally reachable path; configuration files that are never loaded.
  - Examples of not unused: registered HTTP routes (directly reachable from outside), absence of an authentication mechanism (public routes left unprotected), missing input validation (input does arrive), missing authorization checks, flaws in configuration that is loaded and executed, hard-coded real credentials or keys shared with production or other systems (even with 0 references, the leak to anyone who can view the repository is itself the problem).
  - Decision questions (unused only when every answer is "yes"): ① Did a grep for paths that reach the defective code (HTTP route registration/mounting, internal callers, configuration loading) find 0? ② Can the exploiting input not be delivered through another path in the current code? ③ Is the problem that "something that exists is not used", rather than "something that should exist is missing"? ④ For a secret value, can it be confirmed to be a dummy/sample value and not a real key or a key shared with production or other systems?
  - When it applies, write `unused:true` and `unused_why` (grep expression → 0 references) on the final row, and in section 5 of the report write the fixed phrase directly under the heading "Actual impact" (in a `report_lang`=ja report, the heading 「実害の有無」 and the phrase 「現状は未使用のため実質問題なし」; the checker looks for this heading name). Ordering follows `finding-final.md` 5f, the base for 5c follows `finding-5c.md`, and display follows `report_template_details.md`.
- **v3.1→v4.0**: C/I/A→VC/VI/VA. Move S:C impact to SC/SI/SA, and leave in VC/VI/VA only impact that also reaches
  the vulnerable component itself (XSS is VC/VI:N + SC/SI; reading an internal service's response via SSRF is SC). UI:R→UI:P.

## Baseline vectors by type (defaults)

v3.1 values (assuming AV:N and UI:N; stated only where different). The table values are defaults; when deviating, begin the relevant metric's
`_reason` with "Deviation from baseline: " (in a `report_lang`=ja report 「基準からの逸脱: 」) followed by the evidence in the code. Deviation without grounds, and scoring justified only by the table, are not allowed.

| Type | AC/PR/S | C/I/A | Rationale / notes |
| --- | --- | --- | --- |
| SQLi (SELECT, no multiple statements) | L/N/U | H/N/N (7.5) | Whole tables can be read via UNION or errors. No writes. A is L only when demonstrated |
| SQLi (write statement, or multiple statements allowed) | L/N/U | H/H/H (9.8) | All records can be tampered with or deleted. Blind reads also work |
| Stored/reflected XSS | L/N/C, UI:R | L/L/N (6.1) | v4 is VC/VI:N, SC/SI:L, UI:P. UI:R even for stored XSS |
| IDOR (viewing/updating others' data) | L/L/U | H/L by sensitivity of the fields | If all records can be enumerated via sequential IDs or similar, treat as all records. H if email, password or tokens are included. Updates are I |
| Missing authorization (authenticated, no role check) | L/L/U | Judge by the impact of the operation | make-admin is I:H (is_admin is an authorization attribute) (6.5) |
| Missing authentication | L/N/U | Judge by the impact of the function | Returning all records C:H (7.5); DELETE of all records I:H/A:H (9.1) |
| Mass Assignment | L/per entry point/U | I:H if an authorization attribute, otherwise I:L | C and A are N. Judge the attribute's meaning by rule I |
| Hard-coded secret (JWT key, etc.) | L/N/U | Union of C/I/A of all functions behind the authentication that is bypassed | List all endpoints behind the authentication and record them in `_reason`. Only when just part of the source is available and they cannot be listed, use H/H/N as the upper bound. As an extension of the PR exception, even if the functions behind it are currently unreachable because the authentication mechanism is missing, etc., count the C/I/A behind it assuming the intended authentication mechanism works (state the unreachability / unused status in the finding body). |
| Plaintext or weak password storage | H/N/U | H/N/N (5.9) | Presupposes obtaining the DB. If the means of obtaining it is another finding in the same report (an API returning all records, SQLi, etc.), AV:N/PR:N. If only via the host or backups, AV:L/PR:H |
| Unrestricted upload | L/N/C, UI:R | Static serving only: L/L/N (6.1) | If executable on the server, S:U, UI:N, H/H/H (9.8). Unlimited size is a separate finding with A:H |
| SSRF | L/N/C | Response returned: H/N/N (8.6) | Blind is L/L/N. In v4, put the confidentiality of the response on the SC side |
| Path traversal | L/N/U | Read: H/N/N; write: N/H/N | Lower to L if the scope is limited to within a directory |
| Error / information exposure (stack, path, version) | L/N/U | L/N/N (5.3) | If credentials or all-record data are mixed in, judge under another type |
| Missing defense (Cookie attributes, headers such as CSP, JWT expiry) | H/N/U | L/L/N | Presupposes another coexisting vulnerability. UI is R if the coexisting attack needs an action (Cookie attributes, headers), N if not (JWT expiry). v4 is AT:P |
| Vulnerable dependency package | Start from the advisory's vector | As in the advisory | If the usage does not meet the exploitation conditions, use AC:H (AT:P in v4) with impact at most L. However, the grounds for not meeting the conditions must satisfy "Reachability" in `dependency-sca.md` (do not lower just because it did not reproduce) |

Permissive CORS, user enumeration and missing attempt limits are outside the table; judge them individually from the principles above (no defaults are set).
<!--split:add-->
The checks and the computation (checking preconditions, the vector consistency check, the re-check when the Arbiter overrides a value, computing the score, reflecting in the risk analysis chapter, the decision record) are in `references/cvss/cvss-checks.md` (read together with this file).
<!--split:end-->

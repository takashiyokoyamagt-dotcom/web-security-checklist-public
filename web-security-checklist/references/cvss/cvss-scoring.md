<!--split:add-->
# CVSS scoring (judgement criteria through the risk analysis chapter; continues the "CVSS scoring" section of cvss.md)
This file holds text moved out of SKILL.md. For references in the text such as "mode 2 step N", "5a–5f", "mode 3 step N" or "the ... section", look up the target file in SKILL.md's required-reading list and gate list (which file owns what) for mode 2 and mode 3 (delegates that do not read SKILL.md use the mapping table at the top of `references/pipeline/finding-final.md`).
GATE-TOKEN:G3B-d3e31e
This file is the file to `Read` at gate G3 (mode 3). If you have been working through steps 3–5 without passing the gate, stop, read it again and inspect the artifacts already produced (only this stop sentence applies to mode 3; the rules in the body also apply in mode 2)
<!--split:end-->
## Judgement criteria for CVSS vectors

From the content of `technical_detail`, `failure_scenario`, `vulnerable_code` and `category` already settled by the Red/Blue Teams,
judge each metric of the vector by the criteria below. Record the chosen value and its rationale (which part of the technical
facts it was derived from) in about one line per metric (to match the placeholder names in section 6 of `assets/templates/<report_lang>/report_template.md`,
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
  A condition the attacker cannot create on their own ((d) in "Checking preconditions" below) also stays AC:L in v3.1 per this principle;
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
  - When it applies, write `unused:true` and `unused_why` (grep expression → 0 references) on the final row, and in section 5 of the report write the fixed phrase directly under the heading "Actual impact" (in a `report_lang`=ja report, the heading 「実害の有無」 and the phrase 「現状は未使用のため実質問題なし」; the checker looks for this heading name). Ordering follows `finding-final.md` 5f, the base for 5c follows `finding-arbiter.md`, and display follows `report_template.md`.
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
## Checking preconditions (required; right after judgement, before writing the work-memo row)
For each finding, check whether the following preconditions that constrain the evaluation are present, and write them in `prem` of the decision record (values: `yes` = the precondition is present / `no` = it is absent / `unk` = unknown / `na` = does not apply to this kind of finding. The basis for `yes` and `no` is `file:line` or `grep:expression→count`. For `yes` and `unk`, also write an explanation. For `na` the basis may be `-`). (a) Development-only / build-time-only dependency that does not ship to production (devDependencies, etc.; AV, AC/AT and "Reachability". `na` for findings unrelated to dependencies, builds or development tools). (b) An existing mechanism that acts as a defense is present (lockfile, integrity, `npm ci`, version pinning in CI, etc.; AC/AT. `na` for findings unrelated to how dependencies are introduced or distributed). (c) The value that leaks, or the value used for exploitation, is already public through a path other than this finding (written directly in the repository, etc.) and is not newly leaked by this finding (a finding that is itself about a hard-coded secret is `no`; C, VC in v4. `na` for findings that involve neither leaking a value nor abusing a known value). (d) A condition the attacker cannot create on their own (a failure, an error, a specific state) is required (AT in v4. In v3.1, keep AC:L per the "AC/AT" principle above and write the reason. `na` for findings that need no special condition to occur). (e) The starting point of the attack presupposes intrusion into the host / local machine (not reachable from the network; AV). (f) There is no actual harm at present and the evaluation assumes a future omission or configuration change ("Axis of judgement" above; future implementation changes are not grounds). (e) and (f) apply to every finding, so never set them to `na`.
Format: `"prem":{"a":["yes","package.json:41","devDependencies only"],"b":["yes","package-lock.json:4386","integrity present"],"c":["na","-",""],"d":["no","a.js:9","can be triggered by input"],"e":["no","server.js:3","public port"],"f":["no","a.js:9","actually reached"]}` (all 6 items, on both memo rows and final rows). If even one is `yes` or `unk`, write how that precondition was reflected in the choice of which metric (or, if not reflected, why) in that metric's `_reason` (the rationale in the relevant row of section 6) in the form "Precondition (a): …" (in a `report_lang`=ja report 「前提(a): …」). If (d) is `yes`, write "Precondition (d): AC:L is kept because … (reason)" in the v3.1 AC rationale, and use AT:P in v4.0 (if not, give the reason in the AT rationale). This check does not change the existing principles or baseline table and does not mechanically lower severity (lowering follows the principles, the baseline table and the conditions of "Reachability" in `dependency-sca.md`). Its purpose is to leave a record that the preconditions were checked and to catch value choices that contradict them. A judgement whose reflection of "Precondition (x)" is written in the relevant row does not become a WARN, so it need not be re-explained in section 2 as a "WARN left in place". If the Arbiter changes a value as a result of the check, perform "Re-check when the Arbiter overrides a value". (c) is a different viewpoint (impact) from the "AC/AT" principle (do not use obtaining a secret value as grounds for H/P), and `yes` for (f) is different from "Unused defects" (a reachable path exists but there is no harm at present; whether it is unused is decided by the decision questions). When delegating, have the subagent also write `prem` in the work-memo rows it returns.
Verification: `check_cvss_decisions.py` reports format errors in `prem` (including `na` for (e)(f)) as NG (`--append` also rejects them), and reports as WARN any value that may contradict a `yes` precondition when the rationale of the relevant metric in section 6 has no "Precondition (x)". v3.1 and v4.0 are checked separately: (a) AV:N and AC:L (v4: AV:N and AT:N; the AV and AC / AV and AT rows), (c) C:H (v4: VC:H), (d) AC:L (v4: AT:N), (e) AV:N. Without `--report`, WARN is based on the values alone. It is also WARN when the "Precondition (x)" for a `yes` or `unk` appears nowhere in that finding in section 6, or when `prem` is present for only some findings. For new runs, add `--require-prem` so that valid rows without `prem` are NG (do not add it when re-checking old-format records that have no `prem`).
<!--split:end-->

## Vector consistency check (required; do this before running `scripts/calculate_cvss.py`)

Once the vectors of all findings have been judged, do the following.

1. Group the findings by the CWE number in `category`, and by identical impact (same attribute, same data),
   and confirm that their vectors are identical. Where they differ, add to the relevant metric's `_reason` the fact in the code that causes the difference
   (statement type, presence of authentication, data sensitivity, etc.). Align the values for any difference that cannot be explained this way.
2. When one endpoint has several findings (missing authentication and SQLi, etc.), taking the merge results already settled in 5b/5c as given,
   check whether they are merge candidates (mode 2 step 5b). If they are not merged, confirm that each impact can be explained by that finding's own defect alone.
3. Confirm that the v3.1-to-v4.0 correspondence rules (C→VC, AC:H→AT:P, S:C→SC/SI/SA) are applied the same way to all findings.
4. In mode 3 batch processing, the Arbiter performs this check only once, after the vectors of all batches are settled.
5. Record the result in `cvss_consistency_note` (1–3 lines, one for all findings) and copy it to the top of section 6 of the report.
   Example: "The 2 CWE-89 findings differ only in C/I/A because of the statement type (SELECT/DELETE). The others are identical."

## Re-check when the Arbiter overrides a value (required)

For any finding where the Arbiter changed a metric value (vector) from a subagent's or a previous rev's, through live verification, a Blue Team correction, self-review, etc., re-check the following 5 points before writing the final row, and write all 5 words `["reason","body","sections","rank","flags"]` in `rechk` on the final row (points that turned out to need no change are also written as checked).
Settle overrides before the raw append and the final row (at the consistency-check stage). If a value is changed after the raw append, re-run that finding's main vector and alternatives with the new vector and append again with `--append-raw` (for main rows with the same `id`, the last row is valid, and the checker issues a WARN). Then write a `rev+1` memo row (`rev_why` required) followed by the final row, and set `raw` of the final row to the line number of the re-appended main row (`--fill-ids` fills it in later).

1. reason: do the other metrics' `_reason` and the facts in `m3` for that finding still cite the old value or old preconditions (e.g. "PoC not run")? If v3.1 was changed, also check the corresponding v4.0 metric and `v4map`.
2. body: do the summary, technical detail, attack scenario, plain-language explanation, problem in the affected code and explanation of the fix still describe the old impact or conditions?
3. sections: the text about that finding in other sections (the count table and executive summary in section 1, the table in section 4, section 7, the SCA table in section 8, section 9, next actions in section 10, section 2, HTML and by-source report). Scores, severity, and wording such as "highest".
4. rank: rank and number in section 5. If the band changes, reorder, and fix the temporary-ID mapping table, `id`, `grp`, and cross-references from other findings.
5. flags: `v4diff`, `sbs`, `attn`, `borderline`. If the band changes, rebuild the alternatives from the main vector and recompute.

Verification: `check_cvss_decisions.py` with `--report` checks the scores, severities and metric values in sections 4, 5 and 6 of the report against the final rows and the raw output (mismatch is NG); if a finding whose value was changed has no `rechk`, it is WARN (NG under `--strict`); missing items are NG. Consistency of prose (reason, body) cannot be checked automatically, so the Arbiter reads and confirms it.

## Computing the score

Assemble the judged vectors in the form `CVSS:3.1/AV:.../A:H` and `CVSS:4.0/AV:.../SA:H` (when environmental metrics are applied,
append CR/IR/AR etc. to the same string), and call `scripts/calculate_cvss.py`
(its dependencies must already be installed with `pip3 install -r scripts/requirements-cvss.txt`)
from Bash to get the scores:
```bash
python3 scripts/calculate_cvss.py --v3-vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" --v4-vector "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
```
From the output JSON take `v3.base_score`/`v3.base_severity` (and, when environmental metrics were applied,
`v3.environmental_score`/`v3.environmental_severity`) and `v4.score`/`v4.severity`, and record them in
the finding's `cvss_v3_vector`/`cvss_v3_score`/`cvss_v3_severity`/`cvss_v4_vector`/`cvss_v4_score`/
`cvss_v4_severity` fields. When environmental metrics were applied, use the environmental score and environmental severity
as authoritative (put the latter in `cvss_v3_severity`). Severity (Critical/High/Medium/Low) is
this `cvss_v3_severity` as-is (a CVSS "None" rating is treated as Low. The substitution applies only to the headings, the severity column of section 4 and the count table of section 1; the v3.1 and v4.0 score fields show "0.0 (None)" as computed, and below the count table add "The n finding(s) with a CVSS v3.1 score of 0.0 (None) are counted as Low." (in a `report_lang`=ja report 「CVSS v3.1のスコアが0.0（None）のn件はLowに数えている。」) [omit it if there are 0]. `--report` verifies this).

**If the script returns an error (the output contains an `error` field)**: do not fill the score by guesswork.
Handle it according to which version errored (v3 only / v4 only / both). Judge v3 and v4 separately (use whichever was computed as-is):
- **v4 only errored**: record "CVSS v4.0 not computed (reason: <error content>)" in `cvss_v4_*`.
  `cvss_v3_*` was computed, so take severity from `cvss_v3_severity` as-is (no fallback).
- **v3 only errored, or both errored**: record "CVSS not computed (reason: <error content>)" in `cvss_v3_*` (and in `cvss_v4_*` if applicable).
  Because `cvss_v3_severity` cannot be computed, use as-is the Red/Blue Team `severity` provisionally held in
  mode 2 step 4 (`references/pipeline/finding-arbiter.md`), clearly labelled "Red/Blue Team judgement (provisional because CVSS v3.1 was not
  computed)".
Give priority to not fabricating scores that do not exist (the "honest reporting" principle).
(Write these labels in `report_lang`.)

**Always run the script (do not run only one of v3.1/v4.0 and fill the other by guesswork or an approximate value; the "honest reporting" principle)**:
Actually run `scripts/calculate_cvss.py` for both v3.1 and v4.0 for every finding, and check the output JSON before
transcribing it. If there are many findings, you may run them together in one loop and append the results to JSON Lines (check each line).
In mode 3, do steps ③④ of the decision record with `python3 scripts/cvss_finalize.py --work <output dir> raw` and `final`
(for a WARN that an alternative's computed value differs from the memo row, fix the memo row with `rev+1` and re-run. If the final row's `v4diff.why` differs from the actual
cause of the difference, fix it with `rev+1`). Metric judgement may be shared among subagents, but running the script and
transcribing are **done by the Arbiter in one pass**, or, if a subagent runs it, have it keep the exact command and the raw JSON output,
and have the Arbiter verify the correspondence with the vector before transcribing.

## Reflecting in the risk analysis chapter

In the finding body write only the score, severity and vector string; collect the per-metric rationales (the `cvss_v3_{metric}_reason`/
`cvss_v4_{metric}_reason` set) in a separate chapter "Risk analysis" in the same report (the corresponding chapter of `assets/templates/<report_lang>/report_template.md`;
a structure that avoids duplication with the body and that only readers who want to know need to consult).
<!--split:add-->
## Decision record (`cvss-decisions.jsonl`; for human review; not included in the body, referenced from section 2)
The primary source is the metric judgement text = `_reason` (section 6 of the report). This record holds only values, where the evidence is, rejected alternatives and attention level; it does not duplicate the reason text (`dev` holds metric names only; the reason is the "Deviation from baseline: " at the start of `_reason`). Do not write temporary IDs in free-text fields.
Give every row (memo rows, final rows, rows of `cvss-raw-output.jsonl`) a `seq` (consecutive numbers starting at 1 with no gaps) and a `ts` (UTC, ISO 8601). Do not write times by hand; append with `python3 scripts/check_cvss_decisions.py --append <file>` (JSON Lines on stdin) or `--append-raw <file> --id <tmp> [--kind alt --of <metric>]` (the output of `calculate_cvss.py` on stdin), and they are added automatically. Do not call these in parallel (an exclusive lock prevents duplicate seq and backward ts, but row order becomes undefined. It cannot protect against the system clock being set back). The checker runs on Python 3.9 or later.
Write in 2 stages. First, right after judgement, append a work-memo row (`st:"memo"`; `id,grp,band,sbs,attn,calc,raw` may be null) to the same output directory as `findings-log.jsonl`. If a value is changed in the consistency check, write a `rev+1` work-memo row (`rev_why` required). Next, after the consistency check → batch loop (both main vector and alternatives), append the final row (`st:"final"`; `rev` must be at least the maximum existing row (memo or final) of the same `tmp` + 1. At or below the maximum memo rev, the valid row remains the memo row; `--append` rejects it). The valid row is the one with the maximum rev for the same `tmp`.
Keys: `tmp` (when merged, `I3+U1`: the 5b temporary IDs [the same IDs as the first column of the mapping-table TSV output by `make_idmap.py`] joined with `+` in ascending order, not the group's working ID. The same string as the keys of `--idmap`. `--mapping` matches by the set of constituent IDs), `cat` (the principles.md heading name; `handoff-files.md` 1.4), `cwe`[], `type` (row name in the baseline table; if none, `off-table`), `v3`, `v4` (full strings; on a computation error, `not-computed`), `m3`, `v4map` (`std` or one line of deviation), `dev`, `borderline`, `by` (arbiter/sub/post), `rev`, `st`. Final rows additionally have `id` (final number `5.N`; filled in later by `--fill-ids`), `unused` and `unused_why` (only for unused findings; see above), `rechk` (only for findings whose values were overridden. Example: `"rechk":["reason","body","sections","rank","flags"]`; previous section), `grp` (same name for same CWE and same impact), `band` (adopted severity. `Low` if v3.1 is None (0.0). The headings, the severity column of section 4 and HTML `cvssV3Severity` are the same. The score field stays "0.0 (None)" [see above]), `sbs`, `attn`, `calc` (`std` or the full command run), `raw` (filled in later). `v4diff` is required only when the band of the v3.1 base value (the base value even when environmental metrics are applied; None→Low) and the v4.0 `severity` (None→Low) differ: `{"cause":"spec","why":"name of the v4 metric that produced the difference (AT/SC/SI/SA/UI etc.) and a one-line reason"}`. `spec` = explainable by the difference in the versions' criteria (only when `v4map` is `std`); `judgment` = suspected misreading of the same facts. Do not write it for findings whose bands agree, or findings where v3.1 or v4.0 was not computed. Use `m4` only for v4-specific non-standard judgements. Both memo rows and final rows carry `prem` (checking preconditions; format in the "Checking preconditions" section. Required for new runs; old-format records without it can still be read).
Write `m3` for all 8 metrics as `"AV":["N","routes/search.js:8","public GET","default"]` (value / evidence `file:line` (`a.js:9,10` allowed) or `grep:expression→count` / the fact that the line shows, within 40 characters / rule tag). The rule tag begins with one of `default`, `table:<row name>` (table), `principle:<name>` (principle), `unsure:` (in doubt), `exception:` (exception), `deviation:` (deviation). `unsure` = the "Rule when in doubt" was used, or the body says it can be read two ways. `exception` = the PR exception or the AC/AT rule. `deviation` = differs from the baseline table default. Put `deviation` into `dev`, and put all of `unsure`, `exception` and `deviation` into `borderline`; each metric in `borderline` must carry the rejected alternative as a 5th element `{"alt":"L","score":"6.5/Medium","why":"20 characters"}` (alternative vector = the main vector with only that one metric replaced. Compute it with the script; do not write it by guesswork. Do not use all single-metric alternatives, because about 11 of the 14 change the band). `sbs` = true if any alternative changes the v3.1 band. `attn` = high if sbs, high if `v4diff` is judgment, at least low if `borderline` is non-empty, otherwise none. If not none, one line of `attn_why`.
The record values `off-table` and `not-computed` and the rule-tag prefixes `table:`, `principle:`, `unsure:`, `exception:`, `deviation:` are the canonical values `check_cvss_decisions.py` and `cvss_finalize.py` match; write them exactly as shown (the legacy values `表外`, `未算出`, `表:`, `原則:`, `迷:`, `例外:`, `逸脱:` of saved runs are still accepted).
<!--split:end-->

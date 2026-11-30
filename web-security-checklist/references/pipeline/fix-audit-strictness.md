<!--split:add-->
# Strictness of the proposed-fix audit review
This file holds the part moved out of SKILL.md. For the files that references in this text point to ("mode 2 step N", "5a–5f", "mode 3 step N", "the ... section", etc.), look them up in SKILL.md's required-reading lists and gate lists for mode 2 and mode 3 (which file covers what).
- Type, model and execution constraints of the dedicated audit agent → references/core/agent-roles.md
- Machine values (`fix_audit_verdict`, a leading `needs-decision` in `fix_suggestion`) are canonical English (`pass`/`fail`, `needs-re-review`, `needs-decision`; `scripts/enums.py`; legacy 合格/不合格, 要再検討, 要検討 are still read); scripts localize them. In prose (`fix_audit_evidence`, reason) write the `report_lang` word (ja 検証済み/要再検討/要検討/合格/不合格).
<!--split:end-->
## Strictness of the proposed-fix audit review (common to modes 2 and 3)

**Note (to avoid confusing the names)**: "proposed-fix audit review" in this section refers only to step 5e, which verifies
whether each finding's `fix_suggestion` (proposed fix) actually works. It differs in scope from
"multi-agent audit review", the name of mode 2 itself (the review of the whole diff).

In mode 2 step 2 and mode 3 step 0, together with the confirmation of scale before starting (in the same AskUserQuestion call),
have the user choose one of the following three levels. The choice is used in 5e and in the run metadata.

- **Standard (recommended, default)**: Do not launch any additional dedicated audit agent. For the 5e verification, adopt as-is
  the Blue Team's `fix_suggestion_check` strengthened as described below, and write "Enhanced verification by Blue Team"
  in `fix_audit_method`. Only the composite diffs of 5c (not checked by the Blue Team) are verified separately by
  the Arbiter's own self-check (see 5e; `fix_audit_method` is "Self-check by the Arbiter (5c composite diff)").
- **High**: In addition to the standard verification, only for findings of Critical/High severity (the final `fix_suggestion`
  after merging and composition in 5b/5c), launch one additional "dedicated audit agent" (below) per finding and re-verify
  in an independent context.
- **Maximum**: For every adopted finding (CONFIRMED/PLAUSIBLE), launch one additional "dedicated audit agent" (below)
  per finding. In mode 3 the agent count grows with the findings, so state this in the
  scale notice of step 0 as well (e.g. "In addition, the proposed-fix audit review (maximum) launches one dedicated audit
  agent per finding").

**Strengthening the Blue Team's `fix_suggestion_check` (the basis of standard strictness)**: The `fix_suggestion_check` in the
mode 2 Blue Team prompt skeleton must explicitly check the following three points (not merely "that it is appropriate")
and record the decision as `pass`/`fail` (for `fail`, state the reason and strengthen the `fix_suggestion` as far as possible):
1. Syntactic validity: whether there is no obvious syntax error in the target language
2. Consistency with the existing code: whether it relies on libraries, middleware, variable names etc. that actually exist
3. Resolution of the vulnerability: whether, once applied, it actually prevents the attack shown in `failure_scenario`
The Arbiter transcribes the results of these three checks as-is into `fix_audit_evidence` in 5e (`pass`/`fail` in
`report_lang`; do not summarize so much that what was checked can no longer be seen).

**Prompt skeleton of the dedicated audit agent (launched only at strictness "high" and "maximum")**:
````text
You are a security reviewer who audits, from an independent standpoint, whether the presented proposed fix (code diff)
actually resolves the reported vulnerability. You have not been given the Red Team/Blue Team decisions. Verify by your
own judgement from the information below only.
Target vulnerability: <technical explanation equivalent to technical_detail>
Attack scenario: <failure_scenario>
Presented proposed fix:
```diff
<fix_suggestion>
```
Relevant code of the target repository: <as much as needed. Callers, middleware etc.; like the Red/Blue Team, you may
Read/Grep on your own>

Decide in the following fixed fields (avoid long preambles and summarizing prose). Write the prose of the fields in {report_lang}:
- vulnerable_code_check_2: whether the pre-application code of the presented `fix_suggestion` matches the actual file
  contents (for a new file, treat the diff itself as the current state)
- attack_still_possible: whether the attack scenario above can still succeed after this fix is applied
  (consider it again from the attacker's point of view). If it can, write concretely how the fix is bypassed
- regression_risk: whether this fix could break existing normal functionality (check from the viewpoints of syntax,
  consistency with callers, and unintended behavior changes)
- verdict: verified (the proposed fix works) / needs-re-review (there are insufficient points; state the reason)
````
If `attack_still_possible` is "can succeed" or `regression_risk` is not negligible, the Arbiter sets
`fix_audit_verdict` to `needs-re-review`, summarizes the reason in `fix_audit_evidence`, and if possible re-fixes
`fix_suggestion` in light of this audit result (if it still cannot be resolved, report it honestly in the report as
`needs-decision`. Following the principle of "honest reporting", do not hide the fact that verification failed).
State "Independent verification by a dedicated audit agent" in `fix_audit_method`. The dedicated audit agent also
follows the principle common to modes 2 and 3 that "subagents do not initiate contact".

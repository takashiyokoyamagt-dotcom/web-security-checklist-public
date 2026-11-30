<!--split:add-->
# Finding-processing pipeline (step 3)
This file holds a part moved out of SKILL.md. For the files that the text's references point to ("mode 2 step N", "5a–5f", "mode 3 step N", "the ... section" etc.), look them up in SKILL.md's required-reading lists and gate lists for mode 2 and mode 3 (which file covers what).
- Steps 4 and 5 are in references/pipeline/finding-arbiter.md (5a, 5b), references/pipeline/finding-5c.md (5c) and references/pipeline/finding-final.md (5d–5f) (mode 3 reads them at G3; mode 2 reads them at gate M4 [before step 4])
- Agent type, model, execution constraints and delegation records at Agent launch → references/core/agent-roles.md
- Machine values: write the canonical English values (`needs-decision`, `none`, `pass` …; see `scripts/enums.py`). Legacy Japanese values (`要検討`, `なし`, `合格` …) are still accepted.
<!--split:end-->
3. **Launch Red Team → collect results → launch Blue Team (a two-stage synchronous flow)**: For each applicable category,
   first launch the Red Team subagents for those categories with the Agent tool, **all together in the same turn**
   (running categories in parallel is fine. Launch them together, but receive the results
   asynchronously by waiting for each task's completion notification). Receive the Red Team's list of findings as the
   return value of the Agent tool when the task completes, embed that actual text in the Blue Team prompt, and then
   launch the Blue Team subagents. Do not launch the Blue Team before you have received the Red Team's output, and do not
   write the prompt by assuming what the output will be.

   **Important note on communication between subagents (countermeasure for a known defect)**: Red Team/Blue Team
   subagents do not contact the orchestrator or other subagents with `SendMessage` or similar to report progress or
   hand over results (confirmed defect: a `SendMessage` addressed to an agent type name such as `general-purpose`
   cannot resolve its recipient, the reply goes to an unrelated session [usually the top level], and the sender stays
   stopped waiting for a reply). Return results only as the Agent tool's return value at task completion, also when you
   run as a nested subagent. The orchestrator also waits for the normal task completion notification and sends no
   reminders or pings with `SendMessage`.
   This does not prevent resuming a subagent that has actually stopped or failed with `SendMessage`, following the
   procedure in `docs/OPERATIONS.md`.

   **Structured output (a common rule to save context memory)**: Limit both Red Team and Blue Team output to the fixed
   fields specified below, and avoid background explanations ("why this matters") and prose preambles or summaries.
   The goal is not to cut information but to **express the same facts, grounds and concrete scenarios in fewer
   characters**. Where the `ReportFindings` tool is available, do not assemble your own fields; **always follow that
   tool's field structure**. **Exception**: `vulnerable_code` (an actual quotation of the relevant code) and
   `fix_suggestion` (the fixed code fragment) cannot be compressed by summarizing or paraphrasing, so they are exempt;
   for exactly that reason, keep to the line limit for `vulnerable_code` (see the Red Team prompt outline) and
   stay within "at most two code quotations per finding (the relevant code + the proposed fix)".
   Because the raw text you receive grows, apply "Immediate persistence of results to files" below and "batch
   processing from the Blue Team onward" (mode 3 step 1) rigorously.

   **Red Team prompt outline**:
   ````text
   You are a security reviewer looking for vulnerabilities in code from an attacker's point of view.
   Target category: <category name>
   Reference criteria: the relevant section of references/checklists/principles.md, and, if needed, references/checklists/database/_index.md,
             references/sources/cwe-top25.md, references/sources/owasp-cheatsheets.md
   Target diff: <diff>
   Related existing code: <callers and related files. You may go and read them if you need context>

   Think about how a real attacker would exploit this, and report each suspected defect with the following fixed fields
   (one defect per item. A different defect at the same location is a separate item. Keep each field to the specified length):
   - file/line (use a range if it spans several lines. Example: routes/account.js:7-17)
   - category (only the principles.md category name, exactly as its heading (no number, subcategory or translation), + CWE number. Do not write the explanation of the reason here; write it in
     root_cause, below)
   - checklist_ids (IDs of the checklist items it rests on: table IDs like DB-NET-08, or P<section>.<n> = n-th item of
     that principles.md section)
   - severity (provisional is fine: Critical/High/Medium/Low. The Arbiter makes the final decision)
   - summary (one sentence)
   - vulnerable_code (quote the actual code at the location. Do not summarize or paraphrase; paste the actual code fragment.
     Aim for at most about 15 lines. If the problem is that "a check does not exist", you may quote the surrounding code
     where the check should be; in that case too, if it exceeds 15 lines, show only the function signature + the line number
     where the check should go, and leave the detailed explanation to root_cause (stating clearly "what is missing" takes
     priority over the length limit). For a finding on the removed side of a diff (`-` lines), quote the code before
     removal (the diff context or the pre-change version). If it spans several files, quote each
     file separately)
   - root_cause (1–3 sentences. **Make the code the subject** (example: "This code does X, so Y happens") and
     explain technically what concretely is wrong. Distinguish it from failure_scenario below by its subject)
   - failure_scenario (1–3 sentences. **Make the attacker the subject** (example: "When an attacker sends X, Y"), and
     write the concrete input/operation → result, assuming root_cause. For vulnerabilities such as CSRF or missing
     authorization, where the content tends to be close to root_cause, you may divide them by writing in failure_scenario
     the specific information needed for reproduction, such as the actually reachable endpoint name and
     parameter names, and leaving the technical explanation of the reason to root_cause. Write it in a reproducible
     form, not as speculation)
   - fix_suggestion (required. For a finding that could be CONFIRMED, show the concrete fix in **unified diff format**
     (keep about 2–3 unchanged lines before and after as they are, prefix removed lines with `-` and added lines with `+`).
     Do not rewrite the whole of the same code as `vulnerable_code`; show only the lines that actually change with `-`/`+`
     (so the reader can see at a glance "what changed"). Code that is added wholesale (a newly created middleware
     function etc., where there is nothing to remove) may be expressed as a diff whose lines are all `+`
     (a legitimate form of unified diff). Example:
     ```diff
       app.use('/', authRoutes);
     - app.use('/', accountRoutes);
     + app.use('/', requireAuth, accountRoutes);
     ```
     You may settle for `needs-decision` only when the fix requires a decision outside the scope of this SKILL
     (example: the specification is unknown, so a hearing is needed), and state the reason. Do not use
     `needs-decision` merely to save time — the Blue Team treats `needs-decision` in `fix_suggestion_check` the same as
     an empty/vague suggestion and tries to make it concrete, so using it casually causes rework)
   - (only when the instructions pass you `references/design/design-fields.md`) the items in that file
   You may also include items you are not sure of, marked "needs verification". Cast a wide net without fearing
   over-detection (even if you keep the fields short, do not cut down the number of findings you pick up).
   Do not drop a finding because you could not try a CVE's PoC or it did not reproduce ("did not reproduce" may lower a finding only when you sent it to an input the app reads, confirmed observation of reach and impact with a positive control or code evidence, and kept a record. Otherwise it is "unverified").
   ````

   **Blue Team prompt outline**:
   ```text
   Your role is to verify the vulnerability findings produced by the Red Team. Spot false positives, and decide whether
   each is actually exploitable after checking the context in the real code (callers, middleware, existing sanitizing etc.).
   Red Team's list of findings: <Red Team output>
   Relevant code in the target repository: <the necessary range>
   (The above is the minimum range. If anything is missing, you may Read/Grep the callers, middleware and
   validation definitions yourself)

   For each finding, give your judgement with the following fixed fields (avoid long explanations; be concise):
   - verdict: one of the following
     - CONFIRMED: actually exploitable, or clearly fails the checklist
     - REFUTED: false positive (state the reason. Example: "already escaped by upstream middleware"). Do not use as
       a reason that it is fixed together with another finding's fix, or that part of the quoted range is off (judge by the lines that do apply)
     - PLAUSIBLE: exploitability cannot be ruled out, but additional information or human judgement is needed for certainty
   - evidence (1–3 sentences. Briefly, the context in the real code that is the reason for the verdict. It explains
     "why the verdict is what it is" and has a different role from vulnerable_code_check below — do not
     quote the same code at length twice)
   - vulnerable_code_check (required only for CONFIRMED/PLAUSIBLE. Actually read the file and check whether the
     `vulnerable_code` quoted by the Red Team matches the actual file content; if it differs, correct it to the
     actual code. If the diff adds a new file that does not yet exist in the repository, treat the diff content
     itself as "the actual file content" when comparing. For REFUTED, "omitted because REFUTED" is enough)
   - fix_suggestion_check (required only for CONFIRMED/PLAUSIBLE. Check whether the Red Team's `fix_suggestion` is
     appropriate in light of this repository's actual structure (existing libraries, middleware etc.), and
     if it is insufficient, reinforce it with more concrete fix code. Verify and reinforce it **as a unified diff with file
     headers and `@@ -line,count +line,count @@` (actual line numbers)**. If `fix_suggestion` is empty, vague,
     `needs-decision`, or not in diff format (still full code), try to replace it with implementable
     concrete code or rewrite it in diff format. Only if you still cannot write it may you keep
     `needs-decision`, with the reason. For REFUTED, "omitted because REFUTED" is enough.
     **Perform the following three checks explicitly and record the result as `pass`/`fail`** (for details see the
     "Strictness of the proposed-fix audit review" section. The Arbiter adopts this result as-is in 5e as the audit result
     for the "standard" strictness, so write it at a granularity that shows what was checked): (1) syntactic validity
     (no obvious syntax errors for the target language), (2) consistency with the existing code (it assumes
     libraries, middleware, variable names etc. that actually exist), (3) resolution of the vulnerability (if applied,
     it actually prevents the attack shown in `failure_scenario`))
   - needs_repro (optional. In one sentence, the input/path that needs reproduction. If none, `none`)
   - (same as above. Omit for REFUTED) the items in that file
   You are read-only and cannot run reproductions. Do not lower a verdict on the grounds that "it did not reproduce" (same conditions as for Red. If they are not met, it is "unverified").
   ```

   **Immediate persistence of results to files (saving context memory)**: When you receive the results of each of the
   Red Team and the Blue Team, the orchestrator does not keep accumulating the raw text in the conversation context;
   it immediately saves it outside the target repository (example: this session's scratchpad directory; if there is none,
   a temporary directory outside the target repository) as a per-category data file. **JSON Lines (append all
   categories to `findings-log.jsonl`, one finding per line) or plain text without Markdown headings is the
   recommended format**. In field verification (`web-security-checklist-workspace/context-mitigation-test/`,
   `iteration-3/`), files with a Markdown structure resembling a "findings report", with `#`/`##` headings +
   CWE/severity/attack scenario (`findings-<category name>.md` etc.), were observed both being rejected by the Write tool
   and not being rejected, which is considered non-deterministic behavior, whereas saving the same content as JSON Lines
   (`findings-log.jsonl`) or plain text (`.txt` without headings) has consistently succeeded in every run so far.
   For this reason (not because rejection is guaranteed, but simply as the more reliable format), **do not use**
   per-category Markdown report files.
   In file names, also avoid words that suggest a summary or report, such as "report" or "summary", and use names that look
   like data files. After saving, do not quote or mention the raw text again in the conversation context;
   leave only a short confirmation: "<category name> results saved (file: <path>)". If saving is
   rejected, follow the "do not work around a tool's rejection by other means" principle in "Principles common to all
   modes" (`references/core/common-principles.md`) (do not try to work around it with a Bash heredoc or similar), record
   that it was rejected, and, as a last resort, keep the results in the conversation context in the structured
   format above.


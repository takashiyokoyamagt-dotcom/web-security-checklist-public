# Mode 2/3 operations guide — resilience to interruptions in long multi-agent runs

> **This is not an instruction of SKILL.md itself.** It adds no rules to the procedures in SKILL.md;
> it is a collection of operational know-how for the orchestrator (the Agent that uses this skill)
> that helps when actually operating mode 2 and mode 3. It covers how to handle events caused by the
> execution platform (API usage limits, the state of the local machine, watchdogs, etc.) and is independent
> of the check items in `references/` and the criteria in SKILL.md.
> However, section 5 (mode 3 run checklist) contains summaries of rules in `references/` and recommendations,
> and is referred to from `references/core/agent-roles.md`.

Corresponding primary source:
`~/.claude/skills/web-security-checklist-workspace/iteration-2/verification-report.md`
(the "Events newly observed in Iteration 2" section and the "Recommendations" section)

---

## 1. Premise: in practice, the risk of interruption in modes 2/3 cannot be ignored

Mode 2 (audit review) and mode 3 (full audit) are multi-agent setups that start a Red Team and a Blue Team
(and, in mode 3, an Arbiter); mode 3 in particular can reach up to 22 agents with all 11 categories × Red/Blue.
At this scale, a run can take tens of minutes and consume hundreds of thousands of tokens, and the longer
the run, the more likely it is to be interrupted by external factors unrelated to the Agent's own processing
(constraints of the execution platform or changes in the state of the environment).

In the Iteration 2 verification run, a single mode 3 (full audit) run actually went through **4 interruptions and resumptions in total**.
This is not a design flaw of SKILL.md but a practical risk that comes with long, large multi-agent runs.
The orchestrator must operate on the premise that "interruptions can happen".

---

## 2. Seven failure patterns actually observed

(1)–(3) below are the breakdown of the 4 interruptions in total in the mode 3 (full audit) run above
(weekly API rate limit once, sleep twice, watchdog timeout once). (4) and (5) were each observed separately
in a mode 2 (eval2, PR review) run, and (6) in yet another mode 3 run; none of them is included in the
4 interruptions above. (7) is an event observed in the mode 3 trials on 2 real apps (run6,
section 43 of `docs/HISTORY.md`), and it is not included in the 4 interruptions above either. The stop of
run6's NodeGoat on the weekly usage limit (HTTP 429), added to (1), is not included in the 4 interruptions above either.

### (1) Reaching the weekly API rate limit

- **What happens**: while many Red/Blue Team subagents are running, the weekly API usage limit is
  reached and some subagents (on the Blue Team side in Iteration 2) stop partway through.
- **How to notice**: the Agent return value from a subagent indicates an error or a rate limit, or
  the agent becomes unresponsive and progress stops.
- **How to recover**: wait for the limit to be lifted, then restart only the stopped subagents. There is no
  need to redo everything from the start. Sort out which categories/agents are incomplete before resuming.
- **When the workers running in parallel all stopped at once (additional notes observed on run6's NodeGoat; HTTP 429)**: the weekly
  usage limit stopped 11 dedicated 5e audits (AUDIT5E) and 1 SCA-SYNTH, an interruption of about 1 hour 35 minutes (resumed on the user's
  "resume"). Add the following to the recovery above.
  - Symptoms: several workers that were running in parallel end with an error indicating HTTP 429 (usage limit). Workers that completed and
    workers that ended with no output are mixed.
  - Identifying the stopped workers: tell them apart by whether each worker's result file (for a 5e audit, per finding) exists (saved by the
    immediate file persistence in section 4). A worker with a result file has completed; do not discard its output and do not rerun it. Restart only
    the workers that have no result file and ended with the 429 error.
  - Waiting: you may wait, without starting restarts, until the usage limit is lifted. Wait for the user's instruction to resume, and do not
    restart repeatedly while waiting.
  - Recording: append each restarted worker to `delegation-log.jsonl` as a row with `fb:"retry"`, and write in `note` "stopped on the weekly usage limit
    (429) → restarted" (a resumption with `SendMessage` is, as before, 1 row with `n:0`). Write the times of the stop and the
    resumption in `run-log.txt`. In the report, write the stop and resumption (the number of stopped workers and of restarted workers) under the operational deviations in section 9,
    and note "includes an interruption (about X h Y min)" on the elapsed time in section 2.
  - Counting attempts: a start that stopped on 429 counts neither toward the "2 attempts in total" in the 5d supplement (unwritten items) of
    `references/pipeline/finding-5d-notes.md` nor toward the maximum of 3 rounds of 5e. Treat the restarted start as the same attempt/round as the stopped start.

### (2) Interruption by the local machine going to sleep

- **What happens**: the execution environment (local machine) goes to sleep, and the processing of the running session and
  subagents is interrupted.
- **How to notice**: time passes without progress being updated. There is an unnatural gap in the
  timestamps after the session resumes.
- **How to recover** (*this recovery procedure is general recommended practice with no measured record in the primary source*): wake the
  machine and resume the session. If a long mode 3 run is expected, telling the user beforehand
  "please do not let the machine sleep during the run" makes it easier to avoid the interruption itself.

### (3) Stream watchdog timeout

- **What happens**: the stream watchdog fires on the condition "no progress output for a certain time (about 600 seconds as measured in Iteration 2)",
  and the run is cut off as a timeout. A pattern not observed in Iteration 1 and
  newly confirmed in Iteration 2.
- **How to notice**: a subagent's processing continues for a long time with no output (scrutinizing a large file, detailed
  verification between Red/Blue, etc.), and then the session is suddenly treated as ended.
- **How to recover** (*this recovery procedure is general recommended practice with no measured record in the primary source*): instruct the
  subagent (agentId) to resume with `SendMessage`. The processing itself does not need to be redone;
  it can often continue from the previous state. For processing that is likely to produce no output for a long time (bulk
  scrutiny of large files, etc.), have it output interim progress where possible, and avoid processing silently for a long time.

### (4) Artifacts written to the wrong place because the scratch directory changed on resumption

> **This event was observed not in mode 3 (eval3) but in a mode 2 (eval2, PR review) run.**
> While (1)–(3) above are the breakdown of the 4 interruptions in total in the mode 3 (full audit) run, this (4) is a single
> observation in a separate mode 2 run and is not included in the number of mode 3 interruptions. However, a change of the scratch
> directory is a general event that can happen in both mode 2 and mode 3, so the preventive measures are
> still described as valid practice for both modes.

- **What happens**: after resuming from an interruption, a subagent's working directory (scratch directory) may differ
  from the one before the interruption. If artifacts are written with relative paths without noticing this, they end up in a
  temporary directory different from the absolute path originally specified.
- **How to notice**: artifacts generated after resuming are not found at the specified absolute path. Check whether
  files of the same name exist in another temporary directory.
- **How to recover**: confirm the correct output location (the absolute path originally specified), and have the orchestrator
  copy the artifacts written to the wrong place to the correct place manually. To prevent recurrence, when instructing a resumption, state the save
  path again as an absolute path (see also the next section, "Preventive operational practices").

### (5) A sub-orchestrator ends without waiting for its own child agents to complete

> **This event was newly observed in the mode 2 (eval2, PR review) run of Iteration 5.**
> Unlike the constraints of the execution platform such as (1)–(3) (rate limits, sleep, watchdogs),
> it differs from (1)–(4) in that it is a failure caused by the behavior of the orchestrator (the Agent itself).

- **What happens**: in a mode 2/3 run, a subagent (below, "sub-orchestrator";
  for example an agent entrusted with everything from starting the Blue Team to the Arbiter aggregation) may end its own turn
  as a normal end without waiting for the child agents it started itself (individual Blue Team category workers, etc.)
  to complete. If the child agents complete later in this state, their completion notifications
  reach **the orchestrator further up (the top-level session, or another intermediate orchestrator) directly**
  (instead of the sub-orchestrator that should have received them). The sub-orchestrator that was going to
  persist the child agents' results has already ended, so if nothing is done, those results are
  lost without being saved by anyone.
- **How to notice**: the starter (parent) of the sub-orchestrator receives, "after" the completion notification from that sub-orchestrator,
  another task-notification it does not recognize (for example, the completion notification of an agent such as "Blue Team ○○" that
  it does not remember starting directly). This means the notification of a grandchild-generation agent started by that
  sub-orchestrator has lost its destination and reached you (the grandparent generation).
- **How to recover**: the orchestrator that receives the grandchild generation's completion notification saves its contents **immediately**
  to the corresponding intermediate data file (following the principle of "immediate file persistence per category"
  in section 4 of `docs/OPERATIONS.md`). This takes priority over waiting for other subagents to complete, considering the next instruction, and so on.
  After saving, start a new agent responsible only for the remaining work (the follow-up processing the sub-orchestrator should have done, such as the Arbiter aggregation),
  and hand over stating explicitly: "the target data has already been persisted, so just reread it;
  the Red/Blue Teams themselves need not be rerun". A rerun of the whole is not needed.
- **Prevention**: stating in the instructions that start a sub-orchestrator "do not end your own turn until you have received
  the completion notifications of all the child agents you started (Blue Team, etc.) and finished persisting their results"
  may reduce the occurrence of this failure itself (a preventive measure not verified as of Iteration 5).

### (6) A background run of heredoc + loop loses its stdin pipe during a long idle period and stops

> **This event was observed in a mode 3 (full audit) run, during the batch CVSS scoring (bulk scoring of about 34 CVSS vectors
> with `scripts/calculate_cvss.py`).** It is not part of the breakdown of the 4
> interruptions in total like (1)–(3), and differs in mode and situation from both (4) and (5); it is an independent single observation.
> There are not multiple measured records in the primary source, so the following recovery procedure falls under (*this recovery procedure is
> general recommended practice with no measured record in the primary source*).

- **What happens**: a multi-line batch process that used a heredoc (`cat > file <<'EOF' ... EOF`) in the Bash tool to
  write an input data file and then, in the same call, looped while reading that file (passing each line to the script in turn)
  was switched to a background run because it exceeded the inline timeout. The session then went idle for several hours
  (equivalent to a pause of the execution environment), and when the output file was checked after resuming,
  it was still 0 bytes although far more than the expected time had passed.
  `ps aux` showed that the heredoc `cat` process (a bare `cat` with no arguments, whose parent was the backgrounded
  eval shell) was still alive without consuming CPU, stuck waiting for stdin input. The heredoc's
  stdin wiring had stopped working across the long idle period/pause, and it had not progressed at all beyond
  the very first step of writing the input file (the `python3 calculate_cvss.py` that should have been called in the loop
  had never been started). The background task was finally reported as
  `status: failed` (exit code 1) only after the process was killed manually.
- **How to notice**: the size and contents of the output file of a command run in the background are still 0 bytes/empty
  long after the expected time. Checking the process with `ps aux` shows `cat` (the body of the heredoc) alive with
  CPU usage near 0, and not a single process of the command that should have been started after it (here
  `python3`).
- **How to recover** (*this recovery procedure is general recommended practice with no measured record in the primary source*): end the stuck
  `cat` process and its parent backgrounded shell process with `kill -9`, and rerun the same
  logic. When rerunning, instead of packing a multi-line construct such as heredoc + loop into one background Bash
  call, either (a) keep it to a range that completes quickly and avoid backgrounding altogether, or
  (b) separate creating the input file into the Write tool, which does not go through a shell pipe, and move only the execution loop into a separate simple
  Bash call. Also, if the session may have gone through a long idle period/pause,
  do not assume a background command is really progressing; check with `ps` that the process is alive and consuming CPU,
  and if there is no output at all for the elapsed time, rerun promptly.

### (7) Hitting the limit on the number of subagents that can run at once

> **This event was observed in mode 3 of run6 (NodeGoat, RealWorld Express).** It is the case behind
> "wait at the concurrency limit" in section 5, and is caused by a constraint of the execution environment.

- **What happens**: the execution environment has a limit on the number of subagents running at once (20 in run6's environment).
  An attempt to start beyond the limit is refused with "Concurrent subagent limit reached. You can run 20 subagents at once.
  Do not retry.". In run6, it was hit when starting the dedicated 5e audits both on NodeGoat (33 5e targets) and on RealWorld (28 agents).
- **How to notice**: the Agent start is refused with this message, and that worker has not been started.
- **How to recover**: do not put the refused start into a retry loop (the message also asks not to retry).
  Wait for the completion notifications of the running workers, save each completed result per worker (immediate file persistence in section 4), and then
  start as many as there are free slots, one at a time. On run6's RealWorld, the first wave of 20 agents was started, and the 8 agents of the second wave were
  started one at a time as the first wave completed. You may also split the first wave into a number below the limit from the start.
- **How to record**: in `delegation-log.jsonl`, append the sequentially started workers as 1 row per start (`n:1`), or
  as 1 row for those of the same role (`n` is the number of agents; run6's RealWorld put the 8 agents of the second wave in 1 row), and write in `note`
  "started sequentially because of the concurrency limit" (`fb` stays `none`; a refusal by the limit is not a retry). A refused start was
  never actually started, so count it neither in `n` nor in the delegated-agent record in section 2 of the report.

---

## 3. Preventive operational practices for the orchestrator

- **Save intermediate artifacts at key points**: in a long task like mode 3, do not wait for the results of all categories
  and save them all at once; save intermediate artifacts
  (process-notes.md, etc.) at key points such as per category or when the Red Team completes. Even if an interruption happens, you can resume without losing the results up to that point.
- **State the save path as an absolute path every time, without omission**: in both instructions to subagents and instructions on resumption,
  state the save location of artifacts as an absolute path every time, not as a relative path or a vague reference such as "the directory from before".
  Assume that the scratch directory can change after resuming (countermeasure for (4) above).
- **Resume with SendMessage, specifying the target agentId**: when a subagent stops, before rerunning everything,
  first consider whether you can instruct the stopped subagent to resume with `SendMessage`.
  This is often more efficient than a full rerun in both cost and time.
- **Take stock of incomplete agents before resuming**: before resuming, sort out which categories/agents had
  completed and which had not at the time of the interruption. This prevents double runs and omissions.
- **Always present the scale before starting**: as stated in "Principles common to all modes" in `references/core/common-principles.md`, before starting mode 2/3,
  tell the user in a sentence the number of agents and the approximate time required. Since the risk of interruption rises with longer runs,
  in mode 3 in particular, also telling the user that "interruptions and resumptions can happen" helps the user
  prepare.
- **After resuming, always recheck where the artifacts are stored**: in a run that went through an interruption and resumption, before presenting the final artifacts to
  the user, do not skip the extra step of checking that the save location matches the absolute path originally specified.
- **Do not make background Bash depend on a stdin pipe that stays open for a long time, such as a heredoc**: create input files
  with the Write tool, not a heredoc, and separate the execution loop into a separate simple Bash call. Do not assume that a background command
  that may have gone through a long idle period or sleep is in progress; check with `ps` that the
  process is alive and consuming CPU, and if there is no output at all for the elapsed time, rerun promptly (countermeasure for (6) above).

---

## 4. Saving context memory

> This too is operational know-how that supplements the instructions of SKILL.md itself. The detailed procedures and wording are in the
> corresponding places (the outline of the Red Team/Blue Team prompts, the "immediate file persistence of results" section, the batch processing of mode 3 step 1)
> of `references/modes/mode2-audit-review.md`, `references/pipeline/finding-pipeline.md` (step 3), `references/pipeline/finding-arbiter.md` (steps 4, 5a and 5b), `references/pipeline/finding-5c.md` (5c), `references/pipeline/finding-final.md` (5d–5f), `references/modes/mode3-full-audit.md` (steps 0–4), `references/modes/mode3-report.md`, `references/modes/mode3-html.md` and `references/modes/mode3-by-source.md` (steps 5–7).
> Here, the overall design and its reasons are summarized briefly.

### Why this design

In mode 2 and mode 3, a naive implementation piles the finding text returned by the Red Team/Blue Team subagents
directly onto the orchestrator's conversation context. Mode 3 has up to 22 agents, and
the output of one agent can be thousands to ten thousand characters as measured, so piling it up like this risks squeezing
the context in a long session. On the other hand, this execution environment has a guard that refuses tool writes
(a message such as "Subagents should return findings as text, not write report files"),
which tends to prevent subagents from saving results to files. Therefore the policy chosen
was not "accumulate in the conversation context" but "the orchestrator uses external files as a memory area".
The aim is to reduce context consumption without losing content; the purpose is not to cut the number of findings or their
bases.

### Key points of the design

1. **Structured output**: limit Red Team/Blue Team findings to fixed fields such as `file/line, category, severity, summary,
   vulnerable_code, root_cause, failure_scenario, fix_suggestion` (Red Team side) /
   `verdict, evidence, vulnerable_code_check, fix_suggestion_check` (Blue Team side),
   and avoid long background explanations. The purpose is to express the same amount of information in fewer characters;
   facts, bases and concrete scenarios are not cut. However, `vulnerable_code` and `fix_suggestion` are
   exception fields that cannot be compressed because they quote actual code (see the "Structured output" section of `references/pipeline/finding-pipeline.md`),
   and with them the volume per finding is larger than in the old format. That makes it all the more necessary to apply
   the immediate persistence and batch processing in the next items thoroughly. Where the `ReportFindings` tool is available, always follow
   its field structure.
2. **Immediate file persistence per category**: when the orchestrator receives Red/Blue Team results, it
   immediately saves the raw text, outside the target repository (the session's scratchpad directory, etc.),
   as a per-category data file. **Use JSON Lines (appending 1 finding per line to `findings-log.jsonl`, etc.)
   or plain text without Markdown headings as the format**. In field verification
   (`web-security-checklist-workspace/context-mitigation-test/`, `iteration-3/`),
   files with a Markdown structure that looks like a "findings report", with `#`/`##` headings plus CWE/severity/attack scenario,
   were observed both to be refused and not to be refused, which is considered **non-deterministic behavior**
   (sections 9–10 of `docs/HISTORY.md`), whereas JSON Lines has succeeded consistently throughout the runs so far.
   For this reason, JSON Lines continues to be recommended for per-category intermediate data (not on the grounds of a guaranteed
   refusal of Markdown, but simply as the more reliable format). For file names too, avoid words such as "report" or "summary"
   that suggest a summary or report, and use names that look like data files.
   After saving, do not quote the raw text again in the conversation context; leave only a short confirmation
   "saved (file: ...)". If saving is refused, follow, as noted at the top of this document, the principle
   "if a tool refuses, do not work around it by other means" in `references/core/common-principles.md`: do not take workarounds (a Bash heredoc, etc.),
   record the fact of the refusal, and, as a last resort, keep the content in the conversation context in the structured format.
3. **Batch processing in mode 3**: start the Red Team for all categories together in the same turn to keep up speed,
   and process the Blue Team onward (start → receive results → save to file) in batches of about 3–4 categories in order.
   By finishing one batch before moving to the next, the amount of raw text in the orchestrator's context
   at the same time is kept to one batch's worth rather than all categories. In mode 2 too, when there are many categories,
   such as 5 or more, the same batch processing is recommended.

   **Persist Blue Team results individually, with top priority, even within a batch (lesson learned in Iteration 4)**:
   when you receive the completion notification of a Blue Team subagent, do not wait for the other agents in the same batch to complete
   and save them together; **every time you receive one agent's result, save it to a file before any other work
   (deciding whether to start the next batch, waiting for other agents to complete, etc.)**.
   In the Iteration 4 mode 3 run, although the completion notifications of all of batch 1 (4 categories) had been received,
   the orchestrator's session itself was lost in a long interruption (presumably the execution environment going to sleep, etc.; more than 19 hours
   without response), and only 1 category's worth had been persisted to a file; this actually
   happened (fortunately, the other 3 categories could be restored manually from the conversation history, but this was a recovery that relied on luck,
   not a permanent countermeasure). The practice "wait for all agents in a batch to complete and then save them together"
   is a design that carries a larger loss risk than one agent's worth against an interruption of the orchestrator,
   so avoid it.
4. **Reconstruction from log files**: for the Arbiter's aggregation and the creation of the final report, do not rely on the memory of the conversation context;
   reread the saved data files with the `Read` tool and integrate them. This way, even if the run becomes long
   and the harness's automatic summarization (context compression) occurs, all findings remain without loss
   in the memory area of external files. This also fits well with the preparation for interruption and resumption described in "1. Premise" to "3. Preventive operational practices" above
   (saving intermediate artifacts at absolute paths), and is an extension of the same idea (treating external files as a reliable memory area).
5. **Finish the sort by severity (fixing the final numbers) before writing the content**: when handling about 26 findings,
   if writing 5d (multi-layer explanations), 5e (audit review of proposed fixes) and 5f (CVSS metric rationale) is split into batches ×
   subagents, finish the sort by severity based on the CVSS scoring (= fixing the final report numbers)
   before the content writing of all batches. If the content writing is split up in parallel first, nobody can know the
   final numbers at the time of the run, so cross-references between findings (mentions in the body, the "number in the integrated report"
   column of the by-source report) risk breaking down semantically (for a case that actually happened, see section 23 of `docs/HISTORY.md`).
   It is recommended to finish the CVSS scoring (= the basis of the sort) for all findings first, embed the fixed final numbers in each batch's prompt,
   and then have the content written.
6. **Apply the same principle to the Arbiter's own 5d/5e/5f writing and the assembly of the final report**: items
   1–5 so far mainly concerned Red/Blue Team results, but the "immediate file persistence" principle applies equally to the content
   the Arbiter itself writes for 5d (multi-layer explanation fields), 5e (audit review of proposed fixes) and 5f (metric rationale of the CVSS risk
   analysis) (see the corresponding place in step 3 of `references/modes/mode3-full-audit.md`). Even when the writing of 5d/section 6
   is split into batches and delegated to subagents, in this execution environment subagents cannot save directly to files
   (the guard constraint described in "Why this design" at the top of this section),
   so the written results come back once into the conversation context as return values to the orchestrator. As soon as they are
   received, persist them to a file before any other work, and from then on do not quote them again in the conversation context.
   Also, in large runs where the number of adopted findings exceeds about 20–30, it is recommended to switch the creation of the final report in mode 3 step 5
   itself from the Arbiter writing a large amount of Markdown as running text to preparing a script that reads the persisted finding
   data and the CVSS scoring result file and assembles the report file directly
   (see the same place in step 3 of `references/modes/mode3-full-audit.md`). In an actual mode 3 run of about 34 findings
   (target `evals/sample-vulnerable-app`), because there was no explicit rule for this choice,
   the orchestrator had to make an ad hoc scope reduction on its own judgement, writing only the 7 Critical/High findings at the normal length
   and the remaining 27 in a simplified one-paragraph form;
   this is the motivation for adding this item (for details see section 24 of `docs/HISTORY.md`). (*Note that this recommendation is a single proposal newly added in this
   investigation, not knowledge repeatedly verified across several iterations like the other items.*)

7. **CVSS decision record (cvss-decisions.jsonl)**: right after a 5f decision, append a work-memo row to the same save location as `findings-log.jsonl` (do not quote it again in the conversation). It is a two-stage write in which a confirmed row is appended after running the script and the alternative; because it is append-only, it stays valid up to where it got even if interrupted. On resumption, missing rows can be detected by matching against the number of headings in section 5 of the report. When delegating to subagents, append the returned JSON Lines unmodified right after receiving them; running the script and appending to cvss-raw-output.jsonl are always done by the orchestrator. About 1.2–1.3 KB per finding. Append with `check_cvss_decisions.py --append` / `--append-raw` (every row gets `seq` and `ts`; do not write times by hand), and append after every decision. If an append is refused, do not work around it; report "decision record not created (reason)".

---

## 5. Mode 3 run checklist

> A collection of run-time cautions that were individually missed in the third-party acceptance check of run4 (section 40 of `docs/HISTORY.md`). Some are summaries of rules in `references/`; the others are operational recommendations from run4 (each item is marked "rule" or "recommendation").

- **Check dependency versions before instructing (recommendation)**: before instructing a delegate (WRITER, BUILDER, etc.) on the version of a dependency package, check the latest stable version and the main breaking changes (in run4, `express-rate-limit ^7` was instructed, which produced a proposed fix whose limit could be bypassed by changing the IPv6 address).
- **Record every delegation (rule)**: every time an Agent is started, append to `delegation-log.jsonl`, and record a resumption of a stopped agent with `SendMessage` as `n:0` (format: "Delegation record" in `references/core/agent-roles.md`).
- **Write permissions in the brief (rule)**: state in the brief whether BUILDER and others may write, use the network, or run install scripts, and write it in section 2 of the report. If the brief's scope is exceeded, write it under the operational deviations in section 9.
- **Leave gate passes and times (recommendation)**: in the run-log (`run-log.txt`, the record of the run's progress kept in the same save location as `findings-log.jsonl`), record a `GATE-TOKEN:` line when each gate G1–G7 is passed (especially G6 and G7, which are easy to miss), with a time on each line. The run-log is also where a delegate's `deviations:` other than "none" is transcribed (rule; "Execution constraints" in `references/core/agent-roles.md`).
- **Save the instructions to auditors**: save the full text of the instructions given to the independent audit of the integrated fix, per round, to `prompts/` in the same save location as the report (rule; 5c supplement 2 of `references/pipeline/finding-5c.md`). Save the instructions given to the individual dedicated 5e audits in the same way (recommendation).
- **Keep to the retry limit (rule)**: when the 5d writing is stopped by a safety classifier, allow up to 2 attempts in total per finding (how to count: 5d supplement (unwritten items) of `references/pipeline/finding-5d-notes.md`), and do not retry with repeated rewordings.
- **Wait at the concurrency limit (recommendation)**: when you hit the limit on the number of Agents that can run at once (environment-dependent; 20 in the run4 and run6 environments), do not retry the refused start; wait for completions and start one at a time as slots free up (section 2 (7); record in `note` of `delegation-log.jsonl`: "started sequentially because of the concurrency limit").
- **Identify workers stopped by the usage limit (HTTP 429) by whether a result file exists, and restart them (recommendation)**: do not discard completed output; restart only the stopped workers, and you may wait for the usage limit to be lifted and for the user's instruction to resume before resuming. Record `fb:"retry"` in `delegation-log.jsonl` and the times of the stop and resumption in `run-log.txt`, and write the interruption in section 9 and in the elapsed time in section 2 of the report (section 2 (1)).
- **Check artifacts for leaked secret values (rule)**: after creating the report, the by-source reports, the HTML (including the versions before saving), the files passed to the Artifact, the saved jsonl files (`cvss-decisions.jsonl`, etc.), `epss-kev.json` and the delegation briefs, confirm `RESULT: OK` with `python3 scripts/check_secret_leak.py --source <target repository> --outputs <work directory> --outputs <artifact save location>` before publishing the Artifact and after step 7 (files before they are copied to the save location are in the work directory and files after the copy are in the save location, so pass `--outputs` twice to scan both. Include the result line in the "Tools used" field of section 2 and in the final answer. There is a case where an HTML generation script embedded finding data before masking and a secret value from a configuration file appeared in plaintext in the HTML version. Step 5 of `references/modes/mode3-report.md`).
- **Run the check of the sources' latest versions and check dates (rule)**: in step 0 (step 1 in mode 2), run `python3 scripts/check_sources.py --offline --brief` once (no network access; if a source's check date is older than 6 months, report it in one line and continue), and in mode 3, at the end (just before the report is finalized), run `python3 scripts/check_sources.py` (A + B) once and write the result in section 2 and in the final answer (`references/sources/source-versions.md`). The deadline for the whole run, `--deadline` (default 90 seconds), is shorter than the Bash tool's default timeout (120 seconds), so even if the network stalls, the remaining sources come back as "could not be checked (overall time limit)". The GitHub API allows 60 unauthenticated requests per hour, and one run of A uses 2 (ASVS and Cheat Sheet), so do not run it many times within the same hour. When a rate limit gives "could not be checked", wait for the recovery time or write the reason in section 2 of the report (do not use a token). In an environment with no network, use `--offline`; A is "not checked" and only B is evaluated. Exit codes 10 (differences) and 11 (check dates only are old) are warnings and do not stop the audit.
- **Match the references in the body (rule)**: after writing out the integrated report (also the report saved in mode 2), before completing the save, run `python3 scripts/check_refs.py --report <report> --repo <target>` (in mode 2, the tree after the diff is applied; if there is an integrated fix, also `--extra-root <after/>`), fix the NGs (file does not exist, line exceeds the file's line count) and reach rc0. Check WARNs (suspected line number shift) by eye, matching the body against the actual files (correct references can also give WARN, so do not mechanically replace them with the line shown). For a report that refers to dependency internals, running it on a target with the dependencies installed gives no "unresolved" WARN. The body of the rule is the 5d supplement (matching references in the body) of `references/pipeline/finding-final.md`.
- **Record the CVSS preconditions (rule)**: write `prem` (presence or absence and the basis of each of the 6 preconditions a–f) for each finding in the decision record, and for preconditions that are "yes" or "unknown", write how they are reflected in the rationale of the affected metric in the form given in `references/cvss/cvss-checks.md` (`前提(a): …` in a Japanese report). In new runs, pass `--require-prem` to `check_cvss_decisions.py` ("Checking preconditions" in `references/cvss/cvss-checks.md`).
- **Cross-reference findings at the same location (rule)**: for pairs of findings that were not merged in 5b but whose line ranges overlap, do not merge them; record them as `same-location` (legacy value `同一箇所`) in the reference table of `5b-pair-table.md` (if `findings-log.jsonl` exists, list them with `check_5b_clique.py … --findings findings-log.jsonl --emit-same` and paste them), and write the other finding's number and the distinct defect in the "Explanation of the fix" of both (5b supplement 4 of `references/pipeline/finding-5c.md`; the unit of dependency findings: "Finding units by root cause" in `references/checklists/dependency-sca.md`).

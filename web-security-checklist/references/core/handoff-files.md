# Handing over results in files and assembling report sections 5 and 6 (mode 3)

This file is `Read` at gate G1 together with `references/core/agent-roles.md`. It applies to RED, BLUE, CVSS-JUDGE and WRITER in mode 3. This file takes precedence over "return results as the return value / persist them after receipt" in the other reference files, and over how the tables of 5b and 5c are built.

## 1. Before launch

1. Create `out/` in the save location (the same as `findings-log.jsonl`; outside the target repository).
2. Record the state of the target: `python3 scripts/check_handoff.py --snapshot <target> --save <save location>/target-snapshot.json`
3. Output file names: `out/red-NN.jsonl`, `out/blue-NN.jsonl` (NN is the category's section number in principles.md), `out/judge-K.jsonl`, `out/writer-K.jsonl` (K is the batch number). For the keys, write what `check_handoff.py --schema <role>` shows into the instructions.
4. Category names: wherever a category is recorded (the RED/BLUE `category` field, the `cat` key of `cvss-decisions.jsonl`), write exactly the heading name of `references/checklists/principles.md` (e.g. `Authentication`, `Business Logic & API`): no number, subcategory ("Authentication / user enumeration"), translation or added parenthesis; separate several with `, ` and put details in the other fields. The report scripts match categories by this name (report section 3, the `OWASP_API` and `NIST_800_63B` tags). Say so in the instructions.

## 2. Execution constraints in the instructions

Attach the execution constraints of `agent-roles.md` with the "read-only" item replaced by the following 2 items (shell permissions unchanged).

````text
- Write one file only: write the resulting JSON Lines with the Write tool to `<absolute path of the output file>` once only (new file). Do not create, edit or delete any other file (Edit, redirection, heredoc, sed -i, git checkout/apply/commit and package installation are also prohibited). If the write is refused, do not work around it; return `written: refused` and the JSON Lines as the return value.
- The return value consists of the following lines only (do not include the content): `written: <file name> (or refused)`, `count: N`, `suspected-injection: …`, `deviations: …`. Do not put `suspected-injection:` or `deviations:` in the file.
- Write all prose values in {report_lang}; keep code, identifiers and quoted evidence unchanged.
````

Give BLUE the path of the corresponding RED output file as input (do not paste RED's return value into the instructions). Give CVSS-JUDGE and WRITER the path of their packet view `judge-in/batch-K.md` / `writer-in/batch-K.md` (made by `make_packets.py`: the items of `batch-K.jsonl` laid out for the Read tool), not the `.jsonl`.

## 3. Checks after receipt (every time)

`python3 scripts/check_handoff.py --check --target <target> --snapshot <save location>/target-snapshot.json --out <output file> --role red|blue|judge|writer --mask-file <additional secret values (5.2)>`

- It masks secret values in the output file (`<masked>`). If `RESULT: OK`, the output file is authoritative; do not quote it in the conversation.
- On `RESULT: NG`, stop and report to the user; do not fix or transcribe it by hand. Only for RED's `beyond end of file` and `checklist_ids` (before BLUE) and WRITER's and CVSS-JUDGE's `must be` (wrong type), resume once with `SendMessage`, show the NG lines and have it rewrite the same file (have RED re-read one file at a time). Pass every NG line of the check verbatim in that one message: do not cut the check's output with `tail`, `head` or similar, and do not summarize it (a second resume because lines were cut is a deviation).
- After all RED and BLUE results have been received and gate G3 has been passed, run `python3 scripts/aggregate_findings.py --work <save location> --target <target> --mask-file <same>` once. It creates `findings-log.jsonl`, `5b-pair-table.md`, `members.json` and `5c-components.txt` (write no scripts for aggregation, 5b or 5c); rc1 is NG.
- Do not read the bodies of the bundled scripts (inputs and outputs: this document and `--help`).
- If `written: refused`, save the JSON Lines of the return value unmodified under the same file name and run the same check.
- Append CVSS-JUDGE's output as is with `check_cvss_decisions.py --append <output file>` (memo lines. The reasons lines are used to build `findings.jsonl`).

## 4. WRITER's output keys

Do not have WRITER read `synth-out.jsonl` (the final proposed fixes and new items are in the packet's `synth`). In WRITER's instructions, specify one JSON line per finding with the following keys (corresponding to the fields of `finding-final.md` 5d): `id` (working ID), `short_summary`, `summary`, `plain`, `tech`, `code_ranges` (array of `"file:start-end"`; at most 3 ranges, each within 15 lines. The script reads the relevant code from the target, so do not have it quote code), `annot` (array of strings; 1 element = 1 bullet), `scenario`, `fix_expl`, `residual` (same form; `[]` if none), `intent`, `behavior`, `compat` (`①`, `②`, `③`, `②③`, `①③`), `compat_note`, `design_conflict` (`yes` / `no`), `design_refs`, `review` (only for findings whose proposed fix is `needs-decision`; empty for others), `alts` (array of `[option name, content, advantages, disadvantages, possibility of regression, recommendation]`), `alts_note`, `audit_method`, `audit_verdict`, `audit_evidence`.

## 5. findings.jsonl and assembling sections 5 and 6

1. After the final numbers are fixed, create `findings.jsonl` (1 finding = 1 line) and `sources.json` with `python3 scripts/build_findings.py --work <save location> --sources <5a tags; JSON> --target <target> --mask-file <same>` (if there is an integrated diff, `--integrated`, `--base`, `--base-audit`, `--not-merged`). Do not write scripts and do not transcribe (inputs: its `--help`). `fix` is SYNTH's diff (if none, BLUE's finalized diff); findings that carry the integrated diff use the integrated diff, and `audit` is written by the Arbiter from the result of checking the integrated diff (`--base-audit`). Do not cut individual findings' diffs out of the integrated diff.
2. Run `python3 scripts/render_findings_s56.py <save location>/findings.jsonl --target <target> --mask-file <additional secret values> --lang <report_lang> --out <work directory>/s56.md`. Secret values in the target's settings files and the quoted secret literals in its source code (same rules as `check_secret_leak.py`) automatically become `<masked>`, but other values are not collected, so always pass `<additional secret values>` (the same file as `check_secret_leak.py --extra-file`; one value per line; placed outside the work directory and the save location; an empty file if there are none). Missing required keys stop with `error:`.
3. Create the by-source reports (step 7) first, then create the integrated report with `python3 scripts/assemble_report.py --work <save location> --prose <prose JSON> --out <report> --by-source-dir <save location> --sca-raw <SCA output> --lang <report_lang>`, and the HTML with `render_html.py --work … --report <report> --target … --mask-file … --lang <report_lang> --out …`. The Arbiter writes only the prose (keys: see the description of `assemble_report.py`) into the JSON, in {report_lang}, and does not write tables, counts or sections 5 and 6. To fix something, fix the data or the prose and run again.
4. The count verification in `mode3-report.md` and each checker (`check_cvss_decisions.py --report` etc.) are run against the assembled final report.

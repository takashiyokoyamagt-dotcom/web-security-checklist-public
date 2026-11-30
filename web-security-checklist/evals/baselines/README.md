# Baselines (evals/baselines/)

This directory holds reference values for checking, after you change the skill's scripts or rules, that results have not changed unintentionally.
All of them are measurement records, not rules. Do not let agents that perform audits read them (see "What audit agents must not read" in `../README.md`).

| File                                     | Contents                                                                                                                                      |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `checker-results.expected.txt`           | Summary of each script's `--self-test` and of the results of `check_cvss_decisions.py`, `check_5b_clique.py` and `check_refs.py` on the artifacts of past mode-3 runs (mini-smoke-3, run4) |
| `sca-sample-vulnerable-app.expected.txt` | The `npm audit` summary line for `sample-vulnerable-app` and the list of package names and severities                                         |

## How to read checker-results.expected.txt

- Sections are separated by `## <check name>` lines; under each are the summary lines of that check (`RESULT:`, `NG` and `WARN` lines, the last line of a self-test, and the exit code `rc=` of `check_5b_clique.py`). The first 6 lines, which start with `#` and a space, are a description (excluded from the comparison).
- The artifacts are in the repository's `web-security-checklist-workspace/{mini-smoke-3,run4}/outputs/` (sections 35 and 40 of `docs/HISTORY.md`). They are not in the skill directory (the reports are large and would add to the lint targets). If you move only the skill directory elsewhere, you must take these two `outputs/` directories along, or nothing can be matched.
- The recorded WARNs (rev of confirmed rows, sentence-level reuse, A-5, writing style) are left over from the rules at the time the artifacts were produced, and are output while `RESULT: OK` stays. In the comparison, a line added, a line removed or a changed `RESULT` all count as differences; check whether each comes from an intended change.
- The self-test lines (number of breakage cases, etc.) change when a check is added to a script. If the difference is intended, update this file.

The output of the following, run in bash from the repository root, matches the body of the file excluding the first 6 description lines that start with `#` and a space and the 1 blank line that follows them.

```bash
cd web-security-checklist
echo "## docs integrity"
python3 scripts/check_docs_integrity.py 2>&1 | grep -E "^RESULT|^NG|^WARN" | head -5
for s in check_cvss_decisions check_5b_clique check_docs_integrity calculate_cvss fetch_epss_kev make_idmap locate_snippet check_sources check_refs; do
  echo "## $s --self-test"
  python3 scripts/$s.py --self-test 2>&1 | tail -1
done
for r in mini-smoke-3 run4; do
  O=../web-security-checklist-workspace/$r/outputs
  IDMAP=()
  [ "$r" = run4 ] && IDMAP=(--idmap "$O/idmap.json")
  echo "## $r check_cvss_decisions --final --strict --report"
  python3 scripts/check_cvss_decisions.py --final --strict --decisions "$O/cvss-decisions.jsonl" \
    --raw "$O/cvss-raw-output.jsonl" --report "$O/security-audit-report.md" ${IDMAP[@]+"${IDMAP[@]}"} \
    --mapping "$O/temp-id-final-number-mapping.tsv" 2>&1 | grep -E "^RESULT|^NG|WARN" | head -8
  echo "## $r check_5b_clique --report"
  python3 scripts/check_5b_clique.py "$O/5b-pair-table.md" "$O/temp-id-final-number-mapping.tsv" \
    --report "$O/security-audit-report.md" 2>&1 | grep -vE "^WARN: .*temp ID not in the mapping" | tail -6
  echo "rc=${PIPESTATUS[0]}"
  T=evals/mini-vulnerable-app
  [ "$r" = run4 ] && T=evals/sample-vulnerable-app
  echo "## $r check_refs"
  python3 scripts/check_refs.py --report "$O/security-audit-report.md" --repo "$T" 2>&1 | grep -E "^RESULT|^NG|^[0-9]+ reference"
done
```

The mini-smoke-3 record has no `idmap.json`, so `--idmap` is not passed. The target of `check_refs.py` is `evals/mini-vulnerable-app` for mini-smoke-3 and `evals/sample-vulnerable-app` for run4 (both the original directories, with no dependencies installed). The run4 report refers to dependency internals (`verify.js`, etc.), so an "unresolved" WARN is printed for each such path (the count appears as "unresolved" in the references summary line, so the WARN lines are excluded from the comparison). The `check_5b_clique.py` WARN "temp ID not in the mapping" is printed once for each pair that contains the temporary ID of a work item that could not be written in run4 (unwritten item U1, which has no final number) (42 lines); it is excluded because there are so many.

The baseline was re-measured on 2026-11-27 for the English edition (the scripts' console messages are English; the two `grep` patterns above match the English messages). Quoted report text (Japanese reports of these runs) stays in Japanese inside the messages. The NG "section 1 lacks ... 0.0 (None) ..." of both runs comes from the 0.0 (None) note check added after the artifacts were produced; the scripts on main (4602097) give the same NG, so it is recorded as the expected result.

## How to read sca-sample-vulnerable-app.expected.txt

- It is the result of running `npm audit` (the `vulnerabilities` of `--json`) in a copy on which `npm ci` was run with `bash evals/setup-evals.sh <copy destination>`. The measurement date and the npm and Node.js versions are at the top.
- The lockfile pins the versions, so a change in the counts means either a regression in the SCA procedure or an update of npm's vulnerability database (advisories added or withdrawn, severities changed). In the latter case, update this file with a new date.
- The `npm audit --audit-level=high` that `scripts/run_sca_scan.sh` runs prints the same summary line (`--audit-level` changes only the exit code).

---
name: web-security-checklist
description: >-
  Web application security checklist for VS Code Copilot Chat (IPA "How to Secure Your Web Site", OWASP ASVS,
  OWASP Cheat Sheet Series, CWE Top25, OWASP Top 10:2025, SCA of dependencies). When newly implementing or adding
  code for web application login, DB operations, APIs, file uploads and the like, confirm with the user and then
  generate it following the checklist (mode 1). When asked to check the security of existing code or a diff, give
  advice as a "quick check", which is not a multi-agent audit (mode 2 is not yet confirmed in this environment;
  mode 3 is not provided). Use it for requests about web application code such as "run a security check",
  "see if there are vulnerabilities" or "build it with a secure implementation".
---

# Web application security checklist (VS Code Copilot Chat edition)

This file is `adapters/copilot/vscode/SKILL-copilot.md` put in place of `SKILL.md` for Copilot. The body of the criteria is in `references/` in the same folder. The only differences from the Claude Code edition are the modes provided and how unavailable tools are handled.

## Scope provided

| Request | Handling in this environment |
| --- | --- |
| Writing new code, adding a feature | Mode 1 (below) |
| Checking a diff, a PR or existing code | "Quick check" (below). Mode 2 is not provided because it has not been checked live |
| Full audit of the whole repository, creating a report | Not provided (the Red/Blue separation by subagents has not been confirmed). Point to mode 3 in Claude Code |

When in doubt, ask in the chat which handling the user wants and wait for the answer (do not decide silently).

Write prose (answers, code comments, findings) in `report_lang`: the language of the user's request unless the user says otherwise.

## Before use

1. Read `references/checklists/principles.md`. If the code handles a DB, also read `references/checklists/database/_index.md` and the item files it points to. If dependencies need to be checked, read `references/checklists/dependency-sca.md`.
2. Stack detection: if the terminal is available, run `scripts/detect_stack.py` in this skill's folder (for example `.github/skills/web-security-checklist/`) with the target directory as the argument, and read the `references/lang/*.md` it prints. If it cannot be run or is refused, do not work around it by other means; state that the stack was inferred from the dependency declaration files (package.json, etc.).
3. When in doubt, or for a judgement that touches the principles, read `references/core/common-principles.md`.

## Mode 1: code generation following the checklist

1. Before generating, confirm in the chat (for example: "Generate following the IPA/OWASP ASVS-based security checklist? (recommended) / Generate as usual?"). Wait for the answer.
2. If "generate following the checklist":
   - Check the relevant categories of `principles.md` (only those that concern this implementation) and the `lang/*.md` of the detected stack.
   - Before implementing, list briefly the items to satisfy, then generate.
   - At the relevant places in the generated code, leave a brief comment on which item was satisfied and how (for example: "parameterized query against SQLi").
3. If "as usual", still warn in one sentence if a clearly serious risk (such as storing passwords in plaintext) is likely to slip in.

## Quick check (when asked to check a diff or existing code)

- Begin the answer with "Quick check (single agent; no Red/Blue verification or CVSS calculation was done)".
- Choose the relevant categories with `references/modes/category-map.md`, compare against the corresponding sections of `principles.md`, and list what you notice.
- For each finding, write the file and line, the problem, the basis (whichever of IPA chapter number, ASVS item number, Cheat Sheet name, CWE number and OWASP Top 10 category you are sure of; in an English answer use the OWASP Top 10:2025 category instead of the IPA chapter) and the direction of the fix. Do not cite a basis you are not sure of.
- Give severity only as "high / medium / low (indicative)"; do not write CVSS vectors or scores (the LLM does not compute them mentally). If needed, point to modes 2 and 3 in Claude Code.
- Write findings without confirmation separately as "to be confirmed", and do not state them as fact.

## Principles common to all modes (summary)

- Honest reporting: write "not performed" or "unknown" for what could not be run or cannot be judged.
- If a tool refuses, do not work around it by other means.
- Show the basis. The checklist is material for judgement; do not enforce every item mechanically.

## Live evaluation of mode 2 (P8; only when the evaluator says so explicitly)

Only when the evaluator explicitly says "try mode 2", read and try the mode-2 required reading and the 9 files of gate M4 of the Claude Code edition (`references/modes/mode2-audit-review.md`, `references/pipeline/finding-pipeline.md`, `references/pipeline/finding-arbiter.md`, `references/pipeline/finding-final.md`, `references/pipeline/fix-audit-strictness.md`, `references/cvss/cvss.md`, `references/cvss/cvss-scoring.md`, `references/core/common-principles.md`, `references/core/agent-roles.md`). Read AskUserQuestion and Agent as this environment's question and subagent. In the final answer, write one line each for: the files actually read, whether Red/Blue could run in separate subagents, and whether `scripts/calculate_cvss.py` could be run. Write "not calculated" for CVSS that could not be calculated, and do not fill it in by mental arithmetic.

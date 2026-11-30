# adapters (per-environment differences)

This folder holds only the differences needed to use this skill in environments other than Claude Code. The body of the criteria (`references/`, `assets/`, `scripts/`) is not duplicated; each environment refers to it as is.

**Modes 1, 2 and 3 in Claude Code do not read this folder.** It is not counted in the read budget (`budgets` in `manifest.json`) either.

| Folder | Environment | Scope provided | Status |
| --- | --- | --- | --- |
| `adapters/claude-code/` | Claude Code (Linux, Windows, macOS) | All modes | Reference environment. No differences (README.md only) |
| `adapters/copilot/` | VS Code Copilot Chat | Mode 1. Mode 2 after a live check | Template only. Not checked live |
| `adapters/copilot/` | github.com Copilot Chat | Advice and checks during code generation only ("quick check") | Template only. Not checked live |
| `adapters/gh-aw/` | GitHub Agentic Workflows (engine: Copilot) | PR review. Mode 3 by manual trigger only | Template only. Not checked live |

Common rules:

- Do not provide mode 3 in an environment that cannot isolate work in subagents.
- In an environment that cannot run scripts, the LLM does not compute CVSS or other numbers mentally (write "not calculated").
- Measure quality per environment; do not reuse the Claude Code baselines.
- Write prose (answers, comments, reports) in `report_lang`: the language of the user's request unless the user says otherwise.
- The template formats were checked against each environment's official documentation (check dates and sources: `dev/p8/adapters-20261122.md`).

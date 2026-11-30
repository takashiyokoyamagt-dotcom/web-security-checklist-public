# Copilot Chat (VS Code, github.com)

According to the official documentation (checked 2026-11-22; sources in `dev/p8/adapters-20261122.md`), the mechanisms available differ by environment.

| Environment | Mechanism used | Location (target repository) | Scope provided |
| --- | --- | --- | --- |
| VS Code Copilot Chat | Agent Skills | `.github/skills/web-security-checklist/SKILL.md` | Mode 1 and "quick check". Mode 2 after a live check |
| github.com Copilot Chat | Repository-wide custom instructions | `.github/copilot-instructions.md` | Advice and checks during code generation only ("quick check") |

In the official support table, github.com Copilot Chat does not support path-specific instructions (`.github/instructions/*.instructions.md`) or AGENTS.md, and it is not listed among the environments that support Agent Skills. Prompt files (`.github/prompts/*.prompt.md`) are not used: they are only for VS Code's old method (Local harness) and are scheduled to be removed in February 2027.

## Installing in VS Code Copilot Chat

1. Copy this skill's folder (`web-security-checklist/`) to `.github/skills/web-security-checklist/` in the target repository. `adapters/`, `docs/` and `evals/` need not be copied.
2. Replace `SKILL.md` in the copy with the contents of `adapters/copilot/vscode/SKILL-copilot.md` (the folder name and `name` must match).
3. Type `/web-security-checklist` in the chat, or ask for an implementation or a review, and check that the skill is loaded automatically.

Notes:

- If the Claude Code edition is also placed in `.claude/skills/` of the same repository, VS Code may load the skill of the same name twice (not confirmed). Use only one of them.
- `scripts/detect_stack.py` needs approval to run in the terminal. If it is not approved, the stack is inferred from the dependency declaration files.
- CVSS is not calculated. Severity is given as an indication.

## Installing in github.com Copilot Chat

1. Paste the contents of `adapters/copilot/github-com/instructions.md` (from the "start" comment to the "end" comment) at the end of `.github/copilot-instructions.md` in the target repository (create the file if it does not exist).
2. Merge it into the default branch, then ask questions in github.com Chat with that repository as the target.

Notes:

- This file is loaded not only by github.com Chat but also by VS Code Chat, Copilot code review and the cloud agent. Because it is always loaded, the more you add to it, the more context every conversation uses.
- It is written on the assumption that scripts cannot be run. It does not judge known vulnerabilities or calculate CVSS.
- The results are not equivalent to a multi-agent audit. Do the formal check with mode 2 or mode 3 in Claude Code.

## Not provided

- Mode 3 (full audit): the Red/Blue separation by subagents has not been confirmed in either environment.
- Mode 2 on github.com: scripts cannot be run, so CVSS calculation and the audit of proposed fixes cannot be done.

## Not yet confirmed (to be checked in the P8 live evaluation)

- Whether VS Code loads the skill derived from `adapters/copilot/vscode/SKILL-copilot.md` as expected and reads `references/` only when needed.
- The quality of mode 1 in VS Code (the Claude Code baselines are not reused).
- Whether mode 2 is possible in VS Code (whether Red/Blue can run in separate subagents, and whether `scripts/calculate_cvss.py` can be run). Use the "Live evaluation of mode 2" section in the skill.
- Whether github.com Chat follows the section in `.github/copilot-instructions.md` (showing "quick check", not writing CVSS).

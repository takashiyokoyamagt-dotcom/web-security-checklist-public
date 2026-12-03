# Claude Code

Claude Code is the reference environment and has no environment differences. The entry point is `SKILL.md`; what each mode reads is defined in `manifest.json`.

- Installation: put `web-security-checklist/` in a Claude Code skills location (for example `~/.claude/skills/`, or the project's `.claude/skills/`).
- Scope provided: all of modes 1, 2 and 3 (uses AskUserQuestion, subagents, the shell, file writes and Artifacts).
- Role agents (recommended for mode 3): `python3 scripts/install_role_agents.py --dest <project>/.claude/agents` (or
  `~/.claude/agents`) writes `wsc-red`, `wsc-blue`, `wsc-judge` and `wsc-writer`. They have only the tools their role
  needs (no Agent, SendMessage, Edit or web tools; WRITER has no shell), and a PreToolUse hook (`scripts/role_guard.py`)
  blocks shell commands that are not read-only viewers, writes other than the role's own `out/` file, and reads of
  answer keys, `~/.ssh` and `.env`. The skill uses them when they are offered and falls back to `general-purpose` with
  the written execution constraints otherwise (`references/core/agent-roles.md`). Project hooks run only after the
  workspace trust dialog is accepted. Check an installation with `--check <dir>`; re-run after moving the skill or the
  Python interpreter.

If a Claude Code-specific difference arises, put it in this folder and refer to it from `SKILL.md`.

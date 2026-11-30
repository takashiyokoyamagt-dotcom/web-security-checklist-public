# Claude Code

Claude Code is the reference environment and has no environment differences. The entry point is `SKILL.md`; what each mode reads and its budget are defined in `manifest.json`.

- Installation: put `web-security-checklist/` in a Claude Code skills location (for example `~/.claude/skills/`, or the project's `.claude/skills/`).
- Scope provided: all of modes 1, 2 and 3 (uses AskUserQuestion, subagents, the shell, file writes and Artifacts).

If a Claude Code-specific difference arises, put it in this folder and refer to it from `SKILL.md`.

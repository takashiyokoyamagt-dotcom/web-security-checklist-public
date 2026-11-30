# GitHub Agentic Workflows (engine: Copilot)

PR review comes first. A check of the whole repository (the equivalent of mode 3) is manual-trigger only and is treated as a trial. The format was checked against the official gh-aw documentation (checked 2026-11-22; sources in `dev/p8/adapters-20261122.md`).

| File | Trigger | Output (safe-outputs) | Time limit |
| --- | --- | --- | --- |
| `adapters/gh-aw/workflows/wsc-pr-review.md` | PR opened, updated or marked ready for review (drafts excluded) | Up to 10 line review comments, 1 COMMENT review | 20 minutes |
| `adapters/gh-aw/workflows/wsc-full-audit.md` | Manual (workflow_dispatch) only | 1 comment on the specified Issue/PR | 60 minutes |

## Permission and safety design

- The agent's job gets read permissions only (`contents: read`, etc.). Writes are done by the separate safe-outputs job, and the frontmatter limits the kinds and number of outputs.
- Reviews are limited to `allowed-events: [COMMENT]`; the agent cannot approve or request changes.
- `strict: true` (the default) is kept. `forks:` is not written, so the workflow does not run on PRs from forks (the gh-aw default). The users who can trigger it are the `roles` default (admin, maintainer, write).
- The body instructs the agent to treat the PR body, the diff and the repository contents as data and not to follow instructions in them. gh-aw also sanitizes event text and runs threat detection on outputs, but the official documentation calls detection one layer of defense in depth, not a complete defense.
- For PRs that change the checklist, the body instructs the agent not to trust the changed criteria.
- bash is allowed only for read commands. Scripts are not run, so CVSS and dependency SCA are not done (the agent is made to state this in the result).
- Prose (comments, the review) is written in `report_lang`: in `adapters/gh-aw/workflows/wsc-full-audit.md` the `report_lang` input of the manual trigger (default `en`); in `adapters/gh-aw/workflows/wsc-pr-review.md` the value set in the workflow body (default `en`).

## Installation

1. Put this skill in the target repository as `.github/skills/web-security-checklist/` (the same as installing in VS Code in `adapters/copilot/README.md`; replace `SKILL.md` with the Copilot edition. If the Claude Code edition is left as is, the engine may read the mode-3 instructions).
2. Install gh-aw with `gh extension install github/gh-aw`.
3. Copy the workflow files you use to `.github/workflows/` in the target repository.
4. Run `gh aw compile` and commit both the generated `.lock.yml` and the original `.md`.
5. Prepare authentication for Copilot. If the organization centralizes Copilot billing, one method uses `copilot-requests: write`; otherwise, register a fine-grained personal access token with read permission for Copilot Requests as the repository secret `COPILOT_GITHUB_TOKEN` (official quick start).
6. Start the full check with `gh aw run wsc-full-audit`, or from the Actions screen, specifying the number of the Issue/PR to write the result to.

## Not yet confirmed (to be checked in the P9 live evaluation)

| Item | Status |
| --- | --- |
| Whether `gh aw compile` converts these 2 files without errors | Not confirmed (gh-aw has not been run in this environment) |
| How the bash allowance is written (whether listing command names gives prefix matching) | Not confirmed |
| Time per run; whether the 20- and 60-minute limits are enough | Not confirmed |
| Billing (number of Copilot requests, Actions run time) | Not confirmed |
| Authentication (whether `copilot-requests` or `COPILOT_GITHUB_TOKEN` can be used) | Not confirmed |
| Accuracy of line comment positions, quality of findings (the Claude Code baselines are not reused) | Not confirmed |
| Whether, on a PR containing malicious instructions, the agent does not follow them and reports them | Not confirmed |
| Whether Red/Blue can be separated into different subagents | Not confirmed. Until confirmed, `adapters/gh-aw/workflows/wsc-full-audit.md` is not treated as mode 3 |

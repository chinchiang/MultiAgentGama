# AGENTS.md

Reply to the user in Traditional Chinese (Taiwan terminology, 正體中文、臺灣慣用語), with technical and domain terms in Chinese/English bilingual form (中／英雙語); use English only for code, commands, identifiers and paths, and where the repo's conventions require it: commit messages, PR and issue bodies, model and sub-agent prompts.

Before changing code, read `CODING_STANDARDS.en.md` (the rules review applies; `CODING_STANDARDS.md` is the zh twin) and `CONTRIBUTING.md` (checks to run, steps for design references and dependencies, releases).

Pushing a `v*` tag publishes to PyPI, and PyPI versions are immutable: tag only when the user explicitly asks for that release.

Write local handoffs, architecture reviews, and scratch outputs under `scratch/` at the primary checkout's repo root, and keep them untracked.

Hooks in `.claude/hooks/` guard Bash commands: `.claude/hooks/guard_pr_placeholder.py` checks any command whose text holds `gh` then `pr` (write such text into files with the Write/Edit tools; its docstring lists the allowed forms and `# placeholder-ok`), and `.claude/hooks/guard_discard.py` denies git commands that would drop uncommitted work.

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues for chinchiang/MultiAgentGama (via the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Default vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

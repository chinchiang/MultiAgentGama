# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues. Use the `gh` CLI for all operations.

## Conventions

- **Create an issue**: `gh issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- **Read an issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **List issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` with appropriate `--label` and `--state` filters.
- **Make an issue a sub-issue of a parent**: `gh issue create --parent <parent> ...`, or `gh issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Older `gh`: `gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>` (database id, as in **Blocking** below). Without sub-issues, put `Part of #<parent>` at the top of the child body.
- **Comment on an issue**: `gh issue comment <number> --body "..."`
- **Apply / remove labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Close**: `gh issue close <number> --comment "..."`

Infer the repo from `git remote -v`; `gh` does this automatically when run inside a clone.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external PRs as feature requests; `/triage` reads this flag.)_

When set to `yes`, PRs run through the same labels and states as issues, using the `gh pr` equivalents:

- **Read a PR**: `gh pr view <number> --comments` and `gh pr diff <number>` for the diff.
- **List external PRs for triage**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Comment / label / close**: `gh pr comment`, `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

GitHub shares one number space across issues and PRs, so a bare `#42` may be either: resolve with `gh pr view 42` and fall back to `gh issue view 42`.

## When a skill says "publish to the issue tracker"

Create a GitHub issue.

## When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a single issue with **child** issues as tickets.

This repo has no `wayfinder:*` labels yet (`gh label list`), so `gh issue create --label wayfinder:…` fails until they exist: before the first map, create `wayfinder:map`, `wayfinder:research`, `wayfinder:prototype`, `wayfinder:grilling` and `wayfinder:task` with `gh label create`.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see **Make an issue a sub-issue of a parent**). Where sub-issues aren't enabled, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation. Add an edge with `gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`, where `<blocker-db-id>` is the blocker's numeric **database id** (`gh api repos/<owner>/<repo>/issues/<n> --jq .id`, _not_ the `#number` or `node_id`). GitHub reports `issue_dependencies_summary.blocked_by` (open blockers only, the live gate). Where dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- **Frontier query**: list the map's open children (`gh issue list --state open`, scoped to the map's sub-issues / task list), drop any with an open blocker (`issue_dependencies_summary.blocked_by > 0`, or an open issue in the `Blocked by` line) or an assignee; first in map order wins.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then append a context pointer (gist + link) to the map's Decisions-so-far.

## When this repo opens an issue

Repo-specific rules, not part of the setup template.

- **Behaviour changes get an issue before the work**: a PR titled `fix:`, `feat:` or `perf:` (scope and `!` included, by prefix alone), or a `refactor:` that changes files under `vibeharness/`. `docs:`, `chore:`, `ci:`, `build:`, `test:`, releases and Dependabot PRs are exempt.
- **The agent opens it** with `gh issue create` straight from the user's request, without waiting for approval, labels it `ready-for-agent` (so `/triage` skips it) and tells the user the number. The repo is public: a security vulnerability never goes in an issue; it follows the private reporting in `SECURITY.md`.
- **Body** (English), so the Spec review can check it line by line:
  - `## Problem`: what is wrong or missing now, with a reproduction when there is one.
  - `## Expected`: the behaviour after the change. For a refactor: what moves where.
  - `## Acceptance`: checkable conditions, at least how the regression test is red before and green after. For a refactor: how "behaviour unchanged" is proved, normally `python scripts/golden/run.py --against master` reporting 0 differing lines (its limits are in `CONTRIBUTING.md`, under Golden diff).
  - `## Out of scope`, only when the boundary is contested.
- **A review round** gets one issue, with a checkbox per finding. **Urgent fixes** are no exception; the issue can be three lines.
- **Linking**: at least one commit message carries `Refs #N` (`/code-review` finds the spec in commit messages), and the PR description says `Closes #N`. `.github/workflows/pr-issue-link.yml` (job `issue-link`) checks both and that #N is an existing issue, not a PR. **Security fixes** are the exception: a vulnerability gets no public issue, and its fix carries `Refs GHSA-xxxx-xxxx-xxxx` instead (the steps are under **Security fixes** in `CONTRIBUTING.md`).

## Spec source for `/code-review`

- A behaviour change: the issue its commits reference.
- An exempt change (see above) has no spec: skip the Spec axis and report "no spec available" without asking the user.
- A behaviour change with no referenced issue breaks the rule above: report that as a Spec finding instead of skipping.

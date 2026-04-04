# Engineering Decisions (EN)

Short design records for contributors and maintainers. User-facing behavior is documented in `api.md`, `logic.md`, and `ops.md`.

## Branch Activity History Filter

Status:
- Adopted

Why this exists:
- Large repositories may have hundreds of remote branches.
- Name-only filtering is not enough when the goal is to focus scans on branches that had recent activity.
- The main cost to reduce is post-clone `checkout -> trivy` work, not the initial clone.

Decision:
- Add `branch_activity` as an optional branch filter.
- Interpret activity as: a branch matches when its reachable history contains at least one commit inside the configured window.
- Use Git `committerdate`.
- Keep `scan_default_branch=true` as a safety override that always includes the default branch.
- If remote branch metadata cannot be loaded safely, fail closed instead of falling back to `main`.

Implementation shape:
- Load remote branch refs and the default branch with `git for-each-ref`.
- Load the remote commit graph once with `git rev-list --timestamp --parents --remotes=origin`.
- Apply branch selection as `name_match AND activity_match`, then add the default branch when `scan_default_branch=true`.
- Sanitize branch names only when writing artifact filenames; keep the real branch name for scanning and reporting.

Why not other approaches:
- HEAD timestamp only: too inaccurate for the adopted definition of activity.
- Per-branch Git history commands: too expensive on repositories with many branches.
- GitHub API activity checks: adds token, permission, and rate-limit coupling that the current Git-based flow avoids.

Operational consequences:
- Reduces unnecessary checkout and Trivy work after clone.
- Does not reduce clone time itself.
- Merge-in commits count as reachable history.
- Push time is not used.

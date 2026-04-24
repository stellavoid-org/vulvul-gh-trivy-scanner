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

## Structured Logging And Trivy Relay

Status:
- Adopted

Why this exists:
- Repository scans run in parallel, so anonymous tool output becomes unreadable quickly.
- Maintainers need enough context to debug failures without exposing secrets such as embedded tokens.
- Long-term maintenance is easier when the Python app owns the logging contract and treats Trivy as a subprocess, not as a second logging framework.

Decision:
- Emit application logs to `stderr` using structured single-line events.
- Keep `INFO` focused on progress and summaries; use `DEBUG` for branch-selection detail and Trivy raw stream lines.
- Capture Trivy stdout/stderr in Python and re-emit each line with `owner/repo/branch/stream` context.
- Redact token-like values from logged failure excerpts.

Implementation shape:
- Configure a dedicated `vulvul_gh_trivy_scanner` logger with `propagate=False`.
- Use shared helpers for event formatting and subprocess capture.
- Keep the authoritative logging contract in tests plus the event-oriented implementation.

Why not other approaches:
- Passing Trivy output through unchanged: loses repo/branch context during parallel runs.
- Reconstructing Trivy messages semantically in Python: adds unnecessary maintenance cost.
- Leaving ad-hoc `print` calls in place: makes stderr/stdout behavior and log levels inconsistent.

Operational consequences:
- Normal runs are readable at `INFO`.
- Deep debugging is available at `DEBUG` without changing scan behavior.
- Failure excerpts remain useful while avoiding accidental token disclosure.

## Dockerized Trivy With Serialized DB Warm-Up

Status:
- Adopted

Why this exists:
- Long-term maintenance is easier when Trivy execution is pinned to a known Docker image instead of depending on host-installed binaries.
- A shared Docker cache volume avoids repeated DB downloads across runs.
- Empty shared cache plus parallel Trivy startup can cause duplicated DB work and unstable startup behavior.

Decision:
- Run Trivy through Docker using `aquasec/trivy:0.69.3`.
- Add one serialized DB warm-up phase after permission checks and before clone or parallel repo scans.
- Execute warm-up as `image --download-db-only`.
- Force branch scan workers to use `fs --skip-db-update`.
- Limit Phase 1 scanner scope to `vuln`.
- Keep Trivy runtime policy in application code instead of requiring a repo-local `trivy.yaml`.

Implementation shape:
- Keep Docker runtime settings in the Trivy runner layer.
- Mount a shared cache volume for both warm-up and branch scans.
- Treat DB warm-up as a run-level prerequisite rather than a per-repo behavior.
- Continue to keep repo/branch scan units unchanged.

Why not other approaches:
- Host Trivy binary: reduces reproducibility and increases environment drift.
- Let every worker decide whether to update the DB: duplicates work and risks update races.
- App-side expiry parsing: adds maintenance cost without improving correctness enough to justify the complexity.
- User-managed `trivy.yaml`: creates packaging and path-coupling problems for installed-package runs.

Operational consequences:
- Host Trivy installation no longer matters.
- The first run after clearing the cache volume may download the DB during warm-up.
- Branch scans should not emit DB update messages in the normal path.
- Installed-package execution no longer depends on repository layout outside the Python package itself.

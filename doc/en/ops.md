# Ops Notes (EN)

## Performance
- `--gh-parallelism` controls clone and permission parallelism.
- `--trivy-parallelism` controls repo-level scan parallelism (branches remain sequential within a repo).
- Trivy DB warm-up runs once after permission checks and before any clone or repo scans start. This phase is serialized by design.
- Branch scan workers use `--skip-db-update`, so DB update work does not fan out across parallel containers.
- Phase 1 runs `vuln` only. Removing `secret` and `misconfig` is expected to reduce branch-scan time noticeably.
- `branch_activity` can significantly reduce checkout and Trivy cost on repositories with many branches.
- The activity filter does not speed up the initial `git clone`; it only reduces post-clone branch work.

## Disk
- `--clear-work-dir` removes clone dirs after each repo.
- `<out>/results` is wiped at start (default base: current directory).
- Trivy cache is stored in the shared Docker volume `trivy-cache`.

## Logs
- Logs are emitted to `stderr`.
- Use `--log-level INFO` for normal operation. This level is designed to show progress without flooding the terminal.
- Expect DB warm-up events before the first repo-scan events.
- Use `--log-level DEBUG` when you need branch-selection reasons or Trivy raw lines.
- Trivy raw lines are captured and re-emitted with `owner/repo/branch` context instead of being passed through anonymously.
- Permission, clone, checkout, or Trivy failures are logged with `ERROR` events and sanitized `stderr_tail` excerpts.
- Token-like values embedded in HTTPS URLs are redacted before they are logged.

## Troubleshooting
- `index.lock` conflicts: branch processing is sequential to avoid them; if one still remains, remove `.git/index.lock` manually.
- `repository not found`: check `repos.json` names or credentials.
- Permission check failures with tokens: GitHub returns 401 (`Bad credentials`), 403 (`Resource not accessible by personal access token`), or 404 (`Not Found` for private or unknown repos). They are logged as `ERROR` and other repos continue.
- Docker missing: ensure Docker is installed and the daemon is reachable before running.
- `trivy config file not found`: treat this as a bug if it appears after the runtime internalization change. Normal usage does not require a user-managed Trivy config file.
- Warm-up failure: if Trivy DB warm-up fails, clone and branch scans do not start. Fix the Docker or network issue first.
- `Need to update DB`: in Phase 1, this should appear during warm-up, not during branch scans.
- Clearing the shared `trivy-cache` volume forces the next run to download the DB again during warm-up.
- Branch activity uses Git `committerdate`, not push time. If a branch looks unexpectedly included or excluded, inspect its reachable history rather than only its HEAD timestamp.
- `scan_default_branch=true` always includes the default branch. If you want the default branch to obey the same filters as other branches, set `scan_default_branch=false`.
- If remote branch metadata cannot be loaded safely, the repo is treated as failed instead of falling back to `main`. This avoids scanning branches that do not satisfy your configured filters.

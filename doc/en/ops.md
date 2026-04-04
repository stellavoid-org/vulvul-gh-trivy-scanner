# Ops Notes (EN)

## Performance
- `--gh-parallelism` controls clone and permission parallelism.
- `--trivy-parallelism` controls repo-level scan parallelism (branches remain sequential within a repo).
- `branch_activity` can significantly reduce checkout and Trivy cost on repositories with many branches.
- The activity filter does not speed up the initial `git clone`; it only reduces post-clone branch work.

## Disk
- `--clear-work-dir` removes clone dirs after each repo.
- `<out>/results` is wiped at start (default base: current directory).

## Logs
- If Trivy logs are too verbose, consider future flags in `trivy_runner` such as `--quiet`.
- Permission, clone, or checkout failures mark repos as failed and emit warnings.

## Troubleshooting
- `index.lock` conflicts: branch processing is sequential to avoid them; if one still remains, remove `.git/index.lock` manually.
- `repository not found`: check `repos.json` names or credentials.
- Permission check failures with tokens: GitHub returns 401 (`Bad credentials`), 403 (`Resource not accessible by personal access token`), or 404 (`Not Found` for private or unknown repos). They are logged as `ERROR` and other repos continue.
- Trivy missing: ensure the `trivy` command is available before running.
- Branch activity uses Git `committerdate`, not push time. If a branch looks unexpectedly included or excluded, inspect its reachable history rather than only its HEAD timestamp.
- `scan_default_branch=true` always includes the default branch. If you want the default branch to obey the same filters as other branches, set `scan_default_branch=false`.
- If remote branch metadata cannot be loaded safely, the repo is treated as failed instead of falling back to `main`. This avoids scanning branches that do not satisfy your configured filters.

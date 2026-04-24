# Logic Overview (EN)

## Flow
1. Load config (`repos.json`) and build the `GHRepository` list (repo token > org token > no token; missing env vars remain tokenless, with no fallback).
2. Check permissions in parallel via `GHAccessWithThrottling.get_permissions`.
3. Run one serialized Trivy DB warm-up with Docker if at least one repo is accessible. This happens after permission checks and before any clone or scan work starts.
4. Clone accessible repos in parallel and set `work_dir`.
5. Load remote branch metadata from Git refs, resolve the default branch, and apply branch selection:
   - name filter from `all_branches` and `branch_regexes`
   - optional history filter from `branch_activity`
   - unconditional inclusion of the default branch when `scan_default_branch=true`
6. Evaluate branch activity from Git history without checking out each branch. A branch matches when its reachable history contains at least one commit in the configured time window.
7. Scan repositories in parallel. Within a repo, selected branches are processed sequentially with `checkout -> rev-parse -> docker run aquasec/trivy:0.69.3 fs --skip-db-update --scanners vuln -> parse`.
8. Aggregate into `packages.csv` and `vuls.csv` under `<out>/results`, then delete work dirs if `--clear-work-dir`.

## Concurrency Model
- Across repos: clone and scan in parallel (`gh_parallelism` / `trivy_parallelism`).
- Between permission checks and clone/scan work: Trivy DB warm-up is serialized exactly once.
- Within a repo: branches stay sequential to avoid git checkout conflicts.
- Branch activity filtering happens before checkout, so non-selected branches do not pay checkout or Trivy cost.

## Components
- `GHAccessWithThrottling`: semaphore-controlled permission and clone hooks
- `get_vuls` branch selector: loads remote branch metadata, resolves default branch behavior, and applies history-based activity filtering
- `trivy_runner`: Dockerized Trivy runtime wrapper for serialized DB warm-up and per-branch filesystem scans
- `parse_trivy_json`: converts `Results[].Packages/Vulnerabilities` into DTOs and attaches branch/commit info
- `infra.dump_json/dump_csv`: output helpers

## Trivy Runtime
- Docker image is pinned to `aquasec/trivy:0.69.3`.
- The app owns Trivy runtime policy in code rather than through a user-managed config file.
- DB update responsibility belongs to the warm-up phase.
- Branch scans always run with `--skip-db-update`.
- Scanner scope is `vuln` only in Phase 1.
- Unfixed vulnerabilities remain included by default because the app does not enable `--ignore-unfixed`.
- Default skipped directories are `.git`, `node_modules`, `.venv`, `venv`, `.tox`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `dist`, and `build`.

## DTOs
- `Package`: id, name, version, purl/uid, ecosystem, manager, path, branch, commit_hash, depends_on_ids
- `Vul`: file_path, vulnerability_id, severity, pkg info, installed_version, fixed_version (string), branch, commit_hash, raw
- `GHRepository`: owner/repo, branch selection config, work_dir/out_dir, packages/vulnerabilities, access state

## Cleanup
- `<out>/results` is cleared at start (default base is the current directory).
- `--clear-work-dir` deletes cloned work dirs after each repo is processed.

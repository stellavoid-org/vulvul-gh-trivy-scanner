# vulvul-gh-trivy-scanner

Scan multiple GitHub repositories with Trivy and flatten all packages and vulnerabilities to CSV. Supports local runs and GitHub Actions.

- Docs: see `doc/en/` (API, logic, ops). Japanese docs are in `doc/jp/`.
- Package: `src/vulvul_gh_trivy_scanner/`
- CLI: `vulvul-scan` (Poetry console_scripts)

## Quickstart
```bash
pip install .
# Docker is required. Host Trivy installation is not used.
# Tokens (optional, repo token overrides org token, no fallback if missing)
# export ORG_TOKEN="xxx"   # org token
# export REPO_TOKEN="yyy"  # repo token (overrides org token)
vulvul-scan \
  --repos config/repos.json \
  --gh-parallelism 4 --trivy-parallelism 2 --clear-work-dir \
  --log-level INFO
```
By default outputs land in `./results`; override with `--out <dir>` to use `<dir>/results`.

## Runtime
- Docker is required. The application runs Trivy through `aquasec/trivy:0.69.3`.
- Host Trivy is not required and is ignored even if installed.
- After permission checks and before any clone or branch scan work, the app performs one serialized Trivy DB warm-up. Each scan then uses `--skip-db-update`.
- Scanner scope is `vuln` only. `secret` and `misconfig` are intentionally disabled.
- Trivy runtime policy is internal to the app. Users are not expected to provide or edit a raw `trivy.yaml`.
- Unfixed vulnerabilities remain included by default because the app does not enable `--ignore-unfixed`.
- Default skipped directories are `.git`, `node_modules`, `.venv`, `venv`, `.tox`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `dist`, and `build`.

## Structure
- `src/vulvul_gh_trivy_scanner/`: implementation (DTOs, Trivy runner, GitHub access, CLI)
- `config/repos.json`: target repos (owner -> [repo, ...])
- `doc/en/`, `doc/jp/`: usage, API, logic, ops
- `test/unit/`: unit tests
- Default output path: `./results` (not tracked)

## Outputs
- `packages.csv`: owner, repo, branch, commit_hash, package, version
- `vuls.csv`: owner, repo, branch, commit_hash, file_path, vulnerability, package, version, fixed_version

## Logging
- Application logs are emitted to `stderr`.
- Trivy DB warm-up is logged separately from per-branch scans.
- Default `--log-level INFO` shows progress and summaries per repo and branch.
- `--log-level DEBUG` additionally shows branch-selection details and Trivy raw lines with `owner/repo/branch` context.
- Trivy raw output is not passed through anonymously; it is captured and re-emitted with context so parallel scans remain readable.
- Sensitive values such as tokens embedded in HTTPS URLs are redacted from logged failure excerpts.

## Config with optional tokens
```json
{
  "repos": {
    "your-org": {
      "org_token_name": "ORG_TOKEN",
      "all_branches": false,
      "branch_regexes": ["feature/.*", "release/.*"],
      "scan_default_branch": true,
      "branch_activity": {
        "past_days": 14
      },
      "repos": [
        "public-repo",
        {
          "repo_name": "private-repo",
          "repo_token_name": "REPO_TOKEN",
          "branch_activity": {
            "since": "20260401T000000",
            "until": "20260407T235959"
          }
        },
        {
          "repo_name": "repo-without-activity-filter",
          "branch_activity": null
        }
      ]
    }
  }
}
```
Legacy form (`"owner": ["repo1", ...]`) still works.

## Branch Selection
- `all_branches=true`: every remote branch is eligible by name.
- `all_branches=false`: only branches matching `branch_regexes` are eligible by name.
- `branch_activity`: optional history-based filter. A branch matches when its reachable history contains at least one commit in the configured time window.
- `scan_default_branch=true`: always includes the default branch, even when it does not match `branch_regexes` or `branch_activity`.

`branch_activity` supports two modes:
- Relative window: `{ "past_days": 14 }`
- Absolute window: `{ "since": "20260401T000000", "until": "20260407T235959" }`
  - Open-ended forms are also allowed: `since` only or `until` only

Notes:
- Time comparison uses Git `committerdate`.
- `since` and `until` are interpreted in the runner's local timezone.
- This reduces unnecessary branch checkout and Trivy runs, but does not speed up the initial `git clone`.
- If remote branch metadata cannot be loaded safely, the repo fails closed instead of falling back to `main`.

## License
See LICENSE.

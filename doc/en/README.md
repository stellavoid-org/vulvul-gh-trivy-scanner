# vulvul-gh-trivy-scanner docs (EN)

High-level documentation index. See other files in this directory for details.

## Purpose
Scan multiple GitHub repositories with Trivy filesystem scans, then aggregate packages and vulnerabilities into CSV outputs. Designed for both local (portable) execution and GitHub Actions.

## Key documents
- `api.md`: CLI interface, arguments, outputs, config format.
- `logic.md`: Processing flow, concurrency model, component roles.
- `ops.md`: Operational tips (performance, logs, cleanup).
- `logging.md`: Maintainer-oriented logging contract and event groups.
- `decisions.md`: Short public design records for contributors and maintainers.

## Quick usage
```bash
pip install .
# Docker is required. Host Trivy installation is not used.
vulvul-scan --repos config/repos.json --out results --gh-parallelism 4 --trivy-parallelism 2 --clear-work-dir --log-level INFO
```
If `--out` is omitted, outputs go to `./results`. Any path given to `--out` will contain the `results/` subdir for CSVs and artifacts.

## Runtime summary
- Trivy runs through `aquasec/trivy:0.69.3` in Docker.
- After permission checks and before any clone or branch scan work, the run performs one serialized DB warm-up. Branch scans then use `--skip-db-update`.
- Scanner scope is `vuln` only.
- Unfixed vulnerabilities remain included by default because the app does not enable `--ignore-unfixed`.
- Default skipped directories are `.git`, `node_modules`, `.venv`, `venv`, `.tox`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `dist`, and `build`.
- The Trivy runtime policy is internal to the app. Users do not provide a separate `trivy.yaml`.

## Outputs
- `results/packages.csv`: owner/repo/branch/commit/package/version
- `results/vuls.csv`: owner/repo/branch/commit/file_path/vulnerability/package/version/fixed_version

## Config example
```json
{
  "repos": {
    "owner1": {
      "org_token_name": "ORG_TOKEN",
      "all_branches": false,
      "branch_regexes": ["feature/.*"],
      "scan_default_branch": true,
      "branch_activity": {
        "past_days": 14
      },
      "repos": [
        "repoA",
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
    },
    "owner2": ["repoC"]
  }
}
```

## Branch filtering summary
- Name filter: `all_branches` and `branch_regexes`
- History filter: `branch_activity`
- Safety override: `scan_default_branch=true` always includes the default branch
- Relative mode: `past_days`
- Absolute mode: `since` and `until`
  - Open-ended absolute windows are allowed with `since` only or `until` only
- Safety behavior: if remote branch metadata cannot be loaded safely, the repo fails closed instead of falling back to `main`

## Logging summary
- Logs are written to `stderr`.
- `INFO` is the default and is intended for normal operation.
- Trivy DB warm-up is logged separately from branch scans.
- `DEBUG` additionally shows per-branch selection reasons and Trivy raw stream lines.
- Trivy lines are re-emitted with `owner/repo/branch` context so parallel runs remain understandable.

See `api.md` for config details and `logic.md` for the exact selection flow.

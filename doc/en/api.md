# API / CLI Reference (EN)

## CLI: `vulvul-scan`
Provided via Poetry console_scripts. Calls `vulvul_gh_trivy_scanner.main_portable.main`.

### Arguments
- `--repos` (required): Path to repos JSON (owner -> [repo, ...])
- `--out` (optional, default current dir): Base output directory. `<out>/results` is cleared and used for CSVs and artifacts.
- `--gh-parallelism` (optional, default 4): Parallelism for GitHub permission checks and clones.
- `--trivy-parallelism` (optional, default 2): Parallelism across repositories for scanning (branches within a repo are sequential).
- `--clear-work-dir` (flag): Remove cloned work dirs after processing.
- `--log-level` (optional, default `INFO`): One of `DEBUG`, `INFO`, `WARNING`, `ERROR`.

### Config (`repos.json`)
Supports optional tokens via env var names. Repo tokens override org tokens; no fallback is attempted if env vars are missing.

```bash
export ORG_TOKEN="org-pat"
export REPO_TOKEN="repo-pat"
```

```json
{
  "repos": {
    "owner_name": {
      "org_token_name": "ORG_TOKEN",
      "all_branches": false,
      "branch_regexes": ["feature/.*"],
      "scan_default_branch": true,
      "branch_activity": {
        "past_days": 14
      },
      "repos": [
        "public_repo",
        {
          "repo_name": "private_repo",
          "repo_token_name": "REPO_TOKEN",
          "branch_activity": {
            "since": "20260401T000000",
            "until": "20260407T235959"
          }
        },
        {
          "repo_name": "repo_without_activity_filter",
          "branch_activity": null
        }
      ]
    }
  }
}
```
Legacy form (`"owner": ["repo1", ...]`) is still accepted.

### Branch selection config
- `all_branches=true`: every remote branch is eligible by name.
- `all_branches=false`: only branches matching `branch_regexes` are eligible by name.
- `scan_default_branch=true`: always include the default branch, even when it does not match the name or activity filters.

`branch_activity` supports two mutually exclusive modes:
- Relative: `{ "past_days": 14 }`
- Absolute: `{ "since": "20260401T000000", "until": "20260407T235959" }`
  - Open-ended absolute windows are allowed with `since` only or `until` only

Rules:
- `branch_activity` may be omitted or set to `null`
- `past_days` must be a positive integer
- `since` and `until` must use `YYYYMMDDTHHMMSS`
- At least one of `since` or `until` must be provided when using the absolute mode
- `past_days` cannot be combined with `since` or `until`
- `since` and `until` are interpreted in the runner's local timezone
- Time comparison is inclusive
- Activity uses Git `committerdate`
- A branch matches activity when its reachable history contains at least one commit inside the configured window

Inheritance:
- Owner-level `branch_activity` is inherited by repo entries that do not specify `branch_activity`
- Repo-level `branch_activity: null` disables the inherited owner-level activity filter
- Repo-level `branch_activity` object replaces the owner-level object; no deep merge is performed

### Outputs
- `packages.csv`: `owner,repo,branch,commit_hash,package,version`
- `vuls.csv`: `owner,repo,branch,commit_hash,file_path,vulnerability,package,version,fixed_version`

### Logging behavior
- Logs are emitted to `stderr`. CSVs and JSON artifacts are written to files only.
- Default `INFO` shows run start/end, branch-selection summaries, repo scan progress, branch scan progress, cleanup, and CSV output summaries.
- `DEBUG` additionally shows branch-by-branch selection decisions, commit resolution, parse counts, and Trivy raw stream lines.
- Trivy raw lines are captured and re-emitted with `owner`, `repo`, `branch`, and `stream` context.
- Failure logs include sanitized excerpts such as `stderr_tail`; secrets embedded in HTTPS URLs are redacted.

Examples:

```text
INFO event="branch_scan_started" owner="alice" repo="demo" branch="main" phase="branch_scan" branch_index=1 branch_total=3
DEBUG event="trivy_stream" owner="alice" repo="demo" branch="main" phase="trivy" line="INFO Number of language-specific files num=3" stream="stderr"
```

### Example
```bash
vulvul-scan \
  --repos config/repos.json \
  --out out_dir \
  --gh-parallelism 5 \
  --trivy-parallelism 5 \
  --clear-work-dir \
  --log-level INFO
```

## Python Modules
- `vulvul_gh_trivy_scanner.get_vuls.get_vuls(repos, gh_parallelism, trivy_parallelism, out_root, clear_work_dir)`
  Returns `(success_repos, failed_repos)` after scanning.
- DTOs: `models_repo.GHRepository`, `models_vuln.Package`, `models_vuln.Vul`
- Runner: `trivy_runner.run_trivy_fs(target_dir, output_json, owner=..., repo=..., branch=...)`
- GitHub access: `api.GHAccessWithThrottling` (semaphore-controlled permission check and clone hooks)

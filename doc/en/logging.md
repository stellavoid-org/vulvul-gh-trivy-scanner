# Logging Contract (EN)

This document is the maintained logging reference for contributors and maintainers. It describes the adopted logging behavior after the logging remediation work.

## Goals
- Keep normal runs readable at `INFO`
- Preserve enough context for parallel repo scans
- Allow deeper inspection at `DEBUG`
- Avoid leaking secrets such as embedded HTTPS tokens

## Output Rules
- Application logs are written to `stderr`
- Logs use single-line structured events
- CSV and JSON scan artifacts are written to files only

Format:

```text
<LEVEL> event=<json> owner=<json> repo=<json> branch=<json> phase=<json> [extra_key=<json> ...]
```

Rules:
- Reserved fields are always ordered as `event`, `owner`, `repo`, `branch`, `phase`
- Extra fields are emitted in sorted key order
- Missing context uses `"-"`
- Values are JSON literals

## Levels
- `INFO`: run progress and summaries
- `DEBUG`: branch-selection detail, commit resolution, parse counts, Trivy raw lines
- `WARNING`: recoverable problems such as missing token env vars
- `ERROR`: permission, clone, checkout, Trivy, or repo-scan failures

## Trivy Relay
- Trivy stdout/stderr is captured in Python
- Raw lines are re-emitted only at `DEBUG`
- Each relayed line includes `owner`, `repo`, `branch`, and `stream`
- Trivy failure events include a sanitized `stderr_tail`

## Redaction
- Embedded HTTPS userinfo is redacted before logging
- Example:
  - `https://ghp_secret@github.com/org/repo.git`
  - becomes `https://***@github.com/org/repo.git`
- Failure excerpts keep only the last 20 lines

## Event Groups

### Run / Config
- `run_started`
- `repos_loaded`
- `token_env_missing`
- `csv_written`
- `run_completed`

### Permission / Clone
- `permission_check_started`
- `permission_check_succeeded`
- `permission_check_failed`
- `clone_started`
- `clone_succeeded`
- `clone_failed`

### Branch Selection / Scan
- `branch_selection_summary`
- `branch_selected`
- `branch_skipped`
- `repo_scan_started`
- `repo_scan_succeeded`
- `repo_scan_failed`
- `branch_scan_started`
- `branch_scan_succeeded`
- `branch_scan_failed`
- `checkout_started`
- `checkout_succeeded`
- `checkout_failed`
- `commit_resolved`
- `trivy_json_parsed`
- `work_dir_cleared`

### Trivy
- `trivy_db_warmup_started`
- `trivy_db_warmup_succeeded`
- `trivy_db_warmup_failed`
- `trivy_started`
- `trivy_stream`
- `trivy_succeeded`
- `trivy_failed`

## Event Reference

| event | level | phase | key extra fields |
| --- | --- | --- | --- |
| `run_started` | INFO | `run` | `repo_count`, `gh_parallelism`, `trivy_parallelism`, `clear_work_dir`, `log_level` |
| `repos_loaded` | INFO | `config` | `repo_count`, `config_path` |
| `token_env_missing` | WARNING | `config` | `token_env_name` |
| `permission_check_started` | DEBUG | `permission` | `method` |
| `permission_check_succeeded` | DEBUG | `permission` | `duration_ms`, `method` |
| `permission_check_failed` | ERROR | `permission` | `duration_ms`, `method`, `reason` |
| `clone_started` | DEBUG | `clone` | `target_dir` |
| `clone_succeeded` | DEBUG | `clone` | `duration_ms`, `target_dir` |
| `clone_failed` | ERROR | `clone` | `duration_ms`, `reason`, `stderr_tail`, `target_dir` |
| `branch_selection_summary` | INFO | `branch_selection` | `activity_filter_enabled`, `default_branch`, `remote_branch_count`, `scan_default_branch`, `selected_branch_count`, `skipped_activity_count`, `skipped_name_count` |
| `branch_selected` | DEBUG | `branch_selection` | `reason` |
| `branch_skipped` | DEBUG | `branch_selection` | `reason` |
| `repo_scan_started` | INFO | `repo_scan` | `selected_branch_count` |
| `repo_scan_succeeded` | INFO | `repo_scan` | `branch_count`, `duration_ms`, `package_count`, `vulnerability_count` |
| `repo_scan_failed` | ERROR | `repo_scan` | `duration_ms`, `failed_branch`, `reason` |
| `branch_scan_started` | INFO | `branch_scan` | `branch_index`, `branch_total` |
| `branch_scan_succeeded` | INFO | `branch_scan` | `commit_hash`, `duration_ms`, `package_count`, `vulnerability_count` |
| `branch_scan_failed` | ERROR | `branch_scan` | `duration_ms`, `reason` |
| `checkout_started` | DEBUG | `checkout` | `work_dir` |
| `checkout_succeeded` | DEBUG | `checkout` | `duration_ms`, `work_dir` |
| `checkout_failed` | ERROR | `checkout` | `duration_ms`, `reason`, `stderr_tail`, `work_dir` |
| `commit_resolved` | DEBUG | `branch_scan` | `commit_hash` |
| `trivy_db_warmup_started` | INFO | `trivy_db_warmup` | `cache_volume`, `image`, `timeout_sec` |
| `trivy_db_warmup_succeeded` | INFO | `trivy_db_warmup` | `cache_volume`, `duration_ms`, `image` |
| `trivy_db_warmup_failed` | ERROR | `trivy_db_warmup` | `cache_volume`, `duration_ms`, `exit_code`, `image`, `reason`, `stderr_tail` |
| `trivy_started` | DEBUG | `trivy` | `output_json`, `target_dir`, `timeout_sec` |
| `trivy_stream` | DEBUG | `trivy` | `line`, `stream` |
| `trivy_succeeded` | DEBUG | `trivy` | `duration_ms`, `output_json`, `target_dir` |
| `trivy_failed` | ERROR | `trivy` | `duration_ms`, `exit_code`, `output_json`, `reason`, `stderr_tail`, `target_dir` |
| `trivy_json_parsed` | DEBUG | `parse` | `package_count`, `vulnerability_count` |
| `work_dir_cleared` | INFO | `cleanup` | `path` |
| `csv_written` | INFO | `output` | `kind`, `path`, `row_count` |
| `run_completed` | INFO | `run` | `duration_ms`, `failed_repo_count`, `success_repo_count`, `total_package_count`, `total_vulnerability_count` |

## Operational Notes
- `INFO` should be sufficient for routine runs
- DB warm-up events appear before repo scan events
- `DEBUG` is intended for debugging, not day-to-day monitoring
- Branch selection summaries are emitted even when zero branches are selected
- Repo scan start/end events are emitted even when zero branches are selected

## Source Of Truth
- User-facing behavior: `api.md`, `ops.md`
- High-level design rationale: `decisions.md`
- Tested event contract: unit tests under `test/unit/`

# Logging Contract

このファイルは、ロギング是正後の logging contract を maintainer / contributor 向けに固定する正本です。

## 目的
- 通常実行は `INFO` で読みやすく保つ
- repo 並列実行でも十分な文脈を持たせる
- 深掘りは `DEBUG` で行えるようにする
- HTTPS token のような秘匿値をログへ出さない

## 出力ルール
- アプリケーションログは `stderr` へ出す
- ログは 1 行 1 event の構造化テキストとする
- CSV / JSON 成果物はファイルへ書き込む

形式:

```text
<LEVEL> event=<json> owner=<json> repo=<json> branch=<json> phase=<json> [extra_key=<json> ...]
```

ルール:
- 予約 field の順序は `event`, `owner`, `repo`, `branch`, `phase` に固定する
- 追加 field は key の辞書順で出す
- context が無い場合は `"-"` を使う
- 値は JSON literal として出す

## Level
- `INFO`: 実行進行と要約
- `DEBUG`: branch 選定詳細、commit 解決、parse 件数、Trivy raw line
- `WARNING`: env var 未設定などの回復可能な問題
- `ERROR`: permission、clone、checkout、Trivy、repo scan の失敗

## Trivy Relay
- Trivy の stdout/stderr は Python 側で捕捉する
- raw line の再出力は `DEBUG` のみ
- 各 line には `owner`, `repo`, `branch`, `stream` を付ける
- Trivy failure event には sanitize 済み `stderr_tail` を付ける

## Redaction
- HTTPS URL の userinfo は redact してからログへ出す
- 例:
  - `https://ghp_secret@github.com/org/repo.git`
  - `https://***@github.com/org/repo.git`
- failure excerpt は最後の 20 行だけを保持する

## Event 群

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

| event | level | phase | 主な extra field |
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

## 運用メモ
- 通常実行は `INFO` で十分読めるようにしている
- DB warm-up event は repo scan event より前に出る
- `DEBUG` は障害調査用であり、日常監視向けではない
- branch が 0 本選ばれた場合でも branch selection summary は出す
- branch が 0 本でも repo scan start/end event は出す

## 正本の分担
- ユーザ向け挙動: `api.md`, `ops.md`
- 高レベルな設計判断: `decisions.md`
- event contract の検証: `test/unit/` の unit test

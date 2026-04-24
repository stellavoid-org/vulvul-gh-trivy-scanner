# vulvul-gh-trivy-scanner

GitHub上の複数リポをTrivyでスキャンし、全パッケージと脆弱性をCSVにまとめるツールです。ローカル実行とGitHub Actions実行を想定しています。

- ドキュメント: 詳細は `doc/jp/` を参照（API、ロジック概要、運用メモ）。
- パッケージ: `src/vulvul_gh_trivy_scanner/`
- CLI: `vulvul-scan`（Poetryのconsole_scripts）

## クイックスタート
```bash
pip install .
# Docker が必要です。ホストの Trivy は使いません。
vulvul-scan \
  --repos config/repos.json \
  --gh-parallelism 4 --trivy-parallelism 2 --clear-work-dir \
  --log-level INFO
```
`--out` 未指定時はカレント直下の `./results` に出力されます。指定した場合は `<out>/results` 配下に成果物が置かれます。

## 実行時の前提
- Docker が必要です。Trivy は `aquasec/trivy:0.69.3` のコンテナで実行します。
- ホストに Trivy が入っていても使いません。
- 権限確認の後、clone や branch scan を始める前に Trivy DB warm-up を 1 回だけ直列で行います。その後の各 scan は `--skip-db-update` で走らせます。
- scanner は `vuln` のみです。`secret` と `misconfig` は無効です。
- Trivy 実行ポリシーはアプリ内部で管理します。ユーザが raw な `trivy.yaml` を用意したり編集したりする必要はありません。
- unfixed vulnerability は既定で含めます。アプリは `--ignore-unfixed` を有効にしません。
- 既定の skip dirs は `.git`, `node_modules`, `.venv`, `venv`, `.tox`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `dist`, `build` です。

## リポ構成
- `src/vulvul_gh_trivy_scanner/` : 実装（DTO、Trivyラッパ、GitHubアクセス、CLIエントリ）
- `config/repos.json` : スキャン対象リポ一覧（owner -> [repo, ...]）
- `doc/` : 利用方法、API、ロジック、運用メモ
- `test/unit/` : ユニットテスト
- デフォルト出力先: `./results`（git管理外）

## 出力
- `packages.csv` : owner, repo, branch, commit_hash, package, version
- `vuls.csv` : owner, repo, branch, commit_hash, file_path, vulnerability, package, version, fixed_version

## ログ
- アプリケーションログは `stderr` に出力されます。
- Trivy DB warm-up は branch scan とは別 event で記録されます。
- 既定の `--log-level INFO` では、repo 単位・branch 単位の進行と要約を表示します。
- `--log-level DEBUG` では、branch 選定理由と Trivy の raw line も `owner/repo/branch` 付きで表示します。
- Trivy の出力は匿名のまま端末へ垂れ流さず、Python 側で捕捉して context を付けて再出力します。
- HTTPS URL に埋め込まれた token などの秘匿値は、失敗ログへ出す際に redact されます。

## ブランチ選定
- `all_branches=true` の場合、全 remote branch が名前条件の候補になります。
- `all_branches=false` の場合、`branch_regexes` に一致した branch だけが名前条件の候補になります。
- `branch_activity` を指定すると、branch の履歴上に期間内 commit が 1 つ以上ある branch だけが activity 条件を満たします。
- `scan_default_branch=true` の場合、default branch は `branch_regexes` と `branch_activity` を無視して必ずスキャンされます。

`branch_activity` の指定方法:
- 相対期間: `{ "past_days": 14 }`
- 絶対期間: `{ "since": "20260401T000000", "until": "20260407T235959" }`
  - `since` のみ、`until` のみの open-ended 指定も可能

補足:
- 判定には Git の `committerdate` を使います。
- `since` と `until` は実行環境のローカルタイムゾーンで解釈します。
- この機能は不要な branch の checkout と Trivy 実行を減らしますが、最初の `git clone` 自体は高速化しません。
- remote branch metadata を安全に取得できない場合は `main` にフォールバックせず、その repo を failed 扱いにします。

## ライセンス
同梱の LICENSE を参照。

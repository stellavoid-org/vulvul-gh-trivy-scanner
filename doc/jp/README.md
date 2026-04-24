# vulvul-gh-trivy-scanner docs

このツールの概要とドキュメント一覧です。詳細は各ファイルを参照してください。

## 目的
GitHub上の複数リポを Trivy の filesystem scan で走査し、全パッケージと脆弱性をCSVへ集約します。ローカル実行とGitHub Actions実行の両方を想定しています。

## 主要ドキュメント
- `api.md` : CLIインタフェース、引数、出力ファイル仕様、設定ファイル形式。
- `logic.md` : 処理フロー、並列モデル、主要コンポーネントの役割。
- `ops.md` : 運用ヒント（パフォーマンス、ログ抑制、クリーンアップ）。
- `logging.md` : maintainer / contributor 向けの logging contract と event 群。
- `decisions.md` : contributor / maintainer 向けの短い設計判断記録。

## 手早い使い方
```bash
pip install .
# Docker が必要です。ホストの Trivy は使いません。
vulvul-scan --repos config/repos.json --out results --gh-parallelism 4 --trivy-parallelism 2 --clear-work-dir --log-level INFO
```
`--out` を省略すると `./results` に出力されます。指定した場合は `<out>/results` 配下に成果物が置かれます。

## 実行方式の要点
- Trivy は Docker コンテナ `aquasec/trivy:0.69.3` で実行します。
- 権限確認の後、clone や branch scan を始める前に DB warm-up を 1 回だけ直列で行います。その後の branch scan は `--skip-db-update` で動きます。
- scanner は `vuln` のみです。
- unfixed vulnerability は既定で含めます。アプリは `--ignore-unfixed` を有効にしません。
- 既定の skip dirs は `.git`, `node_modules`, `.venv`, `venv`, `.tox`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `dist`, `build` です。
- Trivy 実行ポリシーはアプリ内部に固定し、ユーザ向けの `trivy.yaml` は持ちません。

## 出力
- `results/packages.csv` : owner/repo/branch/commit/パッケージ/バージョン
- `results/vuls.csv` : owner/repo/branch/commit/対象ファイル/脆弱性ID/パッケージ/バージョン/fixed_version

## 設定ファイル例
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

## ブランチ条件の概要
- 名前条件: `all_branches` と `branch_regexes`
- 履歴条件: `branch_activity`
- 強制包含: `scan_default_branch=true` なら default branch を必ずスキャン
- 相対期間: `past_days`
- 絶対期間: `since` / `until`
  - `since` のみ、`until` のみの open-ended 指定も可能
- 安全側動作: remote branch metadata を安全に取得できない場合は `main` にフォールバックせず、その repo を failed 扱いにする

## ログの概要
- ログは `stderr` に出力されます。
- 既定の `INFO` は通常運用向けで、repo / branch の進行と要約を表示します。
- Trivy DB warm-up は branch scan とは別 event で記録されます。
- `DEBUG` では branch 選定理由と Trivy の raw line も見えます。
- Trivy の line は `owner/repo/branch` 付きで再出力されるため、並列実行でも読めます。

詳しい設定仕様は `api.md`、選定ロジックは `logic.md` を参照。

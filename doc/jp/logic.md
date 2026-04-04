# ロジック概要

## 全体フロー
1. 設定読み込み: `repos.json` から owner->repo のリストを生成し、`GHRepository` に変換する（repo token > org token > tokenless。環境変数未設定でもフォールバックなし）。
2. 権限確認: `GHAccessWithThrottling.get_permissions` を並列で実行する。
3. clone: 権限OKなリポだけ `git clone` を並列実行し、`work_dir` を設定する。
4. Git refs から remote branch metadata と default branch を取得し、`all_branches` / `branch_regexes` / `branch_activity` / `scan_default_branch` に従って対象 branch を決定する。
5. `branch_activity` 指定時は、各 branch を checkout せずに Git 履歴を見て「履歴上の期間内 commit」の有無を判定する。
6. スキャン: リポ単位で並列実行し、リポ内では選ばれた branch だけを逐次 `checkout -> rev-parse -> trivy fs --list-all-pkgs -> parse` する。
7. 集約: `<out>/results` 配下に `packages.csv` と `vuls.csv` を出力し、`--clear-work-dir` 指定時は処理後に作業ツリーを削除する。

## 並列モデル
- リポ間: clone と scan を ThreadPool で並列（`gh_parallelism` / `trivy_parallelism`）
- リポ内: branch は逐次実行（同一ワークツリーでの checkout 競合回避）
- branch activity による絞り込みは checkout 前に行うため、不採用 branch は checkout と Trivy のコストを払わない

## 主要コンポーネント
- `GHAccessWithThrottling`: 権限確認と clone のセマフォ制御
- `get_vuls` の branch selector: remote branch metadata、default branch の扱い、履歴ベース activity filter を扱う
- `trivy_runner`: `trivy fs --format json --list-all-pkgs` を叩く薄いラッパ
- `get_vuls.parse_trivy_json`: `Results[].Packages/Vulnerabilities` を DTO に変換し、branch と commit 情報を付与する
- `infra.dump_json/dump_csv`: 出力ユーティリティ

## DTO
- `Package`: id, name, version, purl/uid, ecosystem, manager, path, branch, commit_hash, depends_on_ids
- `Vul`: file_path, vulnerability_id, severityなど、pkg情報、installed_version、fixed_version（文字列）、branch, commit_hash, raw
- `GHRepository`: owner/repo、branch 選定設定、work_dir/out_dir、packages/vulnerabilities、アクセス状態

## クリア動作
- `<out>/results` は開始時に中身をクリアする（デフォルト base はカレントディレクトリ）
- `--clear-work-dir` 指定時、各リポ処理完了後に clone ディレクトリを削除する

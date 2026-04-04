# 運用メモ

## パフォーマンス
- `--gh-parallelism` で clone と権限確認の並列度を制御する
- `--trivy-parallelism` でリポ間スキャンの並列度を制御する（リポ内 branch は逐次）
- `branch_activity` を使うと、branch 数が多いリポでも不要な branch の checkout と Trivy 実行を減らせる
- ただし `branch_activity` は clone 後の branch 作業を減らす機能であり、最初の `git clone` 自体は高速化しない

## ディスク使用
- `--clear-work-dir` で処理後に clone ディレクトリを削除する
- `<out>/results` は毎回クリーンアップされる（デフォルト base はカレントディレクトリ）

## ログ
- ログは `stderr` に出力する
- 通常運用は `--log-level INFO` を使う。進行確認に必要な event を見せつつ、端末を過度に埋めない
- branch 選定理由や Trivy の raw line を見たい場合だけ `--log-level DEBUG` を使う
- Trivy の raw line は匿名で透過せず、`owner/repo/branch` を付けて再出力する
- 権限、clone、checkout、Trivy 失敗時は `ERROR` event と sanitize 済み `stderr_tail` を出す
- HTTPS URL に含まれる token のような値は redact してからログへ出す

## トラブルシュート
- `index.lock` 競合: branch 逐次処理で回避済み。残る場合は `.git/index.lock` を手動削除する
- `repository not found`: `repos.json` の名前や権限を確認する
- 権限エラーの扱い:
  - トークンなし: `git ls-remote --heads` で確認し、失敗した repo はスキップする
  - トークンあり: `/repos/{owner}/{repo}` を API で確認し、失敗した repo はスキップする
- Trivy 未インストール: 実行前に `trivy` コマンドが利用可能か確認する
- branch activity 判定は push 時刻ではなく Git の `committerdate` を使う。期待と違う結果が出たら、HEAD だけでなく到達可能な履歴全体を確認する
- `scan_default_branch=true` は default branch を必ず含める。default branch も activity filter に従わせたい場合は `scan_default_branch=false` にする
- remote branch metadata を安全に取得できない場合は `main` へフォールバックせず、その repo を failed 扱いにする。設定した filter を無視した誤スキャンを避けるため。

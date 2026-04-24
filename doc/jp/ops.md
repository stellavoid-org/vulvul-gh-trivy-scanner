# 運用メモ

## パフォーマンス
- `--gh-parallelism` で clone と権限確認の並列度を制御する
- `--trivy-parallelism` でリポ間スキャンの並列度を制御する（リポ内 branch は逐次）
- Trivy DB warm-up は権限確認後、clone や repo scan を始める前に 1 回だけ直列実行する
- branch scan worker は `--skip-db-update` で動くため、DB 更新コストは並列 worker に広がらない
- 第1段階は `vuln` のみを走らせる。`secret` と `misconfig` を外すことで branch scan 時間の短縮を見込む
- `branch_activity` を使うと、branch 数が多いリポでも不要な branch の checkout と Trivy 実行を減らせる
- ただし `branch_activity` は clone 後の branch 作業を減らす機能であり、最初の `git clone` 自体は高速化しない

## ディスク使用
- `--clear-work-dir` で処理後に clone ディレクトリを削除する
- `<out>/results` は毎回クリーンアップされる（デフォルト base はカレントディレクトリ）
- Trivy cache は shared Docker volume `trivy-cache` に置く

## ログ
- ログは `stderr` に出力する
- 通常運用は `--log-level INFO` を使う。進行確認に必要な event を見せつつ、端末を過度に埋めない
- 最初の repo scan event より前に DB warm-up event が出る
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
- Docker 未導入: Docker が使えることと daemon に接続できることを確認する
- `trivy config file not found`: runtime internalization 以降の通常利用では起きない想定なので、出た場合は実装バグとして扱う
- warm-up 失敗: Trivy DB warm-up が失敗した場合、clone と branch scan は開始しない。Docker やネットワークを先に直す
- `Need to update DB`: 第1段階では warm-up 中にだけ出る想定。branch scan 中に出る場合は `--skip-db-update` 経路を確認する
- `trivy-cache` volume を消すと、次回 run の warm-up で再度 DB download が起こる
- branch activity 判定は push 時刻ではなく Git の `committerdate` を使う。期待と違う結果が出たら、HEAD だけでなく到達可能な履歴全体を確認する
- `scan_default_branch=true` は default branch を必ず含める。default branch も activity filter に従わせたい場合は `scan_default_branch=false` にする
- remote branch metadata を安全に取得できない場合は `main` へフォールバックせず、その repo を failed 扱いにする。設定した filter を無視した誤スキャンを避けるため。

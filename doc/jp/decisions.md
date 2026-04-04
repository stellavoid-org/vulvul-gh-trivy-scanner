# Engineering Decisions

このファイルは、contributor と maintainer 向けに、公開して残す価値がある設計判断だけを短く記録するものです。ユーザ向けの挙動は `api.md`、`logic.md`、`ops.md` を正本とします。

## Branch Activity History Filter

Status:
- Adopted

背景:
- branch が多い repository では、remote branch が数百本になることがある。
- 名前条件だけでは「最近動いた branch に寄せてスキャンする」目的を満たせない。
- 主に減らしたいコストは clone 後の `checkout -> trivy` であり、clone 自体ではない。

判断:
- `branch_activity` を任意の branch filter として追加する。
- activity は「その branch の履歴上、期間内 commit が 1 つ以上到達可能であること」と定義する。
- 日時判定には Git の `committerdate` を使う。
- `scan_default_branch=true` は安全側の override として維持し、default branch を必ず含める。
- remote branch metadata を安全に取得できない場合は `main` にフォールバックせず fail-closed にする。

実装の形:
- `git for-each-ref` で remote branch refs と default branch を取得する。
- `git rev-list --timestamp --parents --remotes=origin` で remote commit graph を 1 回だけ取得する。
- branch 選定は `name_match AND activity_match` とし、その後 `scan_default_branch=true` なら default branch を追加する。
- branch 名のサニタイズは artifact ファイル名に使うときだけ行い、scan とレポートには実 branch 名を使う。

不採用とした案:
- HEAD commit 日時だけで判定する方法: 今回採用した activity 定義を満たせない。
- branch ごとに個別の Git history コマンドを打つ方法: branch 数が多いと高コスト。
- GitHub API で activity を取る方法: token、権限、rate limit への依存を増やし、現在の Git ベース実装と噛み合わない。

運用上の意味:
- clone 後の不要な checkout と Trivy 実行を減らせる。
- clone 時間自体は減らない。
- merge で取り込まれた commit も reachable history として数える。
- push 時刻は使わない。

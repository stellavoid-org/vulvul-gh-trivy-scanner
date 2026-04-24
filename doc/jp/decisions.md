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

## Structured Logging And Trivy Relay

Status:
- Adopted

背景:
- repository scan は並列で動くため、無名の tool 出力はすぐ読めなくなる。
- maintainer は失敗調査に十分な文脈を必要とするが、token のような秘匿値は出してはいけない。
- 長期保守では、Python 側が logging contract を持ち、Trivy は subprocess として扱う方が単純で壊れにくい。

判断:
- アプリケーションログは `stderr` へ、1 行 1 event の構造化ログとして出す。
- `INFO` は進行と要約に絞り、branch 選定詳細や Trivy raw line は `DEBUG` に寄せる。
- Trivy の stdout/stderr は Python で捕捉し、`owner/repo/branch/stream` を付けて再出力する。
- 失敗 excerpt に含まれる token 的な値は redact する。

実装の形:
- `propagate=False` の専用 logger `vulvul_gh_trivy_scanner` を使う。
- event 整形と subprocess capture は shared helper へ寄せる。
- logging contract の正本は、event 指向の実装と unit test で担保する。

不採用とした案:
- Trivy 出力をそのまま透過する方法: 並列実行時に repo/branch 文脈が失われる。
- Trivy の message 意味を Python で再構築する方法: 保守コストが高い。
- `print` を残す方法: stderr/stdout と level の一貫性が崩れる。

運用上の意味:
- 通常運用では `INFO` で十分読める。
- 深い調査が必要なときだけ `DEBUG` を使えばよい。
- 失敗 excerpt は有用性を保ちつつ、token 漏えいを避けられる。

## Dockerized Trivy With Serialized DB Warm-Up

Status:
- Adopted

背景:
- 長期運用では、Trivy 実行をホストバイナリに依存させるより、既知の Docker image に固定した方が再現性と保守性が高い。
- shared Docker cache volume を使うと、run をまたいで DB download を再利用できる。
- ただし空の shared cache に対して Trivy を並列起動すると、DB 更新が重複したり起動が不安定になりうる。

判断:
- Trivy は Docker 経由で `aquasec/trivy:0.69.3` を使う。
- 権限確認後、clone や並列 repo scan の前に、DB warm-up を 1 回だけ直列で行う。
- warm-up は `image --download-db-only` で実行する。
- branch scan worker は `fs --skip-db-update` を強制する。
- 第1段階の scanner は `vuln` のみに限定する。
- repo ローカルの `trivy.yaml` を要求せず、Trivy 実行ポリシーはアプリコードで持つ。

実装の形:
- Docker runtime 設定は Trivy runner 層に寄せる。
- warm-up と branch scan の両方で shared cache volume を mount する。
- DB warm-up は repo 個別ではなく run 全体の前処理として扱う。
- repo / branch の実行単位は変えない。

不採用とした案:
- ホスト Trivy バイナリを使う方法: 再現性が落ち、実行環境差分が増える。
- worker ごとに DB 更新要否を判断させる方法: update 競合や重複作業が起こりやすい。
- DB expiry をアプリ側で直接読む方法: 正しさに対する利得が小さいわりに保守コストが増える。
- ユーザ管理の `trivy.yaml` を前提にする方法: install 済み package 実行時に path 依存と packaging 依存を生みやすい。

運用上の意味:
- ホストの Trivy インストール有無は重要ではなくなる。
- cache volume を消した直後の初回 run では、warm-up 中に DB download が起こりうる。
- 通常経路の branch scan では DB update message が出ない想定になる。
- install 済み package を別ディレクトリから実行しても、repo 直下の設定ファイル配置には依存しない。

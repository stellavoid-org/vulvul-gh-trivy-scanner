# API / CLI リファレンス

## CLI: `vulvul-scan`
Poetryのコンソールスクリプト設定で提供されるエントリ。内部で `vulvul_gh_trivy_scanner.main_portable.main` を呼び出します。

### 実行前提
- Docker が必要です。
- ホストに Trivy があってもこのアプリは使いません。
- ユーザ向けの `trivy.yaml` は不要です。

### 引数
- `--repos` (必須): リポ一覧JSONへのパス（owner -> [repo, ...]）
- `--out` (省略可, default カレントディレクトリ): ベース出力ディレクトリ。`<out>/results` をクリアして利用。
- `--gh-parallelism` (省略可, default 4): 権限確認とcloneの並列度。
- `--trivy-parallelism` (省略可, default 2): リポ単位スキャンの並列度。第1段階では、DB warm-up 完了後に同時起動される Trivy コンテナ数の上限にほぼ対応します（リポ内ブランチは逐次）。
- `--clear-work-dir` (flag): 各リポ処理後に作業ツリーを削除。
- `--log-level` (省略可, default `INFO`): `DEBUG`, `INFO`, `WARNING`, `ERROR` のいずれか。

### 設定ファイル (`repos.json`)
トークンは環境変数名で指定します。repo token が org token より優先され、環境変数が未設定でもフォールバックはしません。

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
レガシー形式（`"owner": ["repo1", ...]`）も受け付けます。

トークンなしの場合: RESTは叩かず `git ls-remote` で存在と権限を確認します。クレデンシャルヘルパーやSSHでアクセス可能ならそのままcloneされ、権限が無ければ stderr にエラーログを出しつつ該当リポをスキップします。

### 内部 Trivy 実行仕様
第1段階では、Trivy 実行方式はアプリ側で固定します。

- Docker image: `aquasec/trivy:0.69.3`
- 実行ポリシーの所在: ユーザ管理の設定ファイルではなく、アプリ内部の Python コード
- DB warm-up: 権限確認後、clone や並列 scan を始める前に `image --download-db-only` を 1 回だけ直列実行
- branch scan: `fs --skip-db-update --scanners vuln --list-all-pkgs`
- scanner 範囲: `vuln` のみ
- unfixed vulnerability の扱い: `--ignore-unfixed` を有効にしないため既定で含める
- 既定の skip dirs:
  - `.git`
  - `node_modules`
  - `.venv`
  - `venv`
  - `.tox`
  - `.pytest_cache`
  - `.mypy_cache`
  - `.ruff_cache`
  - `dist`
  - `build`

運用上の意味:
- DB 更新責務は warm-up フェーズに寄せる
- branch scan worker は DB 更新を試みない
- cache volume を消した直後の run では、DB download は warm-up 時にだけ起こる
- install 済み package を別ディレクトリから実行しても、repo ローカルの Trivy 設定ファイル配置には依存しない

### ブランチ選定設定
- `all_branches=true`: 全 remote branch が名前条件の候補
- `all_branches=false`: `branch_regexes` に一致した branch だけが名前条件の候補
- `scan_default_branch=true`: default branch を、名前条件と activity 条件を無視して必ず含める

`branch_activity` は次の 2 モードをサポートします。
- 相対期間: `{ "past_days": 14 }`
- 絶対期間: `{ "since": "20260401T000000", "until": "20260407T235959" }`
  - `since` のみ、`until` のみの open-ended 指定も可能

ルール:
- `branch_activity` は省略または `null` を許可する
- `past_days` は正の整数でなければならない
- `since` と `until` は `YYYYMMDDTHHMMSS` 形式でなければならない
- 絶対期間モードでは `since` と `until` の少なくとも一方が必要
- `past_days` と `since` / `until` は同時指定できない
- `since` と `until` は実行環境のローカルタイムゾーンで解釈する
- 比較境界は inclusive
- activity 判定には Git の `committerdate` を使う
- branch の履歴上、期間内 commit が 1 つ以上あれば activity 条件を満たす

継承:
- owner-level の `branch_activity` は、repo-level で `branch_activity` を指定しない限り継承される
- repo-level の `branch_activity: null` は owner-level の activity filter を無効化する
- repo-level の `branch_activity` object は owner-level object を丸ごと置き換える
- object の deep merge はしない

### 出力ファイル
- `packages.csv`: `owner,repo,branch,commit_hash,package,version`
- `vuls.csv`: `owner,repo,branch,commit_hash,file_path,vulnerability,package,version,fixed_version`

### ログの挙動
- ログは `stderr` に出力します。CSV や JSON 成果物はファイルへ書き込みます。
- 既定の `INFO` では、実行開始/終了、DB warm-up、branch 選定 summary、repo scan、branch scan、cleanup、CSV 出力 summary を表示します。
- `DEBUG` では、branch ごとの選定理由、commit hash 解決、parse 件数、Trivy の raw stream line も表示します。
- Trivy の raw line は Python 側で捕捉し、`owner`, `repo`, `branch`, `stream` を付けて再出力します。
- failure log の `stderr_tail` などには sanitize を適用し、HTTPS URL に含まれる token は redact します。

例:

```text
INFO event="branch_scan_started" owner="alice" repo="demo" branch="main" phase="branch_scan" branch_index=1 branch_total=3
DEBUG event="trivy_stream" owner="alice" repo="demo" branch="main" phase="trivy" line="INFO Number of language-specific files num=3" stream="stderr"
```

### 実行例
```bash
vulvul-scan \
  --repos config/repos.json \
  --out out_dir \
  --gh-parallelism 5 \
  --trivy-parallelism 5 \
  --clear-work-dir \
  --log-level INFO
```

## Pythonモジュール
- `vulvul_gh_trivy_scanner.get_vuls.get_vuls(repos, gh_parallelism, trivy_parallelism, out_root, clear_work_dir)`
  - GHRepositoryのリストを受け取り、成功リポ/失敗リポを返す
- DTO: `models_repo.GHRepository`, `models_vuln.Package`, `models_vuln.Vul`
- DB warm-up: `trivy_runner.warmup_trivy_vuln_db()`
- 実行ラッパ: `trivy_runner.run_trivy_fs(target_dir, output_json, owner=..., repo=..., branch=...)`
- GitHubアクセス: `api.GHAccessWithThrottling`（権限確認とcloneの並列制御フック）

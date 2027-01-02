# arata を AI (LLM) から使う

## 概要

arata は AWS のログと設定を定期的に改め、**前回から新しく発生したもの**を報せる監査エンジン。エンジンが行うのは収集・保存・差分判定・レポート生成 (report.json / report.md) まで。通知・定期起動・要約は組み込み側 (cron スクリプトや LLM) の仕事。

LLM の役割は「危険の判定を代行する」ことではなく「人が短時間で判断できる材料に整える」こと。判定の責任は規則 (エンジン) と人にある。LLM は allowlist を書き換えない (approve は人が実行する)。

## 概念

- **新規の二層判定**: 「新規」は 2 つの基準で決まる。
  - allowlist.yaml: 人が承認した既知リスト (git 管理)。ここにある主体は報告しない
  - 前回の観測状態 (ストア): 機械が前回見たもの。一度報告したものは翌日は鳴らない
- **baseline**: `arata init` で導入時に見えた主体。new_principal の対象外だが allowlist には入っていない。
  導入時点で侵入済みの主体も紛れるので、init 後に人が一度眺める
- **イベント型 (event)**: 窓内の出来事を報告する (root_usage, iam_changes, access_denied, unknown_assume_role, login_bruteforce など)。
  窓に現れなくても「解消」にはしない。途切れた後に再び現れたら **recurred (再発)**
- **状態型 (state)**: 今の状態を報告する (new_principal と週次の credential_hygiene / guardduty_findings / posture / access_analyzer / waf_review / log_hygiene)。観測されなくなったら **resolved (解消)**
- **週次チェックとスナップショット**: 週次はアカウントの「今の状態」(認証情報レポート・GuardDuty・Access Analyzer・姿勢) を取って前回と比べる。
  取れなかったソースのチェックは skip され、前回の finding は解消にならない (権限が外れたことを「直った」と誤認しない)。
  posture は一部の項目だけ取れなければ取れた項目で評価し、`coverage.sources_failed` に `partial: true` と `action` が出る
- **ingest_delay (再走査)**: CloudTrail / CloudWatch Logs は記録まで数分〜15 分遅れるので、run は窓の前を `ingest_delay` だけ引き直す。前回の窓の末尾の出来事が今回のレポートに入ることがある (時刻が窓の From より前でも誤りではない)
- **プロファイル**: 周期ごとの窓とチェックの組。**実行されるのは設定の `profiles` に書いたチェックだけ** (暗黙の既定は無い)。
  実際に何が走りどの閾値が効いているかは `arata profiles` で見る (口ごとの値は `arata config show endpoints`)。どのプロファイルにも入っていないチェックは `CHECK_UNUSED` で警告される
- **重大度**: critical / high / medium / low / info。info は findings ではなく `info` 欄に入り、件数に数えない
- **coverage**: 「静かだったのは平和だからか、取れていなかったからか」を区別する欄。要約では必ず確認する
- **日付**: 日次集計 (アプリ層チェックの `date`) の日は UTC。時刻は RFC3339 (UTC)

## コマンド

| コマンド | 用途 | LLM が実行してよいか |
|---|---|---|
| `arata config init --audit-account <12 桁の ID>\|none [--out FILE]` | 推奨設定の雛形を書き出す (既定は `./arata.yaml`。`--out -` で標準出力。既存ファイルは `--force` 無しでは上書きしない)。`--audit-account` は必須で、既定は無い: 別のアカウントのロールが読み取り専用ロールを引き受けて監査するならそのアカウントの ID (allowlist.yaml にも `account:` で書く)、外から監査しないなら `none`。どちらかは人に確かめる (推測で選ばない) | 人の指示があれば |
| `arata config init --diff` | 今の設定とこの版の雛形の差分 (入っていないチェック、既定値と違う値、節に書いていない新しいパラメータ (`missing_param`)、未知のキー、選んでいない `audit_account`、エディタ用の行が指す別の版 (`schema_url`)) | よい (読み取りのみ) |
| `arata config check [--format json]` | 設定と allowlist.yaml の形をオフラインで検査 (AWS・ストアに繋がない。`ok` / `warn` / `ng` と「ファイル:行」。問題があれば終了コード 2)。allowlist.yaml を編集したら実行する。`arata config role-params [--format json]` は、読み取り専用ロールの `AllowedLogGroupNames` に渡す値 (sources の log_group の一覧) を設定から出す (AWS に繋がない) | よい (読み取りのみ)。見張りの一覧は `arata watchlist check FILE [--against FILE] [--format json]` (ADR 0166) |
| `arata profiles [--format json]`、`arata config show endpoints [--format json]` | プロファイルごとに実際に走るチェックとパラメータ、その由来 (checks: / 既定値)。チェックの値は `checks:` に 1 つで、どのプロファイルでも同じ (プロファイルごとの上書きは無い)。`arata config show endpoints [--format json]` は、名前付きの口 (設定の最上位の `endpoints:`。メソッドとパス) ごと・検査ごとに、効いている最終の値と、その値を書いた場所 (`endpoint` 口の行・`group` 束の行・`checks` 検査の値・`default` 既定値)。口の線・重大度・除外を直す前と後に見る (AWS・ストアに繋がない。スキーマは `arata schema arata-config-endpoints`) | よい (読み取りのみ) |
| `arata doctor` | 権限・ロググループ・形式の解釈率を検査 | よい (読み取りのみ) |
| `arata init [--window 7d] [--resume]` | ベースライン収集 (findings は出さない) | 人の指示があれば |
| `arata run --profile daily --out DIR` | 収集 → 評価 → レポート | 組み込み側が定期実行する |
| `arata run --profile daily --dry-run [--window 1h] --out DIR` | 試しの実行。ストアに何も書かず、いま定時の実行を流したら出るものを見る (指摘は報告済みにならず、次の定時の実行でも出る)。`--window` で見る期間を短くできる。レポートは `dry_run: true` で、aratam は送らない | よい (ストアは読むだけ。AWS の読み取りは行い、Logs Insights の費用は期間に応じてかかる) |
| `arata report --profile daily [--format md]` | 最後のレポートを再表示 | よい |
| `arata report --month 2026-10` / `--from D --to D` | ストアだけから期間レポート (収集しない) | よい |
| `arata review [--format json]` | 未対応 (open / acked) の一覧と approve の対象 | よい |
| `arata approve <id> --note ... [--expires] [--tag] [--commit]` | allowlist に追記し finding を解消 (`--destination` は主体ではなく、外向きの引き受けの行き先のアカウントを既知にする) | **しない** (人に提案する) |
| `arata ack / snooze --until / resolve <id>... [--reason <理由>] [--by <人>] [--dry-run] [--format json]` | finding の状態を変える (理由と操作した人はストアに残る。`--dry-run` は検査だけでストアを書かない)。ID は空白かカンマで区切って 100 件まで。全部を確かめてから 1 回で書き、1 件でも通らなければ何も書かない。ID ごとの結果は `--format json` (`arata schema triage-result`) | 人の指示があれば (`--dry-run` はよい) |
| `arata repo check … [--github] [--format json]` | 監査を回すリポジトリ (`arata repo init` の一式) が揃っているか。`--github` で environment と秘密の名前も読む (GET だけ。値は読まない)。足りない秘密の登録のコマンドを出す | よい (読むだけ)。出たコマンド (`gh secret set`) は人が打つ |
| `arata help ai onboarding` | 導入の流れ (init の後、最初の run の指摘を通知の前に片付ける手順。ack / snooze / resolve の使い分け。チェックやソースを後から足すときの順番、設定の値の決め方) | よい (読み取りのみ) |
| `arata help ai logs` | 記録の集め方 (どの記録があればどのチェックが動くか、ログの出し方、doctor の読み方) | よい (読み取りのみ) |
| `arata help ai request_lines` / `arata help ai user_id` / `arata help ai dest` | 1 リクエストが複数行のアプリのログ (Rails の既定のログなど) を `format: request_lines` で読む設定の書き方と確かめ方 / ユーザー ID の要るチェックのために、アプリへ足す 2 種類の行 (actor / auth) の形・出し方と、`request.user_id` / `request.auth` の書き方 / 送り元ごとの宛先の数 (ADR 0117) のために足す宛先の行 (メールアドレスは出さず、鍵付きのハッシュの先頭 16 ビットだけ) と `request.dest`・`checks.dest_fanout` の書き方 | よい (読み取りのみ) |
| `arata ipranges build --aws F --gcp F --azure F --oci F --out FILE` / `arata help ai ip_ranges`。`arata iporgs build --asn F --country F --out FILE` / `arata help ai ip_orgs` | 手元に取ったクラウドの事業者の公開の一覧を、設定の `ip_ranges` が読む 1 つのファイルにまとめる (取りには行かない) / 一覧の取り方・置き方・読み方。手元に取った DB-IP Lite の ASN と国の一覧を、設定の `ip_orgs` が読む 1 つの表にまとめて確かめる (取りには行かない) / 表の取り方・置き方・読み方 | よい (ファイルを書くだけ。`iporgs` の `--force` と PR は人) |
| `arata help ai playbook [<check>]` / `arata help ai threats [<id>]` | チェックごとの対処手順 / 公開された攻撃の事例と、arata で見えるもの・見えないものの対応表 | よい (読み取りのみ) |
| `arata help ai runtime` | GitHub Actions で動かす環境 (リポジトリの設定・OIDC の信頼・secrets) のチェックリストと、`context_file` の下書きの手順。リポジトリの一式を書き出す `arata repo init` と、この版の一式と比べる `arata repo init … --diff --format json` (読み取りのみ。スキーマは `arata schema repo-diff`) の使い方もここ | よい (読み取りのみ) |

## 終了コード

- `0`: 正常 (findings の有無に関係なく)
- `2`: 設定 / 権限エラー (doctor は問題があれば 2)
- `3`: 収集の一部失敗。レポートは出ている。`coverage.sources_failed` を見る

## 標準エラーのログと code

エンジン自身のログは標準エラーに JSON 行で出る。`code` は固定語彙で、ERROR と WARN の行には必ず付く。機械で読んでよいのは `level`・`code`・`source`・`run_id` (`arata schema log`)。`msg` は人向け。

| code | 意味 | 対処 |
|---|---|---|
| `ACCESS_DENIED` | IAM 権限不足 (`action` に不足した action) | 読み取りロールに action を足す。`arata doctor` の表の最後に必要な action が出る。1 つのロググループの `logs:StartQuery` だけなら、ロールの `AllowedLogGroupNames` (読ませる一覧) に無いか、`DeniedLogGroupNames` (読ませない一覧) にある。前者なら、人がロググループの中身の種類を確かめたうえで `arata config role-params` の値でスタックを更新する。後者なら、そのソースを設定から外す |
| `LOG_GROUP_MISSING` | ロググループが無い / 名前変更 | config.yaml の `log_group` を直す |
| `FORMAT_MISMATCH` | 解釈率が閾値未満 (そのソースは失敗扱い)。`collect: hourly` のソースは UTC の日ごとに判定し、新しい日だけが下回ったなら前の日の値でチェックを評価する (`coverage.sources_failed[].evaluated_until`。ログの `held_from` から後の値は出していない) | `samples` を見て `format` / `fields` / `regex` / `stream_prefix` を直す。一致が急に 0 近くになったら、送る側でストリームの名前が変わり、行が `stream_prefix` の外に移っていないか確かめる。混在ストリームなら `expected_match_rate` を下げる。`request_lines` で `reason` が `request_id` / `complete_rate` なら `request.id` と最初の行の正規表現を直す (`arata help ai request_lines`) |
| `FORMAT_DRIFT` | 解釈率が直近平均から急落 (警告) | アプリのデプロイでログ形式が変わっていないか確認する |
| `QUERY_LIMIT` | Insights の同時実行・スキャン上限、LookupEvents のスロットル | 時間を置いて再実行。`max_scan_gb` を見直す |
| `QUERY_INVALID` | クエリ / 設定の不備 (Insights の構文エラーなど) | `arata doctor` の `queries` 行を見る |
| `STORE_LOCKED` | 同じストアを別プロセスが使用中 (`run --dry-run` は、ストアを複製する間に書き込み中の実行がいるとき) | 前の実行が終わるのを待つ |
| `STORE_CORRUPT` / `STORE_LARGE` | SQLite を開けない (`arata rebuild` で既存の SQLite が無い・読めないときも)。`s3://` のストアで raw があるのに SQLite が無いときも、書き込み系のコマンドはこれで止まる (`report` / `review` は警告して続く) / `s3://` のストアの SQLite (展開後) が、開ける上限の半分を超えた (警告。上限を超えると `STORE_CORRUPT` で止まる) | 人に知らせる。`arata rebuild` で raw から作り直せる。SQLite が読めなければ `--from-scratch` (findings が空になり次の run で全部が再報告されるので、人の判断を仰ぐ)。`STORE_LARGE` は、`arata store stats` (読むだけ) で何が大きいかを示す。行を消すかは人が決める |
| `STORE_CONFLICT` / `INTERRUPTED` | `s3://` のストアを別の実行が先に書いた / SIGINT / SIGTERM で止まった (どちらも終了コード 2。何も上書きしていない・`s3://` のストアには保存していない。この実行の結果は保存されず、report も出ない) | 同じコマンドをもう一度実行する。衝突を繰り返すなら同時に走っている実行を止める |
| `STORE_UNAVAILABLE` | `s3://` のストアに問い合わせられない (権限・通信。終了コード 2) | `arata doctor` の `store_read` を見る。破損ではないので `rebuild` はしない |
| `ACK_REFUSED` / `FINDING_RESOLVED` / `FINDING_NOT_FOUND` | 片付けの表が許さない `arata ack` を止めた (high・critical と、同じ指摘のまま重大度の上がる余地の無いもの) / 既に resolved の finding に ack・snooze を打った (resolve は何もせずに通す) / 渡した finding の ID がストアに無い (どれも終了コード 2。ストアは変えていない) | ack しない。正規の主体なら approve、期日を決めて見直すなら snooze、直したなら resolve (標準出力と `arata help ai playbook <check>` の「片付け」)。どうしても ack するなら人が `--force --reason` で / 何もしなくてよい。resolved は片付けた時点の証拠では戻らず、新しい証拠 (新しい送り元・時・日・理由、重い重大度) が来たら新規として報告される (ADR 0103) / `arata review` で ID を確かめる |
| `RUN_MISSED` | 前回実行から周期の 2 倍以上空いた | 起動側 (cron など) の障害を疑う。`truncated: true` なら取りこぼしあり |
| `COLLECT_FAILED` | 上記に分類できない収集エラー | ネットワークなどを確認して再実行 |
| `CONFIG_INVALID` / `ROLE_POLICY_LARGE` / `CONFIG_IGNORED` | 設定ファイルの読み込み・検証エラー / `arata config role-params` の一覧で、読み取り専用ロールのインラインポリシーが IAM の上限 (10,240 文字) に近い見込み (警告。値は出す) / 設定ファイル (arata.yaml・allowlist.yaml) に、書いてあるが読み込みが使わない行がある (キーが null の行、ソースの kind が読まない項目。警告。`config check` は行ごとに `line` と `key`、`run` / `evaluate` は 1 行で `keys`。ADR 0139) | エラーメッセージに従い設定を直す / スタックの更新が失敗するおそれがある。ソースのロググループを減らせないか人に確かめる / 判定は変わらない。`arata config check` で行を見て、消すか正しい場所に移すかを人に確かめる (書いたつもりの設定が効いていない) |
| `CHECK_UNUSED` / `CHECK_IDLE` / `CHECK_NO_INPUT` / `USER_IP_UNAVAILABLE` / `VOLUME_UNJUDGED` / `SOURCE_UNREAD` | どのプロファイルにも入っていないチェックがある / プロファイルに入っているが、設定のせいで何も見ないチェックがある (設定が空・要る記録を出すソースが無い。理由は report.json の `coverage.checks_skipped[]` の `cause: idle` の行) / 走ったチェックの材料 (判定に使う行) が、収集した日の 7 日続けて 0 (`coverage.inputs[]` の `zero_days`) / チェックの読む利用者の ID と IP の組の記録が、窓の中の日に無い (期限 `retention.user_ip_days` を過ぎた・`rebuild --from-scratch` の後。日と影響は `coverage.notes`。ADR 0131) / `source_volume_drop` の見るソースのうち、日の行の数が残らず、CloudWatch の `IncomingLogEvents` も読めないものがある (止まっても知らせない。理由は `coverage.sources_unjudged[]`。権限が無ければ `action` に `cloudwatch:GetMetricData`。ADR 0136) / どのプロファイルのどのチェックも読まないソースがある (`config check` の行。ADR 0135) (警告。`checks` に名前) | 前者: 入れ忘れなら profiles に足す。`arata config init --diff` で雛形と比べる。意図して外したなら人に確認するだけでよい。後者: 「0 件 = 平常」と読まない。設定を書くかソースを足す (`arata help ai logs`) か、profiles から外すかを人に確認する。3 つ目: 「0 件 = 平常」と読まない。チェックの設定 (paths・statuses など) がアクセスログの実際の値と合っているかを人に確認する。4 つ目: 重い指摘が出ない・軽く出ることがある。`coverage.notes` の日と影響を人に伝える (作り直した日が窓から外れれば出なくなる)。5 つ目: 「量の指摘が無い = 平常」と読まない。読み取りのロールに `cloudwatch:GetMetricData` を足すか (`arata doctor` が確かめる)、`source_volume_drop.sources` から外すかを人に確認する。6 つ目: チェックの `sources` の書き忘れか、使わなくなったソースかを人に確認する |
| `REPORT_NOT_FOUND` | `arata report --profile X` で、そのプロファイルの run がまだ無い (終了コード 2) | 先に `arata run --profile X` を実行する。プロファイル名の打ち間違いも疑う |
| `SOURCE_CATCHUP` / `SOURCE_CATCHUP_TRUNCATED` / `SOURCE_COLLECT_LIMITED` | 前に失敗したソースを取れていた位置から引き直している (警告) / 遅れが `max_catchup` を超え、古い分を取りこぼした (警告) / 1 回の収集が `max_collect` に当たり、そこまで集めて止めた (警告。続きは次の回が集める) | 前者は何もしなくてよい (続くなら前の run の code を見る)。後者は取りこぼした期間を人に知らせる |
| `NO_LOG_LINES` / `STREAM_PREFIX_OUTSIDE` / `LOG_GROUP_UNVERIFIED` / `TRAIL_FILE_INVALID` | 窓の中にログの行が無い (警告) / `stream_prefix` の外のストリームに形式に合う行が出ていて、集めていない (警告。ADR 0097。report.json の `coverage.formats[].outside_code`) / ロググループの保存期間などを確かめられないまま問い合わせた (警告) | `log_group`・`stream_prefix` と、`logs:DescribeLogGroups` の権限を確かめる (`arata doctor` は接頭辞ごとの行数も出す。`arata help ai logs`) / `cloudtrail-s3` で trail の S3 のファイルを読めず飛ばした (警告。`key` にキー。続くなら配信先と改ざんを疑う) |
| `AGGREGATE_TRUNCATED` / `REQUESTS_UNTAGGED` / `LISTED_QUERY_FAILED` / `PARTS_REREAD_LIMITED` | 集計が行の上限で切れた / request id の無い最初の行を数えていない / 一覧の IP に絞った問い合わせ (count_rule_status の listed。ADR 0069) が失敗し、その日の分を数えていない / 口の設定を変えた後の、貯めた部品の読み直しを 1 回の上限 (2 GB か `max_scan_gb` の半分) で止めた (ADR 0155) (どれも件数が少なめに出る。警告。後ろの 2 つは次の run が続きをする) | 件数を下限として読む。どのクエリがどれだけ切れたかは report.json の `coverage.formats[].queries[]` と `coverage.truncated_days[]` (`arata help ai report`)。2 つ目は `arata help ai request_lines` |
| `USER_ID_MISSING` / `USER_ID_INVALID` | ユーザー ID の付いたリクエストが無く、要るチェックを skip した / 形に合わないユーザー ID・ログインの結果を捨てた (警告) | アプリの行と `request.user_id` / `request.auth` を確かめる (`arata help ai user_id`) |
| `WAF_RESOURCES_UNKNOWN` / `WAF_LABELS_UNKNOWN` / `MATCH_RATE_HISTORY_UNAVAILABLE` | WebACL の資源の一覧を取れず不明として扱った (サービス側の権限が無い種類の拒否は予定どおりで INFO。WARN は予定外の失敗だけ) / マネージドのルールグループのラベルの名前空間を読めず、目印のルールを見分けていない / 直近の解釈率を読めず、急落 (`FORMAT_DRIFT`) を判定していない (警告) | 前者は読み取りロールの権限。後者が続くならストアの状態を人に知らせる (見ていない状態) |
| `INIT_INCOMPLETE` / `ALLOWLIST_MISSING` / `IP_ORGS_UNREADABLE` / `WATCHLIST_UNREADABLE` / `REBUILD_WARNING` / `REBUILT_FROM_SCRATCH` / `REBUILD_BACKUP_EXPIRED` / `USER_IP_PURGE_DIFFERS` / `USER_IP_PURGE_FAILED` / `USER_IP_BACKUP_OVERDUE` | init が途中で止まった / allowlist が無く空として扱った / `ip_orgs` (IP の会社と国の表) を読めず、`user_multi_source` の high を絞っていない (今までの判定のまま)・`user_watch` の国外を判定できない / 見張りの一覧を読めず、前に読めた内容で見ている (指摘 `watchlist_unreadable` の playbook を見る) / rebuild の警告 / raw だけから作り直した (警告) / 期限を過ぎた `audit.sqlite.bak` を消した (INFO) / `arata purge-user-ip` (前の版が溜めた利用者の ID と IP の組を消す。ADR 0131) で、判定が変わるので消さなかった / 断った・途中で止まった / その控えが消す日を過ぎて残っている (警告) | `arata init --resume`。allowlist の場所を確かめる。表は作り直す (`arata help ai ip_orgs`)。最後のものは、次の run で未解決の指摘がすべて new として再報告されると人に知らせる。`purge-user-ip` は、数えるだけ (既定) なら実行してよい。`--apply` と控えの削除は戻せないので、人が行う |
| `REPO_SET_DIFFERS` / `REPO_NOTIFY_MISMATCH` / `REPO_FLASH_PROFILE` | `arata repo check` のファイルの検査: 監査を回すリポジトリの一式が、この版の一式と揃っていない (生成物の違い・古い版の残り・ワークフローの使う秘密・アカウントの設定が無い) / `aratam.yaml` が bot トークンの方式でない / `--flash` の一式なのに `arata.yaml` の `profiles.hourly` (15 分の取得では `profiles.fast`) に `min_severity` が無い | その行の `fix` を人に示す (`arata repo init … --force`、`slack` の節に書く行、`profiles.hourly` に足す `min_severity: high`)。生成物を手で直さない |
| `REPO_ENVIRONMENT_MISSING` / `REPO_ENVIRONMENT_OPEN` / `REPO_ENVIRONMENT_PROTECTED` / `REPO_SECRET_MISSING` / `REPO_SECRET_UNUSED` / `REPO_SECRET_OUTSIDE_ENVIRONMENT` / `REPO_FORKING_ALLOWED` / `GITHUB_API_FAILED` | `arata repo check --github`: environment が無い / デプロイできるブランチが既定のブランチだけでない / レビュー担当か待ち時間が付いている (警告) / 使う秘密が未登録 / 使わない秘密が残っている (警告) / リポジトリの (environment でない) 秘密がある / 非公開の fork を許している (読めなければ警告) / GitHub の API を読めない | 秘密は `missing_secrets` のコマンドを人が打つ (arata も LLM も登録しない。値を受け取らない)。environment は `github/` の Terraform を人が当てる (`arata help ai runtime`)。fork は組織の設定で禁じるのを先に (`fix` の 1 つ目。組織の所有者が打つ) |

`RUN_MISSED` と終了コードは LLM を経由せず組み込み側が直接通知する規則になっている。

## allowlist.yaml の形式

```yaml
principals:                       # 主体の指定は arn / account / arn_pattern のどれか 1 つ
  - arn: arn:aws:iam::123456789012:role/github-actions-deploy
    note: GitHub Actions の OIDC デプロイロール
    approved_by: alice
    approved_at: 2026-10-21
    tags: [deploy]                # IAM 変更を info に下げる (アクセスキーの作成と、信頼ポリシーを外へ広げる変更は下げない)
  - account: "111122223333"       # そのアカウントの全主体 (SaaS 連携用)
    note: SaaS の監視連携
  - arn_pattern: arn:aws:iam::123456789012:role/ci-*   # glob (* は / も含む)
    expires: 2026-12-31           # 期限付き。過ぎたら expired として再報告
    dynamic_source: true          # 送信元が毎回変わる主体。principal_new_source の low を出さない
  - arn: arn:aws:iam::123456789012:role/ai-investigation-readonly
    note: 個人情報を含むロググループは IAM で Deny している
    expected_denied: ["logs:StartQuery", "logs:Get*"]   # access_denied で数えない拒否 (サービス:操作の glob。note 必須)
source_ips:
  - cidr: 203.0.113.0/24          # アプリ層チェックの対象外にする IP。principal_new_source でも新しい送信元にしない
    note: 本社
secrets_access:                   # 主体 × 読んでよい秘匿値 (名前・パスの glob)。secret_access の初出に数えない
  - { principal: "arn:aws:iam::123456789012:role/example-app-task", secrets: ["prod/app/*"] }
  - { principal: "arn:aws:iam::123456789012:role/example-app-exec", secrets: ["/example-app/prod/secrets/*"], bulk: exempt, note: 起動時に ECS が読む }   # 一括読み出しの数からも外す (サービスのロールだけ。広い glob はエラー。ADR 0073。ECS が発行した認証情報の直後の読み取りだけ。ADR 0076。作り直すと末尾の乱数が変わるロールは principal の代わりに principal_pattern: "arn:aws:iam::123456789012:role/<スタック>-<論理 ID>-*"。* は英数字だけに一致。ADR 0079)
assume_destinations:              # 外向きの引き受けで、行き先として既知のアカウント。そこへの MFA ありの引き受けは unknown_assume_role が報告しない
  - { account: "111122223333", note: 運用を受託しているアカウント, expires: 2027-03-31 }   # principals の account: とは別 (主体は承認されない)。note 必須。roles: ["ReadOnly"] でロールに絞れる
assume_pairs: [{ caller: "arn:aws:iam::123456789012:user/alice", roles: ["cdk-hnb659fds-deploy-role-123456789012-*"], require_mfa: false, note: cdk deploy }]   # 自アカウントの中の既知の「呼び出し元 × ロール」の組。当たる内部の引き受けは unknown_assume_role が報告しない (呼び出し元は承認しない。caller か caller_pattern、roles・require_mfa・note は必須。approve は書かない。ADR 0120)。caller の代わりに caller_account: "111122223333" と書くと、その外部アカウントから自アカウントのロールへの内向きの引き受けに効く (アカウントは承認しない。ADR 0121)
oidc_subjects:                    # OIDC でのロールの引き受け (GitHub Actions など) の既知の入り口。oidc_assume_role が比べる。approve は書かない (人が書く。arata help ai playbook oidc_assume_role)
  - { provider: token.actions.githubusercontent.com, role: "arn:aws:iam::123456789012:role/github-actions-deploy", repo: example-org/example-repo, refs: ["refs/heads/main"], note: 本番のデプロイ }
shared_sources: [{ cidr: 198.51.100.0/24, note: 試験の会場, approved_by: alice, approved_at: 2026-11-28, expires: 2026-12-20 }]   # NAT の内側に多くの利用者がいる送信元 (学校・会場・社内の回線)。外さず、login_bruteforce・rate_limited_ip が高い下限 (shared_min_count) で見る。note 必須。source_ips とも当たる IP は source_ips が優先 (外す)。IPv4 は /24、IPv6 は /48 より広い範囲は config check が warn
```

承認の判断基準は `arata help ai approve`。

## 認証の注意

- エンジンは AWS SDK の標準認証チェーン (環境変数 / `~/.aws/config` の profile / ロール) に従う
- `aws login` (ブラウザでのサインイン) のセッションは Go SDK から直接読めない。
  `credential_process = aws configure export-credentials --profile <login 済み profile> --format process` の profile を作るか、本番は Roles Anywhere / インスタンスロールを使う
- 権限は読み取りのみ。追加の裏取りをするときも読み取り API だけを使う
- 例外は `iam:GenerateCredentialReport` (書き込み系: 認証情報レポートの生成のみ)。拒否されても 4 時間以内に生成済みのレポートがあれば使う。必要な action の一覧は `arata doctor` の表の最後に出る
- 読み取り専用ロールが中身を読めるのは `AllowedLogGroupNames` に並べたロググループだけ (`*` なら全部、`none` ならどれも読めない)。`DeniedLogGroupNames` に書いたもの (個人情報だけを書くログなど) は明示の Deny で読めない。`sources` に書かない。ソースを足したら `arata config role-params` の値でロールのスタックを更新する。一覧に足すのは人が中身の種類 (個人情報が混ざらないか) を確かめてから

## 次に読むもの

- `arata help ai report`: report.json の構造と要約の手順。`arata help ai approve`: 承認判断の基準
- `arata help ai config [<節>]`: 設定ファイルの項目の一覧 (型と範囲・書かないとき・説明)。設定を書く・直すときに、その節だけを読む。`arata help ai allowlist`: 既知リスト (allowlist.yaml) の項目、`arata help ai aratam-config`: aratam の設定 (aratam.yaml) の項目
- `arata help ai onboarding`: 導入の流れ。init の後の最初の run は通知せずに流し、review で 1 件ずつ片付けてから定時の通知を始める。チェックやソースを後から足すとき、設定の値 (`failure_statuses` など) を決めるときにも読む
- `arata help ai logs`: 記録の集め方。チェックが skip される・解釈率が低い・ロググループが無いときに読む (チェックと記録の対応表、ALB・WAF・nginx・アプリのログの出し方)
- `arata help ai request_lines`: 複数行のアプリのログ (Rails の既定のログなど) をリクエスト単位にまとめて読む設定。見本の行から `request:` を書くとき、`requests` が `FORMAT_MISMATCH` のときに読む。`arata help ai user_id`: アプリにユーザー ID の行 (actor / auth) を足して読む。足す行の形と出し方 (種類と内部の ID だけ)、`request.user_id` / `request.auth` の書き方、doctor の `requests` の行にユーザー ID の warn が出たときに読む
- `arata help ai ip_ranges`: クラウドの事業者の IP の範囲の一覧 (`ip_ranges`) を取って置く手順と、finding の data の `cloud` の読み方。doctor の `ip_ranges` の行が出たときに読む。`arata help ai ip_orgs`: IP の会社と国の表 (`ip_orgs`) を取って置く手順と、`user_multi_source` の data の `origin` の読み方。`origin.fallback` に値があるとき、doctor の `ip_orgs` の行が warn・ng のとき、`iporgs build` が止まったときに読む
- `arata help ai playbook <check>`: チェックごとの対処手順 (確かめる順番・判断の分かれ目・対処の選択肢)。一覧は `arata help ai playbook`
- `arata help ai runtime`: 利用者の環境 (GitHub Actions で動かすリポジトリ) を作る・見直すときのチェックリスト。環境を作るときは、aratam の `llm.context_file` (監査対象の前提) の下書きまで行う (手順は同じ文書。マージは人)
- `arata help ai threats`: 公開された攻撃の事例と、その段階ごとに arata のどのチェックで何が見えるか・見えないかの対応表。チェックを入れるか迷うとき、指摘の背景を説明するときに読む (本文は `arata help ai threats <id>`)
- `--format json` を付けると `{topic, sections: [{title, body}]}` で受け取れる

## 出力を機械で読むとき

読むのは `--format json` と report.json。読んでよい項目は `arata schema <名前>` の JSON Schema にある (`arata schema` で名前の一覧)。表や文 (table / text / md、ログの `msg`) は人向けで、版をまたいで文言と並びが変わるので、grep や行の位置で読まない。`config` だけは出力でなく、設定ファイル (arata.yaml) の書き方のスキーマ (項目の説明・既定値・範囲。書いた後は `arata config check` で確かめる)。出力では、知らない項目は無視する。`enum` のある項目で知らない値を見たら止める。`schema_version` が知っている版より大きければ止める (項目が消える・意味が変わるときに上がり、Release の本文に書かれる)。

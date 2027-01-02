# arata 設計書

作成: 2026-10-21

`arata` は AWS のログと設定を定期的に改め、**前回から新しく発生したもの**を報せる監査エンジン。名前は「改め」と「新た」から。
前段の検討 (検知対象の整理、周期の考え方、組み込み方の比較) は別資料にある。

## 1. 決定事項

| 項目 | 決定 |
|---|---|
| 言語 | Go。単一静的バイナリ。SQLite は `modernc.org/sqlite` (純 Go、cgo 不要) で aarch64 オンプレと Lambda arm64 に同一ソースからクロスコンパイル。CLI は標準の `flag` の上の小さなコマンド層 |
| 依存 | 決定: 標準ライブラリで無理なく書けるものは依存にしない。CLI は cobra をやめ標準の `flag` で書き (ヘルプ書式とエラー文言は cobra と同じ)、LookupEvents のレート制限は `golang.org/x/time/rate` をやめ自前の `IntervalLimiter` (2 req/s・バースト 1、時刻は差し替え可能) にした。決定: SQLite (`modernc.org/sqlite`) は残す。ADR 0019 |
| 責務の境界 | エンジンは **収集・保存・差分判定・レポート生成** まで。通知・起動・LLM 要約は組み込み側。決定: LLM 要約と通知の標準品として別コマンド `aratam` を置き、arata とは出力 (`--out` の report.json / report.md) だけで連携する (`docs/aratam.md`、ADR 0018) |
| 認証 | 顧客ごとの読み取り専用ロールに Roles Anywhere で入る。エンジンは AWS SDK の標準認証チェーンに従うだけ (profile / 環境変数 / Lambda ロール) |
| 共通化 | AWS 層のチェックは全顧客共通。アプリ層は「ログの形式プロファイル」とロググループの紐付けを設定で行う (2 章) |
| ストア | JSONL (原本) + SQLite (派生) の二層。保持期間は設定で指定し自動削除 (5 章) |
| 姿勢チェック | 含める (CloudTrail / GuardDuty 有効、ルート MFA など) |
| LLM | エンジン内では使わない。LLM 向けの使い方 (レポートの読み方・承認判断の基準) は `arata help ai` としてバイナリに埋め込む (決定: skill ファイルの同梱は取りやめ。ADR 0012) |
| 任意期間レポート | `report --from --to` で月次・四半期・任意期間を生成 |
| リポジトリの例 | 決定: リポジトリ (例・テスト・文書) に特定の顧客の情報を書かない。例は架空の値を使う (アカウント ID は `123456789012` / 外部 SaaS は `111122223333`) |
| 公開できない情報の検査 | 決定: 一般的な秘密は gitleaks (`.gitleaks.toml`)、禁止語は Actions の secrets の一覧と `tools/wordscan` で全履歴と GitHub の本文を CI で検査する (PR の gitleaks はその PR のコミットだけ)。ログに語を出さない。運用は `docs/sensitive-scan.md`。ADR 0036・0088 |
| ファズテスト | 決定: 信用できない入力 (ログの行と Insights の結果・CloudTrail のイベント・LLM の出力・利用者のファイル) を解釈する箇所に、Go 標準のファズテスト (`testing.F`) を置く。性質は「パニックしない」だけでなく、その関数が守る規則 (伏せ字が元の値を残さない、通知に `<` `>` や目に見えない文字が残らない、公開の判定が見逃す側に倒れない、など) を書く。`go test ./...` は seed と `testdata/fuzz` だけを走らせ、探索は週次の `fuzz.yml` (`tools/fuzz.sh`、対象ごとに 30 秒)。見つかった失敗は seed か `testdata/fuzz` に残して本体を直す。対象の一覧と手順は `docs/fuzzing.md`。ADR 0041 |
| 設定の名前 | 決定: 設定のトップレベルキーは `customer` ではなく `name` (レポートに出す監査対象の名前)。`customer` は受託側の目線に寄りすぎており、自社アカウントを自社で監査する使い方もあるため中立な名前にした。利用者がいない段階の改名なので旧キーの互換は持たず、`customer` は未知のキーとして設定エラーになる |
| サプライチェーン | 決定: GitHub Actions は 40 桁の SHA で固定し版をコメントに書く。全ワークフローに最小権限の `permissions:`、checkout は `persist-credentials: false`。依存は公開から 7 日待つ 2 段構え (提案: Dependabot の `cooldown`、強制: CI の `tools/agegate` が indirect を含む全モジュールの公開時刻を GOPROXY で確かめる)。CI で `go mod verify` と `govulncheck`。release は build provenance attestation (来歴証明) を付ける (公開リポジトリまたは Enterprise Cloud で有効。非公開の間は SHA256SUMS のみ)。ADR 0017。CI の常時の検査 (Actions の固定と待機の強制、zizmor、週次の脆弱性検査)、release の権限の分離、SBOM は ADR 0035 と [supply-chain.md](supply-chain.md) |

## 2. ログの種類とロググループの紐付け (質問 2 への回答)

懸念は正しい。ロググループ名は顧客ごとに違い、中身の形式も違う (nginx の 1 行ログ、WAF の JSON、ECS の混在ストリーム)。
そこで **「ロググループ → 形式プロファイル → 正規化レコード → チェック」** の 3 段で切り離す。

```yaml
sources:
  - id: nginx_prod
    kind: cloudwatch-logs
    log_group: prod-nginx-access
    format: nginx_access            # 形式プロファイル
  - id: ecs_web
    kind: cloudwatch-logs
    log_group: /ecs/my-app-production
    stream_prefix: web/             # 混在ストリームはストリーム名で絞る (例: ECS でリバースプロキシとアプリが同じストリームに出る構成)
    format: nginx_access
    expected_match_rate: 0.3        # 混在している分だけ閾値を下げる
  - id: waf
    kind: cloudwatch-logs
    log_group: aws-waf-logs-prod
    format: wafv2
  - id: rails_admin
    kind: cloudwatch-logs
    log_group: prod-app.log
    format: regex
    regex: 'Started (?P<method>\w+) "(?P<path>/admin/[^"]*)" for (?P<ip>[\d.]+).*user_id=(?P<user_id>\d+)'
  - id: trail
    kind: cloudtrail-lookup         # CloudTrail は API 経由 (CloudWatch Logs 配信が無くても動く)
    # regions: [ap-northeast-1, us-east-1]   # 決定: 既定は [aws.region, us-east-1]。IAM / ConsoleLogin / STS の一部は us-east-1 に記録される
```

決定: `cloudtrail-lookup` の `regions` (配列。`region` 単数も 1 要素として受ける) の既定は `[aws.region, us-east-1]` の重複除去。
LookupEvents はリージョン単位で、グローバルサービス (IAM の書き込み、ルート / IAM ユーザーの ConsoleLogin、STS の一部) は us-east-1 にしか記録されないため、既定で両方を引く。

決定 (ADR 0063): `cloudtrail-s3` は trail の S3 への配信 (`<prefix>/AWSLogs/[<organization_id>/]<account_id>/CloudTrail/<region>/YYYY/MM/DD/*.json.gz`) を読み、
`cloudtrail-lookup` と同じ記録 (trail_event・principal_seen・主体の活動の日次集計) を出す。正規化と集計は同じ関数を通す (同じ記録から同じレコードが出ることをテストで固定)。

- 設定: `bucket`・`account_id`・`regions` は必須 (既定を持たない)。`prefix`・`organization_id`・`bucket_region` (既定 aws.region) は任意で、どれも cloudtrail-s3 にしか書けない。
  `account_id` は**監査されるアカウント** (キーに入る)。ADR 0063 の例は「省略すると監査する側のアカウント」としたが、`audit_account` は監査する側 (引き受ける側) の
  アカウントで、読む記録のアカウントとは違う。取り違えると別のアカウントの記録を読むか何も読まないので、省略させない
- 決定: 同じ設定に `cloudtrail-lookup` と `cloudtrail-s3` を並べない。`cloudtrail-s3` も 1 つだけ (どれも同じ管理イベントを出し、`principal_ips` の件数と主体の活動の集計が二重に足される)。
  ふだん使うリージョン (`cloudtrail-unused-regions` が除く) は両方の種類の `regions` の和。`examples/arata-trail-s3.yaml` が例 (`examples/arata.yaml` とは別のファイル)
- 範囲: 配信時刻 (日のプレフィックスとファイル名の `YYYYMMDDTHHmmZ`) が `[窓の始まり (再走査を含む) の分, 窓の終わり + ingest_delay)` のファイルを読み、
  記録の `eventTime` が `[窓の始まり, 窓の終わり)` のものだけを使う。始まりの日は `StartAfter` で手前を飛ばす。ファイル名の形に合わないキー (ダイジェスト・別のアカウント) は読まない。
  `ingest_delay` の既定は 15m (cloudtrail-lookup と同じ)
- `eventCategory` が `Management` (と、項目の無い古い記録) だけを使う。data event・ネットワークアクティビティは trail_event にも principal_seen にもしない。
  `CloudTrail-Insight`・`CloudTrail-Digest` の段は引かない。同じ eventID は 1 回だけ数える (重複配信)
- ファイルは信用できない入力: gzip を解いた大きさの上限 64 MB (公式の上限 50 MB に余裕)。中身の誤り (gzip・JSON の形・上限) は `TRAIL_FILE_INVALID` の WARN で飛ばし、
  ほかのファイルを読み続ける。読んでいる途中の通信の失敗 (途中で切れたなど) はソースの失敗にする (次の run が読み直す。黙って記録を落とさない)
- doctor: リージョンごとに直近 2 日のファイルの一覧と、直近の 1 ファイルの読み取りを試す (GetObject の拒否には、バケットポリシー・キーポリシーの可能性を添える)。
  `DescribeTrails` で配信先が同じ trail を探し、`GetEventSelectors` で管理イベントの読み取り・書き込みを全部、種類を除かずに記録しているかを見る (足りなければ warn)。
  マルチリージョンでない trail が `regions` を覆わないときも warn
- 読み取り専用ロール: `CloudTrailBucketName` (と `CloudTrailBucketPrefix`・`CloudTrailKmsKeyArn`) を渡したときだけ、`<接頭辞>/AWSLogs/*` の `s3:GetObject`、
  `s3:prefix` の条件付きの `s3:ListBucket`、CloudTrail の暗号化文脈に絞った `kms:Decrypt` を足す。`cloudtrail:GetEventSelectors` は常に足す (読むだけ)。
  `arata config role-params` はバケットと接頭辞を出す (KMS の鍵は設定から分からないので利用者が足す)

- **形式プロファイル**は「このログからどんな正規化レコードが取れるか」を宣言する。
  `nginx_access` と `alb_access` はどちらも `http_access` レコード (time, ip, method, path, status, ua, duration) を出す。
  `wafv2` は `waf_action` レコード、`regex` は名前付きキャプチャをそのままフィールドにする。
- **チェック**は「必要な正規化レコードの種類」だけを宣言する (例: `login_bruteforce` は `http_access` が要る)。
  必要なレコードを出すソースが設定に無ければ、そのチェックは「設定不足」として skip し、`doctor` が警告する。
- **実際の取得は Logs Insights の集計クエリ**で行い、生ログは引かない。形式プロファイル = 「Insights クエリのテンプレート集」。
  nginx 1 行ログなら `parse` でフィールド化してから `stats count() by ip, status` のように集計して返す。
  スキャン量課金なので、ウィンドウとフィルタを必ず付ける。
- 紐付けの妥当性は `arata doctor` で検証する: 各ソースから直近 100 行を取り、形式プロファイルで解釈できた割合を出す
  (80% 未満なら設定ミスの疑い)。ロググループの存在と IAM 権限もここで確認する。

初期に用意する形式プロファイル: `nginx_access`, `alb_access`, `wafv2`, `cloudtrail` (CloudWatch Logs 配信版), `regex`。
Rails / unicorn / delayed_job は顧客差が大きいので `regex` で対応し、使い回せる正規表現をサンプル集として同梱する。
決定 (ADR 0051): 1 リクエストが複数行に分かれるログ (Rails の既定のログなど) は 1 行ずつの `regex` では拾いきれない。request_id でリクエスト単位にまとめてから
集計する形式 `request_lines` を足した (2-4)。ユーザー ID と auth の行の読み取り (`request.user_id`・`request.auth`・`http_user`) も足した (2-5、ADR 0052)。取れる項目ごとに動かせる新しいチェックは未実装 (ADR 0051 の 7 節の 3・5・6)。

決定 (cloudwatch-logs ソース。Step 2 の実装。クエリテンプレートの構造は ADR 0009):
- 決定 (ADR 0050): 行を解釈しない形式 `text` を足す (正規化レコードを出さない。7 章の log_hygiene だけが読む)。下の決定は `text` 以外の形式のもの。
- 実装したプロファイルは `nginx_access` (combined 形式) / `alb_access` / `wafv2` / `json` / `regex` / `request_lines` (2-4)。`cloudtrail` (CloudWatch Logs 配信版) は未実装 (`cloudtrail-lookup` で足りるため後回し)。
- `region` は 1 つ (既定 `aws.region`)。ロググループはリージョンに属するため、`cloudtrail-lookup` のような us-east-1 の自動追加はしない。
- `yields` はソースが出す種類だけを書く (検査の名前は書かない。どの検査が読むかは、検査の `sources` で決まる。`arata config show endpoints` の `check_sources` で見える)。
  `request_lines` の `yields: http_user_activity` は、利用者を読まないソースの、番号の無い書き込みの集計だけを出す (ADR 0154)
- `yields` の既定は形式ごとに決まる (`nginx_access` / `alb_access` / `json` / `regex` / `request_lines` → `http_access`、`wafv2` → `waf_action`)。
- `http_access` の必須フィールドは `ip` と `path`。`method` / `status` / `ua` / `duration` は任意で、無ければそのフィールドを使う集計が 0 件になる。
  `json` の `fields` と `regex` の名前付きキャプチャは必須フィールドを含まなければ `CONFIG_INVALID`。`fields.time` は受け付けるが使わない (Insights の `@timestamp` で日を切る)。
- `regex` は Python 形式 `(?P<name>...)` を Insights の `(?<name>...)` に、`/` を `\/` に直して `parse @message /.../` にする。
  Go (RE2) で解釈できない表現 (後方参照・先読み) は設定読み込み時に弾き、Insights 側の方言の差は `doctor` の構文検査 (`QUERY_INVALID`) で見つける。
- `stream_prefix` は `filter @logStream like /^<prefix>/` を前処理の先頭に置く。
- 決定 (ADR 0097): `stream_prefix` のあるソースは、解釈率のクエリ (ほかの集計とまとめた先頭の 1 本) だけ、filter の代わりに
  `parse @logStream /^(?<arata_stream><prefix>)/` で接頭辞に当たる行に印を付け、集計の軸に `arata_stream` を足す。
  `like` の filter は索引を使わず読む量を減らさないので (AWS の文書。ADR 0097)、本数も読む量も変わらない。Go で印の行 (中) だけを今までの処理に渡し、
  印の無い行 (外) は形式に合った行の数 (`lines_matched`) を日ごとに数えるだけに使う。同じロググループのほかのソースの接頭辞は外に数えない
  (`filter ispresent(arata_stream) or @logStream not like /^(<ほかの接頭辞>)/`)。接頭辞の無いソースが同じロググループにあれば印を付けない。
  日ごとに、外の形式に合う行が 10 行以上、かつ中の形式に合う行の 1% 以上なら `STREAM_PREFIX_OUTSIDE` の WARN を出し、
  report.json の `coverage.formats[]` に `outside_matched` (数) と `outside_code` を書く。時の単位で読むソースは、日の頭からの部分の行で数え、
  FORMAT_MISMATCH で止めた日 (ADR 0096 の held) にも出す。印を付けたクエリの名前 (部分の行の名前) には `_stream` を付ける
  (前の版の印の無い部分の行を外と取り違えない。版を上げた日に 1 度だけ日の頭から読み直す)。ほかの集計のクエリ、doctor のクエリ、log_hygiene のクエリは filter のまま。
  `stream_prefix` の無いソースのクエリは変えない (ゴールデンで固定)。doctor は接頭辞ごとの行数を 1 本で数え、外の接頭辞を名前で示す (`stream_prefix` の行。深さは `stream_prefix` の `/` の数 + 1 段の最大。
  外か判別できない接頭辞だけが残るときは ok にせず warn)
- 取得するのは日次集計 (metrics) だけ。`http_access` からは `sign_in_failures` (key=ip)、`probe_hits` (key=ip)、`probe_paths` (key=path)、
  `waf_action` からは `waf_block` (key=rule)、`waf_block_ip` (key=ip)、全形式で `lines_total` / `lines_matched`。集計の条件 (パス・ステータス) は設定の `checks:` から入れる (7 章)。
- 決定 (ADR 0109 の 2 節): 全形式で、日ごとの**読み終えた時の数** `lines_hours` (key なし。0〜24) も残す。行が 1 本も無い日は Insights の結果に行が出ず
  `lines_total` が残らないので、「完全に止まった日」と「収集していない日」を見分けるため。日の頭から読むソースは、その run の読んだ範囲 (終わりは今 − `ingest_delay`)
  が覆った時の数。時の単位で読むソース (ADR 0065) は、その日の部分のある時の数。`FORMAT_MISMATCH` で止めた日は出さない。読み終えた日は `lines_hours` が 24 の日で、
  そのとき `lines_total` が無ければ 0 行 (source_volume_drop が読む)。ADR 0090 の「収集した日」は変えない
- 決定 (ADR 0162): 読んだ部品ごとの数も日の値に残す (`source_hour_gap` の材料。このための問い合わせは足さず、今ある部品の行から作る)。
  時の単位で読むソース (`collect: hourly`) は、1 本目のクエリの 1 時間の部品ごとに `hour_lines` (key = `<時 00〜23>`。その時のログの行の数。行が無ければ 0。
  wafv2 は同じ意味の `waf_rule_hours_read` があるので出さない)。行の上限で切れた部品は数を書かず、`hour_lines_truncated` (key = `<時>`。値 1。wafv2 も)。
  利用者の動きのクエリ (A) の部品 (1 時間か 15 分) ごとに `activity_part_requests` (key = `<HH:MM>|<部品の分 60 か 15>`。利用者の番号のある行の要求の数の和。
  番号の無い行を数えないのは、その行の有無が設定 (送り元の単位など) で変わるため)。切れた部品は `activity_part_truncated` (同じ key。値 1)。
  どれも key に利用者も IP も無い。**部品は 1 度読むと読み直さない**ので、読んだ後に届いた行はこの数に入らない (欠けの指摘は、遅れて届いても消えない)
- 決定 (ADR 0189): 部品で読む要のクエリ (時の単位で読む形式の 1 本目・A・B・`write_ip`) の集計に、行が届くまでの遅れの最大 `max(@ingestionTime - @timestamp)` を 1 列足し、
  部品ごとに `ingest_lag_max` (key = `<クエリ>|<HH:MM>|<部品の分 60 か 15>`。値は秒。`stream_prefix` の外の行は入れない) に残す。報告は窓に重なる部品の分を `coverage.ingest_lag[]` に出し、
  最大が `ingest_delay` の半分以上なら `coverage.notes` に 1 行書く (指摘にも知らせにもしない)。列は部品の行に残さず、クエリの名前も変えないので、版を上げても読み直さない。
  文が上限を超える設定では足さない。読んだ時にまだ届いていない行の遅れは見えない
- 決定 (ADR 0136): 日の行の数が残らないソース (窓が 24h 以下のどのプロファイルも形式を読まない。ADR 0135) は、`source_volume_drop` の走る run が、
  評価の前に CloudWatch の指標 `AWS/Logs` の `IncomingLogEvents` (ロググループに届いた行の数。1 日の Sum) を日の値 `incoming_events` (key なし) に書く。
  読むのは読み終えた日 (日の終わりから 3 時間後) だけ。点の無い日は、ロググループがその日の頭より前に作られたと確かめた日だけ 0。権限 (`cloudwatch:GetMetricData`) が無い・
  読めないときは書かず、そのソースを `coverage.sources_unjudged` と `VOLUME_UNJUDGED` に出す (run は止めない)。同じロググループを分けて読むソース (`stream_prefix`) は、ロググループ全体の数
- `QUERY_LIMIT` になるのは次のとき: 同時実行上限 (`LimitExceededException`) を 5 回待って再試行しても通らない / Insights 側のタイムアウト /
  完了待ちが 15 分を超えた (StopQuery する) / ソースの `max_scan_gb` (1 回の収集でのスキャン量。既定 0 = 無制限) を超えた (実行中なら StopQuery、以後のクエリは流さない)。
  集計クエリは窓に重なる UTC 日の 0 時から引くので (3 章)、1 回のスキャンは最大で窓 + 24h 分になる。`max_scan_gb` はこれを見込んで決める。
- 決定 (クエリをまとめる。ADR 0031): Insights は 1 本ごとに範囲のログ全体を読むので、同じソースの集計を細かい group by の数本にまとめ、振り分けを Go で行う。
  http_access は 2 本 (解釈率 + `probe_paths`、`sign_in_failures` + `probe_hits`) + endpoint_abuse があれば全画面で 1 本、wafv2 は 4 本 (`trusted_cidrs` があれば 5 本。2 章の下の決定、ADR 0067)。
  値は前の版と同じ (同じログから同じ metrics。`cwlogstest.Sim` とゴールデン `testdata/equiv_*.golden` で固定)。行数の上限 (10000) に当たったら
  その範囲を半分に分けて引き直し (1h まで。スキャン量は範囲に比例するので、増えるのは引き直した分だけ)、それでも当たればまとめた集計から作る metric を全部 `truncated` に残す
- 決定 (問い合わせ範囲とロググループの寿命): Logs Insights は、問い合わせの**終わり**がロググループの作成時刻より前、または保持期間 (今 − `retentionInDays`) より古いと
  `MalformedQueryException` で拒否する。始まりが作成前・保持期間外でも、終わりが範囲内なら受理される (2026-11 に実 AWS で確認。「終わりが作成後かつ保持期間外」は未確認だが、文言から拒否される前提で扱う)。
  そこで collector は DescribeLogGroups の `creationTime` と `retentionInDays` を 1 回引き、終わりだけで判定する。外れていれば問い合わせず「データなし」とし (エラーにしない)、
  INFO ログと、init では run の stats の `logs_out_of_range` (ソース → 日付) に残す。report.json のスキーマは変えない (daily などの run は終わりが今なので該当しない)。
  始まりは作成時刻までは寄せる (作成前のデータは無く結果は同じ)。保持期間の境界には寄せない: 日次集計は後の値で置き換えるので (5-2)、日の頭を寄せると完全な日の値を一部だけの値で上書きし得る。
  `collect: hourly` は 1 時間ずつ問い合わせるので、終わりが保持期間の外の時は飛ばす (境目から 1 時間の余裕を見る)。日の途中からになるときは、その日の部分の行があるときだけ続きから読み、
  無ければ次の日の頭から読む (同じ理由で、一部だけの日の値を作らない)。飛ばした範囲は INFO に出す。
  判定は Collect・FORMAT_MISMATCH のサンプル・doctor の構文検査と解釈率のすべての問い合わせに効く。DescribeLogGroups が失敗したとき・グループが見つからないときは WARN を出して従来どおり問い合わせる
  (グループが無ければ StartQuery の `LOG_GROUP_MISSING`)。飛ばした日は metrics を持たないので、`min_baseline_days` の「データのある過去日」に数えない。
  経緯: 作ったばかりのロググループで `init` すると最初の日が `QUERY_INVALID` で止まった (フェイクがこの挙動を知らず見逃した。cwlogstest は作成時刻と保持期間を持ち、範囲外を同じ例外で拒否する)。

決定 (アカウント単位のソース。Step 3、ADR 0015): 週次チェック用に、窓に依らない「今の状態」を取る source.kind を 4 つ置く。

```yaml
  - id: iam
    kind: iam-credential-report   # IAM 認証情報レポート → iam_credential_report → credential_hygiene
  - id: guardduty
    kind: guardduty               # アーカイブされていない findings → guardduty → guardduty_findings
    regions: [ap-northeast-1]     # 既定は aws.region。使っているリージョンを並べる
  - id: access_analyzer
    kind: access-analyzer         # ACTIVE なアナライザーの ACTIVE な findings → access_analyzer
  - id: posture
    kind: posture                 # CloudTrail 証跡・GuardDuty 有効・ルート MFA・S3 Public Access Block・パスワードポリシー・インターネット向けの ALB の WebACL → posture_item
```

- 取ったものは `record.SnapshotItem` として `snapshot_items` に保存し、**収集が成功したときだけ (kind, source) 単位で丸ごと置き換える** (5-2)。
  失敗したら前回のまま残し、そのソースのチェックは skip する (権限を失ったことを「解消」と誤認しない)。
- GuardDuty が無効 (detector が無い / 停止中)、アナライザーが無いときは、収集は成功として「その種類は取れない」理由を返し、チェックを skip して
  `coverage.checks_skipped` に理由を出す。GuardDuty が無効であることは posture が finding として報告する。
- posture は一部の API だけ拒否されても他の項目を取る。取れなかった項目は `unknown` で保存し、`coverage.sources_failed` に `partial: true` と `action`、終了コード 3。
- 決定 (ADR 0048): posture は、ソースの `regions` の各リージョンで、インターネット向け (Scheme = internet-facing) の Application Load Balancer に
  WAFv2 の WebACL が付いているかを見る (`elasticloadbalancing:DescribeLoadBalancers` と、ALB ごとの `wafv2:GetWebACLForResource`。どちらも読み取り)。
  項目はリージョンごとに 1 つ (`alb_waf|<region>`。WebACL の無い ALB の名前と ARN だけを持つ)。internal の ALB、NLB・GWLB、CloudFront、API Gateway は見ない。
  一覧か WebACL の確認が失敗したリージョンは取れなかったことにし、そのリージョンの前回の finding を維持する。
- `iam:GenerateCredentialReport` は書き込み系 (レポートの生成のみ)。拒否されても 4 時間以内に生成済みのレポートがあれば使い、生成時刻を Data に残す。
- `regions` の既定は aws.region だけ。`ingest_delay` は使わない (窓に依らないため)。

決定 (WAF の修正提案の素材。ADR 0023): `waf_review` (7 章) のために、wafv2 の集計と WebACL の設定のソースを足す。

- `waf-config` (アカウント単位のソース): `ListWebACLs` / `GetWebACL` / `GetLoggingConfiguration` / `ListResourcesForWebACL` で WebACL 1 件
  (`acl|<scope>|<region>|<WebACL>`) とルール 1 件ずつ (`rule|<scope>|<region>|<WebACL>|<ルール>`) を `snapshot_items` (kind `waf_config`) に置く。
  REGIONAL は `regions` (既定 aws.region)、CLOUDFRONT は regions に関係なく us-east-1 のクライアントで引く。`ListResourcesForWebACL` は CloudFront に使えないので REGIONAL だけ、資源の種類ごとに呼ぶ。
  決定: ListResourcesForWebACL は種類ごとに資源のサービス側の権限も要る (COGNITO_USER_POOL → `cognito-idp:ListResourcesForWebACL`。sandbox の本物の AWS で拒否されて判明)。
  守っている資源は提案の補助なので、読み取りロールに各サービスの権限は足さず (最小権限)、呼べない種類はその種類だけ WebACL の `resources_unknown` (`<種類>: <code>`) に残して WARN を出し、ソースは失敗にしない。
  エラー文は解釈しない (種類ごとに文言がばらばらで、Verified Access・AgentCore Gateway は action を名指ししない。sandbox で確認)。代わりに wafv2 の権限だけで呼べる
  APPLICATION_LOAD_BALANCER を最初に呼び、それが拒否されたときだけ `wafv2:ListResourcesForWebACL` 自体の拒否 (ロールの更新漏れ) としてソースの失敗にする。
  ALB が通った後の拒否・パラメータエラー (その種類がリージョンで使えない `WAFInvalidParameterException` など) は、すべてその種類だけ不明にする。
  doctor も同じ規則で、実際に呼ぶ種類ごとに試し、ALB の拒否は ng、他の種類の失敗は warn にする。
  Statement の全体は保存せず、action (BLOCK / ALLOW / COUNT など、グループは OverrideAction の NONE / COUNT)・種類 (`managed_group` / `rule_group` / `rate_based` / `regular`)・
  マネージドの名前・グループの中で COUNT にしたルール (`RuleActionOverrides` と古い `ExcludedRules`)・レート制限の値・評価窓・集約・scope-down の URI 条件だけを持つ。
  scope-down は UriPath の ByteMatch (STARTS_WITH / EXACTLY) とその And だけを解釈し、他を含めば `rate_scope_parsed: false`。WebACL が 1 つも無ければ Unavailable (waf_review は skip)
  決定 (ADR 0084): 自作のルール (`type: regular`) には、何を根拠に止めるか (`block_basis`: `premise` / `premise_partial` / `path` / `other` / `unknown`) と
  葉の文の種類 (`statement_kinds`。`geo_match,uri_path_match` のように重複なく並べる) を残す。前提の条件は GeoMatch・IPSetReference・SingleHeader の host への照合、
  パスは UriPath への ByteMatch / RegexMatch / RegexPatternSetReference。And は子のどれかが前提なら前提、Or は全部が前提なら前提で一部なら `premise_partial`、Not は And と Or を入れ替えて見る。
  知らない文・欠けた文・20 段より深い入れ子は `unknown`。前の版の snapshot には項目が無い
- wafv2 の日次集計に足すもの (`cloudwatch-logs` の wafv2 ソース。daily で回る):

| metric | key | 値 |
|---|---|---|
| `waf_rule_action` | `<WebACL>\|<終了ルール>\|<action>` | 件数。既存の `waf_block` (ルール別) はここから作る。解釈率のクエリと 1 本 (ADR 0031) |
| `waf_rule_hour` | `<WebACL>\|<終了ルール>\|<action>\|<時 00〜23>` | 同じ件数の時ごとの内訳 (`waf_rule_shift` の材料。ADR 0141)。すべての終了ルール。`collect: hourly` のソースだけ (`waf_lines` の部品の行から作り、クエリは変えない) |
| `waf_rule_hours_read` | `<時 00〜23>` | その時を読み終えた印。値はその時のログの行の数 (行が無ければ 0)。行数の上限で切れた時は書かない (ADR 0141)。`collect: hourly` のソースだけ |
| `page_harvest_hour` | `<時 00〜23>\|<数え方の要約>` | `page_harvest` がその時間をどう扱ったか (1 = ふるいで静かだと分かった、2 = 引いた、3 = 1 日の上限で引けなかった、4 = 材料が無く分からない)。引いた時間には、残さなかった送り元の件数の上限 `page_harvest_cut` と、外したラベルの要求の数 `page_harvest_bots` も (key は同じ。ADR 0183) |
| `page_harvest_window` | `<送り元>\|<窓の終わる時 00〜24>\|<要約>` | その時に終わる窓の、画面の GET の数の最大 (少なくとも。`min_count ÷ factor` 以上だけ)。24 は次の日の 0 時台に終わる窓。同じ key の `page_harvest_at` は窓の始まり (UNIX 秒)、`page_harvest_after` は次の日に入った数 (24 だけ)、`page_harvest_upper` は確かでない分を足した最大。`page_harvest_ja4` は key の末尾に最後の JA4 (値は種類の数) |
| `waf_expect_rule_hour` | `<ルール>\|<条件の印>\|<action>\|<in か out>\|<時>` | `waf_rule_expect.rules` のルールが止めた・出した (BLOCK・CAPTCHA・CHALLENGE) 要求のうち、`may_stop` に当たった数 (`in`) と当たらなかった数 (`out`)。WebACL をまたいだ和。条件の印は、条件の意味の要約 (変えると別の key になる。ADR 0178)。`collect: hourly` のソースだけ |
| `waf_expect_pass_hour` | `<条件の印>\|<pass か stop>\|<時>` | `must_stop` の形の要求のうち、`ALLOW` で通った数と、止めた・出した数 (ADR 0178) |
| `waf_expect_hours_read` | `<条件の印>\|<時>` | その条件の列で、その時を読み終えた印。値はその時のログの行の数。条件を書く前・変える前に読んだ時と、行数の上限で切れた時は書かない (ADR 0178) |
| `waf_collateral_endpoint` / `_ips` / `_unsolved_ips` / `_solved_later_ips` | `<入口の名前>\|<action>\|<終了ルール>[/<グループの中のルール>]\|<時 00〜23>` | `waf_collateral.endpoints` の入口に当たった (メソッドとパス) BLOCK・CAPTCHA・CHALLENGE の要求の数 / 送り元の数 / (CAPTCHA・CHALLENGE だけ) 次の時の終わりまでに解けなかった送り元の数 / そのうちその日の後で解いた数 (ADR 0142 の 2・3 節)。`waf_blocks`・`waf_challenges` の部品の行から作る。`collect: hourly` のソースだけ |
| `waf_collateral_session` / `_ips` / `_unsolved_ips` / `_solved_later_ips` | `<行の名前>\|<action>\|<終了ルール>\|<時>` | 同じ数の、セッションの印のある要求で、行の `rules` に当たったもの (ADR 0142 の 4 節。`session` を書いたときだけ) |
| `waf_collateral_session_solved_elsewhere_ips` | `<行の名前>\|<action>\|<終了ルール>\|<時>` | (CAPTCHA・CHALLENGE だけ) 同じパスでは解けず、同じ時か次の時に別のパスで解いたので、`_unsolved_ips` に入れない送り元の数 (ADR 0157) |
| `waf_collateral_session_excluded` / `_excluded_ips` | 同じ key | `session.exclude_paths` で除いた要求の数 / 送り元の数 (CAPTCHA・CHALLENGE は、そのうち解けなかった送り元だけ。ADR 0157) |
| `waf_collateral_session_hour_ips` / `_block_ips` | `<行の名前>\|<時>` | 止めた送り元と解けなかった送り元を合わせた異なりの数 / 止めた送り元の異なりの数 (`min_ips` の材料) |
| `waf_collateral_session_stopped_ip` / `_unsolved_ip` | `<行の名前>\|<時>\|<送り元>` | 送り元ごとの、BLOCK で止めた要求の数 / CAPTCHA・CHALLENGE を解けなかった (action, 終了ルール) の組の数 (次の時を読み終えてから出す)。`session.signed_in` を書いたときだけ。期限 (`retention.user_ip_days`) のある `user_ip_metrics` に置き、原本の JSONL には書かない。1 日に多い順に 2,000 まで (ADR 0158) |
| `waf_collateral_users_read` | `<時>` | (`signed_in.sources` のソース、`http_user_activity`) その時の利用者を `ip_user_days` に入れ終えた印。値は、A が行の上限で切れた時が 1、ほかは 0 (ADR 0158) |
| `waf_collateral_hours_read` | `<時>` | `waf_blocks`・`waf_challenges` の両方を読み終えた時の印。値は行数の上限で切れた分 (0 なら切れていない)。CAPTCHA・Challenge の判定は次の時のこの印を待つ |
| `waf_block_path` / `_ips` | `<WebACL>\|<ルール>[/<グループの中のルール>]\|<method>\|<正規化パス>` | BLOCK の件数 / 異なり IP 数。探索パスは除く。日ごとに上位 `top_paths` (既定 50) |
| `waf_allow_probe` / `_ips` | `<WebACL>\|<正規化パス>` | 探索パス (probe_paths) への ALLOW の件数 / 異なり IP 数。上位 `top_paths` |
| `waf_rule_count_match` / `_suspect` | `<WebACL>\|<ルール>` (グループの中は `<ruleGroupId>/<ルール>`) | カウントモードの一致の件数 / そのうち探索パスへの一致と、BLOCK されたリクエストでもカウントのルールが一致した件数 (下の決定。ADR 0067) |
| `waf_ip_rate_p50` / `_p99` / `_max` | `<WebACL>\|<パスの群>` | 1 IP あたり 5 分間の件数の分布。群は `rate_path_groups` の接頭辞 (最長一致)、どれにも当たらなければ `*` |
| `waf_position_limit` | `<WebACL>\|<配列の名前>` | 配列の位置の上限を超えた (数え漏れの可能性がある) リクエストの数 |
| `waf_block_ip_suspect` / `waf_allow_probe_ip` | `<ip>` | 怪しい IP の一覧の元 (ADR 0069)。BLOCK の件数のうち suspect の「BLOCK された IP」と同じものを除いたもの (レートベース・既定の action・sign-in のパス・`trusted_cidrs`。探索パスの BLOCK は数える) / 許可された探索の件数 (`trusted_cidrs` を除く)。`ip_list:` を書いたときだけ出す |
| `waf_rule_count_match_listed` | `<WebACL>\|<ルール>` | 決定 (ADR 0069 の 4 節): 一覧の IP からの、BLOCK 以外のリクエストでのカウントのルールの一致 (探索パスを除く)。`ip_list.count_suspect` があるとき、確定した UTC の日ごとに 1 回、一覧の上位 K 個の IP に絞った問い合わせ (`filter ip in [...]`。軸に ip を持たない) で数える。waf_review の suspect は `waf_rule_count_match_suspect` との和 |
| `waf_listed_ips_total` / `_queried` / `waf_listed_block_share` / `_probe_share` / `waf_listed_coverage_low` | (空) | 同じ日の、アクティブな一覧の IP の数 (流した日の印) / 渡した IP の数 / 渡した IP が占める直近 N 日の waf_block・probe の件数の割合 (分母が 0 なら出さない) / 割合が `min_block_share` より低い日に 1 |
| `waf_challenge_issued` / `_issued_ips` / `_solved_ips` | `<WebACL>\|<challenge\|captcha>\|<ルール>[/<グループの中のルール>]\|<method>\|<正規化パス>` | Challenge / CAPTCHA を出した件数 / 出した異なり IP / そのうち解いた異なり IP (ADR 0028)。日ごとに上位 `top_paths` |

- 決定: ヘッダー・クエリ文字列・Cookie・User-Agent・本文は引かない。例外は下の 3 つだけ。WebACL 名は `webaclId` の ARN から `parse` で取る。
  初めの 2 つは、原文を結果に出さず、Insights の中で当てて当たったかの印だけを数える: client_mix の User-Agent (ADR 0100) と、
  waf_collateral の `session` を書いたときのセッションの Cookie (ADR 0142 の 4 節。Cookie のヘッダーに設定の名前があるか、Cookie のヘッダーがあるかの印 `wc_sess` だけを
  `waf_blocks`・`waf_challenges` の軸に足す。Cookie の値もほかの Cookie も、部品の行にも結果にも残さない)。
  3 つ目は `signup_waf` の query の番号 (`user_id_enumeration.query_ids`。ADR 0169): **設定に書いた口の、書いた名前の値だけを、異なりを数えるために読む。値は保存も報告もしない。**
  これだけは値が結果の行に出てメモリーに来るので、部分の行に置く前に 1 つの関数 (`foldQueryIDs`) が数にして捨てる (2-17)
  doctor の `waf_collateral` は、費用の実測の 1 本 (直近 24h。読みは増えない) に、Cookie のヘッダーのある行と名前の当たった行の数の列だけを足し、
  ヘッダーが 1 つも無い・ヘッダーはあるが `cookie_name` の名前に 1 度も当たらない (値を伏せたログ) を warn にする。`--no-measure-scan` は数えない
- 決定: パスはクエリと `#` 以降を落とし、数字だけ・UUID の区間を `:id` にし、メールアドレスらしき文字列を伏せる。Insights に正規表現の置換が無いので Go 側で行う。
  そのため Insights では (パス, IP) で集計し、Go で正規化してから異なり IP を数える (生パスごとの異なり IP を足すと、1 IP が /items/1..500 を列挙したときに 500 IP と数え、攻撃を誤検知と取り違える)
- 決定: 1 回の結果は 10000 行まで。超えたら件数の多い組だけが残る (少なめに数え、候補は出にくい側に倒れる)。WARN を出し、`coverage.formats[].truncated` と run の stats の `truncated_aggregates` (ソース → 集計の名前) に残す
- 決定 (切れた量と費用。ADR 0132 の 1 節): クエリごとの本数・範囲の分数・引き直した分数・読み取りの量 (Insights が返した値のまま)・秒数・同時実行の上限で待った回数・
  上限に当たった分数と時の数・当たった行と数えた行の件数を、`coverage.formats[].queries[]` と run の stats の `queries` に出す。WARN (`AGGREGATE_TRUNCATED`) は収集の終わりに
  クエリごとに 1 行で、`waf_blocks` を先に出す (範囲ごとの内訳は INFO)。切れた分数は部分の行にも書き添え、日の値 `waf_blocks_truncated`・`waf_challenges_truncated`
  (key なし。その日の、上限に当たった範囲の分数。当たった日だけ) にする。報告は窓に重なる日の分を `coverage.truncated_days[]` に出す (前の回の収集で切れた分も見える)
- 決定 (時の中を分けて読む。ADR 0132 の 2〜4 節): `collect: hourly` の `waf_blocks`・`waf_challenges` は、前の時の行数で 60・10・5 分の幅を選んで流し、上限に当たった区間だけを
  半分に割って引き直す (下限 1 分 15 秒。引き直しはクエリと時ごとに合計 20 分ぶんまで。60 分で当たったときは 10 分ずつで引き直す)。部分の行は 1 時間に 1 つのままで、`waf_blocks` は同じ軸の行の
  件数を足し、`waf_challenges` は日の値に使う組ごとの件数と IP の集合にする (IP ごとの件数・生のパス・解いた時刻は残さない)。前の版の部分の行は行ごとに見分けて、混ざっても同じ値になる。
  `waf_challenges` は解いた行を先に並べ、上限に当たっても残す
- 決定 (カウントの一致): Insights は JSON の配列を `name.0.field` に平坦化し、group by できる (2026-11 に sandbox の実ログで確認)。トップレベルの `nonTerminatingMatchingRules` は先頭 3 個、
  `ruleGroupList` は先頭 8 グループ (各グループの中の `nonTerminatingMatchingRules` は先頭 1 個) を group by に並べて 1 回のスキャンで取り、Go で分解する。
  グループ全体を COUNT にした場合はトップレベルに WebACL 上のルール名が出て、グループの中の 1 ルールを COUNT に上書きした場合は `ruleGroupList.N.nonTerminatingMatchingRules` に中のルール名が出る (実ログで確認)。
  `ruleGroupList` には一致しなかったグループも WebACL の順に全部入る。上限のすぐ後ろの位置 (番兵) も group by に入れ、埋まっていれば `waf_position_limit` に数える (それより後ろは数え漏れる。waf_review は observation で伝える)
- 決定 (止めたグループの中のルール名): BLOCK の行は `ruleGroupList.N.terminatingRule.ruleId` を位置で取り、`terminatingRuleType` がグループ (GROUP / MANAGED_RULE_GROUP) のときだけ、
  null でない**最後の**位置のものを採る。前にある COUNT のグループは一致すると `terminatingRule` が null でなくなるが、止めたグループより後ろのグループは評価されないので、最後の 1 つが止めたグループになる。
  番兵 (9 番目のグループ) が埋まっているときは判断できないので、中のルール名を付けずグループ単位にする (安全側)。`parse @message` の正規表現で最初の `terminatingRule` を取る案は、
  前にある COUNT のグループのものを取り違える (実ログで確認) のでやめた
- 決定 (ADR 0067。上の「BLOCK された IP」を置き換える): suspect は「探索パスへの一致」と「BLOCK されたリクエストでもカウントのルールが一致した件数」の和。
  「同じ日に別のリクエストで BLOCK された IP からの、許可されたリクエストへの一致」は数えない (ip の軸が要り、行数の上限に当たるため。オーナーの判断、2026-11-16)。
  BLOCK の側で除くもの (レートベースのルール・既定の action・sign-in のパス・正規の送信元) と、その理由は次の決定のまま
- 決定 (カウントの一致の suspect の「BLOCK された IP」。ADR 0067 の前): 専用のクエリ (保存しない) で、レートベースのルール (`terminatingRuleType` が RATE_BASED)・既定の action (`Default_Action`)・
  sign-in のパス (`login_bruteforce.endpoints` の口) での BLOCK を除いた BLOCK の IP を日ごとに取る。正規の利用者も一時的にレート制限に当たり得て (決済などリクエストが多いのが仕様の画面がある)、
  それを「悪い IP」とみなすと、正規の利用者に当たっている COUNT ルールを「怪しい通信ばかり」と見せてしまう (危ない方向に間違える)。sandbox で、/login のレート制限で止まった 1 IP のせいで
  COUNT の一致が 100% suspect になって判明した。count_rule_status の evidence に `suspect_blocked_ip_excludes` (除いた BLOCK) を残す
- 決定 (1 IP あたりの件数): `stats count(*) as n by bin(5m), acl, grp, ip | stats pct(n, 50), pct(n, 99), max(n) by acl, grp` を UTC の 1 日ずつ流す (2 段目で日を切る書き方に頼らない。
  1 日ずつでもスキャン量は同じ)。2 段の stats と pct は sandbox で確認済み
- 決定: `checks.waf_review.trusted_cidrs` (監視・開発会社など) は `isIpInSubnet` で `waf_rule_action` 以外の新しい集計から外す (`waf_rule_action` は「使われていないルール」の判定に使うので外さない)。
  `top_paths` / `rate_path_groups` / `trusted_cidrs` は集計条件 (周期ごとには変えられない)
- 決定 (`strip_path_prefix`): API Gateway の REST API では `httpRequest.uri` の前にステージ名が付く (`/prod/login`。sandbox で確認。ALB・CloudFront では付かない)。
  wafv2 ソースの `strip_path_prefix` (`/` で始まり `/` で終わらない) を、探索パス・パスの群の判定では必須の接頭辞として正規表現の前に付け、正規化の前に外す (`/prod` は `/prod/x` と `/prod` だけを外し、`/products` は外さない)。集計条件
- 決定 (ADR 0067。下の ADR 0031 の分け方を置き換える): 行の多い種類 (CAPTCHA・カウントの一致の ip) を BLOCK と同じクエリに置かない。
  1' 全行 (解釈率・`waf_rule_action`・`waf_block` と、`trusted_cidrs` が無ければカウントの一致の合計と探索パスへの一致)、2' BLOCK と許可された探索 (path × ip と
  カウントのルールの位置)、3' Challenge / CAPTCHA (出した・受理)、レート。BLOCK 側は CAPTCHA の多い時でも上限に当たらず、上限に当たっても truncated になるのはそのクエリの metric だけ。
  **実装での決定**: `trusted_cidrs` があると、全行のクエリでは正規の送信元を除けない (確かめ済みの Insights の機能では行の印にできない) ので、カウントの一致の合計は ip の軸を
  持たない別の 1 本にする (5 本)。`trusted_cidrs` が無ければ 4 本 (今と同じ)。2 つの形が同じ値を出すことをシミュレーターで固定 (`TestWAFMergedCountEquivalence`)。
  クエリの名前 (部分の行の名前) は `waf_lines`・`waf_blocks`・`waf_challenges`・`waf_rule_count_match` にした (前の版の部分の行と混ざらない。上がった日は日の頭から読む)
- 費用 (ADR 0031): wafv2 ソースのクエリは 4 本 (解釈率 + `waf_rule_action`、止めた・出した系、カウントの一致、レート (日数分。合わせて範囲 1 本分))。前の版は 10 本。
  止めた・出した系は filter を `action = "BLOCK" or ((CHALLENGE / CAPTCHA or 許可された探索 or トークンの受理) and 正規の送信元でない)` にし、group by を各集計の軸の和集合にして、
  `waf_block_ip`・`waf_block_path`・`waf_allow_probe`・「BLOCK された IP」・Challenge の出した / 受理を Go で振り分ける (trusted_cidrs・探索パス・sign-in のパス・レートベース / 既定の action の除外も Go)。
  カウントの一致は path の軸に入れると行が爆発するので別のまま。既存の `max_scan_gb` がそのまま効く (超えたら QUERY_LIMIT で、その日の集計は欠ける)。
  sandbox の 1 時間・約 300 リクエストのログで 1 本 0.3〜0.5 MB
- 決定 (資源で絞る。ADR 0028): wafv2 ソースの `resources` (ログの `httpSourceId` の完全一致か `*` / `?` の glob) を前処理に `filter httpSourceId like /^(...)$/` として入れる。
  解釈率と全集計が同じ範囲を数える。集計の key には資源を入れない (分けたいならソースを 2 つ書く)。Insights はロググループ全体をスキャンするので費用は減らない。集計条件
- 決定 (Challenge / CAPTCHA。ADR 0028): 出した行 (`action` が CHALLENGE / CAPTCHA) と、トークンが受理された行を別のクエリで (日, method, パス, IP) まで取り、Go で数える。
  受理は公式文書の説明 (トップレベルの `<種類>Response` に solveTimestamp があり failureReason が無い) と例 (`nonTerminatingMatchingRules.N.action` が CHALLENGE / CAPTCHA、
  グループの中は `ruleGroupList.N.nonTerminatingMatchingRules.0.action`) が食い違うので両方を受け付ける。期限切れ (failureReason あり) は受理としない。
  解いた IP は「出した IP」との積集合 (同じ日・同じ method とパス・同じ種類)。トークンはルールで共有されるのでルールでは突き合わせない

決定 (endpoint_abuse の集計。ADR 0030): http_access のソースは、`checks.endpoint_abuse.endpoints` の画面ごとに 1 本
`filter <パス・メソッド・ステータス> | stats count(*), min(@timestamp), max(@timestamp) by bin(<window>), ip, ua` を流し、
件数・異なり IP・同じ UA の広がり・連鎖を Go で数える (指標ごとに分けると画面 × 3 回スキャンし、Insights の count_distinct は概数のため)。
- UA は結果を受け取った直後にハッシュにし、原文は保存・ログ出力しない。UA を出さない形式 (json で `ua` の対応が無いなど) では ua で group by しない
- 行数の上限 (10000) は UTC の 1 日ずつ流して避け、それでも当たればその範囲を時間幅に揃えて半分に分けて引き直す (1h まで。分けてもスキャン量は範囲に比例するので、増えるのは引き直した分だけ)。
  それでも当たれば WARN と `stats.truncated` (`endpoint_abuse:<画面>`)
- 費用: 画面ごとに 1 回、既存の集計と同じ範囲 (窓の始まりの日の 0 時から窓の終わり) をスキャンする。画面 2 つなら http_access のソースのスキャンは 4 本 → 6 本 (約 1.5 倍)。
  決定 (ADR 0031 で置き換え): 全画面で 1 本にまとめる。filter は画面ごとの条件の和、group by に method・status と glob ごとの印 (一致したときだけ先頭の `/` を捕獲する parse) を足し、
  Go で画面に振り分ける。http_access のソースは endpoint があっても 3 本
  `max_scan_gb` がそのまま効く (超えたら QUERY_LIMIT)。`endpoints` が空なら流さない
- 拡張点: 集計の軸 (`endpointGroupFields`) にフィールドを足せば行ごとの値として Go に渡る。次の段階でアプリのログからメールのドメインだけを取り出して画面に添えるときはここに足す

### 2-1. 形式プロファイルの種類 (JSON ログと非 JSON ログ)

アプリの言語・フレームワークで形式は変わるので、プロファイルは「組み込み」と「汎用」の 2 系統にする。

| プロファイル | 対象 | 指定 |
|---|---|---|
| `nginx_access`, `alb_access`, `wafv2`, `cloudtrail` | 形式が固定のもの | 名前だけ |
| `json` | lograge (Rails)、zap/slog (Go)、pino/winston (Node) など JSON 行ログ | どの JSON フィールドが ip / path / status / user_id に当たるかの対応表 |
| `regex` | 非 JSON の素のアプリログ | 名前付きキャプチャ付き正規表現 |
| `request_lines` | 1 リクエストが複数行に分かれるアプリのログ (Rails の既定のログなど) | まとめる鍵 (request_id) と、行の種類ごとの名前付きキャプチャ付き正規表現 (2-4) |

```yaml
  - id: rails_app
    kind: cloudwatch-logs
    log_group: prod-app.log
    format: json
    yields: http_access              # このソースが出す正規化レコード
    fields: { ip: remote_ip, method: method, path: path, status: status, user_id: user_id, time: "@timestamp" }
    expected_match_rate: 0.6         # 混在ストリームなど、全行が該当しないことが分かっている場合は下げる
```

`json` は Logs Insights が JSON を自動でフィールド化するので、エンジン側は対応表を使ってクエリを組むだけで済む。
`regex` は Insights の `parse` に変換する。Insights の正規表現方言に合わない表現は `doctor` で検出する。

### 2-2. 形式の検証とエラー出力

形式が合っていないことを**実行のたびに**検出し、エラーとして外に出す。

- **解釈率の計測**: 各ソースのクエリに `count(*) as total, count(<必須フィールド>) as matched` を必ず含め、`matched / total` を解釈率として記録する (`runs.stats` と `report.json` の `coverage`)。
- **閾値判定**: 解釈率が `expected_match_rate` (既定 0.8) を下回ったら `FORMAT_MISMATCH`。そのソースを必要とするチェックは skip し、終了コード 3。
- **ドリフト判定**: 閾値を上回っていても、直近 7 回の平均から 20 ポイント以上落ちたら `FORMAT_DRIFT` (警告)。アプリのデプロイでログ形式が変わった時に気づくため。
- **サンプルの扱い**: 解釈できなかった行の例を最大 3 行、長さ 200 文字に切り、メールアドレスらしき文字列をマスクしてエラーに添える (原因特定用)。個人情報を含み得るログでは `sample_lines: false` で抑止できる。
  決定 (ADR 0041): マスクの前に制御文字・向きの制御・ゼロ幅の文字を除き、空白類は空白にする。サンプル行は doctor が端末に出すので、ログの行のエスケープシーケンスで端末を操作させない。
- **エンジン自身のログ**: 標準エラーに JSON 行で出し、`code` を固定語彙にする。組み込み側はこの `code` を監視して通知すればよい。
- **集計値の読み取り**: 決定 (ADR 0041): Insights の結果の数値 (件数・パーセンタイル) は、読めない値に加えて `NaN`・無限大・負の値も 0 として扱う。そのまま metric の値にすると JSON に書けず、その run の保存が失敗する。

```json
{"time":"2026-10-21T00:40:12.345Z","level":"ERROR","msg":"collect failed","code":"FORMAT_MISMATCH","source":"rails_app","log_group":"prod-app.log","format":"json","match_rate":0.12,"expected":0.6,"samples":["..."],"run_id":"..."}
```

| code | 意味 |
|---|---|
| `FORMAT_MISMATCH` | 解釈率が閾値未満 |
| `FORMAT_DRIFT` | 解釈率が急落 |
| `LOG_GROUP_MISSING` | ロググループが無い / 名前変更 |
| `ACCESS_DENIED` | IAM 権限不足 (不足した action を含む) |
| `QUERY_LIMIT` | Insights のスキャン上限・同時実行上限に当たった |
| `QUERY_INVALID` | クエリ / 設定の不備 (Insights の構文エラー、不正な時間範囲など)。決定: 上限 (`QUERY_LIMIT`) とは区別する |
| `STORE_LOCKED` / `STORE_CORRUPT` | ストアの排他失敗 / SQLite 破損 (rebuild を促す。`arata rebuild` で既存の SQLite が読めないときもこれで、`--from-scratch` を案内する) |
| `STORE_CONFLICT` / `STORE_UNAVAILABLE` | 決定: `s3://` のストアを別の実行が先に書いた / S3 に問い合わせられない (権限・通信。破損ではない)。どちらも終了コード 2 (5-5、ADR 0034) |
| `INTERRUPTED` | 決定: SIGINT / SIGTERM で止まった (終了コード 2。設定の誤りとは区別する。`dir://` でも同じ。init は除く: 進捗を確定して終了コード 3) |
| `RUN_MISSED` | 前回実行から profile の周期の 2 倍以上空いた (起動側の障害) |
| `COLLECT_FAILED` | 決定: 上記に分類できない収集エラー (ネットワーク断など) |
| `CONFIG_INVALID` | 決定: 設定ファイルの読み込み・検証エラー (終了コード 2) |
| `ACK_REFUSED` | 決定 (ADR 0068): 片付けの表 (playbook の「片付け」。high・critical と、同じ Key で重大度の上がる余地の無い行) が許さない `arata ack` を止めた (終了コード 2。ストアは変えない)。標準出力に approve / snooze / resolve の使いどころと playbook の場所を出す。`--force --reason` でだけ通す |
| `FINDING_RESOLVED` | 決定 (ADR 0103 の 3 節): 既に resolved の finding への `arata ack` / `snooze` を止めた (終了コード 2。ストアは変えない)。msg は `finding already resolved`、属性に `finding`・`check`・`status`・`resolved_at`。`resolve` は止めずに何もしない (冪等) |
| `FINDING_NOT_FOUND` | 決定 (ADR 0103 の 3 節): 片付け (ack / snooze / resolve / approve) に渡した finding の ID がストアに無い (終了コード 2。ストアは変えない)。以前は CONFIG_INVALID |
| `ROLE_POLICY_LARGE` | 決定 (ADR 0062): `arata config role-params` の一覧で、読み取り専用ロールのインラインポリシーが IAM の上限 (10,240 文字。空白は数えない) の 9 割を超える見込み。値は出す (警告。Deny の分は設定から分からないので見積もりに入れない) |
| `REPORT_NOT_FOUND` | 決定: `arata report` で出す報告が無い (そのプロファイルの run がまだ無い。終了コード 2) |
| `SOURCE_CATCHUP` / `SOURCE_CATCHUP_TRUNCATED` / `SOURCE_COLLECT_LIMITED` | 決定 (ADR 0038): 前に失敗したソースを取れていた位置から引き直している (警告) / 遅れが `max_catchup` を超え、古い分を取りこぼした (警告) / 決定 (ADR 0064): 1 回の収集が `max_collect` に当たり、そこまで集めて止めた (警告。run は partial。続きは次の回) |
| `STREAM_PREFIX_OUTSIDE` | 決定 (ADR 0097): `stream_prefix` の外のストリームに、そのソースの形式に合う行が下限を超えて出ている (警告。日ごと。集計には入れない) |
| `NO_LOG_LINES` / `LOG_GROUP_UNVERIFIED` | 決定 (ADR 0054): 窓の中にログの行が無い (警告) / ロググループの保存期間などを確かめられないまま問い合わせた (範囲の確認をしていない。警告) |
| `TRAIL_FILE_INVALID` | 決定 (ADR 0063): `cloudtrail-s3` で trail の S3 のファイルを読めず (gzip・JSON の誤り、大きさの上限)、飛ばした (警告。`key` にオブジェクトのキー)。他のファイルは読み続ける |
| `AGGREGATE_TRUNCATED` / `REQUESTS_UNTAGGED` | 決定 (ADR 0054): 集計が行の上限で切れ、件数が下限になった (警告) / request id の無い最初の行を数えていない (警告) |
| `PARTS_REREAD_LIMITED` | 決定 (ADR 0155): 口の設定を変えた後の、貯めた部品の読み直しを、1 回の量の上限で止めた (警告。残りは次の回が読む) |
| `USER_ID_MISSING` / `USER_ID_INVALID` | 決定 (ADR 0054): ユーザー ID の付いたリクエストが無く、要るチェックを skip した (警告) / 形に合わないユーザー ID・ログインの結果を捨てた (警告) |
| `WAF_RESOURCES_UNKNOWN` / `WAF_LABELS_UNKNOWN` | 決定 (ADR 0054): WebACL に付いた資源の一覧を取れず、不明として扱った (予定どおりの不明 = その種類のサービス側の権限が無い拒否・リージョンで使えない種類は INFO で WebACL ごとに 1 行 (`reasons`)。予定外の失敗は種類ごとに警告 (`resource_type`・`reason`)。ADR 0023) / 決定 (ADR 0070): マネージドのルールグループのラベルの名前空間を読めず (`wafv2:DescribeManagedRuleGroup`)、その中の COUNT のルールが目印のルールかを見分けられない (警告。今までどおり BLOCK にするかの材料として出す) |
| `MATCH_RATE_HISTORY_UNAVAILABLE` | 決定 (ADR 0054): 直近の解釈率を読めず、急落 (`FORMAT_DRIFT`) の判定をしていない (警告)。続くと「見ていない」状態が隠れるので、INFO にしない |
| `WATCHLIST_UNREADABLE` | 決定 (ADR 0166): 見張りの一覧を読めない・壊れている (警告)。前に読めた内容で、期限まで見ている。終了コードは変えず、指摘 `watchlist_unreadable` (high) が知らせる。ログには場所と誤りの種類だけを出す |
| `INIT_INCOMPLETE` / `ALLOWLIST_MISSING` | 決定 (ADR 0054): init が途中で止まった・前の init が終わっていない (警告) / allowlist のファイルが無く、空として扱った (警告) |
| `REBUILD_WARNING` / `REBUILT_FROM_SCRATCH` | 決定 (ADR 0054): rebuild の警告 (読み飛ばした行など) / raw だけから作り直した。次の run で未解決の指摘がすべて new として再報告される (影響が別なので code を分ける。警告) |
| `REBUILD_BACKUP_EXPIRED` | 決定 (ADR 0131): rebuild の残した `audit.sqlite.bak` を、`retention.user_ip_days` の日数を過ぎたので run / evaluate / collect が消した (INFO。`path`)。消せなければ警告 |
| `USER_IP_PURGE_DIFFERS` / `USER_IP_PURGE_FAILED` / `USER_IP_BACKUP_OVERDUE` | 決定 (ADR 0131): `purge-user-ip` で、消した後の判定が消す前と違う (何も消していない。`--apply` なら終了コード 2、数えるだけなら警告) / 消す・戻すのを断った、または途中で止まった (終了コード 2) / 控えが消す日を過ぎて残っている・途中で止まった控えがある (警告。run / evaluate / collect と doctor が `path` と `delete_after`) |
| `STORE_LARGE` | S3 のストアの SQLite (展開後) が、開ける上限 (8 GB) の半分を超えた (警告。run / evaluate / collect が `database_bytes` と `limit_bytes`)。上限を超えると `STORE_CORRUPT` で止まる |
| `REPO_SET_DIFFERS` / `REPO_NOTIFY_MISMATCH` / `REPO_FLASH_PROFILE` | 決定 (ADR 0060): `repo check` のファイルの検査。一式がこの版の一式と揃っていない (生成物の違い・残りもの・ワークフローの使う秘密・アカウントの設定が無い) / `aratam.yaml` が、ワークフローの渡す秘密 (bot トークン) で送る設定でない / 決定 (ADR 0082・0101): `--flash` の一式なのに、`arata.yaml` の `profiles.hourly` (15 分の取得では `profiles.fast`) に `min_severity` が無い |
| `REPO_ENVIRONMENT_MISSING` / `REPO_ENVIRONMENT_OPEN` / `REPO_ENVIRONMENT_PROTECTED` | 決定 (ADR 0060): `repo check --github`。environment が無い / デプロイできるブランチが既定のブランチだけでない / レビュー担当か待ち時間が付いている (警告) |
| `REPO_SECRET_MISSING` / `REPO_SECRET_UNUSED` / `REPO_SECRET_OUTSIDE_ENVIRONMENT` | 決定 (ADR 0060): `repo check --github`。使う秘密が environment に無い / 使わない秘密が残っている (警告) / リポジトリの (environment でない) 秘密が残っている (この一式の名前なら ng、ほかは警告) |
| `REPO_FORKING_ALLOWED` | 決定 (ADR 0111): `repo check --github`。リポジトリの `allow_forking` が false でない (true なら ng、読めなければ警告)。Terraform の宣言は送らないので、ここが確かめる側 |
| `GITHUB_API_FAILED` | 決定 (ADR 0060): `repo check --github` が GitHub の API を読めなかった (応答の本文は出さない) |
| `LISTED_QUERY_FAILED` | 決定 (ADR 0069): 一覧の IP に絞った問い合わせ (count_rule_status の listed) が失敗した (警告)。ソースの失敗にはしない (失敗したソースは全部を引き直すので)。その日の印 (`waf_listed_ips_total`) を残さず、次の run で流し直す |
| `IP_ORGS_UNREADABLE` | 決定 (ADR 0129 の 2 節): 設定の `ip_orgs` (組織と国の表) を読めず、`user_multi_source` の high を絞っていない・`user_watch` の国外を判定できない (警告。run は止めず、今までの判定に倒す。`config check`・doctor は ng) |
| `CHECK_UNUSED` | 決定: どのプロファイルにも入っていないチェックがある (警告。run / evaluate / doctor が出す。3 章、ADR 0014) |
| `CHECK_NO_INPUT` | 決定 (ADR 0118 の 2 節): 走ったチェックの材料 (判定に使う行) が、収集した日の 7 日続けて 0 (警告。run / evaluate が `profile` と `checks` に名前。3 章) |
| `USER_IP_UNAVAILABLE` | 決定 (ADR 0131): チェックの読む利用者の ID と IP の組の記録が、窓の中の日に無い (警告。run / evaluate が `profile` と `checks` に名前、日と影響は `coverage.notes`。組が 0 件の日には出さない。5-2・5-3) |
| `CHECK_IDLE` | 決定 (ADR 0118): プロファイルに入っているが、設定のせいで何も見ないチェックがある (警告。設定が空・要る記録を出すソースが無い。run / evaluate は `profile` と `checks` に名前、doctor と config check は行ごと。3 章) |
| `VOLUME_UNJUDGED` | 決定 (ADR 0135 の 2 節・0136): `source_volume_drop` の見るソースのうち、日の行の数が残らず (窓が 24h 以下のどのプロファイルも形式を読まない)、CloudWatch の `IncomingLogEvents` も読めなかったもの (量を判定できない) がある (警告。run は `source_volume_drop` が走った回に `profile` と `sources` に名前、権限が無ければ `action` に `cloudwatch:GetMetricData`、行ごとの理由は `coverage.sources_unjudged`。evaluate だけの回は設定で決まる一覧。doctor は行ごと) |
| `SOURCE_UNREAD` | 決定 (ADR 0135 の 2 節): 設定のソースのうち、どのプロファイルのどのチェックも読まないもの (run が引かない) がある (警告。config check が行ごと) |
| `CONFIG_IGNORED` | 決定 (ADR 0139): 設定ファイル (arata.yaml・allowlist.yaml) に、書いてあるが読み込みが使わない行 (キーが null の行、ソースの kind が読まない項目) がある (警告。config check が行ごと、run / evaluate は 1 行。終了コードは変えない) |

決定 (ADR 0054): ログの行で機械が読んでよい (安定な) 項目は、`time`・`level` (`DEBUG` / `INFO` / `WARN` / `ERROR`。大文字)・`code`・`source`・`run_id` と、
aratam の `slack_error`。スキーマは `arata schema log` (`schemas/log.schema.json`)。`msg` は人向けの文で、文言は固定しない。`error` などほかの属性は
人が原因を調べるための値で、名前も中身も固定しない (ログ由来の値を含み得るので、公開されるログには出さない)。行ごとに `schema` の項目は出さない。
- **code の一覧は `internal/codes` の 1 か所に持つ** (arata と aratam で共通のパッケージ。各パッケージの `Code*` の定数はそこを指す)。テストで固定する:
  code として渡す値に文字列の直書きが無い / ERROR のログには必ず code がある (ソースを `go/ast` で走査) / この表・`arata help ai` の表・aratam 設計書の表が一覧と一致する /
  log スキーマの code の既知の値が一覧と一致する / コマンドのテストが出したログの行がすべて log スキーマに合い、code がそのコマンドの一覧にある
- code は開いた語彙。足すのは互換で、読む側は知らない code を「その他の警告・エラー」として扱う。消す・名前を変える・意味を変えるのは互換を壊す変更で、Release の本文に書く。
  スキーマには `anyOf` で「既知の値」か「大文字・数字・`_` の語」と書く (既知の値を機械で引けて、足しても古いスキーマで落ちない)
- **ERROR と WARN の行には必ず code を付ける** (ソースの走査と、コマンドのテストが出したログの行の両方で確かめる)。WARN は「運用で気づくべきもの」:
  結果が欠ける・少なく出る・設定を直す必要がある、のどれか。**自動で回復するもの・結果に影響しないものは INFO にする**: Insights の上限・CloudTrail のスロットルでの再試行
  (最後まで失敗すれば `QUERY_LIMIT` の ERROR が出る)、クエリの停止の失敗 (後片付け)、サンプル行の取得の失敗 (原因調査の補助)、失敗したソースの取れた分を残したこと
  (同じソースの ERROR が出ている)。見本のワークフローが出す「INFO 以外の行」は、これですべて code を持つ
- `config init --out -` のときの「既知リストに足す項目」は、打った人への案内で、運用で拾うログではない。ログの行 (JSON) にせず、標準エラーに文で出す

`doctor` は同じ検査を実行前に行い、全ソースの解釈率を表で出す。

決定 (解釈率と形式エラーの扱い):
- 解釈率は `stats count(*) as lines_total, count(<判定フィールド>) as lines_matched by bin(1d)` で測る。判定フィールドは `http_access` が `path`、`waf_action` が `action`。
- 解釈率を**先に**測り (決定: ADR 0031 で、最初のクエリは解釈率と集計 1 種を兼ねる。そのクエリの集計も、`FORMAT_MISMATCH` なら保存しない)、`FORMAT_MISMATCH` なら残りの集計クエリを流さず metrics も保存しない (誤った集計で平常帯を汚さず、スキャン費用も抑える)。そのソースは失敗扱い (`coverage.sources_failed`、終了コード 3)。
- 窓内に 1 行も無いときは解釈率を判定せず (`match_rate: null`)、WARN ログ (code なし) を出す。ロググループや `stream_prefix` の誤りの手がかり。
- 決定 (ADR 0096): `collect: hourly` のソースは、解釈率を UTC の日ごとに、その日の頭から読み終えた時までの部分の行で判定する (日をまたぐ範囲をまとめて測らない)。
  下回った最初の日から後は値を出さず、位置をその日の頭より先に進めない。それより前の日は出して、位置をその日の頭まで進める。`FORMAT_MISMATCH` のログに `held_from` (止めた日の頭) を添える。
  止めた日が run の終わりの日 (新しい日) なら、engine は前の日の値でチェックを評価し (skip しない)、`coverage.sources_failed[].evaluated_until` に止めた日の頭を出す。
  `FORMAT_MISMATCH` の ERROR・partial (終了コード 3) は変えない。崩れが続く間は、前の回に残した時を読み直さず、新しい時だけを流して判定する (通れば日の頭から読み直す)。
  報告の `match_rate` は下回った日 (崩れが続く間は新しい時) の値
- `FORMAT_DRIFT` の平均は、このソースの解釈率を記録した直近 7 回の run (`runs.stats.match_rates`) から取る。過去の計測が 3 回未満なら判定しない。警告のみで終了コードは変えない。
- サンプル行は標準エラーの `FORMAT_MISMATCH` ログにだけ添え、report.json / report.md には出さない (マスク済みでも氏名などは検出できないため)。マスクはメールアドレス (URL エンコード形を含む) を `<email>` に置き換えてから 200 文字に切る。metrics の key (パスなど) にも同じマスクをかける。
- Insights の方言の注意 (本番の doctor で確認): 前処理 (`parse` / `fields ... as`) で定義したフィールドを後段の `fields` で列挙し直すと
  `Ephemeral field is already defined` で拒否される。doctor のサンプルは判定フィールドを列挙せず `ispresent(<判定フィールド>) as arata_matched` で返し、
  `json` の対応表で元と正規化名が同じ (`path: path`) ときは別名を付けない。doctor の `queries` 検査は集計クエリに加えてサンプル用と doctor 自身のクエリも対象にする。
  決定: 結果の値から文を作るクエリ (`client_mismatch` の止める案の IP を知る `client_ip/<系統>`、`ip_list.count_suspect` の `waf_listed`) も、流れる設定のときは、文書用の架空の値 (JA4 は `t13d0000h2_000000000000_000000000000`、IP は `192.0.2.1`・`2001:db8::1`) を収集と同じ関数に通した文を検査する (値の並びを除いて収集が流す文と同じ形であることをテストで固定)。
- report.json の `coverage.formats` に各 cloudwatch-logs ソースの `total` / `matched` / `match_rate` / `expected` / `recent_average` / `bytes_scanned` / `code` を必ず出す。
- `request_lines` のソースは解釈率を 2 つ測り、`coverage.formats[].requests` と run の stats の `request_stats` にも出す (2-4)。

### 2-4. 複数行のログをリクエスト単位にまとめる (`request_lines`。ADR 0051 の段 0)

Rails の既定のログは、送信元とパスが最初の行 (`Started …`)、ステータスが最後の行 (`Completed …`) にあり、各行に `[<request_id>]` のタグが付く。
`request_lines` は、行を request_id でまとめる 1 段目の `stats` を Insights のクエリに挟み、その結果 (1 リクエスト 1 行) に今の `http_access` の集計をそのまま当てる。
出すレコードは `http_access` で、チェック (`login_bruteforce`・`probe_paths`・`endpoint_abuse`)・metric の名前・key は変えない。リクエストの行は手元にもストアにも持たない。

```yaml
  - id: rails_app
    kind: cloudwatch-logs
    log_group: prod-app.log
    format: request_lines
    request:
      id: '(?:^| -- : )\[(?P<request_id>[A-Za-z0-9_@-]{1,255})\] '   # Logger の既定の formatter。前置きのあと (` -- : `) と行頭 (続きの行) を受ける
      max_duration: 60s                # 問い合わせ範囲の後ろに足す余白 (既定 60s)
      lines:
        - name: started                # ip と path を取り出す行 = 最初の行。リクエストはこの行の数で数える
          regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"?]*)[^"]*" for (?P<ip>\S+) at '
        - name: completed
          regex: 'Completed (?P<status>\d{3}) '
        - name: no_route               # 経路の無いリクエストは最後の行が出ない。例外の行で status を補う
          regex: 'ActionController::RoutingError'
          set: { status: 404 }
    expected_match_rate: 0.8           # 行の解釈率 (request_id の付いた行 / 全行) の閾値
    expected_complete_rate: 0.8        # まとめられた割合 (最初の行のあるリクエスト / request_id の数) の閾値 (既定 0.8)
```

確かめた事実 (本番相当のログの Logs Insights。ADR 0051 の「確かめが要る点」の答え):

- `stats` は 3 段でも動く。実装が使うのは 2 段
- 1 段目 (`by <request_id>`) の中間の結果は、1 日 1 万弱のリクエストでは切れなかった (1 段の最初の行の数と 2 段の合計が一致)。量の多いログでの上限は**未確認**
- `earliest` / `latest` は、その項目の無い行を飛ばす (値のある行の値を返す)
- 1 段目で作った時刻は 2 段目の `bin()`・`datefloor()`・`fromMillis()` に渡せない (Type Mismatch)。`stats … by <鍵>, bin(1h) as h` は h が結果に残らない。
  動く形は、1 段目の前に `fields bin(1d) as <名前>` を置き、1 段目で `min(<名前>) as day`、2 段目で `by day`
- `stats` の後の `fields if(…)` は動くが、**else に stats 由来の項目を置くと null を返す**: `if(<条件>, "404", <項目>)` は 404 と null だけになり、取れていた値が消える
  (括弧を足しても、条件を変えても同じ)。`coalesce(<項目>, if(<条件>, "404", ""))` は取れていた値と 404 の両方が正しく出る。`set` の補いはこの形
- 例外など複数行のメッセージは、2 行目以降が CloudWatch Logs の別のイベントになり、Logger の前置き (`I, [時刻 #pid]  INFO -- : `) が無く、行頭が `[<request_id>] ` になる。
  経路の無いリクエストの RoutingError の行もこの形で、そのリクエストには最後の行 (`Completed`) が出ない
- 1 つの request_id に `Completed` が 2 回出るリクエストがある。Rails はアクションごとに `Completed` を出す。Devise のログインでパスワードが違うとき (該当者なしも同じ) は
  `Processing by …SessionsController#create` → `Completed 401 Unauthorized` → `Processing by …SessionsController#new` → `Completed 200 OK` になる。
  **この 401 は、実際の応答と違うことがある** (devise 4.9.4 / warden 1.2.9 / Rails 7.1 の実装を読み、1 つのアプリで動かして確かめた)。
  アクションの途中で `throw :warden` されると、Devise は応答が決まる前に、ログ用のステータスを 401 にする (`lib/devise/controllers/helpers.rb` の `payload[:status] ||= 401 unless payload[:exception]`)。
  実際の応答は、そのあと failure app (`lib/devise/failure_app.rb`) が作り、場合によって違う。
  - recall (ログイン画面の描き直し): responder の `error_status` (ライブラリの既定は 200、`:unprocessable_entity` なら 422)。**最後の `Completed` がクライアントに返したステータス**になる
  - redirect: 302。ログには `Completed 401` だけが出る。確かめたアプリでは、パスワードは合っているがアカウントが有効でない場合 (confirmable の未確認など) だった
  - http_auth: 本当の 401。XHR (`http_authenticatable_on_xhr` が既定で true)、`navigational_formats` に入らない format (JSON の API など)、`http_authenticatable` を有効にした場合
  - つまり、HTML のフォームのログインでは、ログの 401 と実際の応答が違うことがあり、API や XHR のログインでは、ログの 401 がそのまま実際の 401
  - 決定 (書き方): 文書では「HTTP の 401 ではない」と言い切らず、版と条件を付けた事実として書く。版や設定 (`error_status`・`navigational_formats`・`http_authenticatable`・独自の failure app や strategy) で変わり得るので、
    「ログインの失敗を 1 回起こし、その request_id の行と、ブラウザや ALB のログに出る実際のステータスを見比べる」という確かめ方を必ず添える (`docs/ai` の `TestDeviseStatus` が固定する)
  - CSRF の検証の失敗は `Completed 422` のあと例外の画面で `Completed 500` になる例がある
- `count_distinct` は概数で、実際の数より数 % 多く出た例がある (この形式では使っていない。request_id の数は 2 段目の `count(*)` で正確に数える)
- 一時フィールドは同じ名前を 2 度定義できない
- Rails は `X-Request-Id` ヘッダーの値から英数字・`_`・`-`・`@` 以外を除き、255 文字までを request_id に使う。除いた結果が空になる値 (記号だけ) を送ると、
  その行には request_id のタグが付かない (Rails の実装を読んで確認)

決定:

- **設定**: `request.id` の名前付きキャプチャは `request_id` だけ。`request.lines` の正規表現で取り出せる項目は `ip`・`method`・`path`・`status`・`ua`・`duration` だけで、
  知らない名前は `CONFIG_INVALID` (利用者の入力が入る行から任意の値を取り出す設定は書けない)。`ip` と `path` は同じ行の種類で取り出す (その行が「最初の行」)。
  同じ項目を 2 つの行の種類が取り出すことはできない。`set` で補えるのは `status` (100〜599) だけで、書ける行の種類は 1 つ、status を取り出す行が別に要る。
  行の種類は 8 つまで、正規表現は 512 文字まで (Insights のクエリの長さの上限に収める)。どれも RE2 で読めること。`config check` がオフラインで確かめる
- **鍵の正規表現は、行頭だけにも、最初の角括弧にも頼らない** (ADR 0051 の「行頭に頼らない」をこう読み替える)。続きの行は行頭に鍵が来るので、
  既定の formatter の見本は「前置きのあと」と「行頭」の両方を受ける。行頭だけに固定すると既定の formatter の行に当たらず (行の解釈率が 0 になる)、
  「最初の `[…]`」を取ると時刻やホスト名を鍵に取り違える。**行頭に別の角括弧 (ホスト名など) が付く formatter では、見本の「行頭」の選択肢がその角括弧を拾う**ので、
  その形の区切りだけを受ける形に書き直す (下の検査が止めるので、黙って壊れはしない)
- **鍵の文字の集まりは UUID の形に絞らない**。見本は Rails が通す文字 (`[A-Za-z0-9_@-]`) を全部受ける。絞ると、形の違う ID を送ったリクエストが全部のチェックから外れる
- **件数は最初の行の数で数える**。1 段目で request_id ごとに最初の行の数を数え、2 段目の件数はその和 (`sum`) にする。同じ request_id を何度使っても、数えたリクエストの数は最初の行の数より減らない。
  1 つの request_id に最初の行が 2 つ以上あるものは項目が混ざる (status と duration は最後の値、ほかは最初の値) ので、その数を日次の metric `request_id_reused` と coverage に残す
- **解釈率は 2 つ**。行の解釈率 = request_id の付いた行 / 全行 (`lines_matched` / `lines_total`。今の意味のまま。`expected_match_rate`)。
  まとめられた割合 = 最初の行のある request_id / request_id の数 (`requests_complete` / `requests_total`。`expected_complete_rate`、既定 0.8)。どちらかが閾値未満なら `FORMAT_MISMATCH`
- **鍵の取り違えの検査**: request_id の異なりの数が最初の行の数の半分未満なら `FORMAT_MISMATCH` (details の `reason` は `request_id`。まとめられた割合のときは `complete_rate`)。
  集計は保存しない (平常帯を汚さない)。送る側が ID を大量に使い回してもこの検査に当たるが、そのときも黙って数えずに失敗として報告に出す。閾値 (半分) は実データで見直す
- **タグの無い最初の行**は、どのリクエストにもまとめられず、どの集計にも入らない (記号だけの `X-Request-Id` を送ればこうなる)。数を coverage (`starts_untagged`) と WARN、doctor に出す。
  前段 (リバースプロキシなど) で `X-Request-Id` を上書きする設定を文書で勧める (勧めるだけで、前提にはしない)
- **窓の境界**: リクエストは最初の行の時刻の日 (endpoint_abuse は時間幅) に数える。問い合わせの範囲は後ろに `request.max_duration` だけ広げ (今より先には広げない)、
  余白の中で始まったリクエストは捨てる (次の範囲が数える)。**前には広げない** (ADR 0051 の 6 節の「前後」から変えた): 最初の行が範囲に無いリクエストは最初の行の数が 0 で、
  どの件数にも入らないので、広げなくても結果は同じ。広げると、前の日の集計を一部だけの値で置き換えてしまう。
  まとめられた割合の分母には、日をまたいだリクエストの後ろの行だけの request_id が入る (1 日に余白の間の分だけ)
- **範囲を分ける境目**は、最初の行の時刻の区切りに揃う所だけ (日次の集計は日、endpoint_abuse は時間幅)。境目が区切りの途中だと、余白の中で始まったリクエストを両方の範囲が数える。
  そのため日次の集計 (解釈率 + `probe_paths`、`sign_in_failures` + `probe_hits`) は、行数の上限に当たっても 1 日より細かくは分けない (当たれば `truncated`)
- **解釈率のクエリだけは request_id の無い行も 1 段目に通す** (全行を数える)。無い行は 1 つの組にまとまり、その組の日は範囲の最初の日になるので、解釈率のクエリは 1 日ずつ流す
  (スキャン量は変わらない)。`lines_total` / `lines_matched` は、日の境目の余白の分だけ概数になる
- **本数は 1 行のログと同じ 3 本** (解釈率 + `probe_paths`、`sign_in_failures` + `probe_hits`、endpoint_abuse)。パスの印 (探索パス・画面の glob) は最初の行のパスから 1 段目の前に作る
- 日次の metric を 3 つ足す (key なし): `requests_total`・`requests_complete`・`request_id_reused`
- **status は最後の `Completed` (recall の後の値) を使う** (`latest`。今の動きのまま。取り方を選ぶ設定は足さない)。最初の値は、recall にならない失敗 (`Completed 401` だけで終わる redirect。確かめたアプリでは、正しいパスワードでの未確認ログイン)
  も含むので使わない。最初の値で数えると、パスワードの誤りとアカウントの状態による拒否が混ざり、総当たりの数にならない。
  最後の値は 1 行のログ (ALB・nginx) が持つステータスと同じ意味になり、`checks.login_bruteforce` の `failure_statuses` を同じ考え方で書ける
  (Devise の HTML のフォームのログインで、recall と確かめた場合は、`error_status` が既定のとき `[200]`、`:unprocessable_entity` のとき `[422]`。POST の成功が 302 / 303 なら、POST の 200 は失敗だけ。
  API や XHR のログインで本当の 401 を返す場合は、`Completed` は 1 回で、最後の値は 401 のまま)。
  却下した案: `request.status_from: first | last` を足して最初の値を選べるようにする (上の理由で、選べても勧められる場面が無い)。duration も最後の値のまま
- `set` は「その行の種類があり、status がほかの行から取れなかったリクエスト」にだけ効く。クエリは `coalesce(<取れた status>, if(<その行の数> > 0, "<値>", ""))` の形で、
  どちらも無いリクエストの status は空の文字列になる (空はステータスなしとして扱う)。偽の Insights (`cwlogstest.Sim`) は、else に項目を置く `if()` のクエリを受け付けない (同じ誤りをテストで止める)
- 1 段目で作った時刻は 2 段目では数になる前提で、結果の時刻は「日時の文字列」と「エポックからのミリ秒 (12〜14 桁の数字)」の両方を読む
- doctor は `requests` の行に、まとめられた割合・最初の行の数・ステータスのある数・使い回しの数・タグの無い最初の行の数・行の種類ごとの当たった数・取れている項目・スキャン量を出す (8 章)
- 未確認 (実データで確かめる): request_id の無い行が 1 段目で 1 つの組にまとまること (1 行のログの集計では、軸の値が無い行が 1 つの組にまとまることを使っている)、
  2 段目の `by` に 1 段目の件数 (数) を置けること、量の多いログで 1 段目が時間内に終わること

### 2-5. ユーザー ID と auth の行 (`request.user_id`・`request.auth`。ADR 0051 の 7 節の 4、ADR 0052)

`request_lines` のソースは、アプリが足した 2 種類の行を読んで、リクエスト単位の項目にする。足す行の形と出し方 (種類と内部の ID だけ。around_action の ensure。副作用なしに読む) は ADR 0052 と `arata help ai user_id`。

```
actor kind=user id=42 [state=withdrawn] [by=staff:5]                    … そのリクエストが認可に使った、ログインした身元。by は実際に操作した人。state は ADR 0098
auth result=success|failure|impersonate kind=user id=42|none [via=password] [by=staff:5] [reason=invalid]
signup result=success kind=user id=43 [via=form] [by=staff:5]           … 登録 (ADR 0098。request.signup)
```

```yaml
    request:
      user_id:
        from: app_line                 # none (既定。書かないのと同じ) | app_line | debug_sql
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: by=(?P<by_kind>[a-z_]{1,32}):(?P<by_id>[A-Za-z0-9_-]{1,64}))?$'
      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure|impersonate) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?(?: by=(?P<auth_by_kind>[a-z_]{1,32}):(?P<auth_by_id>[A-Za-z0-9_-]{1,64}))?(?: reason=(?P<auth_reason>[a-z_]{1,64}))?$'
```

確かめた事実 (本物の Logs Insights): `parse` は任意の名前付きキャプチャ (`(?:…(?<名前>…))?`) を受け、合わない行ではその項目だけが空になる。`$` は `@message` の終わりに当たる。

決定:

- **設定**: `user_id` は `from` と `regex`。名前付きキャプチャは `user_kind`・`user_id` が必須、`by_kind`・`by_id` は任意 (2 つとも書くか書かないか)。`from: none` に `regex` は書けない。
  `auth` は `regex` だけで、`auth_result` が必須、`auth_kind`・`auth_id`・`auth_via`・`auth_by_kind`・`auth_by_id`・`auth_reason` は任意。`user_id` が無くても書ける。
  知らない名前は `CONFIG_INVALID`。auth のキャプチャの名前に `auth_` を付けるのは、2 つの正規表現が同じクエリの別の `parse` になり、同じ名前の一時フィールドを 2 度定義できないため。
  長さは 512 文字まで、RE2 で読めること
- **正規表現は `$` で終える** (`config check` が確かめる)。正規表現の全体が「…`$`」の並びで、最後が入力の終わりであること。文字の `\$`・選択の片方だけの `$`・複数行のフラグの `$` は拒否する。
  守る規則 (ファズ): 受け付けた正規表現は、どの入力に対しても、一致が入力の終わりで終わる (行の途中の同じ並び = 利用者の入力を読まない)
- **前の区切りから書く** (勧める形。道具では確かめられない)。既定の formatter では Logger の前置きの終わり (` -- : `) とタグを含める。複数行のメッセージの 2 行目以降は前置きが無いので、
  利用者の入力の改行で作られた続きの行を読まない。アプリが入力を 1 行のメッセージの全体としてそのまま出していれば同じ行を作れる (アプリの側の問題として文書に書く)
- **値の形は arata が規則で絞る**。クエリの中で、取り出した値をもう一度 `parse` で形と突き合わせ (`parse rl_user_id /^(?<rl_v_user_id>[A-Za-z0-9_-]{1,64})$/`)、1 段目より後ろには形に合った値だけを渡す。
  結果を読む Go の側でも同じ規則で確かめる (`ValidUserKind`・`ValidUserID`。クエリの正規表現と同じものを受けることをファズが確かめる)。
  種類は `[a-z_]{1,32}`、ID は `[A-Za-z0-9_-]{1,64}`、`auth_result` は `success`・`failure`・`impersonate`、`auth_via` は `password`・`remember`、`auth_reason` は `[a-z_]{1,64}`。
  合わない値のリクエストは捨てて数だけ残す (`user_id_invalid`・`auth_invalid`)。捨てた値は結果にもログにも出さない。
  手段は成功のとき、理由は失敗のときだけ読み、形に合わなければ手段・理由なしの成功・失敗として数える。`auth_id` の `none` は ID なし
- **1 つの request_id に行が複数あれば、最後の行の値** (`latest`。ステータスと同じ)。
  決定 (開発リードの指摘、2026-11-26): actor の種類と ID (by の種類と ID も) は、**同じ行の組**として取る。行の中で、形に合った種類と ID を 1 つの項目 (`<種類> <ID>`) にしてから latest を取り、
  1 段目の後で分ける。項目ごとに latest を取ると、最後の行の片方が形に合わないときに別々の行の値が組になり、別人の key になる。片方でも形に合わない行は組にならず、前の形に合った行の組を使う。
  `rl_users`・`rl_bys` も組になった行を数える。未確認: 1 段目の前の `fields concat(coalesce(…))` と 1 段目の後の `parse` (Insights で確かめる。ADR 0087 の実装の PR の項目と同じ)
- 行の種類ごとの当たった数のために、正規表現の全体を名前付きキャプチャで包む。行末の `$` は括弧の外に置く (`(?<rl_ku>…)$`。実データで確かめた形)
- **リクエスト単位の中間の形** (クエリの中だけ): 1 段目の結果に `user_kind`・`user_id`・`by_kind`・`by_id`・`auth_result`・`auth_kind`・`auth_id`・`auth_via`・`auth_by_kind`・`auth_by_id`・`auth_reason` (形に合った値) の列が並ぶ。
  段 1 のチェックは、この列を 2 段目の軸や条件に使う。今この列を使うのは解釈率のクエリだけで、ほかの集計 (`sign_in_failures` + `probe_hits`、endpoint_abuse) のクエリには行の `parse` も足さない
- **割合は解釈率のクエリの 2 段目の軸で数える** (`user_kind`・ID の形に合った行の数・actor の行の数・`by` の数・`auth_result`・`auth_via`・`auth_reason`・auth の行の数)。クエリの本数とスキャン量は増やさない。
  分母は段 0 と同じ「最初の行の数」。種類・手段・理由ごとの数の key は 32 個までで、超えた分は `other` にまとめる (ログ由来の値で key を増やし続けられないように)
- **`http_user`**: `from` が `none` でないソースは `http_access` に加えて `http_user` を出す (`auth` だけのソースは出さない)。その run で ID の付いたリクエストが 0 件なら、
  collector が「取れない」と報告し (`Unavailable`。GuardDuty が無効なときと同じ仕組み)、`http_user` を必要とするチェックは skip されて `coverage.checks_skipped` に理由 (ソース・取り方・0 件) が出る。
  ソースは失敗にしない (段 0 は同じに動く)。標準エラーに WARN を出す。プロファイルのチェックが `http_user` だけを必要としていても、このソースを引く
- **`yields: http_user`** (ADR 0075): 入口のアクセスログ (ALB・nginx) を別のソースで読むとき、request_lines のソースに書くと `http_access` を出さず `http_user` だけを出す
  (同じリクエストを二重に数えない)。`request.user_id` が要る (無ければ `CONFIG_INVALID`)。クエリは解釈率の 1 本だけで、日次の metric の `From` はすべて `http_user`。
  `http_access` のチェックはこのソースを引かない
- **`profiles.<name>.records`** (ADR 0075): 書いた記録の種類 (今は `http_user` だけ) は、プロファイルのチェックが要らなくてもその run で引く。`http_user` を要るチェックがまだ無い間も、
  `yields: http_user` のソースの日次の集計と coverage を貯めるため。それを出すソースが無ければ `CONFIG_INVALID`。暗黙の既定は持たない (雛形は daily にコメントで見せる)。
  run の `coverage.formats[].yields` にソースが出した種類 (取れなかった種類を除く) が出る。doctor は `yields: http_user` のソースを引くプロファイルを `records` の行に出し、無ければ warn
- **保存** (日次の metric。`From` は `http_user`。後の値で置き換える): `user_requests` (key = 種類)・`user_requests_by`・`user_id_invalid`・`auth_success` (key = 手段。無ければ空)・
  `auth_failures` (key = 理由。無ければ空)・`auth_impersonate`・`auth_invalid`。ユーザー ID を key に置く集計は作らない (段 1 のチェックが、下限を超えた key の上位 N 件と分布として足す。
  そのとき主体は `<kind>:<id>` の 1 つの軸にする。値の規則から `:` と `|` は入らない)
- **ADR 0098 の 1 節 (state・via の 9 つ・signup の行・緩い形の数)**:
  - `user_state` (任意) は actor の組の 3 つ目に入れる (`<種類> <ID> <state か ->`)。形 (`[a-z_]{1,32}`) に合わない state の行は組にならず、利用者として数えない (形に合わない state を持つ要求を、ふつうの利用者と取り違えない)。
    1 段目の後で分け、`active` でない値だけを `user_state` の列にする (Insights の正規表現に否定が無いので、`active` と違う並びを書き並べる。`ValidUserState` と同じものを受けることをファズが確かめる)
  - 決定: state の付いた要求は、利用者ごとの数 (U1・U2・U3。0071・0094) から外す (`filter not ispresent(user_state)`。by と同じ扱い)。0089 の数はまだ実装が無い。数は `user_requests_state` (key = state)
  - `auth_via` は値の一覧ではなく形 (`[a-z_]{1,32}`) で受け、Go の側で `password`・`remember`・`otp`・`oauth`・`app`・`reset`・`signup`・`confirm`・`other` の 9 つに寄せる (ほかは `other`、数を `auth_via_unknown`。doctor が warn)
  - `request.signup` (`user_id` が要る): `signup_result` (`success` だけ)・`signup_kind`・`signup_id` が必須。種類と ID (by も) は actor と同じく同じ行の組。日の値は `signup_success` (key = 経路)・`signup_by`・`signup_invalid`
  - 緩い形の数: 解釈率のクエリだけが `actor kind=`・`auth result=`・`signup result=` を含む行を数え、doctor の「行の種類」に並べる。決定: 緩い形が当たった数を 10 行を超え、かつ 1 割を超えて上回れば warn
    (利用者の入力にも当たるので、小さな差は見ない。判定には使わない)
- **coverage と doctor**: `coverage.formats[].requests` に `users` (`from`・`with_user`・`user_rate`・`kinds`・`with_by`・`user_id_invalid`。`user_state` を読む設定なら `with_state`・`states`) と `auth` (`success`・`via`・`failure`・`reasons`・`impersonate`・`invalid`)、signup の行を読む設定なら `signups` (`success`・`via`・`by`・`invalid`。ADR 0098 の 1 節。決定: アプリが state= と signup の行を出し始めたかを、report だけで確かめられるようにする。doctor の `requests` の行も同じ 1 行)。
  run の stats (`request_stats`) にも割合を残す。doctor の `requests` の行は同じ数を出し、「行の種類」に `user_id`・`auth` の当たった数を足す。
  `from: debug_sql` の間は取れていても warn (誤設定に頼る取り方で、直されれば予告なく 0 件になる)、ID が 0 件・形に合わない値を捨てたときも warn
- **決定: 監査のワークフローは `users`・`auth` の数をログに出す** (`arata-audit.yml` の `user-coverage`): daily の実行には成果物が残らないので、集計が貯まっているかをストアを読まずに確かめられるようにする。
  出すのは数と、決まった形の名前だけ。利用者のソースが無いときも `[]` を出す (「報告を読んだが対象が無い」と、step が動いていないことを見分けるため)
- **`by` の付いたリクエスト**は、段 1 のチェックで利用者ごと・送信元ごとの異なり数に入れない (担当者の送信元を利用者の送信元として数えない)。今は数 (`with_by`) だけを出す
- 未実装: 段 1 のチェック本体、ID の付いた割合が直近の平均から落ちたときの警告 (ADR 0051 の 4 節。割合は run の stats にある)、`json` 形式の `fields.user_id` から `http_user` を出すこと
- 未確認 (実データで確かめる): 取り出した一時フィールドをもう一度 `parse` で突き合わせる書き方がこの値でも動くこと (探索パスの印と同じ形)、2 段目の軸を増やしても解釈率のクエリの結果が行数の上限 (10000) に遠いこと

### 2-6. パスの型 (`path_ids`。ADR 0071 の 2 節・0087 の 5・6 節)

ログインした利用者の総当たりのチェック (`user_id_enumeration`・`user_path_breadth`。ADR 0071) が使う、パスの中の ID の位置の規則。ソースに書く (例は架空)。

```yaml
  - id: app_log
    format: request_lines            # http_access か http_user を出すソースならどの形式でもよい (wafv2・text は書けない)
    path_ids:                        # 書かなければ、パスの型の要るチェックは skip
      segments:                      # 区間 1 つの全体に当たれば ID (RE2。^ $ は arata が付ける)
        - '[0-9]{1,20}'
        - '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
      templates:                     # 区間の形では分からない位置。:id は ID、:any は ID ではないが形を問わない区間 (値は捨てる)
        - '/users/:id/profile'
        - '/billing/charges/:id/:any'
      formats: [json, xml, csv, xlsx, pdf]   # 最後の区間の末尾から外す拡張子 (書かなければ外さない)
      max_segments: 8                # これより深い区間は /… にまとめる (1〜12。必須)
```

型を作る順: (1) クエリと `#` から後ろを落とす。(2) 最後の区間の末尾の `.<拡張子>` を `formats` にあるときだけ 1 つ外す。(3) `/` で始まらないパスは型を持たない。
(4) `templates` に当たればその型 (先頭から。`:id` の位置の値が対象 ID)。(5) 当たらなければ区間ごとに `segments` で `:id`、`max_segments` より深い区間は `/…`。
(6) ID でない区間が個人に結び付きうる形なら `:x` に伏せる。対象 ID は `:id` の位置の値の並びで、Insights の中で異なりを数えるだけに使い、持ち帰らない。

決定:

- **規則は Go (`internal/pathids` の `Normalize`) と Insights の文 (`Query`) の 2 か所に持ち、偽の Insights (`cwlogstest.Sim`) で同じ結果になることを表のテストとファズで固定する** (`equiv_test.go`)。
  Insights には正規表現の置換が無いので、文は parse の名前付きキャプチャで分かれ道を作り、`coalesce(<項目>, if(ispresent(<項目>), "<定数>", ""))` と `concat` で型と対象 ID を組む。
  確かめていない振る舞いに頼らない: `if` の分岐は定数だけ (else に項目を置く `if` は stats の後で null を返した。2-4)、`concat` に無い項目を渡さない (すべて `coalesce` を通す)、
  正規表現に `.` を使わない (区間は `[^\/]`)。最後に空の型・空の ID を parse で「項目なし」にし、パスの無い行 (request_lines のほかの行の種類) では型も ID も無い (1 段目の `earliest` が飛ばす)。
  Sim はこの形の式だけを受け、分岐に項目を置く `if`・無い項目の `concat` は panic にする
- **Insights の中の型の印は `?id`・`?any`・`?more`** にし、結果を Go の `Sanitize` で `:id`・`:any`・`…` に直す。`?` はクエリとして (1) で落ちるので、ログのパスの区間に現れない。
  ログの値で印を偽れない (生のパス `/orders/:id` の区間 `:id` は `:` で始まるので `:x` になる)。`Sanitize` は Insights の結果を信用しない入力として扱い、区間の数も `max_segments` までに絞る
- **伏せる区間** (`:x`): 32 バイトより長い、数字を含み 16 文字以上、メールアドレスらしい (`@`・`%40`)、`:` で始まる、`?` `#` `|` を含む (`|` は日の値の key の区切り)、空白・制御文字・不正な UTF-8 を含む、`…` そのもの。
  英字だけの名前は見分けられないので、doctor の `path_ids` の行が手がかりを出す (下)。空の区間 (`/orders//42`・末尾の `/`) はそのまま残す (今の `NormalizePath` と同じ)
- **`config check`**: `max_segments` は必須 (1〜12。暗黙の既定を持たない)、`segments` 8 個・`templates` 50 個・`formats` 20 個まで、`segments` か `templates` の少なくとも一方。
  `segments` は RE2 で 256 文字まで、`/`・改行・`\Q`・キャプチャ (名前付きも、名前の無い `( )` も。まとめるのは `(?:...)`)・`^ $ \A \z \b` を書けず、空の文字列に当たるものは誤り。
  決定: 名前の無いキャプチャも禁止する (Insights の parse が名前の無いグループをどう扱うかを確かめていない。レビューの指摘)
  (`\Q` はファズで見つけた: `\E` が無ければ arata が包む括弧と `$` を飲み込む)。
  `templates` は `/` で始まり、各区間が `:id`・`:any`・固定の区間 (英数字と `._~-` の 32 文字まで、数字を含むなら 15 文字まで) のどれか。`:id` か `:any` が 1 つ以上、固定の区間が 1 つ以上要る。
  区間の数は `max_segments` まで。`formats` は英小文字と数字の 1〜8 文字。**組み立てた文は 6,000 文字まで** (架空の型 10 (`/section00/:id/detail/:any` の形)・区間の規則 2 つ・`max_segments` 12・`formats` 5 つで約 4,700 文字。型 20 では超える)。
  残りの 4,000 文字は request_lines の 1 段目と集計に空けておき、組み上げたクエリ全体の長さは、そのクエリを作る側が確かめる
- **今の `NormalizePath` (WAF・探索パスの key) は変えない** (ADR 0087 の 6 節)。`path_ids` を読むのはパスの型の要るチェックと doctor だけ
- **doctor の `path_ids` の行** (書いたソースだけ。クエリを 1 本流す): 直近 `--window` の件数、型の数 (ID を含む数)、ユーザー ID を読むソースでは「1 日に 1 人の利用者しか触らなかった型」の数と、
  件数の多い順に 5 つの例。例に残すのは、印 (`:id` など) と設定の `templates` の固定の区間だけで、ほかの区間はすべて `<長さ>` に伏せる (ログ由来の値を出さない)。
  決定: 「2 人以上が触った型の同じ位置の値」は残さない。ログイン名の区間はほかの人も触る位置で (`/alice/followers` を bob も見る)、残すとそのまま出る (レビューの指摘)。
  利用者の ID と対象 ID は Insights の中で数えるだけで、結果は (日, 型) ごとの件数と利用者の数だけ。型が 1 つも無い・行の上限に当たったときは warn。1 人しか触らなかった型があるだけでは warn にしない
- 未確認 (実データで確かめる。ADR 0071・0087 の「未確認の点」): Insights の `parse` の選択肢が先頭から試されること、省略できる名前付きキャプチャの並びで区間を取り出せること、
  拡張子を外す遅延の繰り返し、`ispresent` を `if` の条件に置けること、parse の名前付きキャプチャの数の上限、`$` が末尾の改行の前に当たらないこと
- 確かめた事実 (本物の Logs Insights、2026-11-28): **`concat` の引数は 10 個まで**。項目・式の引数が 11 個で `Too Many Arguments` (MalformedQueryException) になる
  (文字列の定数だけなら 20 個でも通った)。型の部品は `templates` の数 + `max_segments` + 1 個、ID の部品は `templates` の `:id` の数 + `max_segments` 個になり、
  `templates` 3 つ・`max_segments` 8 で上限を超えて U1・U2・doctor の `path_ids` の行のクエリが `QUERY_INVALID` になった。
  決定: 10 個ずつの `concat` に分けて入れ子にする (入れ子の `concat` は 30 個でも通った)。Sim は 11 個以上の引数の `concat` を panic にする

### 2-7. 利用者ごとの総当たりの日の値 (U1・U2。ADR 0071 の 6 節・0087 の 1〜3 節)

`request_lines` でユーザー ID を読むソースが、ログインした利用者の総当たり (`user_denied`・`user_id_enumeration`・`user_path_breadth`) の日の値を作る。例の値は架空。

- **流す条件** (決定。開発リードの判断、2026-11-26): ソースを `checks.user_denied` / `user_id_enumeration` / `user_path_breadth` のどれかの `sources` に書き、
  この run に `http_user` の要るチェックがあるときだけ (暗黙の既定を持たない。ADR 0014)。U1 は `user_denied` か `user_path_breadth` (`path_ids` のあるソース)、
  U2 は `user_id_enumeration` (`path_ids` のあるソース) が要るとき。`path_ids` が無ければ U1 は拒否の件数だけを数える
- **集計の条件** (`sources`・`user_denied.statuses`・`user_id_enumeration.success_statuses`・`denied_statuses`・各 `store_min`・`store_top`) は、日の値の形を決めるので、周期ごとには変えられない。
  `user_denied.statuses` は 4xx・5xx だけ (3xx は誤り)。`denied_statuses` は 4xx・5xx と 301・302・303・307・308 で、3xx は GET と HEAD のときだけ拒否に数える (ADR 0087 の 7 節)。
  3xx を書くなら、`sources` のソースは `request.lines` でメソッドを取り出す必要がある (取り出さなければ 3xx が 1 件も数えられないので `config check` の誤り)
- **クエリ**: 範囲の中の UTC の 1 日ずつ流す (行の上限が 1 日ごとにかかる)。request_lines の 1 段目 (request_id のまとめ) の後に 2 段の `stats`。
  - U1: 2 段目 (日, 利用者, 型) → 3 段目 (日, 利用者)。`拒否の件数 + 型の数` の降順、`limit 10000`
  - U2: 1 段目に対象 ID の列を足し、2 段目 (日, 利用者, 型, 対象 ID) → 3 段目 (日, 利用者, 型)。異なる ID の数の降順、`limit 10000`
  - 代わりにログインした操作 (`by` の付いたリクエスト) と、形に合わない利用者のリクエストは 1 段目の後で除く
  - 決定: 印は `parse` の名前付きキャプチャで作り、「印のある型・ID の数」は 2 段目の `max(<印>)` (印の無い組は値なし) を 3 段目の `count(<列>)` で数える。印は数 (ステータスの 3 桁) にする。stats の後の `if` は使わない (else の項目が null になる)。
    3xx の拒否は、メソッドとステータスを 1 つの文字列 (`GET 302`) にして 1 つの `parse` で決める
  - 決定: メソッドは GET・HEAD・POST・PUT・PATCH・DELETE と other の固定の組で数える (ログの値で key を増やさない)
  - 決定: `part_floor` の `filter` (stats の後の filter) は入れない (確かめていない)。sort と limit で受け、`store_min` で落とすのは Go の側
  - 決定: 組み上げた文が 9,000 文字 (Insights の上限 10,000 の 1 割の余裕。ADR 0069 の一覧の問い合わせで、上限の近くで断られた) を超えるなら、
    `config check` と `doctor` が ng にし、run はそのクエリを流さずにソースの誤りにする。request_lines の正規表現と `path_ids` の上限の和は上限を超えうる
- **日の値** (`metrics`、From は `http_user`)。key の利用者は `<kind>:<id>` で、結果を読むときにストアの規則 (ADR 0052 の値の形) で確かめ直し、合わない行は捨てる。対象 ID は結果の列に無い

| metric | key | 値 | 残すもの |
|---|---|---|---|
| `user_denied` | `<kind>:<id>` | 拒否 (`user_denied.statuses`) の件数 | `user_denied.store_min` 以上を日ごとに `store_top` まで |
| `user_templates` | `<kind>:<id>` | 触った型の異なりの数 | `user_path_breadth.store_min` 以上を `store_top` まで |
| `user_templates_ok`・`_denied`・`_not_found` | `<kind>:<id>` | そのうち 2xx・拒否・404 のあった型の数 | `user_templates` を残した key だけ |
| `user_ids` | `<kind>:<id>\|<型>` | 開いた異なる対象 ID の数 | `user_id_enumeration.store_min` 以上を `store_top` まで |
| `user_ids_ok`・`user_ids_denied`・`user_denied_redirects` | `<kind>:<id>\|<型>` | そのうち成功・拒否・3xx (GET・HEAD) で拒否のあった ID の数 (`user_denied_redirects` は 3xx を書いたときだけ) | `user_ids` を残した key だけ |
| `user_ids_methods` | `<kind>:<id>\|<型>\|<メソッド>` | メソッドごとの件数 (0 は書かない) | `user_ids` を残した key だけ |
| `user_ids_dist` | `<型>\|users`・`\|max`・`\|p50`・`\|p99` | その日のその型の利用者の数と分布 | `user_ids` を残した型だけ。p50・p99 はその日の U2 が行の上限に当たっていないときだけ |
| `user_probe_days` | `user_summary`・`user_ids` | 1 (その日の U1・U2 を流した印) | 流した日すべて (値の残らなかった日も。平常帯の蓄積待ちを数える) |

**毎時の U2** (`user_id_enumeration.hourly`。ADR 0164): 書いたソースでは、日次の U2 の代わりに、日の列を部品の始まりに替え、要求の数と最初・最後の時刻を足した同じ文 (`user_id_hours`) を時の部品として読む。両方は流さない。
記録の種類は `http_user_ids` で、上の `user_ids` などの日の値 (部品の和) も From をこの種類にして書く (判定は From で見分け、作り方の違う値を混ぜない)。足す値:

| metric | key | 値 |
|---|---|---|
| `user_ids_part` | `<kind>:<id>\|<HH:MM>\|<分>\|<n・ok・dn・rd・rq・first・last>\|<型>` | 部品の異なる ID の数・成功・拒否・3xx の拒否・要求の数・最初と最後の時刻 (UNIX 秒)。どれかの 60 分の窓の上限が `hourly` の線に届く (利用者, 型) だけを、部品ごとに `store_top` まで |
| `user_ids_part_read` | `<HH:MM>\|<分>` | 読んだ部品の印 (1 は行の上限で切れた) |
| `user_ids_part_cut` | `<HH:MM>\|<分>` | `store_top` を超えて残さなかった最大の異なる ID の数 |
| `user_probe_days` | `user_ids_hourly`・`user_ids_hourly_full` | 読んだ時間の数・24 時間を全部読み、行のあった日の印 (平常帯に使う日) |
| `signup_ids_days` | (空) | 登録の ID を残した日の印 (2 は上限で切れた。`new_user_within` を書いたときだけ) |

- 決定 (ADR 0087 の 2 節の約束): 異なりの数 (`user_templates`・`user_ids` と内訳) は「その日の正確な異なり」。土台が request_lines を時の単位で読むようにした後も、U2 と U1 の異なりの列は日の単位で流す
- 決定: 分布の行は `user_ids` を残した型の分だけ (型の数で行を増やさない)。アプリの平常帯 (いちばん多い利用者の値) はその型の `max` で作れる。残さなかった型の最多は `store_min` 未満で、判定の閾値より十分小さい
- 決定: 型に `|` を含む区間は `:x` に伏せる (key の区切り。2-6)
- doctor の費用の行 (ADR 0028) の本数 (`QueryCount`) に U1・U2 が入る。費用の見積もりは ADR 0087 の 3 節
- 確かめた事実 (本物の Logs Insights、2026-11-28): `earliest`・`latest` は 2 段目以降の stats で使えない (行の時刻を暗に使い、`Unknown symbols found in or after stats: @timestamp` の
  MalformedQueryException)。`max` は 2 段目以降でも通り、数の値 (`"200"`) なら、値のある行が 1 つでもあれば値あり、無い行だけなら値なしになる。数でない値 (`"GET 404"`) の `max` は値なしになる。
  決定: 2 段目の印は `max` で取り、U2 のメソッドとステータスで決めた印は、もう一度 `parse` してステータスの 3 桁だけにしてから渡す。Sim は 2 段目以降の `earliest`・`latest` と、数でない値の `min`・`max` を panic にする。
  U1・U2 (`templates` 3〜5 つ・`max_segments` 8 の設定から組んだ文) は、構文の検査を通り、空の範囲で最後まで流れた
- 未確認 (実データで確かめる。PR の本文に方法): stats の後の `parse`・`fields concat(coalesce(…))`・`fields <列> + <列>`・`filter not ispresent(…)`、
  2 段目の `max(<印>)` と 3 段目の `count(<列>)` の組を実データの値で確かめること、`by` の軸の値の無い組 (型の無いリクエスト) の扱い (1 つの組にまとまり、U1 の拒否の件数にはその組も入り、`count(tpl)` には入らないこと)、3 段の stats の 2 段目の中間の結果の大きさの上限 (1 日分)

### 2-8. 429 の集まった IP と、同じ IP からログインできた利用者の数 (`rate_limited`・`ip_users`。ADR 0094 の 2 節)

`rate_limited_ip` (7 章) の材料。例の値は架空。

- **`probe_hit_*`** (http_access。ADR 0181): 解釈率のクエリは、もともと探索のパスを全部のステータスで返すので、`probe_paths.hits` を書いた時に 200 などの行を捨てずに使う。クエリの文・本数・読む量は変わらない。
  鍵の頭に数え方の定義の印を付け、`probe_hit_read` に読んだ日 (1) と行数の上限で切れた日 (2) を残す。`collect: hourly` のソースでは毎時その日の値になるので、`probe_paths` を hourly のプロファイルに書けば毎時で知らせる
- **`rate_limited`** (http_access、key = ip): `sign_in_failures`・`probe_hits` と同じ http_hits のクエリの `filter` に、3 つ目の選択肢
  `(status in [<rate_limited_ip.statuses>] and path like /^(<paths>)/)` を足して数える (新しいクエリを足さない。ADR 0031。読む量は変わらず、結果の行が 429 の組の分だけ増える)。
  `paths` が空なら全パスで、パスの印 (`rate_path`) も付けない。`statuses` の既定は `[429]`
- **`ip_users`** (http_user、key = ip): `checks.rate_limited_ip.user_sources` に書いた request_lines のソース (`request.user_id` と ip を取り出すもの。`config check` が確かめる) だけで、U3 を 1 本流す。
  流す条件は U1・U2 と同じく、この run に `http_user` を引くチェックがあるとき。`rate_limited_ip` は `user_sources` を書くと `http_user` を **OptionalNeeds** で引かせる
  (決定: Needs に入れると、ユーザー ID が取れない run で `rate_limited_ip` ごと skip され、429 の報告まで止まる。OptionalNeeds は収集だけさせ、取れなくても skip しない)
  - U3: 1 段目 (request_id のまとめ) → 利用者のいるリクエスト (代わりにログインした操作 `by` を除く) → `filter ispresent(ip)` →
    `stats count(*) as u_n by day, ip, user_kind, user_id` → `stats count(*) as ip_users by day, ip` → `sort ip_users desc` → `limit 10000`。
    2 段目以降は `count(*)` だけ (2-7 の確かめた制約: `earliest`・`latest`・数でない `min`・`max` を使わない)。利用者の ID は結果の列に無い
  - 決定: U1 に IP の軸を足さない (行が (利用者 × IP × 型) に増える)
  - 決定: 結果の IP はログ由来の値なので、`netip` で読める値だけを残し、正規の形 (IPv4 に写した IPv6 は IPv4、ゾーンは外す) にそろえる (http_access の key と突き合わせるため)
  - 日の値は `ip_users_store_min` (既定 3) 以上の IP を、日ごとに多い順に `ip_users_store_top` (既定 200) まで。429 の無い IP も残す
  - 流した日の印は `user_probe_days` の key `ip_users`。決定: その日に形に合った IP の行が 1 つでもあったときだけ書く (ユーザー ID が取れなくなった日を「どの IP も 0 人」と読み違えない)
  - doctor: 構文の検査と費用の本数 (`QueryCount`) に U3 が入る。`ip_users` の行で、直近の窓の U3 の上位 20 の IP を、ほかの http_access のソースで `filter ip in [...]` の 1 本ずつ探し、
    現れた割合を出す (ADR 0094 の「確かめが要る点」の 1。半分未満なら warn: アプリのログの ip が ALB の内側の IP だと、`ip_users` は 429 の IP と突き合わせられない)
- 未確認 (実データで確かめる): request_lines の ip と ALB の client の IP が同じ値か (doctor の `ip_users` の行)、U3 の 2 段目の中間の結果の大きさの上限 (1 日分)、
  既定のしきい値 (`min_count` 20・`suggest_min_users` 10。ADR 0094 は仮の値)

### 2-9. クラウドの事業者の IP の範囲 (`ip_ranges`。ADR 0095)

`rate_limited_ip`・`login_bruteforce` の data に、IP がクラウドの事業者 (AWS・Google Cloud・Azure・OCI) の範囲かを添える。収集・権限・AWS の API の呼び出しは増えない。
手順と読み方は `arata help ai ip_ranges`。例の値は架空。

- arata は一覧を同梱せず、実行中に取りにも行かない (ADR 0095 の 2・6 節)。利用者が公開の一覧を取り、`arata ipranges build --aws F --gcp F --azure F --oci F --out FILE` で 1 つのファイルにまとめ、
  設定の `ip_ranges: <パス>` (設定のファイルからの相対) で読ませる。書かなければ引かない (ADR 0014)。雛形には書かず、コメントで手順を示す
- まとめたファイル (`internal/ipranges`): 1 行目 `# arata ip_ranges 1`、事業者ごとに `#source<TAB><事業者><TAB><元の版><TAB><版の日><TAB><元のファイル名><TAB><SHA-256>`、
  範囲は `<事業者><TAB><リージョン><TAB><CIDR>`
  - 決定: 範囲は (事業者, リージョン) ごとにまとめる (含まれる範囲を落とし、隣り合う範囲を 1 つにする)。事業者全体でまとめるとリージョンが失われる (開発リードの判断)
  - 決定: Azure の版の日は、ファイルの名前 `ServiceTags_Public_YYYYMMDD.json` から取る (一覧の中に日付が無い)。名前が違えば build を止める (開発リードの判断)
  - 決定: build の時刻は書かない。同じ一覧からは同じバイト列になり、取り直しで差分が無ければ PR が要らない
  - 決定: 読めない一覧が 1 つでもあれば、何も書かずに止める (取れない事業者を黙って落とさない。前のファイルは残す)
  - 読むファイルは利用者のリポジトリの物 (信用できない入力)。CIDR は正規の形 (netip の String と同じ・ホスト部 0) だけ、事業者は 4 つのどれか、リージョンは英数字と `. _ -` だけ、
    範囲の行の前にその事業者の `#source` の行が要る。32MB まで。形が違えば CONFIG_INVALID (run・doctor・config check)。ファズ: `FuzzParse`・`FuzzBuild`
- 引き方: IP を、ファイルの範囲のうち最も狭く当たるもので引く (範囲の長さごとの表を、長い順に引く)。同じ広さなら事業者の名前の順、同じ事業者ならリージョンの順。IPv4 に写した IPv6 は IPv4 として引く
- 出し方: 当たったときだけ data に `cloud: {"provider", "region"}` を足し、見出しに「(クラウド: <事業者> <リージョン>)」を添える。重大度・理由・Fingerprint は変えない
  (cloud を Fingerprint に入れないので、一覧の入れ替えで当たり方が変わっても changed にならない)
- 版: run の stats の `ip_ranges` と report.json の `coverage.ip_ranges` (事業者ごとの `provider`・`version`・`date`・`file`・`sha256`) に出す。書いていなければ出さない
  (「クラウドではない」と「引いていない」を分ける)
- doctor: `ip_ranges` の行に事業者ごとの版の日。一番古い版が 90 日 (仮の値) より前なら warn。
  決定: 書いていないときは、rate_limited_ip か login_bruteforce が動く設定でだけ、その旨と手順の頁を ok の行で示す (任意の項目なので `config init --diff` には出さない。状態の語彙は閉じているので info を足さない。開発リードの判断)
- config check: `ip_ranges` の形と版 (ok / ng)。`shared_sources` の範囲がクラウドの範囲と重なれば warn (6-1)
- 監査のリポジトリ: `arata repo init` の一式の `arata-ipranges.yml` が月に 1 度取り直し、差分があれば枝に push して Issue で知らせる (9 章)
- 中継の出口 (ADR 0104): 事業者 `icloud_relay` (iCloud プライベートリレーの `egress-ip-ranges.csv`) を同じファイルに入れる (`--icloud-relay F --icloud-relay-fetched YYYY-MM-DD`)。
  - 決定: リージョンは国 (CSV の 2 つ目の欄)。一覧に版も日付も無いので、版と版の日は取った日 (`fetched=YYYY-MM-DD`)。`--icloud-relay-fetched` はほかの一覧には渡せない
  - 決定: 引くときはクラウドと中継を分ける (`Lookup` はクラウドだけ、`LookupRelay` は中継だけ。`Overlapping` (shared_sources の warn) はクラウドだけ)。ファイルの形の版は上げない
  - `user_multi_source.relay_ranges`: 同じ中継の事業者の出口を 1 つの広い送り元として数える (チェックの側で数え直す。収集は変えない)。data に `relay_sources`・`wide_sources_raw`。送り元ごとの `relay` は設定に依らず添える
  - `user_inactive_access.relay_ranges`: 中継の出口は X の `ip_list`・`cloud` の理由にしない。data の `relay` に `{provider, region, not_x}` を残す
  - どちらも既定を持たない (書かなければ false。雛形は true)。中継の一覧が無いのに書けば coverage.notes

### 2-10. 登録の成功の集中 (`http_signup`。ADR 0098 の 3 節・5 節。実装の 1 段目)

`signup_burst` (7 章) の材料。パスで数える形 (アプリを変えずに、アクセスログの登録のパス × メソッド × 成功のステータスで数える)。例の値は架空。

- **B** (`signup_paths`): `checks.signup_burst.path_sources` に書いた http_access のソース (ip・path・method・status を取り出すもの。`config check` が確かめる) だけで流す。
  `filter (path like /<paths の glob>/ or …) and method in [...] and status in [...]` → `stats count(*) as signup_hits by bin(1m) as t, ip` → `sort` → `limit 10000`。
  request_lines は 1 段目でリクエストにまとめてから数える (`count_distinct` ではなく `count`。2-4)
- 決定 (時の部品): B はソースの読み方 (`collect: hourly` か、日の頭から読み直すか) に依らず、時の単位で続きから読む。時ごとの結果の行を `metric_parts` に
  (source, `signup_paths`, hour) で置き、部分の行のある時は読まない (同じ時を 2 度読まない。抜けた時は次の回が埋める)。
  読む範囲は「窓の始まりの日の頭」から「今 − ingest_delay − request の max_duration を切り捨てた時」まで。時 H は [H, H + 1h + max_duration) を問い合わせ、余白の中で始まった要求は捨てる
- 決定 (日の値): 読んだ時のある日と、その前の日を、その日の全部の時の部分の行から作り直す (前の日の最後の窓に、次の日の頭の行が入るため)。
  窓は 1 分の箱をずらして取る滑る窓で、始まりの分の日 (UTC) に数える。
  `signup_window_max`・`signup_window_at` (UNIX 秒)・`signup_count` (key = ip。窓の最大が 2 以上の IP を、日ごとに多い順に 200 まで)、`signup_total`・`signup_hours` (key なし)。
  読んでいない日は値を出さない (0 と取り違えない)
- 決定: IP は netip で読める値だけを、正規の形 (IPv4 に写した IPv6 は IPv4。ゾーン付きは捨てる) で key にする。行数の上限に当たった時は割らずに `AGGREGATE_TRUNCATED` の WARN
- 決定 (プロファイルとの組み合わせ): 記録の種類 `http_signup` を、`path_sources` のソースに足す (kindsOf)。hourly のように形式の集計を要らない run は B だけを読み、
  形式の解釈率を出さず、**ソースの位置 (ADR 0064) を進めない** (位置は共有なので、進めると daily が形式の集計を続きからしか読まなくなる)。
  同じ理由で、形式を読まないソースは追いつき・先読みの判定から外す (log_hygiene と同じ)。`collect --incremental` は、日の頭から読み直すソースでも B だけを読み (位置は動かさない)、
  時の単位で読むソースでは形式と B の両方を読む。daily は形式と B の両方
- doctor: 構文の検査 (queries の行) と `QueryCount` に B が入る。`signup_cost` の行に、読むプロファイルと「1 日に読むのは 1 日分」を出す。
  `max_scan_gb` は 1 回の収集の全部のクエリ (形式と B) の合計に効く
- 未確認 (実データで確かめる): 登録の成功のステータスとパスの実際の値、B の 1 時間の読み取り量、既定の下限 (`min_count` 3・`shared_min_count` 15。仮の値)
- 決定 (送り元の束と登録の方法。ADR 0106 の 4 節・追記): 同じ行 (B と A の登録) から、IPv4 の /24・IPv6 の /48 の束ごとの窓の値と、方法ごとの時の数を作る。クエリは変えない。
  日の値 (From は `http_signup`): `signup_prefix_window_max`・`…_at`・`…_window_ips` (最大の窓の異なる送り元の数)・`signup_prefix_count`・`signup_prefix_ips` (key = `<束>|<送り元>`。上位 20)・
  `signup_prefix_via` (key = `<束>|<方法>`)。その日に 2 つ以上の送り元から登録のあった束だけを、窓の最大の多い順に 200 まで残す。
  `signup_via_hour` (key = `<方法>|<時>`。signup の行で数える形だけ。方法の無い登録は数えない。担当が作った登録は A で既に外してある)
### 2-11. 有効でない利用者の要求と、signup の行で数える登録 (`http_user_activity`。A。ADR 0098 の 2 節・3 節・4 節・5 節。実装の 2 段目と 3 段目)

`user_inactive_access` (S と D) と、signup の行で数える `signup_burst` の材料。どちらも request_lines の行 (2-5 の `state`・`signup`) を読むクエリ **A** (`user_activity`) 1 本から作る。例の値は架空。

- **A**: `checks.user_inactive_access.sources` (`user_state` と method・status を取り出すソース) か `checks.signup_burst.sources` (request.signup と ip を取り出すソース) に書いたソースだけで流す
  (`config check` が確かめる。同じソースを signup_burst の `sources` と `path_sources` の両方には書けない)。1 段目で要求にまとめ (`latest(rl_v_signup)` など)、
  `by` の付いた要求 (actor・signup の両方) を外し、利用者の付いた要求か signup の要求を残す (state を読まないソースは signup の要求だけ)。
  通った = 2xx、または GET・HEAD 以外の 3xx (status の無い要求は通っていない側に数える)。
  決定 (ADR 0122): ソースの `request.rejected_paths` (アプリが弾いた要求の行に書くパス。既定は空) に当たった 3xx は、通った数と書き込みの数に数えない (2xx は通ったまま)。
  2 段目で `path` から印 `a_rj` を作って `a_ms` の末尾に付ける。書いたときだけ、パスの印を短い形 (捕獲しないグループ、同じパスの列の共有、列の名前を `ix<i>` にそろえる) にする。書かなければ A は変わらない
  `stats count(*) as a_n, count(a_m) as a_mark, min(rl_first) as a_t, count(a_ok) …, count(a_pr) … by t (時), ip, user_kind, user_id, user_state, a_skind, a_sid, signup_via` → `sort a_mark desc` → `limit 10000`
- 決定 (列): 3 段目 (`user_last_seen` と R・N・D・X) で列と軸 (時 × 利用者) を足す前提で、2 段目は S と signup の行の数に要る列だけにする
- 決定 (3 段目の前半で軸を変えた): 行を (時, 送り元, 利用者, state, 作った ID, 経路) にし、state の無い利用者の要求も行にする (`user_last_seen` に要る)。
  1 段目の bin を 1h にし、分は 2 段目の `min(rl_first)` (1 段目の `min(@timestamp)`。後ろに stats が続く段ではエポックのミリ秒の数で渡る) から Go で取る。
  2 段目では `earliest`・`latest` が使えず、`min`・`max` は数でない値で null になるため (cwlogstest の注記の確かめた事実)。
  並べ替えは `count(coalesce(user_state, 作った ID)) as a_mark` の多い順にし、行の上限に当たったときはふつうの利用者の行から落ちる
- 決定 (D。休眠): 時を読んだら、部分の行に置く前に `user_last_seen` を進め、その日より前の最後の活動の日 (`a_prev`) と表の始まりの日 (`a_since`) を行に書き添える。
  D は、前の日が `dormant_days` (既定 90) より前か、記録が無く始まりの日が `dormant_days` 以上前のとき。前の日が分からない・始まりから `dormant_days` が過ぎていないときは「分からない」。
  日の値 (From は `http_user_activity`): `inactive_signals` (key = 印の組。今は `D`。その日の利用者の数)、`inactive_dormant_unknown`、`user_last_seen_since` (UNIX 秒)、
  `activity_truncated_hours` (行の上限に当たった時の数)。D だけでは報告しない (ADR 0098 の 2 節)。チェックは coverage.notes に、窓の中の組の数・分からない間の残りの日数・上限に当たった日を出す
- 決定 (版をまたぐ互換): v0.40.0 の A の部分の行 (軸は (1 分, 送り元, `a_kind`・`a_id`・`a_state`, …)。state の付いた要求と登録だけ) は読み直さない。
  今の列と同じに読み (`a_t` が無ければ `t` を分として使う)、新しい形の時と混ぜて日の値を作り直す。時ごとに 1 つの形なので二重には数えない。
  旧い形の時は `user_last_seen` を進めない (ふつうの利用者の行が無い)。始まりの日は新しい形で初めて読んだ日になり、そこから `dormant_days` は D が分からない
- 決定 (時の部品): B と同じ。(source, `user_activity`, hour) の部分の行で続きから読み、読んだ日と前の日を作り直す。`http_signup` と `http_user_activity` のどちらかを要る run だけが A を読み、
  出すのは要る種類だけ (hourly に S だけを入れたなら、signup の日の値は出さない)
- 決定 (S の日の値。種類 `http_user_activity`): `inactive_requests`・`inactive_passed` (key = `<kind>:<id>|<state>`)、`inactive_first` (key = `…|<state>|<ip>`、値は UNIX 秒。IP が読めなければ空)。
  `inactive_passed_exempt` (key = `<kind>:<id>|<state>`。通った数のうち `passed_exempt` の入口に当たった数。1 以上のときだけ。ADR 0105)。
  `inactive_passed_relogin` (key は同じ。除外の分を引いた残りのうち、外部の ID の連携で入り直した後の数。1 以上のときだけ。ADR 0123)。
  `states` にある状態の利用者だけを、日ごとに除外と入り直しの後の外で通った数・通った数・要求の多い順に 500 まで。`inactive_state_requests` (key = state。全部の state)、`inactive_dropped`、`activity_hours`
- 決定 (signup の行の日の値。種類 `http_signup`): 同じ ID の登録は日ごとに最初の 1 回だけ数え、B と同じ滑る窓の値 (`signup_window_max` など) を作る。
  加えて `signup_window_ids` (key = `<ip>|<kind>:<id>`、値は時刻) と `signup_window_via` (key = `<ip>|<via>`)。最初の窓の IP ごとに ID は 20 まで
- 決定 (チェック): `user_inactive_access` は `states` の状態で通った要求があれば critical、すべて拒まれたら medium、`states` にも `ignore_states` にも無い値は `unknown_state=<値>|<日>` (medium)。
  `states` は既定を持たない (アプリが決める値。雛形に `[withdrawn, suspended, deleted]` を案として書く)。
  `passed_exempt` (既定は空) の入口 (状態, メソッド, glob のパスの全体一致) に当たって通った要求は passed に数えず data の `passed_exempt` に残し、除外の分しか通っていない組は medium。
  `relogin` (既定は空。ADR 0123) に書いた状態では、外部の ID の連携で入り直した後に通った要求も passed に数えず data の `passed_relogin` に残す。A の行の通った要求の最初 (列 `a_tp`。拒まれた要求は含めない。ADR 0160) から行の最後までが、同じ利用者・同じ IP の `via=oauth` の成功から `window` の中にあり、
  前の 24h に `after_reset.link_change` の通った要求が無いときだけ。材料 (時刻・部品) が欠けたら下げない。`link_change` を変える前に読んだ部品は、行に書き添えた印 `a_link_read` (入口の組の当たり方のハッシュ) で見分け、欠けた部品と同じに扱う。A は変えず、部品を最大 24h 遡る (R・N・`user_multi_source` に渡す範囲は変えない)。
  クエリ A は 1 段目で規則ごとのパスの印 `ix<i>` を付け、2 段目で `concat(通った印の数字, メソッド, state, 印の並び)` を規則の和の 1 つの `parse` で `a_ex` にし、`count(a_ex) as a_n_ex` を足す (ADR 0105)。`signup_burst` は `sources` と `path_sources` の両方を読み、data に `created_ids`・`via`
- doctor: queries の行に A、`activity_cost` の行に読むプロファイルと「1 日に読むのは 1 日分」
- 決定 (3 段目の後半。A の auth の列): state を読み、auth の相手 (`auth_kind`・`auth_id`) を読むソースでは、A に成功の auth の列を足す。
  `concat(coalesce(auth_result, ""), " ", coalesce(auth_via, ""), " ", coalesce(auth_kind, ""), " ", coalesce(auth_id, ""))` を `parse` して
  `a_avia`・`a_akind`・`a_aid` にし (`success` の行だけが当たる。`by` の付いた auth は外す)、軸に足す。最後の要求の分に `max(rl_first) as a_t2` を足す。
  利用者の key は `coalesce(user_id, a_aid, a_sid)`、並べ替えの印は `coalesce(user_state, a_sid, a_aid)`。auth の相手を読まない設定では列を足さず、R も N も決まらない (D だけ)
- 決定 (R・N は収集の側): 部分の行の (最初の分, 最後の分, 送り元) から決める。
  - **R**: `via=reset` の行の分の後、`reset_window` の中に始まった利用の行がある (再設定の要求・登録の要求そのものは利用に数えない)。行の中の要求の時刻は最初と最後しか無いので、見落とさない向きに取る
  - **N**: 日の単位。前の活動の日 ≦ その日 − 1 日 − `return_gap` (記録なしは D と同じ扱い) で、その日の最初の利用の前の `reset_window` に、その利用者の成功の auth の行が無い。
    最初の日の頭の前の `reset_window` も部分の行から読む
  - 読んだ行の中で登録された ID (登録の日と次の日) は、記録が無くても D・N にしない (作ったばかりで記録が無いだけ)
- 決定 (X はチェックの側): X の材料 (怪しい IP の一覧・クラウドの範囲・signup_burst) は収集の後に変わるので、チェックが評価のたびに引く。
  そのため `inactive_signals` の key は R・N・D の組だけ。収集は X を決める候補 (R のある利用者と N+D) と、その再設定・利用の送り元を残す。
  「`reset_window` の中で 2 つ以上の id を再設定した送り元」だけは A の行にしか無いので、収集が `inactive_reset_ips` に出す
- 日の値 (3 段目の後半。From は `http_user_activity`): `inactive_signal_users` (key = `<kind>:<id>|<組>`、値は印の時刻)、`inactive_signal_ips` (key = `<kind>:<id>|<reset か use>|<ip>`。候補ごと・役割ごとに 5 まで)、
  `inactive_signal_prev` (key = `<kind>:<id>`。D の候補の前の日。記録なしは 0)、`inactive_signal_dropped`、`inactive_reset_ips` (key = ip。値は最大の id の数。100 まで)。候補は日ごとに時刻の順に 500 まで。
  From が `http_signup` の `signup_window_use` (key = `<ip>|<kind>:<id>|<利用の ip>`、値は時刻。残した ID の、同じ日の登録の後の最初の利用。日をまたいで追わない)
  利用者の ID と IP の両方を持つ値 (ここと 2-12・2-14・2-17) は、`metrics` でなく `user_ip_metrics` に置き、期限で消す (5-2・5-3。ADR 0131)
- 決定 (チェック。ADR 0107 で重さを置き換えた): 印に強い・弱いを持たせ、R と強い印 1 つ以上か弱い印 2 つ以上で high、R と弱い印 1 つで medium。N と D と強い X で high、弱い X で medium。
  強い印は強い X と `inactive_state` (同じ日の S)、弱い印は弱い X と D。X は、候補の送り元が匿名のネットワークの出口 (`tor_exit`)・怪しい IP の一覧 (`suspect_ip_reasons` の理由)・クラウドの範囲 (`cloud_ranges`)・
  `reset_many`・同じ日の signup_burst の送り元・`multi_source` のどれかに当たるとき (allowlist の `source_ips` は X にしない)。強さは、匿名なら `anonymous` で強い、
  そうでなく送り元が中継の出口か `shared_sources` なら弱い、そうでなければ `strong_ip_reasons` の理由・`reset_many`・`signup_burst`・`multi_source` が強い、ほかは弱い。弱い X は 1 つ。
  同じ利用者・同じ日の S にはまとめる。X を足した組の数と、報告した組の印ごとの数は coverage.notes に出す。
- 決定 (再設定の流れと書き込み。ADR 0107 の 3 節・4 節・追記): `flow` を書いたソースでは、クエリ **C** (`reset_flow`。(1 分, 送り元) ごとの段 request・link・update の数) を A・B と同じく時の単位で続きから読み、
  日の値 `reset_flow_steps` (key = `<段>|<送り元>|<分>`)・`reset_flow_hours` を作る。チェックが R の再設定の送り元と同じまとまり (/24・/64・中継の事業者) の、再設定の前の窓 (更新は `flow.window`、申し込みとリンクは `flow.link_window`) の段を数え、
  `no_link`・`update_repeat` (強い)・`request_elsewhere` (弱い)・本人の形 (X を 1 段下げる) を決める。
  決定 (ADR 0113): 窓は段で分ける。更新 (`update_repeat`・本人の形の条件 3) は `flow.window` (1m〜1h)、申し込みとリンク (`no_link`・`request_elsewhere`・本人の形の条件 1・2) は `flow.link_window`
  (`window` 以上 24h 以下。書かなければ `window` と同じ)。値はアプリの再設定トークンの有効時間に合わせる (それより前のリンクは同じトークンではあり得ない)。評価だけの値で、C のクエリの範囲は変わらない。`after_reset` を書くと A に通った書き込みと入口の種類ごとの数の列が増え、
  R の候補の再設定の後 `reset_window` の数を日の値 `inactive_signal_after` に出す (種類ごとの数が 1 以上なら印 `sensitive_after`)。
  決定 (ADR 0115): 本人の形は `sensitive_after` を除いて決め、本人の形なら `sensitive_after` は弱い印。アカウントの変更 (`email_change`・`password_change`・`link_change`・`account_update`) が再設定と別のまとまりから来たら強いまま。
  本人の形でない・分からないなら強い。そのため収集は、R の候補のアカウントの変更を送り元のまとまりごとに日の値 `inactive_signal_after_group` (key = `<kind>:<id>|<種類>|<まとまり>`。
  まとまりは /24・/64・`relay:<事業者>` で、IP は書かない) に出す。まとまりごとの数が種類の数に足りない (古い日の値など) ときは、利用の送り元がすべて再設定と同じまとまりのときだけ弱くする
  決定 (ADR 0119): 再設定の送り元のまとまりが中継の出口 (`relay:<事業者>`) なら `request_elsewhere` を印にしない。data の `flow` に `request_elsewhere: true` と `request_elsewhere_unmarked: relay` を残す。
  本人の形の条件 2 は満たさないまま (印にしないことを本人の形の根拠にしない) で、中継の弱い X は残る。`shared_sources` は対象にしない。relay は iCloud プライベートリレーだけ (WARP・Tor・一般の VPN は扱わない)
  決定 (ADR 0134): `flow.link_elsewhere_window` (1m〜15m、`link_window` 以下。書かなければ見ない) を書くと、同じまとまりにリンクが無い再設定で、[再設定の分 − 窓, 再設定の分] の中に別のまとまりのリンクがあり、
  その分以前の窓の中に再設定かそのリンクと同じまとまりからの申し込みがあれば、`no_link` (強い) の代わりに `link_elsewhere` (弱い) にする。本人の形は no のまま (X を下げない)。`request_elsewhere` は重ねない。
  data の `flow` に数・窓・秒 (`link_elsewhere`・`link_elsewhere_window`・`link_elsewhere_lag_seconds`) を足し、指摘の文に「リンクは別の送り元で開かれている」と秒を出す。別のまとまりの送り元は出さない。材料は `reset_flow_steps` だけでクエリは変わらない
  決定 (ADR 0150): `contention` (`ipv4_prefix`・`ipv6_prefix`・`surge_*`。全部必須。書かなければ今までの見方で、A の文・日の値・指摘は変わらない) を書くと、R の重さを出来事で決める。
  再設定の成功ごとに、取り合い (別の場所からの、後 24h のログインの失敗か、前後 24h の別の再設定) とアカウントの変更か退会で high、別の場所からの変更で high、取り合いと `outbound` だけで medium。匿名の出口と `reset_many` は 0107 のまま。
  ほかは 1 件ずつ出さず、下限の無いプロファイルの `coverage.resets` と coverage.notes に出す。`no_link`・`update_repeat` は過去の日の最大との比べで急増だけ medium (`reset_surge=<印>|<日>`)。
  A に失敗の相手の列 `a_fid` を足し、意味の同じ短い形にする (`activity_compact.go`)。日の値は `inactive_reset_events` (key = `<kind>:<id>|<種類>|<最初の秒>|<最後の秒>|<まとまり>`。`user_ip_metrics`。IP は書かない)・`inactive_reset_read_hours`
  (この見方で読めた時の数。足りない分は「分からない」)・`inactive_reset_dropped`。`after_reset` に `payout_change` (アカウントの変更) と `account_close` (変更とは別) を足し、合計の上限は 16、種類ごとは 10。`login_waf_risk` はこの 2 つを読まない (WAF の入口で数える)
  決定 (coverage): `coverage.formats[].reset_flow` に段ごとの要求の数 (`steps`)・日の数・時の数・残さなかった数、`coverage.formats[].after_reset` に数えた利用者の数・書き込みの和・種類ごとの和を出す
  (この run が日の値を作り直した日の和。送り元・時刻・利用者の ID は出さない。解釈率を測ったソースだけ。init は足さずに最後の日の分を残す)。監査のリポジトリの user-coverage の段が数だけを出す`client_mismatch` との重なりは次の段。
  決定 (ADR 0124): 当たると重くなる側 (`after_reset` と `flow.update`) の行には、`methods` (5 個まで。`method` とどちらか 1 つ) と `any_extension: true` を書ける。`any_extension` の行は、パスの印の最後の区間の後ろに `(?:\.[^\/.?#]+)?` を足し、
  拡張子 1 つ (`/account.json`・`/items/12.json`) を落としても当てる。書かない行のクエリは変わらない。上限は行で数える。同じ入口の検査・`rejected_paths` との重なりの検査・印 `a_link_read` も、この当たり方で見る
  決定 (ADR 0107 の追記): `after_reset` の 5 つ目の種類 `account_update` (アカウントの情報の更新) は、名前・メール・パスワードなどを 1 つの入口で更新するアプリ用で、項目を問わない (ログに更新した項目が無く見分けられない)。
  扱いはアカウントの変更と同じ。種類の並びの最後に足したので、書かない設定の A・日の値・data・`a_link_read` は変わらない
  `flow.sources` は http_access のソースのほか、`request_lines` のアプリの request の行のソース (`yields: http_user` も) を受ける (フォームの `_method=put` の更新は nginx の行では POST に見える。ADR 0107 の追記)
  `suspect_ip_reasons` と `cloud_ranges` は既定を持たない (雛形が `[sign_in_failure]`・`true` を書く。書かなくてもチェックは動き、その材料を使わない)。ADR 0098 の 7 節の案の `suspect_ip_list.reasons` は、パラメータの表が葉の項目を扱うので 1 段の `suspect_ip_reasons` にした
- 決定 (related): `signup_burst` の作られた ID が同じ日に S か R を持てば、`signup_burst` に `related: [user_inactive_access]`・`related_users` を、
  `user_inactive_access` の finding に `related: [signup_burst]`・`signup_ip` を書く。`signup_burst` の `first_use` に、ID ごとの最初の利用の送り元・時刻・`same_ip` を書く
- 未確認 (実データで確かめる): Insights が A を受理するか (2〜3 引数の coalesce、`concat` と passed の正規表現、auth の列の `concat`・`parse`、2 段目の `min(rl_first)`・`max(rl_first)` が数で返ること)、
  A の 1 時間の読み取り量と行の数 (1 時間に活動する利用者の数と、成功の auth の行の数)、アプリの state の値、組ごとの 1 日の数 (R・N+D など。組み合わせを決め直す材料)

### 2-12. 同じ利用者の 1 時間の多数の広い送り元 (`http_user_activity`。A。ADR 0099)

`user_multi_source` の材料。2-11 のクエリ **A** の行 (時, 送り元, 利用者, …) を、同じ時の部品からそのまま数える。**クエリは増えない**。例の値は架空。

- A を流すソースに `checks.user_multi_source.sources` も足す (`user_state` と ip・method・status を取り出すソース。`config check` が確かめる)
- 決定 (数え方): (時, 利用者) ごとに、IP・狭い送り元 (IPv4 の /24・IPv6 の /48)・広い送り元 (IPv4 の /16・IPv6 の /32) の異なりの数。IPv4 を写した IPv6 は IPv4 に戻す。
  `by` の付いた要求は A が外している。state の付いた要求・拒まれた要求も数える。利用者・時ごとに IP は 256 まで (それより多い IP は数えない)
- 決定 (日の値。From は `http_user_activity`): `multi_source_wide` (key = `<kind>:<id>`。その日の最も多い時の広い送り元の数)、`multi_source_detail` (key = `…|hour`・`…|ips`・`…|narrow`・`…|wide_2h`。
  `wide_2h` は前後の時と合わせた 2 時間の多い方。`new_id` の印があれば `…|new_id_wide`・`…|new_id_hour`)、`multi_source_ips`・`multi_source_ip_requests`・`multi_source_ip_passed` (key = `…|<ip>`。その時の IP を最初の時刻の順に 20 まで)、
  `multi_source_marks` (key = `…|state`・`…|new_id`・`…|R`・`…|N`・`…|D` と、アカウントの変更 `…|email_change`・`…|password_change`・`…|link_change`・`…|account_update`)、`multi_source_states`、`multi_source_dropped`、`multi_source_no_signup`。
  広い送り元が 3 以上の利用者だけを、日ごとに多い順に 500 まで残す
- 決定 (窓。ADR 0101 の 2 節・5 節): 15 分の部品の時は、始点が UTC の 0・15・30・45 分の 60 分の窓 (続く 4 つの 15 分の箱の和。1 時間の部品の時の箱は入れない) で数える。
  1 時間の部品の時は今までどおり正時の 1 時間の箱 (1 時間の部品からは 15 分の格子を作れない)。どちらかは部品の長さ (`PartSpans`) で決める。
  `multi_source_wide` と `…|hour` は「その日の最も多い窓とその始点」、`wide_2h` は窓の前か後の 1 時間と合わせた 2 時間 (8 つの箱) の多い方。
  IP の上限 (256) は箱ごとと窓ごと (窓では最初の要求の早い順に 256)。窓は始点の日に属し、`critical_wide` (報告する最も低い数) 以上の窓が前の日から切れ目なく続く間は前の日の値に入れる
  (さかのぼるのは 1 日だけ)。分布は始点の日の (利用者, 窓) の数で、15 分の窓では数が 4 倍になる
- 決定 (分布): `multi_source_dist` (key = `<単位>|<統計>`。単位は `ip`・`p24`・`wide4`・`wide6`・`wide`、統計は `p50`・`p99`・`p999`・`max` と `ge3`〜`ge8` (その数以上の時がある利用者の数))。
  閾値を実データで決め直す材料として、報告しない日も残す
- 決定 (残す窓の選び方。ADR 0099・0104 の追記): チェックと同じ関数 (`MultiCounter`。allowlist の `source_ips` を除き、`relay_ranges` なら中継をまとめる) で数え直した数の多い窓。同じなら、まとめる前の数の多い窓、早い窓。
  1 日のどれか 1 つの窓だけを見たときの重大度より、全部の窓を見たときの重大度は軽くならない (`FuzzMultiSourceAnyWindow`)。印のうち `new_id` だけが窓に依るので、当たる窓のうち先に選ぶものの数と始点を別に残し、チェックはその数を `critical_wide` と比べる
- 決定 (作ったばかりの id): その時の終わりから `new_within` の中に登録 (signup の行) があれば `new_id` (値は登録の時刻)。A を `new_within` だけ前から読む。
  signup の行を読まないソースでは `new_id` を使わず、読んだ日ごとに `multi_source_no_signup` を出す (チェックが coverage.notes に出す)。
  `user_last_seen` の記録が無いだけの id は `new_id` にしない (導入から `dormant_days` の間は、久しぶりに戻った正規の利用者も記録が無い。#210 のレビュー、開発リードの判断)
- 決定 (0098 の印): R・N・D は user_inactive_access と同じ組み立て (`userSignals`) で決める。user_inactive_access がそのソースを読まないときは付けない
- 決定 (N だけ。ADR 0099 の追記 2026-12-23): 乗っ取りの印が N だけ (R・D・state・new_id が無い) なら、重なりがあるときだけ critical。無ければ high (組織と国の判定でも medium に下げない)。重なりは
  (1) 出どころ: 組織と国の判定の条件 (cloud・tor・hosting・countries・orgs) に、広い送り元が `critical_wide` 以上のどれかの窓が当たる (材料の欠け fallback は数えない)、
  (2) アカウントの変更: `multi_source_marks` の変更の数。A の `after_reset` の列 (`a_n_<種類>`) から作り、クエリは増えない。その日の全部 (後の時・別の送り元も) と、その日に入れる窓の中 (日をまたいだ後も) と、
  `critical_wide` に届いた最初の窓 (収集と同じ数え方) の始まりから 24 時間の中 (15 分の箱で比べる) を数える。`outbound` は数えない。
  次の日の変更は、収集が前の日の値に書き足す (収集は毎回、読んだ最初の日の前の日から日の値を作り直す。クエリも読む行も増えない)。次の日に multi の値の無い利用者 (1 つの送り元から変更だけ) も拾う。
  hourly はいつも前の日も評価するので (ADR 0147)、前の日の Key のまま high から critical に上がり、もう一度知らせる (snooze 中・resolve の後も。次の日の Key は作らない)。
  次の次の日の run は前の日を作り直さない。窓が前の日に始まれば 24 時間は次の日の中で終わるので失うものは無い。`critical_wide` が `high_wide` より大きく、
  前の日から続く窓 (ADR 0101 の 5 節) が次の日に入ってから `critical_wide` に届いたときだけ、次の次の日にかかる分を数えない (端)。
  data の `corroboration` に重なった印の名前。2 つのソースでは、critical、N だけの high、ほかの順に採り、重なりはどのソースの物でも数える
- 決定 (正規の一括の作業。ADR 0186。`benign_writes` を書いたときだけ): N だけで重なりが `orgs` だけの critical を、日の始まりから `critical_wide` に届いた窓の始まりの 24 時間後までの通った書き込みが書いた口だけで、
  その窓の中に 1 件以上あるときに high に下げる。口を見ずに数えた合計 (`a_n_w`) と書いた口の合計を突き合わせ、合わない・読めていない部品がある・通ったか分からない書き込みがある・会社と国の材料が欠けたなら critical のまま。
  日の値は `multi_source_writes` (key = `<kind>:<id>|<total・unknown・incomplete・window・from・through・until か endpoint:<名前>>`。届いた利用者だけ。0 も出す)。材料は A の部品の、足し戻す前の行だけで、クエリも列も増えない
- 決定 (チェック): その日の最も多い時の広い送り元が `high_wide` (既定 5) 以上で high、`critical_wide` (既定 4) 以上で印 (state・new_id・R・N・D) があれば critical。
  2 つのソースは足さずに、critical になる方、多い方の順に 1 つ。allowlist の `source_ips` の送り元は、残した IP が全部のときだけ数え直して除く。クラウドの範囲と怪しい IP の一覧は `sources[]` に添えるだけ。
  `high_wide`・`critical_wide` は判定だけのパラメータ、`sources`・`new_within` は集計条件
- 決定 (X の multi_source。ADR 0099 の 6 節): 収集は R・N の候補の再設定と利用の送り元ごとに、その時のその利用者の広い送り元の数を `inactive_signal_ip_wide`
  (key = `<kind>:<id>|<reset か use>|<送り元>`。3 以上のときだけ) に出す。`user_multi_source` も同じソースを読むときだけ。
  user_inactive_access のチェックは、その数が `user_multi_source.critical_wide` 以上の送り元に X の理由 `multi_source` を付ける (allowlist の `source_ips` の送り元は付けない)
- 決定 (止める案。ADR 0099 の 7 節): finding の data に `block_hint` (`ips`: 送り元ごとの `ip` (/32・/128)・`other_users_14d`・`days_seen_14d`、`basis: ip_user_days`、`basis_days: 14`、
  `days_with_data` (根拠の 14 日のうち ip_user_days の行のある日の数)、`truncated_days` (A が行の上限に当たった日の数))。根拠は評価する日の前の 14 日の、同じソースの `ip_user_days`。
  表は利用者と IP の組を持たないので、この利用者が前の日に同じ IP を使っていれば、その日の数に入る (多めに出る。止めない向き)
- 決定 (会社と国で絞る。ADR 0129。`high_countries`・`high_orgs` を両方書いたときだけ。既定は無く、書かなければ判定も data も今までと同じ): 60 分の窓を 1 つずつ判定し、最も重い結果を採る
  (`internal/checks/multi_origin.go`)。会社が `high_orgs` 以上なら high。広い送り元が `high_wide` 以上なら、クラウドか Tor があるか国が `high_countries` 以上で high、どれでもなければ medium。
  材料が 1 つでも欠けたら high のまま、理由を `origin.fallback`・見出し・coverage.notes に出す。critical は変えない。重大度を決めた窓は証拠 (ADR 0103) にも入れる
- 決定 (ホスティング。ADR 0130。`high_hosting: true` を書いたときだけ。`high_countries`・`high_orgs` が無ければ `config check` の誤り): 広い送り元が `high_wide` 以上で、ホスティングの事業者の AS 番号の IP が 1 つでもあれば high に残す。
  一覧は `internal/hosting/data` (元の一覧 + 足す − 外す − 中継) をバイナリに埋め込み、照合は番号だけ。中継の番号は数えない。一覧が読めなければ `hosting_unreadable` で high のまま。data の `origin` に `hosting`・`hosting_asns`
- 決定 (窓の IP。ADR 0129 の 3 節): 日の値は最も多い窓だけなので、ほかの窓に丸ごと含まれない窓の全部を、短い間だけ別の表 (`multi_source_windows`・`multi_source_window_ips`。5-2) に残す。使う設定のときだけ書き、使わなくなれば次の収集で空にする
- 決定 (組織と国の表。ADR 0129 の 5〜7 節): `arata iporgs build --asn F --country F --out FILE` が、利用者の取った DB-IP Lite の一覧を 1 つの表にまとめて確かめ (形・答えの分かっている IP・前の表からの変わり方 20%)、外れたら書かない (`internal/iporgs`)。
  設定の `ip_orgs: <パス>` で読む。読めないとき run は止めず (WARN `IP_ORGS_UNREADABLE`)、`config check` と doctor は ng。版は run の stats の `ip_orgs` と report.json の `coverage.ip_orgs` に出す。
  doctor は 45 日を過ぎたら、期限 (`origin_max_age`。62 日) の前に warn。手順と読み方は `arata help ai ip_orgs`
- doctor: `activity_cost` の行に user_multi_source も入る (A は 1 本のまま)
- 決定 (見張る利用者。ADR 0144): `user_watch.users` を書いたら、A の印 `a_m` に利用者の ID を足し (`parse user_id` の 1 行)、行の上限で落ちにくくする。クエリの本数も範囲も増えず、書かなければ文は変わらない。
  A の部品の行から時の値を作る (From は `http_user_activity`): `user_watch_hour` (key = `<kind>:<id>|<時>|<requests か writes>`。writes は `after_reset` を書いたソースだけで、0 件も出す)・
  `user_watch_country` (key = `<kind>:<id>|<時>|<国か unknown>`、値 = 異なる送り元の数)・`user_watch_hours_read` (key = `<時>`。行の上限で切れた時は 1)。
  送り元は収集の中で `ip_orgs` の国に変えてから捨てる。key に IP が無いので `metrics` に置く (ADR 0131)。表が無い・読めないと、送り元はどれも unknown (`config check` と doctor が warn、coverage.notes にも出す)
- 決定 (見張る利用者の操作。ADR 0146): `user_watch.waf_actions` (名前を付けた操作の種類と、その入口) を書いたら、クエリ `signup_waf` に種類ごとの入口の印の列 (`ua_<種類>`) を足す
  (`login_waf_risk.waf_paths` と同じ当て方で、名前の空間は別。`login_waf_risk` の列と判定は変えない)。WAF の側の日の値 (From は `waf_signup`): `user_watch_waf` (key = `<送り元>|<分の頭の UNIX 秒>|<種類>`、値 = WAF が通した (ALLOW) 要求の数。
  止めた要求は数えない。key に利用者が無いので `metrics` に置く)・`user_watch_waf_hours_read` (key = `<時>`。行の上限で切れた時は 1)。
  アプリの側は A の部品の行から `user_watch_ips` (key = `<kind>:<id>|<時>|<送り元>`、値 = 同じ時・同じ送り元の A の行のほかの利用者の数) を作り、組なので `user_ip_metrics` に置く (ADR 0131)。
  結ぶのはチェックで、A と signup_waf の両方の時を読み終えてから。`waf_actions` を書かなければ、signup_waf の文も A の文も 1 バイトも変わらない。書いたときの文の長さの上限は `config check` と doctor が止める
- 決定 (口のくり返し。ADR 0151): `write_repeat.sources` に書いたソースの A にだけ、口の値 `a_wk` (書き込みのメソッドとパス。数字はクエリの中で落とす) を集計の軸の最後に足し、
  列 `a_nd` (異なる実パスの数。`count_distinct`)・`a_n4`・`a_n5` (4xx・5xx の数) を足す。文は約 400 文字増え、クエリの本数も範囲も増えない。書かなければ文は 1 文字も変わらない。
  口の軸で割れた行は、部品に置く前に口を形に整え (UUID・長い 16 進は `:id`、パスに使わない文字・24 文字より長い値は `:x`。英小文字の語を `_` でつないだ名前は、各語 20 文字・全体 64 文字まで残す)、今までの読み手に渡す前に、口以外の軸が同じ行どうしを足し戻す
  (和: 件数と印の列。最小: 最初の時刻。最大: 最後の時刻。順は順位の高い順 → 最初の要求の早い順)。足し戻した行は、口を書かないときの行と同じ値になる。
  口を読んだ時の部品には印 (`a_wr_read`) を付け、印の無い時 (書く前に読んだ時) からは日の値を作らない。日の値 (From は `http_user_activity`): `write_repeat_hour`
  (key = `<kind>:<id>|<時>|<n・paths・s4・s5>|<口>`。線に届きうる組だけ、日に 2,000 組まで)・`write_repeat_peak` (key = `<口>`、値 = 1 利用者・1 時間の件数の最大。`store_min` 以上、日に 500 まで)・
  `write_repeat_subjects` (key = `<口>`、値 = `subject_min` 以上の利用者の数の時ごとの最大)・`write_repeat_floor` (key = `peak`・`subjects`。残っていない口の値)・
  `write_repeat_hours_read` (key = `<時>`。行の上限で切れた時は 1)・`write_repeat_dropped` (上限で残さなかった数)。key に IP が無いので `metrics` に置く。
  異なる実パスの数は、送り元や部品をまたいで足せないので、同じ形の行の間は最大・違う形の間は和にした下限を使う (low に下げる向きにだけ使うので、見落としの向きに倒れない)
- 決定 (長い連続。ADR 0152): `long_activity.sources` に書いたソース (A が通った書き込み `a_n_w` を数えるソースだけ) の、A の部品の行 (口の軸を足し戻した後) から日の値を作る。A の文は変えない。
  同じ時・同じ利用者の行の `a_n_w` を足し、`active_writes` 以上の時だけ `long_activity_hour` (key = `<kind>:<id>|<時>`。日に 5,000 組まで) に残す。
  `long_activity_hours_read` (key = `<時>`。行の上限で切れた時は 1)・`long_activity_dropped` (残さなかった組の数) も出す。key に IP が無いので `metrics` に置く。利用者の無い行は読まない
- 決定 (長い連続の、多い口): 稼働した時として残した組には、通った書き込みの多い口を時ごとに 5 つまで `long_activity_top` (key = `<kind>:<id>|<時>|<口>`)・`long_activity_ip_top` (key = `<送り元>|<時>|<口>`。期限のある表) に残し、
  finding の `top_endpoints` に、連続の間の和の多い 3 つを出す。口の列のある部品 (`write_repeat` も書いたソース・送り元の単位) の行をそのまま使うので、クエリの文も読む量も変わらない。
  判定・Key・証拠には使わない (版を上げても、同じ連続が新しい指摘にならない)。時ごとに切った値の和なので、数は下限。却下: チェックが部品の行を直に読む (チェックは日の値だけを読む形を崩す)
- 決定 (ログイン・登録の成功の数。ADR 0148 の段 1): `checks.login_signup_stop` に書いたソースだけ、A・B の部品の行から、部品ごとの `login_ok_part` (異なる (利用者, 送り元) の組の数) と
  `signup_ok_part` (異なる作った ID の数。B のソースは成功の要求の数) を残す (key = `<手段>|<HH:MM>|<分>`。全体は `*`、手段の無い成功は `-`)。読み終えた部品には全体の行を 0 でも書き、
  行の上限で数える行が落ちえた部品には印の行 `!` (値 1) を足す。利用者の番号と IP は残さない。文は変えず、この項目だけでは判定しない (値を貯めるだけ)。読む側は `cwlogs.ReadOKParts` を使う
- 決定 (登録の全体の急な増え。ADR 0176): `signup_burst.total_surge` を書けば、上の `signup_ok_part` を窓で足して平常と比べる。送り元の散り具合 `signup_ok_spread` (key = `<ips か top>|<HH:MM>|<分>`。
  異なる送り元の数と、いちばん多い送り元の登録の数。0 も書く) を足すが、数だけで IP は残さない。文もクエリの本数も変えない
- 決定 (登録の国外の割合。ADR 0179): `signup_burst.total_surge.countries` を書けば、増えた窓の登録を `signup_ids` の送り元と時刻で数え、判定の時に `ip_orgs` で国を引いて、国外・国内・分からない数を指摘に添える。新しい日の値もクエリも足さない。線・Key・重大度・証拠は変えない
- 決定 (カード・支払いの試し。ADR 0165): `payment_probe.sources` に書いたソースの、A の部品の行 (口の軸を足し戻す**前**の行) から、部品ごとの件数の幅を作る。A の文もクエリの本数も変えない。
  `payment_probe_cell` (key = `<flows か repeats か done>|<名前>|<利用者>|<HH:MM>|<分>|<欄>`) に、件数 `n`・窓 1 つに入る最大の下限 `low` と上限 `high`・最初 `first` と最後 `last` (UNIX ミリ秒) を、
  確定 (`done`) は通った数 `ok`・在りうる範囲 `first`〜`last`・必ず 1 つは在る範囲 `from`〜`to` を残す。残すのは、どれかの窓の上限が線を超える人と、その人の確定だけ (1 回に 2000 組まで。超えた数は `payment_probe_dropped`)。
  送り元は残さない。読んだ部品は `payment_probe_read` (key = `<HH:MM>|<分>`、値 1 は行の上限で切れた)
  `direct` は、番号の無い行 (ADR 0154) を外す前の部品から、`payment_probe_direct` (key = `<名前>|<送り元>|<HH:MM>|<分>|<欄>`。欄は `ok`・`s4`・`s5`・`first`・`last`・`pass`) と、読んだ部品の `payment_probe_direct_read` を作り、
  どちらも `user_ip_metrics` に置く (1 日 2000 組まで)。数えなかった数は `payment_probe_direct_skipped` (key = `unknown`・`boundary`・`dropped`)
- 決定 (重い操作をした人の数。ADR 0170): `action_surge.sources` に書いたソースの、A の部品の行 (口の軸を足し戻す**前**の行) から作る。A の文もクエリの本数も変えない。窓が日をまたぐ分は、手元の部品を最大 1 日さかのぼって読む。
  `action_surge_op` (key = `<名前>|<口の要約>|<利用者>|<HH:MM>|<分>|<確かな幅 1>|<確かな幅 2>|<在りうる幅>`。幅は部品の始まりからのミリ秒、値は通った要求の数)・読んだ部品 `action_surge_read` (値 1 は行の上限で切れた)・
  落とした組の数 `action_surge_cut` (key = `<名前>|<口の要約>`) を `user_ip_metrics` に置く。1 日 5000 組まで (行の名前の間で等しく分け、早い順)。落とした日は、下の `action_surge_peak` (落とす前の行から作る) が線以上なら、時刻と利用者が分からないまま知らせる。送り元は残さない。
  その日に終わる窓の最大の人数 `action_surge_peak` (key = `<名前>|<窓>|<口の要約>`。0 も書く) は利用者を持たないので `metrics` に置く
- 決定 (印のある人の数。ADR 0173): `action_surge` の指摘が出た時だけ、`login_followup` の日の値といつもの送り元の表を読み、数えた人を印のある人・無い人・分からない人に分けて data に出す。日の値は増やさない。数えられない時は `marked_unknown` に理由を出す
- 決定 (登録したての人の操作。ADR 0174): `new_account_activity.sources` に書いたソースの、A の部品の行 (`signup` の行と、口の軸を足し戻す**前**の行) から作る。A の文もクエリの本数も変えない。値は**登録の日**に置き、次の日の操作は、読んだ日の前の日を作り直す時に入る。
  `new_account_hit` (key = `<名前>|<線の要約>|<利用者>|<欄>`。欄は `from=<登録の送り元>` (値は登録の時刻)・`n` (確かな数)・`max` (在りうる数)・`reached` (線に届いた時刻。0 は「確かには言えない」)。時刻は UNIX ミリ秒。日の値は上書きされるだけなので、後の部品で変わる値は key に入れない)・読んだ部品 `new_account_read` (値 1 は行の上限で切れた)・
  残さなかった数 `new_account_cut` (key = `<名前>|<線の要約>|<届いた日>`。0 も書く) を `user_ip_metrics` に置く。残すのは線に届いた (かもしれない) 人だけで、1 日 5000 件まで (行の名前の間で等しく分け、確かに届いた人を早い順に)。
  その日をこの線で数えた印 `new_account_rows` (key = `<名前>|<線の要約>`、値は届いた人の数。0 も書く) は利用者を持たないので `metrics` に置く
- 決定 (登録の集まり。ADR 0175): `cluster_min_count` を書いた行だけ、`new_account_hit` に欄 `low` (下げた線に届いた時刻)・`group` (集まりが成り立った時刻)・`group_n` (窓の中で登録した異なる利用者の数) を足す。集まりは日をまたぐので、手元の部品を、読む日の前へ `window`、先へ `within` と `window` の長いほうまで読む。A は変えない
- 決定 (怪しいログインの後。ADR 0163): `login_followup.sources` に書いたソースの、A の部品の行 (口の軸を足し戻す**前**の行) から、秒の単位の日の値を作る。A の文もクエリの本数も変えない。
  ログインの成功 `followup_logins` (key = `<kind>:<id>|<送り元>|<最初の秒>`、値は最後の秒。日に `max_logins_per_day` まで、早い順)、重い操作 `followup_heavy` (key = `<kind>:<id>|<after_reset の種類>|<最初の秒>|<最後の秒>`)、
  軽い操作 `followup_light` (key = `<kind>:<id>|<名前>|<最初の秒>|<最後の秒>`。値は口の行の件数から 4xx・5xx を引いた数)、失敗 `followup_fails` (key = `<kind>:<id>|<最初の秒>|<最後の秒>`)、
  前の活動の日 `followup_prev` (key = `<kind>:<id>`。UNIX 秒、記録なしは 0、分からなければ -1)、読んだ部品 `followup_parts` (key = 部品の始まりの秒、値は長さの分)・`followup_truncated`・`followup_hours`・`followup_logins_dropped`。
  操作と失敗は、読み込んだ部品の中にログインの成功のある利用者の分だけ。`login_ids`・`login_writes` (分の単位。`login_waf_risk`) は変えない。却下: 分の単位の値を使い回す (同じ分の中の前後を決められない)。
  足し戻す前の行を読むのは、口ごとの行の最初と最後の秒が、その口の要求だけの幅になるため (足し戻した行の幅は、部品の中の全部の要求の幅になる)
- 決定 (見張りの一覧の材料。ADR 0166): 回の初めに読んだ一覧の対象だけを、A の部品の行 (番号の無い行を外す前) から日の値にする。**A の文・本数・読む範囲は変えず、A を読む理由にもしない。** 前の日の頭から作り直す。
  `watchlist_op` (key = `<行の名札>|<利用者か ->|<送り元か ->|<語>|<最初の秒>|<最後の秒>`、値は通った数) と `watchlist_login` (key = `<行の名札>|<利用者>|<送り元>|<最初の秒>`、値は最後の秒)。行の名札は id・対象・語の要約で、どれかが変われば作り直しになる。
  作った印は `watchlist_built` (行ごとの部品の分の和)、読んだ部品は `watchlist_parts`、見えていない部品は `watchlist_gap` (`truncated`・`no_endpoints`・`no_anonymous`)。全部 `user_ip_metrics` に置く
  例外 (`except`) は日の値にもストアにも残さない (読めない回に効かせないため)。例外の在る検査だけ、同じ日の値から 2 回判定する (ログと S3 の読みは増えない)
- 決定 (再設定の起点。ADR 0172): `login_followup.reset` を書いた時だけ、`via=reset` の成功を `followup_resets` (形は `followup_logins` と同じ。上限 `max_logins_per_day` は別に数え、超えた数は `followup_resets_dropped`) に、再設定の要求そのものが当たった操作の数を `followup_reset_self` (key = `<kind>:<id>|<操作の名前>|<最初の秒>|<最後の秒>`) に置く。書かない設定の日の値は 1 つも変わらない
- 決定 (`dormant` と、活動の記録が無い利用者。ADR 0163 の 2 節の「記録の無い利用者は `unknown`」を直す。#406): 記録の無い利用者は、`user_last_seen` の始まりから `dormant_days` が過ぎていれば `dormant` を付ける。
  いちばん長く来ていない人には記録が無く、いつまでも印が付かなかったため。登録しただけで 1 度も使っていない人も記録が無いので、**登録の日を前の活動の日と読む**。登録の行は 2 日ほどしか読まないので、日を表 `user_signups` に残す。
  登録の行を読まないソース (`request.signup` が無い・`signup_burst.sources` に無い) では見分けられないので、今までどおり「分からない」。
  登録の日を残し始めてから `dormant_days` が過ぎるまでは、それより前に登録しただけの人に誤って付くことがある。遅らせずに付け、data の `dormant_unrecorded` と文で「登録しただけの新しい人かもしれない」と出す。
  材料は `followup_prev` (記録なしで登録の日があれば、その日)・`followup_record_since`・`followup_signup_since` (その日に書き添えた 2 つの始まり。key なし)。A の文も読む量も変えない。
  却下: 登録の日を `user_last_seen` に入れる (`user_inactive_access` の D だけでなく N も減り、`user_multi_source` の重さが変わる。1 度も使われない ID の行が `retention.user_last_seen` の間残る)。
  却下: 付け始めを、登録の日を残し始めてから `dormant_days` 後にする (何年も来ていない人が、その間見えない)
- 決定 (いつもの送り元の表): `user_sources` (ソース, 利用者, 会社, 端末の形) → 最初と最後に見た時刻、止め (`clean_from`)。会社は AS 番号 (`as64500`)、分からなければ IPv4 /16・IPv6 /32 の塊 (`net:…`)。IP は持たない。
  端末の形は JA4 の SHA-256 の頭 16 桁。**ログイン中の要求**は、収集が (利用者, 会社) にまとめて min / max で当てる (同じ部品を何度読んでも同じ行。止めた行の最初は作らない。止めを外した時より前へは戻さない)。
  **ログインに由来する行** (止める・外す・端末の形) は、チェックが変わった行を返し、engine が評価の後に書く (`checks.Learner`。チェックはストアを読むだけ。観測を `min_severity` で捨てる回でも書く。`--dry-run` は写しに書く)。
  表の始まりは `meta` の `user_sources_since:<ソース>`。期限は `retention.user_sources` (最後に見てから)。利用者ごとに `max_sources_per_user` 行まで (古い物から消し、消した印の行 `*` を残す)。ストアの版は 17
- 決定 (端末の形の材料): `marks` に `new_device` を書いた時だけ、`signup_waf` のクエリがログインの POST を印のラベルの有無によらず残す。今までも残していた行 (登録・罠・印の付いたログイン・WAF で数える入口・見張る操作) に印 `sw_old` を付け、
  その数 `so` の多い順に並べてから行の上限を当てる (落ちるのは足した行から)。足した行 (`so` の列が無い。Logs Insights は数が 0 の `count(列)` を返さない) が結果に 1 つでも残っていれば、今までの行は全部残っているので、今までの読み手向けの切れた印 (`sw_trunc`) は付けず、`sw_lcut` だけを付ける。
  書かない設定の文は 1 文字も変わらない。日の値は `followup_waf_ja4` (key = `<送り元>|<分>|<端末の形>`。ALLOW だけ。日に 50,000 組まで)・`followup_waf_parts`・`followup_waf_cut`・`followup_waf_dropped`。
  利用者・送り元・秒を持つ値 (`followup_logins`・`_heavy`・`_light`・`_fails`・`_waf_ja4`) は期限のある表 (`retention.user_ip_days`) に置く
- 決定 (踏み台の回線の印の材料。ADR 0177): `marks` に `proxy_label` を書いた時だけ、`signup_waf` のクエリが `proxy_labels` の付いたログイン・再設定 (`reset_endpoints`) の要求も残し、印の数の列 `px` を足す。並べ替えと切れた印は端末の形と同じ (足した行から落ちる)。
  部品には読んだラベルと口の要約 (`px_def`) を残し、今の設定と違う部品は読んだ事にしない。日の値は `followup_waf_proxy` (key = `<送り元>|<分>|login` か `reset`。ALLOW だけ。日に 50,000 組まで。期限のある表に置く)・`followup_waf_proxy_read`・`followup_waf_proxy_dropped`
- 決定 (送り元の単位。ADR 0154): `write_repeat`・`long_activity` の `subjects` に `ip` を書いたソースだけ、**利用者の番号の無い書き込み**を送り元 (IPv4 はアドレス、IPv6 は /64) で数える。
  書かなければ (`[user]`)、クエリの文も日の値も結果も変わらない。材料は 2 つの形で、部品の行の形は同じ:
  - (a) 利用者を読むソース: A の filter を `ispresent(a_any) or method in ["POST","PUT","PATCH","DELETE"]` に広げる (問い合わせは増やさない。条件はこれより伸ばさない)。
    足した番号の無い行は、今までの読み手に渡す前に外す (今までの値は 1 つも変わらない)。印 (`a_ip_read`) の無い旧い部品は、送り元の単位では「読んでいない時」
  - (b) 利用者を読まない `request_lines` のソース (`request.user_id`・`auth`・`signup`・`trap`・`suspension` が無い): 毎時の短い問い合わせ `write_ip` を 1 本足す。`subjects` は `[ip]` だけ (`user` は誤り)。
    `yields: http_user_activity` なら出すのはこの集計だけで、形式の集計 (解釈率) を流さず、位置も追いつきも使わない (`format: text` のソースと同じ扱い。解釈率は測らないので、形は doctor で確かめる)
  - 日の値は単位ごとに別: 平常帯 (`write_repeat_ip_peak`・`_subjects`・`_floor`・`_hours_read`・`_dropped`、`long_activity_ip_hours_read`・`_dropped`) に IP は残さない。
    線に届きうる組 `write_repeat_ip_hour` (key = `<送り元>|<時>|<n・paths・s4・s5>|<口>`) と稼働した時 `long_activity_ip_hour` (key = `<送り元>|<時>`) だけ、期限のある表 (`retention.user_ip_days`) に置く。
    利用者の番号と IP の組は作らない。allowlist の `source_ips` は収集の側で外す。`ip` を選んでいない口・除外した口は、IP の付いた値にも残さない
  - 量の急落: `yields: http_user_activity` のソースは日の行の数を残さないので、`IncomingLogEvents` で見る (ADR 0136)。同じロググループ (同じリージョン) をそう見るソースが 2 つ以上あれば、
    指標を読むのも知らせるのも設定の順で最初の 1 つだけ (`config check` と `coverage.notes` に出す)
- 未確認 (実データで確かめる): 正規の利用者の広い送り元の分布 (`multi_source_dist`)、`high_wide`・`critical_wide` の値 (仮の値)、`new_within` の長さ、IP の 256・残す利用者の 500 で足りるか

### 2-13. TLS の指紋と UA の名乗りの数 (client_mix。ADR 0100)

`client_mismatch` の材料。wafv2 のソースに、許可した要求の (時, JA4, 名乗った系統, 形) を数えるクエリ **client_mix** を 1 本足す。例の値は架空。

- 流すのは `checks.client_mismatch.sources` に書いた wafv2 のソースで、`families` を書いたときだけ (既定は空で、読まない。ADR 0014)。記録の種類は `waf_client` (日の値だけ)
- クエリ: `filter action = "ALLOW" and ispresent(ja4Fingerprint)` (`trusted_cidrs` の外) で、`@message` のヘッダーの並びから User-Agent を 512 文字まで取り出し、系統ごとの `claim` (頭から)・`shape` (全体。kind: app だけ) を当てる。
  stats の軸は (時, `ja4Fingerprint`, UA の有無, 系統ごとの当たり)。**UA の原文は結果に出さない**
- 決定: 系統の正規表現は `(?:…)` で包み、`/` を `\/` に直して入れる。`config check` が `"`・`\/`・`\Q`・名前付きの捕捉・制御文字を拒み、包んだ形でも RE2 で読めることを確かめる (`/.../` から抜け出せない。ファズで確かめる)
- 決定: 時の単位で、クエリごとに続きから読む (2-11 の時の部品。`metric_parts` の (source, `client_mix`, hour))。`collect: hourly` か否かを問わない。行の上限に当たった時は分けずに少なめに数え、日の値に残す
- 決定: JA4 は形 (`^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`。`internal/ja4`) を確かめてから key に置く。合わない値は数だけ残す。複数の系統を名乗れば先に書いた系統
- 日の値 (From は `waf_client`):

| metric | key | 値 |
|---|---|---|
| `client_mix` | `<系統>\|<JA4>\|<形>` (形は `ok`・`ng`・`-` (形を持たない系統)) | その日の件数 |
| `client_mix_ips` | 同じ | 時の異なり IP の最大 (概数) |
| `client_mix_hour` | `<系統>\|<JA4>\|<形>\|<時 00〜23>` | 印の候補 (A: 形が合わないか JA4 が一覧に無い、B: ブラウザで ALPN が `00`・`h1`) の組の、時ごとの件数 |
| `client_mix_unclaimed` | `<JA4>` | どの系統も名乗らない要求の数 (上位 200) |
| `client_mix_no_ua` | なし | UA の無い要求の数 |
| `client_mix_invalid` | なし | JA4 の形でない値の要求の数 |
| `client_mix_hours` | なし | その日のうち読み終えた時の数 |
| `client_mix_truncated` | なし | 行の上限に当たった時の数 (あるときだけ) |
| `client_mix_excluded` | `<系統>\|<JA4>` | `exclude_waf_labels`・`exclude_waf_rules` で B の候補から外した要求の数 (あるときだけ。`client_mix`・`client_mix_hour` には入れない) |
| `client_ip` | `<系統>\|<a 部と b 部>\|<IP>` | 止める案のために引いた時の、その IP の件数 (上位 20) |
| `client_ip_hour` | `<系統>\|<a 部と b 部>` | 引いた時 (UNIX 秒) |
| `client_ip_skipped` | 同じ | `max_ip_lookups` を超えて引かなかった束 (1) |

- 止める案の IP を知るクエリ (ADR 0100 の 5 節): 判定に届く束 (A・B とも (系統, a 部と b 部)。`min_count` と allowlist の `client_fingerprints` を収集の側でも見る) についてだけ、
  その束の件数の最も多い 1 時間を `filter action = "ALLOW" and ja4Fingerprint in [<束の JA4>]` と系統の名乗り (`filter ispresent(cm_<系統>)`) で引き直し、`stats count(*) as n by ip` の上位 20 を取る。
  1 日・1 ソースに `max_ip_lookups` (仮 6、1〜24) 束まで。A を先に、同じ印なら件数の多い時の多い束から。結果は時の部品 (`metric_parts` の (source, `client_ip`, hour)) に置き、引いた束は引き直さない
- 決定: JA4 は時の部品から読んだ値も形 (`ja4.Valid`) を確かめ直してから文に入れる。IP は netip の正規の形だけを残す
- 決定 (WAF が検証済みのボットとして通した要求を B から外す。ADR 0100 の追記): `exclude_waf_labels` (WAF のラベルの完全な名前) と `exclude_waf_rules` (`terminatingRuleId`) を書くと、
  クエリが `@message` の `"labels":[…]` の中の `"name":"<ラベル>"` と `"terminatingRuleId":"<規則>"` を正規表現で見て、印 (`x_label`・`x_rule`) を stats の軸に足す。
  ラベルは Insights の平坦化 (`labels.0.name`、…) では位置が決まらないので、配列を正規表現で見る (名前は `]` を含まないので配列の外に出ない)。
  外すのは B の候補だけ (A と、B の候補でない名乗りは印を見ない)。IP を知るクエリも、ブラウザの束では `filter not ispresent(…)` で外す。既定は空で、クエリは変わらない (ADR 0014)

- doctor: `client_cost` (時の部品のクエリの費用)、wafv2 の `cost` の行の client_mix の 1 日分と、IP を知るクエリの最大 (`max_ip_lookups` × 1 時間)、`client_ja4` (直近 1 時間の通した要求のうち JA4 のある割合)
- 未確認 (実データで確かめる): `httpRequest.headers` の形と UA の取り出し、`ispresent` を `fields` で作って stats の軸にできるか、`ja4Fingerprint` の無い割合、1 時間の行の数、`min_count` (仮 20)

### 2-14. 罠の当たり (`http_user` と `http_user_activity`。A。ADR 0106 の 1 節。実装の 1 段目)

`trap_hit` の材料。アプリが罠 (ふつうの利用者が触れない入口・隠した項目・存在しない ID) に当たった要求に出す 1 行
`trap result=<lock|record|skip> name=<罠の名前> kind=<form|path|api|id> id=<利用者の ID か none> [reason=<…>]` を、ソースの `request.trap.regex` で読む。例の値は架空。

- 決定 (設定): `request.trap.regex` の名前付きキャプチャは `trap_result`・`trap_name`・`trap_kind`・`trap_id` (必須) と `trap_reason` (任意) だけ。`$` で終える。
  `request.user_id` が要る (罠の数は http_user の日の値で、当たりは A に混ぜる)。`checks.trap_hit.sources` は request.trap を書き ip を取り出すソース (`config check` が確かめる)
- 決定 (値の形): 5 つの値を同じ行の組 (`<result> <name> <kind> <id> <reason か ->`) にし、どれかが形に合わなければ組にしない (`trap_invalid` に数える)。
  result・kind・reason は値の一覧ではなく形 (小文字と `_`) で受け、result の `lock`・`record`・`skip`、kind の `form`・`path`・`api`・`id` のほかは `other` に寄せて `trap_unknown` に数える。
  名前は小文字・数字・`_`・`-` の 64 文字まで、ID は actor と同じ形。クエリの中の突き合わせと Go の判定 (`ParseTrap`) は同じものを受ける (`FuzzTrapTuple`)
- 決定 (日の値。From は `http_user`。解釈率のクエリの 2 段目の軸に足す): `trap_hits` (key = `<result>|<name>`。名前は日ごとに 50 まで、超えた名前は other)、
  `trap_skip` (key = `<name>|<reason>`)、`trap_invalid`、`trap_unknown`。report の `coverage.formats[].requests.traps` と、doctor の「行の種類」の `trap` (緩い形 `trap result=` の数と並べる)
- 決定 (A に混ぜる): A の 2 段目の軸に `trap_result`・`trap_name`・`trap_kind`・`trap_id`・`trap_reason` を足す。ふつうの要求ではどれも null で行は増えず、当たった要求の分だけ行が割れる。
  当たりは印 (`a_mark`) に数え、行の上限で落ちない側に置く。罠だけを読むソース (state も signup も読まない) でも A を流す (行は罠の当たった要求だけ)。最後の時刻のために `max(rl_first)` を足す
- 決定 (送り元ごとの日の値。From は `http_user_activity`): `trap_ip_hits` (key = `<送り元>|<result>|<name>|<kind>`。skip は数えない)、`trap_ip_ids` (key = `<送り元>|<id>`。
  値は最初の時刻。送り元ごとに早い順に 20 まで。`none` は入れない)、`trap_ip_reasons` (key = `<送り元>|<reason>`)、`trap_ip_first`・`trap_ip_last`、`trap_ip_dropped`、`trap_ip_hours`。
  送り元は日ごとに lock の多い順・当たりの多い順に 500 まで
- 決定 (lock に凍結の行が無い `lock_without_suspension`): 凍結の行 (ADR 0106 の 2 節) を読む段 3 で足した (2-16)
- 未確認 (実データで確かめる): null の軸が group by で行を落とさないこと (A の state・作った ID と同じ扱いのはず)、アプリの罠の行の 1 日の数

### 2-15. WAF のマネージドのルールグループのラベルの件数 (`waf_managed_labels`。ADR 0106 の 3 節の 1 段目。実装の 2 段目)

ATP・ACFP などのマネージドのルールグループが付けたラベルを、日と時で数える。チェックではない (finding を出さない)。急増の判定 (`waf_label_spike`) は後の段。

| metric | key | 値 |
|---|---|---|
| `waf_label` | `<WebACL>\|<ラベル>\|<action>` | 設定のラベルの付いた要求の数 (action は終わりの action。Count のラベルは多くが `ALLOW`)。0 は書かない |
| `waf_label_hour` | `<WebACL>\|<ラベル>\|<時 00〜23>` | 同じ数の時ごとの内訳 (急増の時間帯ごとの平常帯の材料)。`collect: hourly` のソースだけ |
| `waf_label_action_hour` | `<WebACL>\|<ラベル>\|<action>\|<時 00〜23>` | 同じ数の action ごと・時ごとの内訳 (`waf_collateral` の `labels` の材料。ADR 0142 の 3 節)。`collect: hourly` のソースだけ |
| `waf_label_rule_hour` | `<WebACL>\|<ラベル>\|<action>\|<終了ルール>\|<時 00〜23>` | 同じ数の終了ルールごとの内訳。BLOCK・CAPTCHA・CHALLENGE だけ (`waf_collateral` の `labels[].exclude_rules` の材料。ADR 0142 の追記)。`collect: hourly` のソースだけ。決定: 設定の `exclude_rules` に限らずどの終了ルールも残す (後から書いても前の日を除いて数え直せる。`exclude_rules` は判定だけ)。終了ルールの形が合わなければ `OTHER` |
| `waf_label_ns` | `<WebACL>\|<名前空間 atp・acfp>` | missing_credential の割合の分母。ATP はどれかの ATP のラベルが付いた要求、ACFP は `signal:creation_page` を書いていればその要求 |

- 決定 (クエリ): wafv2 の 1 本目のクエリ (`waf_lines`) に列を足す。`fields strcontains(@message, '"name":"<ラベル>"') as lf_<h>` と `sum(lf_<h>) as wl_<h>`。
  行の軸 ((日, WebACL, ルール, action)) は変えず、読む量も本数も増えない。`sources` に無いソースのクエリは 1 文字も変わらない
- 決定 (名前と列): ラベルは完全な名前 (awswaf: から) を形 (`awswaf:[A-Za-z0-9_:-]{1,200}`。60 個まで) で受ける。引用符・逆斜線を含まないので文字列から抜け出せない (`FuzzWAFManagedLabel`)。
  名前の後ろの `"` まで当てる (完全一致)。要求の側の値は JSON の中で `"` が `\"` になるので当たらない (`FuzzWAFLabelColumn`)。
  列の名前はラベルの名前の SHA-256 の頭 12 桁 (並べ替え・追加で時の部品の行の列を取り違えない。足した日は、足す前の時の分を数えない)
- 決定 (長さ): 足した文が `ListedQueryLen` (9000 文字) を超えれば、`config check`・doctor が ng にし、run はそのソースを誤りにする (断られる文を送らない)
- 決定 (coverage): `coverage.formats[].waf_labels` に、読んだ日の数・どれかのラベルが付いた日の数 (`days_with_any`)・WebACL と名前空間ごとの missing_credential の数と分母と割合
- 決定 (doctor の `waf_labels`): 名前を、ログの宛先がこのロググループの WebACL のマネージドのグループの付けうるラベル (`DescribeManagedRuleGroup` の `AvailableLabels`。名前空間と同じ API で、権限は増えない。doctor だけが読み、snapshot には書かない) と突き合わせる。
  応答の検査のラベルを CloudFront でない WebACL のソースに書いたら warn。費用の実測の 1 本を、ラベルの列を足した形で流し、直近 24h にどのラベルも付いていなければ warn、
  missing_credential が「ほぼ全部」なら warn (下)。`--no-measure-scan` は数を見ない
- 決定 (doctor の `waf_collateral_rules`。ADR 0142 の追記): `waf_collateral.labels[].exclude_rules` (checks:) の名前を、ログの宛先がこのロググループの WebACL のルールの名前 (`waf_labels` と同じ 1 回の `GetWebACL`) と突き合わせ、
  無い名前があれば warn「名前の誤りの疑い」(断定しない)。ログは新しく読まない。`Default_Action` はどの WebACL にもあるとみなす。対象は `collect: hourly` で `waf_managed_labels` の数えるソース。
  WebACL の設定を読めない・宛先の合う WebACL が無いときは「確かめられない」を **ok** の行に書く: doctor の状態は ok・warn・ng の閉じた語彙で (ADR 0054)、足せば `schema_version` が上がる。
  読めないことそのものは同じ読み取りの `waf_labels` の行が warn にするので、warn を重ねない
- 決定 (守りの設定のずれ): 割合は coverage に毎回出す。doctor の warn と waf_review (weekly) の observation (`about: label_config_drift`、`reason: informational`) は、
  割合が `missing_credential_share` (雛形 0.95) 以上で分母が `missing_credential_min` (雛形 20) 以上の日だけ (合った設定でも、パスワードの無い正規の送信に多く付く。ADR 0106 の 3 節)
- 決定 (雛形): 既定は空 (ADR 0014)。雛形が ATP と ACFP の推奨 (応答の検査のラベルを除く 21 個) を書き出す。`sources` を書くまで数えない
- 未確認 (メンテの Insights で確かめる): `strcontains` を 20 本余り足した `waf_lines` の時間と受理、`"name":"<ラベル>"` の形が実際のログの書き方 (空白の有無) と合うか

### 2-16. 凍結の行 (`request.suspension`。ADR 0106 の 2 節。実装の 3 段目の前半)

アプリが凍結・解除に成功したときだけ出す 1 行 `suspension action=<lock|release> id=<対象の ID> by=<admin|api_key|system>:<操作者の ID>` を、ソースの `request.suspension.regex` で読む。
罠による凍結は `by=system:<罠の名前>` で、trap の行と同じ request_id に出る。例の値は架空。

- 決定 (設定): 名前付きキャプチャは `susp_action`・`susp_id`・`susp_by_kind`・`susp_by_id` (どれも必須) だけ。`$` で終える。`request.user_id` が要る (数は http_user の日の値)
- 決定 (値の形): 4 つの値を同じ行の組 (`<action> <id> <by の種類> <by の ID>`) にし、どれかが形に合わなければ組にしない (`suspension_invalid` に数える)。
  action と by の種類は値の一覧ではなく形 (小文字と `_`) で受け、action の `lock`・`release`、種類の `admin`・`api_key`・`system` のほかは `other` に寄せて `suspension_unknown` に数える。
  ID は actor と同じ形。クエリの中の突き合わせと Go の判定 (`ParseSuspension`) は同じものを受ける (`FuzzSuspensionTuple`)
- 決定 (日の値。From は `http_user`。解釈率のクエリの 2 段目の軸に `susp_action`・`susp_by_kind` を足す。ID は軸にしない): `suspension_events` (key = `<action>|<by の種類>`)、
  `suspension_invalid`、`suspension_unknown`。report の `coverage.formats[].requests.suspensions` と、doctor の「行の種類」の `suspension` (緩い形 `suspension action=` の数と並べる。知らない値は warn)
- 決定 (罠の lock に凍結の行が無い要求): 罠の結果が `lock` なのに、同じ request_id に system の lock の凍結の行が無い要求を数える (罠と凍結の両方の行を読むソースだけ)。
  凍結の行があっても形に合わなければ数えない (`suspension_invalid` に数える)。日の値 `trap_lock_without_suspension` (http_user。解釈率のクエリの罠の軸と凍結の軸の組で数える。doctor が warn) と、
  送り元ごとの `trap_ip_lock_without_suspension` (http_user_activity。A の軸に `susp_action`・`susp_by_kind` と列 `a_susp_lines` (凍結の行の数) を足す。0 は書かない)。
  trap_hit の data の `lock_without_suspension` に出る (重大度は変えない)
- 決定 (旧い部品。2026-12-10 に直した): A の時の部品は残るので、凍結の行を読んでいない部品の行は「凍結の行が無い」と読まない (分からないものを数えない)。
  見分けは、部品を置く前に罠の当たりの行に書き添える印 `a_susp_read` で行う。Insights は 0 件の `count(<列>)` と、値のある行の無い `sum` を `"0"` でなく列なしで返すので、列の有無では見分けられない
- 決定 (長さ): 凍結の行は、取り出した 4 つの値をつないだ組に形を 1 度だけ当てる (値ごとの parse を置かない)。A に約 780 文字を足す。
  actor・auth・signup を全部読む設定に罠と凍結を重ねると、passed_exempt 2・after_reset 2 までが上限に収まる目安。超えれば LongQueries が返し、config check と doctor が止める
- 決定 (3 段目の後半。案 C): 凍結の対象と操作者の ID は、A でなく解釈率のクエリの 2 段目の軸 (`susp_id`・`susp_by_id`) に足す。凍結の無い要求ではどれも null で、
  行が割れるのは凍結の要求だけ。1 段目に要求の最初の時刻 (`rl_susp_ts`)、2 段目にその最も早いものと遅いもの (`rl_susp_t0`・`rl_susp_t1`) を足す (列だけで行は増えない)。
  A の長さは変えない。行の上限 (1 本 10000 行。hourly のソースは 1 時間ごと) では、`lines_total` の小さい凍結の行から落ちる (解釈率は守られ、凍結の数は下限。truncated に出る)
- 決定 (日の値。From は `http_user`): `suspension_events_hour` (key = `<action>|<by の種類>|<時 00〜23>`)、`suspension_by_operator` (key = `<by の種類>:<by の ID>`。lock の数。
  日ごとに 100 の操作者まで、超えた分は `<種類>:other`)、`suspension_by_operator_hour` (key = `<…>|<時>`。API の鍵ごとの平常帯の材料。ADR の 2 節に無いので追記)、`suspension_open_dropped`。
  時は凍結の行のある要求の最初の時刻 (`rl_susp_t0`)。hourly のソースでは部品が 1 時間なので正確、日の頭から読むソースでは、同じ日に同じ操作者が同じ対象に同じ action を 2 度したときだけ概数
- 決定 (表の材料): 対象の ID ごとに、その日の最初と最後の lock と最後の release (`rl_susp_t0`・`rl_susp_t1`) を `suspension_open` に当てる (5-2)。知らない action (other) は当てない。
  段 3 の前半の版の部品の行 (ID の列が無い) は数だけを数え、時の値の外は使わない
- 決定 (判定。ADR 0106 の追記): `account_suspension` (急増・API の鍵。event 型) と `account_suspension_open` (残る凍結。state 型) の 2 つのチェック。設定は `checks.account_suspension` の 1 つ。
  「凍結の行を読んだ日」は、ソースの `lines_total` のある日のうち `suspension_open_since` 以後 (時ごとの値を書き始めた日。ADR 0090)
- 決定 (related): `system` の急増は、同じ日に罠の lock の当たりがあれば `related: [trap_hit]`。`user_inactive_access` の S は、その利用者の ID に `system` の開いている凍結があれば
  `suspended_by: system`・`suspended_at` と `related` に `trap_hit` を添える (重大度は変えない。利用者の ID の `<種類>:` の後と凍結の対象の ID が同じものを同じ利用者とする)

### 2-17. WAF のログとの突き合わせ (`signup_waf`・`waf_signup`。ADR 0106 の 3 節の 3 段目・4 節・1 節。実装の 6 段目)

wafv2 のソースに 1 本足すクエリ。`checks.signup_waf` (sources・endpoints) を書いたソースだけで流れる。読むのは signup_burst の JA4 (段 6 の最初の PR)、
signup_waf_risk と trap_hit の JA4 の related (後の PR。部分の行から日の値を足すだけで、クエリは変えない)。例の値は架空。

```
<wafHead>
| parse path /(?i)^(?<sw_create>(?:\/users|\/api\/signup))([?#].*)?$/
| parse path /(?i)^(?<sw_trap>(?:\/fake-admin))([?#].*)?$/            (trap_hit.waf_paths があるときだけ)
| filter (method = "POST" and ispresent(sw_create)) or ispresent(sw_trap)
| fields ispresent(sw_create) as cp, ispresent(sw_trap) as tp, strcontains(@message, '"name":"<危険のラベル>"') as rf_<h>, …
| stats count(*) as n, sum(rf_<h>) as rl_<h>, … by bin(1m) as t, ip, ja4Fingerprint as ja4, action, method, cp, tp
| limit 10000
```

- 決定 (読み方): 時の単位で続きから読む (readPartHours)。何回 run しても 1 日に読むのは WAF のログ 1 日分 (client_mix と同じ増え方)。doctor の `cost` の行と `signup_waf_cost` の行に出す
- 決定 (パス): 作成のパスと罠の入口のパスは glob の全体一致で、大小文字を問わない。書き方はほかのクエリの paths と同じ (`*`・`**`・`:id`。問い合わせとフラグメントは見ない)。
  前方一致にしない (`/users` を書いて `/users/password` の POST を作成に数えない。`FuzzSignupWAFPathRegex`)。`/` で始まり、英数字と `/_.~%:@*-` だけ (クエリの /…/ と '…' から抜け出せない。`FuzzWAFPath`)。
  wafv2 の `strip_path_prefix` は付けない (WAF が見た URI のまま)。作成は POST だけ、罠の入口はメソッドを問わない (罠は GET でも踏まれる)。終わりの action は問わない
- 決定 (危険のラベル): `signup_waf_risk.labels` を列にする (名前のハッシュ。waf_managed_labels と同じ)。クエリの形を決めるので、周期ごとには変えられない
- 日の値 (From は `waf_signup`): `signup_waf_hours`・`signup_waf_truncated`・`signup_waf_posts_total` (作成の POST の数)・`signup_waf_posts` (key = `<JA4>`。多い順に 200)・
  `signup_waf_ja4_window_max`・`…_at`・`…_window_ips`・`signup_waf_ja4_count`・`signup_waf_ja4_ips` (key = `<JA4>|<送り元>`。上位 20)。JA4 の束ねの値は、その日に 2 つ以上の送り元から作成の POST のあった JA4 だけ。
  JA4 の無い・形の合わない作成の POST は合計にだけ数える。窓は signup_burst の `window` で、日をまたぐ窓は始まりの日 (前の日も作り直す)
- 決定 (チェックとの結び方): signup_burst は `OptionalNeeds` で waf_signup を引かせる (signup_waf を書かなければ引かず、取れなくても signup_burst を skip しない)
- 日の値 (危険な作成の POST。From は `waf_signup`。signup_waf_risk の材料): `signup_waf_risk_posts` (key = `<送り元>|<分の頭の UNIX 秒>`。危険のラベルごとの数の最大で、少なめの下限)・
  `signup_waf_risk_minute_posts` (同じ key。その分の作成の POST の全数)・`signup_waf_risk_labels` (key = `<…>|<ラベル>`)・`signup_waf_risk_ja4` (key = `<…>|<JA4>`)・`signup_waf_risk_dropped`。
  危険のラベルの付いた (送り元, 分) だけを、1 日 500 組まで (危険な数の多い順)
- 日の値 (登録の成功のすべて。From は `http_signup`): `signup_ids` (key = `<kind>:<id>|<送り元>`。値は最初の登録の時刻)・`signup_ids_dropped`。`signup_waf_risk.labels` を書いたときだけ、
  signup の行で数えるソースが出す。1 日 5000 件まで (早い順)。利用者の ID と送り元を持つので、`user_ip_metrics` に置き、`retention.user_ip_days` で消える (5-2・5-3。ADR 0131)
- 日の値 (罠の入口の要求の JA4。From は `waf_signup`。trap_hit の related の材料): `signup_waf_trap_ja4` (key = `<送り元>|<分の頭の UNIX 秒>|<JA4>`。メソッドを問わない)・`signup_waf_trap_dropped`。
- 決定 (query の番号。ADR 0169): `user_id_enumeration.query_ids` を書いたら、口ごとに、名前の在る印 (`q_<口>`) と値 (`qv_<口>`) の列を足す。書かなければ文は 1 文字も変わらない。問い合わせの本数も読む範囲も増えず、行だけが増える。
  部分の行に置く前に、(送り元, 口) ごとの数に直して値を捨て、値で割れた行を足し戻す。置く行は `query_ids` を書かない時と同じで、別に、数の列 `n` を持たない行 (`qi_…`) を足す (今までの読み手は読み飛ばす)。
  行の上限では、今までの行 → 足したログインの行 (0163) → query の番号の行、の順に残す。番号の行だけが落ちた時は、今までの読み手に「切れた」と伝えない。
  日の値 (From は `waf_signup`): `query_ids_part` (key = `<送り元>|<HH:MM>|<分>|<n・rq・bad・stop・first・last>|<口>`。どれかの 60 分の窓の上限が線に届く送り元だけを、部品ごとに `store_top` まで)・
  `query_ids_part_read` (key = `<HH:MM>|<分>|<口>`。0 = 読んだ、1 = 上限で切れた、2 = 今の口と名前で読んでいない)・`query_ids_part_cut` (落とした最大)・`query_id_requests` (key = `<口>|<all・malformed>`。その日の要求の数)。
  前の 3 つは期限のある `user_ip_metrics` に置く
- 決定 (ログイン。ADR 0140): `login_waf_risk` を書いたソースでは、同じ `signup_waf` のクエリに、印のラベルの付いたログインの POST と `waf_paths` の入口の行と列を足す (クエリの本数と読む範囲は増えない。書かなければ文は変わらない)。
  入口ごとにメソッドが違うので「<メソッド> <パス>」の 1 つの文字列に当てる。ラベルの無いログインの行は残さない (行の上限で作成の行を押し出さない)。文の上限 (9000 字) は config check・doctor も確かめる
- 日の値 (From は `waf_signup`。login_waf_risk の材料): `login_waf_posts` (key = `<送り元>|<分の頭の UNIX 秒>`)・`login_waf_labels` (key = `<…>|<ラベル>`)・`login_waf_posts_dropped` (1 日 5000 組を超えた数)・
  `login_waf_writes` (key = `<送り元>|<分>|<waf_paths の種類>|<action>`)・`login_waf_path_users` (key = `<送り元>|<分>|<種類>|<パスの利用者の ID>`。通った要求だけ。組なので `user_ip_metrics` に置く)
- 日の値 (From は `http_user_activity`。クエリ A の部品の行から作り、A の文は変えない): `login_ids` (key = `<kind>:<id>|<送り元>|<最初の分>`、値 = 最後の分。再設定の auth の行は数えない)・`login_ids_dropped`・
  `login_writes` (key = `<kind>:<id>|<送り元か "-">|<after_reset の種類>|<最初の分>|<最後の分>`、値 = 数)・`login_hours` (読んだ時の数)。`login_ids` と `login_writes` は組なので `user_ip_metrics` に置く (ADR 0131)
  1 日 500 組まで (数の多い順)。trap_hit は、アプリの当たりの最初と最後の時刻の前後 1 分で送り元に引き当て、同じ日に同じ JA4 の別の送り元の finding を related で指す (`same_ja4_ips`。重大度は変えない)
- 決定 (突き合わせはチェックの側): WAF と登録は別のソースで、続きから読む位置が別々に進む。収集の時にソースをまたいで結ぶと、片方だけ読み進んだ日を作り直せないので、両方を日の値にしてチェックで結ぶ

### 2-18. 入口の束ごとの拒否 (`http_denied`。B。ADR 0112。実装の 2 段目)

`endpoint_denied_spike` (ADR 0112) の材料。クエリ B (2-10) に、束の拒否の行を足して同じ時の部品で読む (読み取り量を増やさない)。例の値は架空。

- 設定 `checks.endpoint_denied_spike` の `sources`・`statuses`・`groups` (集計の条件。既定は空。束が空なら何もしない)。`config check` は、404・429・4xx でないステータス、
  束の名前の形 (`[a-z0-9_]{1,32}`)・数 (8 まで)・パスの数 (束ごとに 10 まで)、同じソースで signup_burst の成功のステータスと重なるステータスを誤りにする
- **B** (束を書いたソースだけ形が変わる。束の無いソースは 2-10 のまま): `filter (<登録の成功の条件>) or (<ステータス> in [...] and (<束 1 の glob と methods> or …))` →
  束ごとに `parse path /^(?<ed<N>>\/)(?:<束のパスの glob>|…)/` (パスの一覧が同じ束は印を共有) →
  登録も数えるソースでは `fields concat(method, " ", status, " ", path) as s_line` と `parse s_line /^(?<s_m>…)/` (登録の条件と同じ意味の印) →
  `stats count(*) as signup_hits[, count(s_m) as s_mark] by bin(1m) as t, ip, <ステータス>[, method], ed0, …` → `fields coalesce(s_mark, 0) * 1000000000 + signup_hits as rk` → `sort rk desc` → `limit 10000`
- 決定 (並べ替え): 登録の行を先に並べる 1 つのキー (`s_mark × 10^9 + 件数`)。上限に当たったとき落ちるのは束の拒否の行。2 つのキーの `sort` は Insights が受けたが、
  行の無い sandbox で順を確かめられなかったので使わない。登録の行は `s_mark > 0` で見分け、`s_mark` の無い行は束の印も無ければ束を足す前の形の登録の行とみなす。
  登録の無い組の `s_mark` は列なしで返るので、`coalesce` で 0 にしてから足す (無いと順位が値なしになり、束の拒否の行が件数の順に並ばない。2026-12-10)
- 決定 (ステータス): alb_access はターゲットのステータス (`app_status`。parse に名前付きの捕獲を 1 つ足した。`-` はターゲットに届いていない) で数える。ほかの形式は `status`
- 決定 (束への振り分け): Go で、設定の順で最初に印が付きメソッドも合う束に入れる (二重に数えない)。印の正規表現は glob の全体一致 (`MatchGlob` と同じ意味。`FuzzDeniedMarks`)
- 決定 (印の定義。ADR 0155): 印は設定の並びの番号なので、部品ごとに番号の指す物の要約 (`p_def`) を残す。違う・無い部品は数えずに読み直し、読み直した日は値の無い窓に 0 を書く
  (前の番号で数えた値を残さない)。`collect: hourly` のソースの `endpoint_abuse` も同じ
- 決定 (送り元): netip で読める IP を正規の形で数え、allowlist の `source_ips` は数えず、`shared_sources` (期限内) はその範囲を 1 つの送り元にする。
  日の値に IP を残さないので、engine が allowlist を収集に渡す (`DeniedSource`。client_mismatch の `ClientAllowed` と同じ形)
- 日の値 (From は `http_denied`。読んだ日だけ。key の `<束>` は設定の名前、`<HH:MM>` は窓の始まり (UTC)): `endpoint_denied_hours`・`endpoint_denied_truncated` (行の上限に当たった部品の数。key なし)、
  `endpoint_denied_day`・`endpoint_denied_sources_day`・`endpoint_denied_window_max`・`endpoint_denied_window_at` (key = `<束>`)、`endpoint_denied_status` (key = `<束>|<ステータス>`)、
  `endpoint_denied_window`・`endpoint_denied_window_sources`・`endpoint_denied_window_per_source` (key = `<束>|<HH:MM>`。件数が 1 以上の窓だけ)
- 決定 (窓): 60 分の窓を、部品の長さ (1 時間か 15 分) の格子の上で滑らせ、始まりの日に数える。正時の窓がその時の値 (平常帯の材料)。
  時の値を `metrics_hourly` に置かない (ADR 0112 の追記 3 節): チェックが読む `Metrics` は時の行を日に足すので、時ごとの値を読めない。`signup_via_hour` と同じく日の値の key に時刻を入れる
- 決定: IP は日の値・窓の値・finding に残さない。送り元の IP は部品の行 (既定 3 日で消える) にだけある
- doctor: `endpoint_denied_cost` の行に、B を新しく読むか (signup_burst の `path_sources` に無いソース。読むプロファイルと「1 日に読むのは 1 日分」)、B に行を足すだけか (クエリは増えない) を出す

#### 2-18 の続き: 束の 5xx (ADR 0145)

`endpoint_error_spike` の材料。`checks.endpoint_error_spike.error_statuses` を書いたソース (`endpoint_denied_spike.sources`) だけ、同じ B に束の 5xx の行を足す。書かなければ B は 1 バイトも変わらない。

- **B**: ステータスの条件に `error_statuses` を足す → 拒否の行の印 `parse <ステータス> /^(?<d_m>4)/` と `count(d_m) as d_mark` →
  `fields coalesce(s_mark, 0) * 1000000 * 1000000 + coalesce(d_mark, 0) * 1000000 + signup_hits as rk` (登録を数えないソースは `s_mark` の項なし) → `sort rk desc`
- 決定 (並び): 登録 > 拒否 > 5xx。障害で 5xx の行が増えて上限に当たっても、登録と拒否の行は落ちない。上限に当たった部品に 5xx の行が残っていれば、拒否は欠けていないので
  `endpoint_denied_truncated` に数えず、`endpoint_error_truncated` だけに数える
- 決定 (`alb_own_errors`): alb_access だけ。`app_status` が `-` で `status` が 502・503・504 の行も数える (group by に `status` を足す)。WAF の BLOCK と ALB 自身の 400・500 は数えない
- 日の値 (From は `http_denied`): 2-18 の名前の `denied` を `error` にしたもの。違うのは `endpoint_error_hours` (key = `<ステータス>`) と、`endpoint_error_window_status` (key = `<束>|<HH:MM>|<ステータス>`)
- 決定 (読んだ時の数): 部品ごとに、数えたステータスを書いた印の行 (`e_read`) を 1 つ残し、`endpoint_error_hours` はこの印だけで数える。5xx を数える前に読んだ日を「0 件の平常帯」にしない。
  `error_statuses` に後から足したステータスも、足した後に読んだ時だけを数える
- doctor: 費用の行は `endpoint_denied_cost` のまま (クエリも読む量も増えない)
- doctor の `queries` の検査は、収集が流す B の文 (束の拒否・5xx の行と `rk` の式を含む) をそのまま投げる。登録だけの形を検査すると、足した式を Insights が断っても ok になるため。ほかのクエリも含め、検査する文の集合が収集の流す文の集合と同じことをテストで固定する (結果の値から作る `client_ip`・`waf_listed` と、解釈率が低いときのサンプルは除く)

### 2-19. 送り元ごとの宛先の数 (`http_dest`。D。ADR 0117)

`dest_fanout` (ADR 0117。判定は 7 章の表) の材料。アプリが足す dest の行を、クエリ **D** (`dest_rows`) で時の部品ごとに数え、日の値を作る。例の値は架空。

- アプリの行: `dest op=<入口> h=<鍵付きのハッシュの先頭 16 ビット (16 進の小文字 4 桁)>`。再設定の申し込み・確認メールの再送・ログインの失敗で、宛先の登録の有無に依らず 1 回。
  鍵はアプリだけが持ち、arata はメールアドレスも鍵も持たない (ADR 0117 の 1〜3 節。出し方は `arata help ai dest`)
- 設定: ソースの `request.dest.regex` (名前付きキャプチャ `dest_op`・`dest_h` が必須。`$` で終える。`request.user_id` は要らない) と、
  `checks.dest_fanout` の `sources` (request.dest を書いた request_lines のソースで ip を取り出すもの。`config check` が確かめる)・`ops` (数える入口。sources を書いたら要る。16 まで、`[a-z_]{1,32}`)。
  どちらも既定を持たない (ADR 0014)。決定: 窓は 60 分に固定し、設定に書かせない (窓の始まりは部品の長さの格子で、格子と窓の長さの組み合わせを誤らせないため。0112 と同じ)
- **D**: dest の行の印と 2 つの値の組を前処理に置き (`parse @message /(?<rl_kd>…)$/` → `fields concat(rl_dest_op, " ", rl_dest_h) as rl_dp` → `parse rl_dp /^(?<rl_v_dest><入口> <16 進 4 桁>)$/`)、
  1 段目で要求にまとめ (`count(rl_kd) as rl_dest_lines, count(rl_v_dest) as rl_dests, latest(rl_v_dest) as rl_dest`) →
  `filter rl_dest_lines > 0` → `parse rl_dest /^(?<dest_op>…) (?<dest_h>…)$/` → `stats sum(rl_starts) as d_n by t, ip, dest_op, dest_h, rl_dest_lines, rl_dests` → `sort d_n desc` → `limit 10000`
  - 決定: D は利用者を読まない (actor・auth の行を parse しない)。dest の行の parse は D の前処理にだけ置き、ほかのクエリ (解釈率・A など) の文を変えない
  - 決定: クエリ A に混ぜない (列挙の時に宛先の数だけ行が増え、A の行の上限を取り合う。ADR 0117 の 4 節)
- 決定 (行の分け方。Insights の結果は信用しない入力): 1 つの要求に dest の行が 2 つ以上なら宛先を数えず `dest_multi`。値の形 (入口は `[a-z_]{1,32}`、宛先は 16 進の小文字 4 桁) に
  合わなければ `dest_invalid`。形に合うが `ops` に無い入口は `dest_other_op`。送り元は netip で読める値を正規の形にし、ゾーン付きは捨てる (`FuzzDestRows`)
- 決定 (時の部品): B・C と同じく時の単位で続きから読み、`metric_parts` に (source, `dest_rows`, 部品) で置く。読んだ日と前の日を、部品の行から作り直す。
  **宛先の値は部品の行にだけあり**、部品の保持 (3 日。設定には無い) で消える (raw にも日の値にも書かない)
- 決定 (窓): 60 分の窓を部品の長さ (1 時間か 15 分) の格子の上で滑らせ、窓の中の宛先の値の和集合の大きさを数える (正確。部品をまたいで足せる)。入口はまたいで 1 つに数える
  (同じ宛先への申し込みと再送は 1)。日をまたぐ窓は始まりの日に数え、同じ最大なら早い窓
- 決定 (まとまり): IPv4 の /24・IPv6 の /64 を 2 つ目の系列にし、窓の中の IP が 2 つ以上の窓だけを見る。allowlist の `source_ips`・`shared_sources` (期限内)・中継の出口 (`ip_ranges` の表) の IP は
  まとまりに入れない (IP ごとには数える)。中継の出口を事業者で 1 つにまとめると、正規の利用者の申し込みが 1 つに集まるため (user_multi_source とは逆の向き)。engine が `DestGroup` で渡す
- 日の値 (From は `http_dest`。読んだ日だけ。宛先の値は入れない):
  `dest_hours`・`dest_truncated` (行の上限に当たった部品の数)・`dest_other_op`・`dest_invalid`・`dest_multi`・`dest_dropped` (key なし)、`dest_requests` (key = `<入口>`。`ops` の全部を 0 も出す。行を出し忘れた入口に気づくため)、
  `dest_window_max`・`dest_window_at`・`dest_window_requests` (key = `<ip>`)、`dest_window_op`・`dest_window_op_requests` (key = `<ip>|<入口>`。最大の窓の入口ごとの宛先と要求の数)、
  `dest_group_window_max`・`dest_group_window_at`・`dest_group_window_ips` (key = `<まとまり>`)
  - 決定 (残す送り元): 窓の最大の宛先の数が 2 以上の送り元とまとまりだけを、日ごとに多い順に 200 まで (ふだんの送り元の 1 は残さない。ADR 0117 の 9 節)。
    閾値 (`min_dests`・`group_min_dests`・`shared_min_dests`) は `config check` が 2 以上に限るので、残した値で判定が欠けない
- doctor: 構文の検査 (queries の行) と `QueryCount` に D が入る。`dest_cost` の行に、読むプロファイルと「1 日に読むのは 1 日分」を出す (dest_fanout をどのプロファイルにも入れていなければ「読まれない」)
- 確かめたこと: Insights が D の文 (ゴールデン) を受理した (実データの 1 時間。dest の行がまだ無いので 0 行、読み取りは約 20 MB)
- 未確認 (実データで確かめる): 1 時間の部品の行の数、アプリが 3 つの入口で行を出せるか、送り元ごとの宛先の数の分布 (閾値の見直し。ADR 0117 の「未確認の点」)

### 2-3. ALB のアクセスログから http_access を取る (提案。未実装・未確認)

**ここは提案。** (第 1 段の plain・既定の項目は実環境で確かめた。9 章の「記録の集め方」の決定) 案の比較 (S3 を直接読む、Athena、S3 Select)・費用の見積もり・出典は ADR 0046 (状態: 提案)。実際のログで確かめて採用を決めたら、この節を仕様に書き直す。

目的: nginx のログを CloudWatch Logs に送っていない利用者でも、`http_access` を使うチェック (`login_bruteforce`・`probe_paths`・`endpoint_abuse`) を動かす。
ALB のアクセスログは 1 リクエスト 1 行で ip・method・path・status・ua・処理時間が揃い、アプリにもサーバーにも手を入れずに有効にできる。

今の `alb_access` の前提: cloudwatch-logs のソースの形式プロファイルで、ロググループの `@message` が ALB の従来のアクセスログ (S3 に出るもの) の 1 行そのままであることを前提に
Insights の `parse` で先頭 14 項目を解釈する。S3 は読まない。

**第 1 段 (推奨): ALB から CloudWatch Logs へ配信し、既存のソースで読む。** arata の変更は無いか最小。

```yaml
sources:
  - id: alb_prod
    kind: cloudwatch-logs
    log_group: prod-alb-access      # ALB の配信先に選んだロググループ
    format: alb_access
```

- 利用者の準備: ALB の Integrations タブ (CloudWatch Logs の配信の仕組み。従来のアクセスログの設定とは別) で、アクセスログを CloudWatch Logs へ配信する。
  **形式は plain、項目は既定 (全部)、区切りは空白**にする。項目を選ぶ・区切りを変えると `alb_access` が合わない
- 配信の既定の項目の並びは、従来のログの先頭 34 項目と同じ (API で確認)。ただし plain の行が従来の行と文字の単位で同じか (引用符、`client_port` の形) は**未確認**で、
  実際のログで doctor の解釈率を見て確かめる。違っていたら `alb_access` の `parse` を両方に合うように直す
- json 形式は今の `format: json` では読めない (メソッドとパスが `request_line` の 1 項目にまとまっていて、対応表では分けられない)。json 用の組み込みのプロファイルは今は作らない
- 読み取り専用ロールは変えない。解釈率・`FORMAT_MISMATCH`・doctor・`max_scan_gb` は今のまま効く
- 費用: 利用者側に CloudWatch Logs の取り込み料金 (量に比例) と保管料が出る。量が小さければ小さい (ADR 0046 の見積もり。推測を含む)
- 対象外: ALB の前に CloudFront などのプロキシがある構成 (ログの送信元がプロキシの IP になり、IP ごとの判定ができない)。WebSocket は接続が閉じたときの 1 行だけ

**第 2 段 (取り込み料金を避けたい利用者・量が多い利用者向け): S3 の従来のアクセスログを直接読む。** ソースの種類を 1 つ足し、arata が gzip のファイルを読んで Go で解釈・集計する。名前はどれも仮。

```yaml
sources:
  - id: alb_prod
    kind: s3-access-logs            # 新しい種類 (仮)
    bucket: prod-alb-logs
    prefix: alb                     # ALB のログの設定に書いた接頭辞。無ければ省く
    format: alb_access              # 今ある形式の名前を使う。yields は http_access
    # account_id: "123456789012"    # キーの AWSLogs/<ここ>/。既定は監査対象のアカウント
    # region: ap-northeast-1        # 既定 aws.region
    # load_balancers: ["app.prod-alb.*"]   # 同じ接頭辞に複数の ALB が出るとき、ファイル名の ALB の ID で絞る
    max_download_gb: 2              # 1 回の収集で読んでよい量 (圧縮後。既定 0 = 無制限)。目安は doctor の cost
    # ingest_delay: 10m             # 既定の案。ALB は 5 分おきに配信し、遅れることがある
```

- **保存するもの**: 今の cloudwatch-logs の `http_access` のソースと同じ日次集計 (`sign_in_failures`・`probe_hits`・`probe_paths`・endpoint_abuse の集計・`lines_total`・`lines_matched`) だけ。
  生の行はストアにもディスクにも残さない。User-Agent は読んだ直後にハッシュにし、パスの正規化と伏せ字は今と同じ規則
- **読む範囲**: 窓に重なる UTC の日の 0 時から窓の終わり (+ `ingest_delay` の再走査) まで読み、日次集計を置き換える (ADR 0009・0013 と同じ)。
  「どのファイルまで読んだか」の位置は持たない。遅れて届いたファイルは、その日を読み直すときに入る
- **一覧**: キーは `.../AWSLogs/<アカウント ID>/elasticloadbalancing/<region>/<yyyy>/<mm>/<dd>/` の下にあり、日付は配信日。日 D の行のために D と D+1 のディレクトリを ListObjectsV2 で一覧する。
  行は、ファイル名ではなく行の `time` で UTC の日に振り分け、範囲の外の行は捨てる
- **解釈**: 先頭 14 項目 (`"user_agent"` まで) だけを読む。新しい項目は行の末尾に足されるので、後ろは読まない。対応は今の `alb_access` と同じ
  (`ip` = `client:port` の IP、`status` = `elb_status_code`、`duration` = `target_processing_time`、`method`・`path` = `"request"` の URL からクエリを除いたパス、`ua`)。
  Insights の `parse` と Go の解釈が同じ結果になることをテストで固定する。ログの行は信用できない入力なので、ファズテストを足し、1 行の長さと 1 ファイルの展開後の大きさに上限を置く (ADR 0041)
- **形式の検証**: 解釈率・`FORMAT_MISMATCH`・`FORMAT_DRIFT` は 2-2 と同じ規則。範囲にファイルが 1 つも無いときは `match_rate: null` と WARN
- **上限**: 一覧でサイズが分かるので、読む前に `max_download_gb` と比べる。超えるならそのソースは読まずに失敗とし (code は既存の語彙に合わせて決める)、次回に追いつく (ADR 0038)。
  認証は 1 時間で切れる構成があるので (GitHub Actions、読み取り専用ロールの `MaxSessionDuration`)、時間の上限も置く
- **権限**: `s3:ListBucket` と `s3:GetObject` だけ (読み取り専用。8 章の例外を増やさない)。`deploy/iam/readonly-role.yaml` に、バケットと接頭辞のパラメータを足し、
  その範囲だけを許す文を条件つきで作る (空なら作らない。`Resource: '*'` にしない)。ALB のログのバケットは SSE-S3 だけが使えるので、`kms:Decrypt` は足さない
- **doctor**: `permission` (一覧 1 件と、最新のファイル 1 つの読み取り)、`match_rate` (最新のファイルの先頭 100 行)、`freshness` (最新のファイルが古ければ warn)、
  `cost` (直近 24 時間の一覧からファイル数と圧縮後の量を読まずに測り、GET とデータ転送の概算と `max_download_gb` の推奨値を出す。AWS の外で動かすと転送料が出ることを書く)
- **利用者の準備**: ALB のアクセスログを有効にする (同じリージョンのバケット、`logdelivery.elasticloadbalancing.amazonaws.com` に `s3:PutObject` を許すバケットポリシー、暗号化は SSE-S3)。
  CDK なら `ApplicationLoadBalancer` の `logAccessLogs(bucket, prefix)` (スタックにリージョンの指定が要る)、Copilot なら environment の manifest の `http.public.access_logs`
  (`true` ならバケットも作られる。Copilot 自体はサポート終了が告知されている)。そのうえで読み取り専用ロールのスタックにバケットを渡して更新する
- **対象外**: ALB の前に CloudFront などのプロキシがある構成 (ALB のログの送信元がプロキシの IP になり、IP ごとの判定ができない)。WebSocket は接続が閉じたときの 1 行だけ

## 3. 周期と「重視するデータ」 (複数周期の整理)

複数の周期を持つ、という感覚は同じ。ただし **収集の周期・評価の周期・レポートの周期は別物**として扱う。

| 周期 | 役割 | 重視するデータ | 収集 | 評価 |
|---|---|---|---|---|
| hourly (即時に近い) | 発生そのものが異常な事象の早期検知 | CloudTrail の少数イベント (ルート利用、証跡停止、既知外主体の AssumeRole、秘匿値取得)、GuardDuty High | CloudTrail LookupEvents 1h 分 (安い)、GuardDuty findings | event 型チェックのみ |
| daily | 前兆・試行の発見、平常帯との比較 | IAM 変更、ログイン失敗、探索パス、WAF BLOCK、新規主体 / IP、GuardDuty Medium 以下 | Logs Insights 集計 24h 分、CloudTrail 24h 分 | event 型 + 平常帯比較型 |
| weekly | 設定不備・衛生状態の差分 | 認証情報レポート、Access Analyzer、SG / 公開設定、姿勢チェック、未対応一覧 | IAM / describe 系 | 状態差分型 |
| monthly / quarterly / 任意期間 | 傾向と棚卸し。顧客向け報告 | 期間内の findings 集計、新規主体一覧、日次メトリクスの推移、解消した指摘、既知リストの削除候補 | **収集しない** (ストアから集計) | 集計のみ |

設計上の帰結:

- **チェックは周期を宣言する** (`Cadence: hourly|daily|weekly`)。周期ごとの有効チェックは設定の `profiles` で上書きできる。
- **「新規」の状態はチェック単位で持ち、周期ごとには持たない**。hourly で報告済みの事象は daily では「本日報告済み」欄に回り、二重に鳴らない。
- **収集は必要な最小の粒度で行い、ストアに貯める**。daily のメトリクスが貯まっていれば、monthly はストアだけで作れる。
- hourly は Lambda / cron どちらでも動くが、Logs Insights を hourly で回すのは費用が無駄なので、hourly プロファイルには Insights を使うチェックを入れない。

決定 (ADR 0038): 窓は全ソース共通だが、失敗したソースは stats の `source_covered_to` の位置から次の run で追いつく (`max_catchup` まで)。追いついた run は stats の `catchup_from` と `SOURCE_CATCHUP` の WARN で分かる。集計のソースが遅れたらチェックの窓も広げる。

決定 (ADR 0064。続きだけの収集の 1 段目): ソースの位置はプロファイルをまたいで共有する。

- 位置は、全プロファイルの ok / partial の run のうち、位置を持つ最も新しい run の stats から読む (どの run も前の位置を引き継いで書くので、最新の 1 件に全ソースが揃う)。
  追いつき (ADR 0038) を判断するのは、そのプロファイルが読むソースだけ (hourly から見た daily だけのソースは常に古いので見ない)
- 位置に加えて、そこまで途切れずに読めている始まり `source_covered_from` を持つ。成功したソースは、今回読み始めた所 (再走査を含む) が前の位置以前なら前の始まりを引き継ぎ、
  そうでなければ今回読み始めた所にする。位置が窓の始まりより先にあり、始まりが「窓の始まり − ingest_delay」を覆うソース (CloudTrail・cloudwatch-logs) は、
  **位置から続きだけを読む** (hourly が読み続けた CloudTrail を daily が読み直さない)。覆わない (hourly を始めたばかり・前の版の位置で始まりが無い) なら、今までどおり窓の頭から読む。
  評価の窓 (`window_from`・`window_to`) はプロファイルごとのまま
- CloudTrail (`cloudtrail-lookup`・`cloudtrail-s3`) は、再走査の始まりを**時の頭**に揃えて引き直す。主体の活動の集計を時ごとにして (`metrics_hourly`。5-2)、
  その時の全件で置き換えるため。日の値は時の和で、その日の全件になる (前の版は「最後にその日を引いた run が見た件数」の下限だった)。
  collector は、始まりが途中にある時の集計を出さない (手で範囲を決めた `collect` が、一部だけの値で全件を置き換えない)
- イベント型チェックの「遅れて届いたもの」(ADR 0013) は、**このプロファイルの前回の評価 (前回の ok / partial の run の開始) の後に保存したもの**にする
  (今までは、この run が保存したものだけ)。別のプロファイルの run が先に拾った遅れて届いたイベントも、このプロファイルが 1 回だけ評価する。遡る範囲は窓の始まり − 最大の ingest_delay の時の頭まで。
  初めての run と試しの実行は、今までどおりこの run が保存したもの
- 位置の記録の書式は RFC 3339 (ナノ秒まで)。前の版の秒までの値もそのまま読める

決定 (ADR 0101 の 1 節): 時の部品の長さ `sources[].parts` (`15m` か `1h`。書かなければ `1h`。cloudwatch-logs だけ)。

- 当たるのは時の部品で読むクエリ (A・B・client_mix。2-10・2-11・2-13)。形式の集計 (`collect: hourly`) は 1 時間のまま
  - 決定 (ADR 0190): wafv2 のソースでは、終わっていない時の `waf_lines` と、`waf_collateral` に入口か session を書いた時の `waf_blocks` を、15 分ずつ先に読む。
    別の名前 (`<クエリ>_early`) の部品に置き、時が終わったら足りない 15 分だけを読んで 1 時間の部品 1 つにまとめる。先に出すのは時の値と `hour_minutes` だけ
- 部品の始まり P (UTC の 0・15・30・45 分) ごとに `[P, P + 15m + max_duration)` を問い合わせ、部品の中で始まった要求だけを残す。A と client_mix の時の軸は部品の長さで bin する
  (`bin(15m)`)。日の値は今までどおり時の単位で作る (行の時刻を時に切り捨てて足す)。client_mix の `client_mix_ips` は部品ごとの異なりの最大になる (概数のまま、少なめ)
- `*_hours` (`signup_hours`・`activity_hours`・`client_mix_hours`) は「部品を読んだ時の数」(15 分の部品が 1 つでもあれば 1)
- 切り替え: 1 時間の部品のある時は読み直さない。15 分の部品のある時を 1 時間で読むときは、欠けている 15 分の部品だけを 15 分で埋める。同じ時間に 2 つの形を置かない (ストアが `ErrPartOverlap` で拒む)
- doctor の `*_cost` の行に、部品の長さと 1 日の本数 (24 か 96)

決定 (ADR 0065): cloudwatch-logs の `collect: hourly` (時の単位で続きだけを読む)。

- 集計のクエリの軸を `bin(1d)` から `bin(1h)` にし、[位置の時, (今 − ingest_delay) を切り捨てた時) だけを読む。終わっていない時は読まない。
  同じ時を 2 度読まないので、1 日に読む量は「本数 × 1 日分」で実行の時刻にも間隔にも依らない (今の読み方は、6 時間ごとに回すと同じ日を 4 回読む)
- クエリが返した行を時ごとに `metric_parts` に残し、日の値はその日の全部の時の行を今までの振り分けに通して作る。振り分けは同じ組の行の件数を足し、
  IP は集合で取るので、1 日分を 1 本で引いたときと同じ値になる (同値のゴールデン `equiv_waf.golden`・`equiv_http.golden` を、時の単位で 3 回に分けて読んだ結果と突き合わせて固定)
- 時の単位で読み始める日に 0 時からの部分の行が無ければ、その日の頭から読む (移った日の値を一部だけの値で置き換えない)
- 位置は読み終えた時 (「今 − ingest_delay」を切り捨てた時)。プロファイルの run はいつも位置から読み、窓の始まりより 1 時間 + ingest_delay までの遅れは遅れにしない。
  読む時が無ければ (前の収集から 1 時間たっていない) 何も読まず、位置も変えない。log_hygiene だけを読む run (weekly) も位置を変えない
- レート (`waf_ip_rate_p50`・`p99`・`max`) は 2 段目を「5 分あたりの件数 n の度数」(`stats count(*) as k by acl, grp, n`) にして時ごとに引き、日の度数を足して
  Go で分位数 (最も近い順位) を取る。Insights の `pct` は近似なので、値が少し変わる (Release の本文に書く。report.json の型と schema_version は変わらない)
- 時ごとの sign-in の失敗の和を `sign_in_failures_hourly` (`metrics_hourly`、key なし) に書く (速報 `sign_in_failure_spike` の材料。ADR 0066)
- 決定 (実データで直した。2026-11-15): 時の単位で読むソースは、**初めから 1 時間ずつクエリを流し、各時を 1 回だけ読む**。行数の上限 (10,000) に当たっても範囲を割らない。
  上限に当たった時は、クエリの sort desc + limit で件数の多い組が残るので、その metric を truncated (下限。`AGGREGATE_TRUNCATED`) にする。
  大きなアカウントの WAF (1 日約 4.5 GB) で、位置の無い 1 回目に 36 時間を 1 本で流してから 18・9・4・2 時間と割り、2 時間でも上限に当たって、読み取りが押し上げられたため
- `max_collect` (ADR 0064) は `collect: hourly` の cloudwatch-logs にも効く。collector が、日の頭からの読み直しを含めて、古い側から決めた時間の分だけ読み、
  位置をそこまで進める (`SOURCE_COLLECT_LIMITED`、partial)。位置の無い 1 回目が大きいとき (WAF で 30 GB を超えるなど) に使う
- 読み終わりは、窓の終わりと「今 − ingest_delay」の早い方を時に切り捨てたもの (`max_collect` で止めた古い時は、取り込みの遅れを待たない)
- 記録 (ADR 0031 の分割と読み取り量。今の利用者への影響): 日の頭から読む読み方 (`collect: hourly` を書かないソース) は、行数の上限に当たると範囲を時に揃えて半分に割って
  **引き直す**。割る前の 1 本も範囲の全部を読んでいるので、割るたびに読み取りが増える (1 段割るごとに、その範囲をもう一度読む)。ADR 0031 の
  「分けて流してもスキャン量は増えない」は、分けたクエリどうしの和の話で、上限に当たった最初の 1 本の分は増える。大きなアカウントの WAF の daily は、
  この引き直しで 1 回に約 31.8 GB を読んだ (v0.16.0、max_scan_gb 30 で QUERY_LIMIT)。`collect: hourly` にすると、この引き直しは無くなる
- 対象外: `request_lines` (request_id で行をまとめるので、時の境目をまたぐリクエストが割れる)、`text` (日次の集計が無い)。endpoint_abuse の時間幅は 1 時間を割り切る値に限る
- `arata collect --incremental` は `collect: hourly` のソースも集める (日の頭から読み直すソースは集めない)
- 決定 (ADR 0096): 解釈率は日ごとに判定し、新しい日だけが崩れたときは前の日の値でチェックを評価する (2-2 の解釈率の決定)。
  前の版は「範囲の始まりの日の頭から」の行で判定したので、毎時の収集が前の日を読み終えた後の daily は新しい日の 1 時間だけで判定し、下回るとソースの失敗として
  前の日のチェックまで skip した。崩れが続く間の読み取りは新しい時の分だけ (前の版は、位置が止まった日の頭から毎時読み直し、1 時間ずつ増えた)
- 既定にする道筋: 最初の版はソースごとの opt-in。実データで日の値が同じこと (レート以外) と読み取り量を確かめた後の版で既定にし、`collect` の項目を要らなくする。
  そのとき `collect --incremental` の「CloudTrail と collect: hourly の cloudwatch-logs だけ」という区別も無くし、利用者が決めるのは収集の間隔だけにする (オーナーの意向)。
  request_lines は時の単位にできないので、その形式だけは日の頭から読む読み方が残る (種類で違いが残る唯一の理由)

決定 (ADR 0064。続きだけの収集の 2 段目): `arata collect --incremental` と `max_collect`。

- `collect --incremental` は評価も報告もしない (aratam は送らない)。全プロファイルが要る CloudTrail のソース (`cloudtrail-lookup`・`cloudtrail-s3`・
  `cloudtrail-unused-regions`) の続きだけを、共有の位置から集めて位置を進める (runs の profile は `collect-incremental`)。位置が無いソースは、そのソースを要る
  プロファイルの最も長い窓の分。遅れがそのプロファイルの最も長い `max_catchup` を超えたら、超えた分は諦めて `SOURCE_CATCHUP_TRUNCATED`。`--window`・`--source` とは一緒に使えない
- cloudwatch-logs は `collect: hourly` のソースだけを集める (ADR 0065)。日の頭から読み直すソースを短い間隔で回すと、読み取り (費用) が増えるため。
  行き着く先は、ソースの種類を問わず 1 つの収集の間隔で全部を集め、利用者が決めるのはその間隔だけ (オーナーの意向。2026-11-15)。そのときに CloudTrail だけという区別も無くす
- `sources[].max_collect` (CloudTrail の種類だけ。1h 以上。書かなければ上限なし): 1 回の収集でそのソースが集める範囲 (読み始めから) の上限。超えたら上限まで集めて位置を
  そこまで進め、`SOURCE_COLLECT_LIMITED` の WARN、run は partial (終了コード 3)。プロファイルの run でも同じ上限が効き、止めた時刻より後の記録が報告に入っていないことを
  `coverage.notes` に書く。資格情報が 1 時間で切れる環境 (GitHub Actions の役割の連鎖) で、止まった後の追いつきが毎回途中で失敗し続けないため
- ADR 0064 の「途中で失敗したソースも、古い側から取れた所まで位置を進める (LookupEvents を古い順に区切って引く)」は、まだ入れていない。
  区切って引くと空の区切りの呼び出しが増え (2 TPS)、追いつきが資格情報の期限で失敗し続ける問題は `max_collect` で先に防げるため。実データで要ると分かってから入れる

決定 (実行が遅れた時の窓): `run` の窓は通常 `[now - window, now)` だが、同じ profile の直近の ok / partial な run があれば
From = min(now - window, 前回の window_to) として、cron の遅延・欠落で空いた期間を取りこぼさない。追いつきは `profiles.<name>.max_catchup` (既定 7d) まで。
超えた分は諦めて From = now - max_catchup とし、`RUN_MISSED` のログに `gap` と `covered_from`、`truncated: true` を添える。
失敗した run (status=failed) は前回として数えない。前回から周期の 2 倍以上空いた場合も `RUN_MISSED` を警告する (追いつけた場合は `truncated: false`)。
`init` のベースライン収集の窓は `init --window` (既定 7d)。

決定 (試しの実行。ADR 0049): `run --dry-run [--window <期間>]` は、定時の前に「いま流したら何が出るか」を見るための実行。**ストアに何も書かない。**

- ストアを一時ディレクトリへ複製し (dir:// は SQLite と残っていれば `-wal` を写す。s3:// は SQLite だけを取得する)、その上でふだんと同じ収集と評価を行い、複製を捨てる。
  raw・SQLite (findings / principals / metrics / runs)・S3 への Commit のどれも行わない。出た finding は報告済みにならず、`window_to` も進まない。
  次の定時の実行は、試しの実行が無かったときと同じ報告を出す (テストで、実行の前後のストアの全ファイル・S3 の全オブジェクトが同じことを固定)
- 窓は `[now - window, now)` (`--window` を省くとプロファイルの `window`)。上の「前回の window_to からの追いつき」も、失敗したソースの追いつき (ADR 0038) もせず、
  `RUN_MISSED` も出さない。`ingest_delay` の再走査は同じ。`--window` は `--dry-run` のときだけ使える (無しで渡すと `CONFIG_INVALID`。ストアを開く前に止まる)
- 判定はストアの今の状態に対して行う (定時の実行の結果の先取り)。再発と「本日報告済み」の境界は、試しの窓の始まりと、いま定時の実行を流したときの窓の始まりの早いほう
  (試しの窓の始まりを境界にすると、続いている事象が「再発」と出る)
- dir:// のロックは複製する間だけ取る (書き込み中の実行がいれば `STORE_LOCKED`)。複製の後は放すので、試しの収集の間も定時の実行は動ける。s3:// は取らない (5-5)
- レポートは `dry_run: true` と、見た範囲が定時の実行より狭いときの `coverage.notes` を持つ (8 章)。aratam はこの報告を送らない (`docs/aratam.md` 2 章)
- 日次集計を使うチェックは窓に重なる UTC の日だけを評価するので、短い窓では定時の実行なら評価する日 (前日など) が抜ける。当日の集計は日の頭から引き直すので欠けない。
  抜けた日は `coverage.notes` に出す

決定 (記録の遅延と再走査。ADR 0013): CloudTrail はイベントの記録まで通常 5〜15 分、CloudWatch Logs は取り込みに数分遅れる。
窓の終わり To は now のまま記録し (次回の From になる)、**各ソースの収集範囲は `[From - ingest_delay, To)`** とする (前回の窓の末尾を遅延分だけ再走査する)。
`sources[].ingest_delay` は ParseDuration 形式で、既定は cloudtrail-lookup・cloudtrail-s3 = 15m、cloudwatch-logs = 5m (`0` で再走査しない)。
決定 (ADR 0041): `d` (日) で書ける上限は time.Duration に収まる日数 (約 292 年)。超える値は桁あふれで別の長さになる (`213504d` が 25 分になった) ので、エラーにする (aratam の `max_age` も同じ)。

- events は event_id で重複を排除し、最初に収集した run の時刻を `collected_at` に残す (再走査で同じイベントが来ても変わらない)。
- イベント型チェック (root_usage / unknown_assume_role / iam_changes) は `[From, To)` に加えて、`[From - 最大の ingest_delay, From)` のうち
  **今回の収集で初めて保存したもの** (遅れて届いたもの) を評価する (ADR 0064 で「このプロファイルの前回の評価の後に保存したもの」に広げた。3 章の上の決定)。重なり区間の収集済みイベントは前回評価済みなので含めない
  (件数の水増しと、resolve 済みの事象の再報告を防ぐ)。
- recurred の境界は再走査を含まない本来の From (4-2)。前回の run で観測した事象が再走査で recurred になることは無い。
- principal_seen の件数 (`principal_ips.count`) は `[From, To)` の分だけを足す。重なり区間の件数は (arn, ip) の行を初めて作るときだけ足す
  (前回まで一度も数えていないことが確かなため)。主体の初出・最終観測 (principals) と新規主体の判定には重なり区間も使う。
- metrics (日次集計) は日の頭から引き直して置き換えるので、再走査が日をまたぐと前日分も丸 1 日で置き換わる。アプリ層チェックの評価は日単位なので窓は広げない。
- 決定 (ADR 0147): 日の値を読む hourly のチェックは、評価する日を `hourlyDates` で決め、いつも前の日も評価する (前の日の終わりの時は次の日の run が収集するため。
  ソースだけの失敗・run の抜けや遅れ・別のプロファイルが先に読んだ場合も、次の hourly の run が評価する)。時の部品の読みは、前の日に部品が 1 つでもあれば、その日の欠けた時も埋める。
  二重に知らせないのは差分判定 (開いている finding は still_open、resolve 済みで証拠が覆われれば settled)。resolve 済みの前の日の finding は、毎回 `summary.settled_seen` に数えられる。
  前の日の注記 (coverage.notes) は出さない。24 時間を超えて遅れた前の日の時は日次が知らせる。`windowDates` で日を決める hourly のチェックはテストが落とす (今は全部の hourly のチェックが `hourlyDates` を使う)
- `init` のチャンクは取り込み済みの過去の日を続けて引くので再走査しない。窓の終わり (init の実行時刻) 側の遅れたイベントは、次の run の再走査が拾う
  (ベースラインではなく unknown として入るので、init 直前の主体が new_principal になることがある)。`collect` も再走査しない。
- 代替案の「To を now - ingest_delay にずらす」は採らない (hourly の検知が常に遅延分遅れる。ADR 0013)。

決定 (init の分割と再開。ADR 0011): init の窓は UTC の日の境界で区切り、古い順に 1 日ずつ収集する。1 日終わるごとに `runs` (profile=init) の `stats` に
`chunks_done` / `chunks_total` / `done_until` を書く。どれかのソースが失敗した日、または中断 (SIGINT / SIGTERM) で止まり (status=partial、終了コード 3)、
`init --resume` は `done_until` (失敗した日の頭) から再開時点までを引く。完了した init に `--resume` しても何もしない。未完了の init があるのに `--resume` なしで init すると、警告して最初からやり直す。

決定 (プロファイルと収集するソース): `run` はプロファイルのチェックが必要とするレコードを出すソースだけを引く。hourly に `http_access` / `waf_action` を使うチェックを入れなければ Logs Insights は回らない。
`init` と `collect` は全ソースを引く。

決定 (日次集計の日): 日次集計 (metrics) の日は **UTC** の日 (`bin(1d)` が UTC で切るため)。report.md では日付に `(UTC)` を付ける。
集計クエリは窓に重なる UTC 日の 0 時から窓の終わりまでを引き、同じ日の値は置き換える (5-2)。例えば daily を 07:00 JST (22:00 UTC) に回すと、
窓は前日 22:00 〜 当日 22:00 UTC だが、問い合わせは前日 0:00 UTC からになり、前日分は丸 1 日の値で置き換わる。当日分は途中までの値で、翌日の run が丸 1 日分で置き換える。

```yaml
profiles:
  hourly: { window: 1h,  checks: [root_usage, unknown_assume_role, oidc_assume_role] }
  daily:  { window: 24h, checks: [default-daily] }            # Cadence=daily のチェック全部
  weekly: { window: 7d,  checks: [default-weekly] }
```

決定 (既定は雛形として書き出す。ADR 0014):
- エンジンは実行時に暗黙の既定のプロファイルを持たない。`profiles` は必須で、**実行されるのは設定に書いたチェックだけ**。
  推奨の設定は `arata config init [--out PATH] [--force]` が雛形として書き出す。雛形は全プロファイル (hourly / fast / daily / weekly。その周期のチェックが無い版ではコメントで示す。fast は周期でなく名前で 4 つを選ぶ。ADR 0101 の 3 節)・
  全チェック・各チェックの既定パラメータをすべてコメント付きで明示し、`default-*` の省略記法は使わない。sources は cloudtrail-lookup を有効にし、cloudwatch-logs はコメントの例で示す。
  daily には hourly のチェックも入れる (hourly を回さない運用でも拾える。両方回しても hourly で報告済みの事象は already_reported に回る)。
- 雛形のチェック一覧は Registry、パラメータの既定値は `config.DefaultChecks()`、保持期間は `config.DefaultRetention` から生成する (手書きの一覧とずれない)。
  雛形の出力はゴールデンで固定し、「雛形をそのまま Load して Validate が通る」「雛形の checks: が DefaultChecks と一致する」「全チェックがどれかのプロファイルに入る」をテストで保証する。
- `default-<cadence>` の省略記法は手書きの設定のために残す (後方互換)。ただし版が上がって増えたチェックが黙って入るので、雛形では使わない。
- `arata config init --diff` は現在の設定と最新の雛形の差分を出す: どのプロファイルにも入っていないチェック (`unused_check`)、
  プロファイルに書かれているがこの版に無いチェック (`unknown_check`)、雛形にあって設定に無いプロファイル (`missing_profile`)、
  `checks:` に書いた値がこの版の既定値と違うパラメータ (`param_changed`)、雛形が書くのに設定のそのチェックの節に無いパラメータ (`missing_param`)、
  雛形が必ず書くのに設定に無いキー (`missing_key`。`audit_account`。ADR 0045)、arata が知らないキー (`unknown_key`)。設定は Load せずに緩く読む (未知のキーで読めない設定にも使える)。
  決定 (2026-11-20。以前の「`checks:` に書いていないパラメータは差分にしない」を置き換え): 版を上げて増えた既定値 (例: `secret_access.bulk_exempt_within`) は、
  既存の設定のままでは見えないまま効く (ADR 0014 の「新しい既定値は `config init --diff` で見える」を満たさない)。そこで、設定にそのチェックの節があり、
  どれかのプロファイルで動くチェックについて、雛形が書くのに節に無いパラメータを `missing_param` (`template` に雛形の値) で出す。
  節ごと書いていないチェックは全部を既定値に任せているので出さない (手書きの短い設定で全パラメータが並ぶのを避ける。却下: 節の有無によらず全部を出す)。
  `config-diff` のスキーマは `kind` の値が 1 つ増えるだけで、項目と型は変わらない (互換。ADR 0054)
- 決定 (ADR 0045): `arata config init` は **監査する側のアカウント** を `--audit-account` で必ず選ばせる (既定は無い。無ければ 2 つの選択肢を示して `CONFIG_INVALID`)。
  - `--audit-account <12 桁の ID>`: 別のアカウントのロールが、監査対象の読み取り専用ロールを引き受けて監査する。設定に `audit_account: "<ID>"` を書き、
    既知リスト (`--out` と同じ場所の `allowlist.yaml`) の `principals` に `account: "<ID>"` を note つきで書く。ロール側の CloudTrail には呼び出し元の
    アカウント ID しか残らないので `account:` で書く。既にある既知リストには approve と同じ差し込み (ADR 0010) で末尾に足し、同じ項目があれば足さない。
    `approved_at` は今日 (UTC)。`approved_by` は `--by` を付けたときだけ (init は承認者を知らない。OS のユーザー名を既定にしない)。
    `dynamic_source` は書かない (principal_new_source が見るのは IAM ユーザーとロールで、外部アカウントそのものは対象でない)。`--out -` では既知リストを書かず、足す項目を標準エラーに出す
  - `--audit-account none`: 外から監査しない (同じアカウントの中で動かす・手元の認証で直接動かす)。設定に `audit_account: none` を書き、既知リストには書かない
  - `audit_account` は判定に使わない。承認は既知リストだけが持つ。`config check` と `doctor` が食い違いを確かめる: ID を書いたのに期限内の `account:` の項目が
    既知リストに無ければ ng。`doctor` はさらに、その ID が監査対象のアカウントそのもの (`sts:GetCallerIdentity`) なら ng (`account:` が自アカウントの全主体を承認してしまう)
  - `audit_account` が無い・空の設定は誤り (ADR 0188。前は警告だけだった)。設定を読むどのコマンドも止まる。`config init --diff` だけは止めずに `missing_key` で知らせる。
    ID と既知リストの食い違いは、`config check` が ng にし、run は止めない (`config check` の規則は run / doctor の起動時の検証と同じ、という ADR 0042 の原則の例外)
- 決定 (ADR 0042): `arata config check` は、設定とそれが指す allowlist.yaml の形を **オフラインで** 検査する (AWS にもストアにも繋がず、認証も要らない)。
  PR の CI で allowlist.yaml の書き間違いをマージの前に止めるためのもの。規則は run / doctor が起動時にする検証そのもの
  (`config.Load`、`allowlist.Parse`、profiles のチェック名は `engine.UnknownChecks`) で、check のための規則は足さない。check が通した設定は run でも読め、逆も同じ。
  - `config init --diff` との関係: 目的が違うので両方を残す。`--diff` は「この版の雛形との差」を見る道具で、読めない設定にも使えるよう緩く読み、
    差があっても終了コードは 0 (差は誤りではない)。`check` は「この設定で run が起動するか」を見る門で、厳密に読み、誤りがあれば終了コード 2。
    未知のキーと未知のチェック名は両方に出る (`--diff` では直し方を探す手がかり、`check` では止める理由)。
    入っていないチェックや既定値との差は `check` では見ない (誤りではないので、PR を止めない)
  - 出力は 1 行 1 件の `ok` / `warn` / `ng` / `skip` で、分かるときは「ファイル:行」を添える。allowlist の項目のエラーは項目の行、YAML の構文と型のエラーは yaml の示す行。
    設定の値の検証 (必須項目など) は行を持たない。`ng` があれば終了コード 2 (設定エラーの慣例。標準エラーにも `CONFIG_INVALID`)、`warn` だけなら 0
  - allowlist の同じ主体の重複は `warn`。run は重複を受け付ける (`expected_denied` は項目ごとに書けて和で判定する。6-1) のでエラーにすると規則が食い違う。
    ただし `expires`・`tags`・`dynamic_source` は 1 つの項目のものしか使われないので、片方だけ直した誤りに気づけるよう知らせる
  - allowlist.yaml が無いのも `warn` (run は空として動く。init の直後)。設定が読めないときは allowlist の場所が決まらないので `skip` と出す
  - 権限・ロググループ・ログの形式は見ない (`doctor` の仕事で、AWS に問い合わせる)
  - 決定 (ADR 0139): 書いてあるが読み込みが使わない行 (キーが null の行、ソースの kind が読まない項目。対応は `Source` の型のタグ `kinds`) は、行ごとに `warn`
    (`code: CONFIG_IGNORED`・`line`・`key`)。arata.yaml と allowlist.yaml の両方。`run` / `evaluate` は WARN を 1 行 (`keys`)。終了コードは変えない (段 A。誤りに上げるかは別に決める)
- `arata profiles [--format table|json]` は、プロファイルごとに実際に走るチェック (省略記法は展開済み、`via` に explicit / default-<cadence>) と、
  そのチェックのパラメータの値と由来 (`checks:` / 既定値。スキーマの版 2。ADR 0153 で `overrides` が無くなった) を出す。どのプロファイルにも入っていないチェックも示す。
- どのプロファイルにも入っていないチェックがあれば、`run` / `evaluate` は標準エラーに WARN (`code: CHECK_UNUSED`、`checks` に名前) を出し、`doctor` は表に warn 行を出す。終了コードは変えない。
- 決定 (ADR 0118): プロファイルに入っているが、設定のせいで何も見ないチェック (idle) は、黙って 0 件にしない。idle は (a) 設定が空で何も見ない (`checks.Disabler`。
  `endpoint_abuse` の `endpoints` が空、`log_hygiene` の `sources` が空など)、(b) 要る記録 (`Needs`、保存済みの集計だけを読むものは `StoredNeeds`) を出すソースが設定に 1 つも無い、のどちらか。
  設定だけで決まり、判定は engine の `IdleChecks` の 1 か所 (要る記録は各チェックの `Needs` で、logs.md の表も同じ所から作る)。
  `config check` は warn の行 (`item: check`・`code: CHECK_IDLE`・`check`・`profiles`) を、`doctor` は `CHECK_IDLE` の warn 行を出す。
  `run` / `evaluate` は idle のチェックを skip し、`coverage.checks_skipped[]` に `cause: idle` を付け、WARN を 1 行 (`code: CHECK_IDLE`、`profile`、`checks` に名前) 出す。
  終了コードはどれも変えない (雛形のまま置いている設定もある)。`checks_skipped[].cause` はほかに `failed` (要る記録を出すソースがこの回失敗)・
  `unavailable` (collector が取れないと報告。GuardDuty が無効など)・`not_collected` (出すソースは設定にあるが、この回の run では読まなかった)
- 決定 (ADR 0118 の 2 節): 材料が 0 (何も見ていない) を、指摘が 0 (平常) と区別する。材料を数えられるチェック (`checks.InputCounter`) は、
  http_access のソースを収集した UTC の日 (`lines_total` のある日) ごとに、材料の日次集計の和を返す (IP ごとの値で、下限で間引かないので和は行数)。
  材料は `login_bruteforce` = `sign_in_failures`、`probe_paths` = `probe_hits`、`rate_limited_ip` = `rate_limited`、`endpoint_abuse` = `endpoint_abuse_count`。
  走ったチェックについて report.json の `coverage.inputs[]` (`check`・`metric`・`count` = 窓に重なる日の和・`collected_days`・`zero_days`) を出す。
  `zero_days` は窓の終わりの日から遡って、収集した日で材料が 0 の日が続いた数 (7 で止め、収集していない日で途切れる)。7 なら WARN を 1 行
  (`code: CHECK_NO_INPUT`、`profile`、`checks`)。日数は規則で固定 (設定にしない)。導入の直後 (収集した日が 7 日に満たない) は出ない。
  CloudTrail のチェックのように 0 が平常そのものの材料は数えない。終了コードは変えない
- 決定 (ADR 0153): **チェックのパラメータは、どのプロファイルでも同じ値** (全体の `checks:`)。周期ごとの上書き (`profiles.<name>.overrides`) は無い。書いたら CONFIG_INVALID
  (「検査の値は `checks:` に書く。周期で変えられるのは checks・window・min_severity など」と案内)。
  値を継ぐ層は「検査の値 (`checks:` に書いた値か既定値) → その検査の行 (口ごとの上書き)」の 2 つだけにする。周期で絞りたいときは、検査の値は 1 つにして、`min_severity` (ADR 0082) で絞る。
  集計条件 (口・ステータス・ソースなど) を周期ごとに変えられないのは前からの決まり: Logs Insights の集計クエリに使われ、metrics は (date, source, metric, key) で
  全プロファイル共有・置き換え保存なので、プロファイルごとに変えると交互に別条件の値で上書きして平常帯が壊れる。
- 決定 (ADR 0153): **アプリの口 (メソッドとパス) は、最上位の `endpoints:` に名前を付けて 1 回だけ書き、検査は名前で引く。** 束は `endpoint_groups:` (口の名前の一覧)。
  - 口の定義は `methods` (アプリのログに出るメソッド。書かなければ全部)・`front_methods` (手前のログ (nginx・ALB・WAF) で見えるメソッド。フォームの更新・削除は手前では POST)・
    `paths` (glob の全体一致。`*` は 1 区間か区間の一部、`**` は 0 区間以上、`:id` は数字か UUID)・`any_extension`。線・重大度・除外・ソースは書けない
  - 検査の行は、名前だけか `{ use: 名前か名前の並び, 上書き… }`。`use: [a, b]` は別々に同じ扱いで、束はまとめて 1 つ。貯めた値の鍵と表示は、行に書いた名前
  - 1 つの要求は、上から最初に当たった 1 行だけ。上の行で使った口は、下の束から除く。全部に当たる口 (`/**`) を最後の行に置ける
  - 誤り: 無い名前、口と束の名前の重なり、束の中の束、同じメソッドとパスの二重の定義、前の行に全部隠れた行 (言い切れる形だけ)、書けない上書き、
    どこからも使われない口・束、古い書き方 (新しい書き方を案内する)。`endpoint_abuse` の重なる 2 行も誤りにせず、上から最初の 1 行に数える (今までは両方で数えていた)。
    `endpoint_abuse`・`endpoint_denied_spike` の 1 行には、メソッドの組の違う口と `any_extension` の口を入れられる (行を、メソッドの組ごとの部分の並びで持つ。
    部分が 1 つの行のクエリの文は変わらない)
  - 手前のソースを読む検査は `methods` + `front_methods` で当て、アプリのログを読む検査 (`write_repeat`・`after_reset`・`passed_exempt`) は `methods` だけで当てる。
    見え方は形式で決まり (`nginx_access`・`alb_access`・`wafv2` は手前、`request_lines` はアプリ)、`json`・`regex` は `sources[].method_view` に書く
  - `any_extension` の口は、広げると見逃す側 (`flow.request`・`flow.link`・`passed_exempt`) では使えない
  - 既定の口は無い (ADR 0014)。`login_bruteforce.endpoints` を書かなければ sign-in を数えず、チェックは idle (CHECK_IDLE)。雛形は口 `login` とその行を書く
  - 作り: 読み込み (`config.Load`) が、行の名前を内部の形 (パスとメソッドの並び) に開く (`internal/config/endpoints.go`・`endpoints_checks.go`)。収集と判定は内部の形だけを読むので、
    同じ意味の新旧の設定から、クエリの文は 1 文字も変わらない (`internal/collect/cwlogs/endpoints_form_test.go` が、前の版で作った文と比べる)
  - `arata config show endpoints [--format text|json]` は、口ごと・検査ごとの行と最終の値、値を書いた場所 (`endpoint`・`group`・`checks`・`default`)、
    どの行にも書いていない口の扱い (`write_repeat` は検査の値で数える、ほかは数えない) を出す。json のスキーマは `arata-config-endpoints`。
    口を引く検査ごとに、読むソースとそのソースが出す種類も出す (`check_sources`。`sources` を書かず自動で選ばれたものは `auto: true`。ADR 0154)
  - 平常帯: `endpoint_abuse`・`endpoint_denied_spike`・`endpoint_error_spike` の値の鍵は行の名前。名前を変える・束にまとめる・束から出すと、その名前の平常帯は 0 から始まる。
    `write_repeat` の鍵はログから作った口のままなので、行を書き換えても続く

## 4. 全体構成

```
arata run --profile daily
  ├ collect   : sources ごとに AWS から取得 → 正規化レコード / 集計 → JSONL 追記 + SQLite 反映
  ├ evaluate  : checks を走らせ observations を作り、findings テーブルと突合 → new / changed / resolved / still_open
  ├ report    : report.json + report.md を出力 (stdout または --out)
  └ prune     : retention に従い削除 (**まだ無い**。5-3)
```

### 4-1. Go パッケージ構成

```
cmd/arata/                 CLI (標準の flag の上の小さなコマンド層 internal/subcmd。ADR 0019。決定: aratam と共有するため internal/ に移した)
cmd/aratam/                LLM 要約と通知 (arata の出力だけを読む別コマンド。docs/aratam.md、ADR 0018)
cmd/arata-lambda/          Lambda ハンドラ (同じ internal を呼ぶ。runtime provided.al2023, arm64)
internal/config/              YAML 読み込み・検証・既定値
internal/scaffold/            設定の雛形 (config init) と雛形との差分 (決定: config と checks の両方を使うので別パッケージ)
internal/repoinit/            監査を回すリポジトリの一式 (repo init) と、今ある一式との差分、一式と GitHub の設定の検査 (repo check)。雛形 (templates/) を埋め込む (9 章、ADR 0059・0060)
internal/aratamscaffold/      aratam の設定の雛形の本文 (標準ライブラリだけ。aratam config init と arata repo init が使う。ADR 0059)
internal/store/               Store インターフェース、sqlite 実装、jsonl 書き出し、backend (dir / s3)
internal/collect/             Collector インターフェース
    cloudtrail/               LookupEvents / CloudWatch Logs 配信版
    cwlogs/                   Logs Insights 実行、形式プロファイル (クエリテンプレート)
    guardduty/ iam/ accessanalyzer/ posture/ (ec2 SG, s3 public, rds public, cloudtrail status ...)
                              決定: Step 3 では 4 つを account/ にまとめた (同じ形の小さな collector で SDK クライアントの束を共有する。ADR 0015)
internal/record/              正規化レコード型 (http_access, http_user, waf_action, trail_event, principal_seen, metric, posture_item)
internal/checks/              Check インターフェースと各チェック (1 ファイル 1 チェック)
internal/allowlist/           既知リストの読み書き (approve / expire)
internal/report/              JSON / Markdown 生成、期間集計 (period.go)。決定: report.json の型は標準ライブラリだけに依存する report/schema に置く (aratam と共有。ADR 0018)
tools/agegate/                CI 用の依存の age-gate (エンジンには入らない小さな main。決定: internal/ ではなく tools/ に置く。ADR 0017)
tools/actionsgate/            CI 用の Actions の検査 (SHA 固定・版の一致・7 日待機。ADR 0035)
tools/wordscan/               CI 用の禁止語の検査 (語の一覧は secrets から読む。ADR 0036)
docs/ai/*.md                  LLM 向けの使い方。embed でバイナリに入り `arata help ai [report|approve|runtime|onboarding|logs|playbook <check>|threats <id>]` で出る (決定: skills/ の同梱は取りやめ。ADR 0012)
deploy/iam/readonly-role.yaml 顧客に配る読み取りロール + Roles Anywhere 用信頼ポリシーの CloudFormation (決定: 信頼先は AWS の主体と Roles Anywhere のトラストアンカーをパラメータで受ける。action は collector の一覧と Go のテストで一致させる。ADR 0020)
deploy/sandbox/               試験環境 (sandbox = arata の試験用に条件を整えた開発用アカウント上の環境) の CDK (TypeScript)。Go モジュールとは独立。readonly-role.yaml を CfnInclude で取り込む (ADR 0020)
deploy/lambda/                Lambda 配備用 CDK or SAM テンプレート (S3 ストア、別アカウント推奨)
```

### 4-2. 主要インターフェース

```go
type Collector interface {
    ID() string
    Collect(ctx context.Context, w Window, sink RecordSink) error
}

type Check interface {
    Name() string
    Cadence() Cadence                // hourly / daily / weekly
    Mode() Mode                      // event / state (決定: 下記)
    Needs() []record.Kind            // 必要な正規化レコード
    Evaluate(ctx context.Context, q store.Query, w Window, al *allowlist.List) ([]Observation, error)
}

type Observation struct {
    Check       string
    Key         string            // 同一事象の識別子 (例: principalARN, ip, findingID, "sg-xxxx/0.0.0.0/0")
    Severity    Severity          // critical / high / medium / low / info
    Summary     string
    Fingerprint string            // changed 判定に使う安定した要素 (決定: 下記)
    Data        map[string]any    // 根拠 (件数、時刻、ARN など。個人特定値は入れない)
}
```

差分判定はエンジン共通部で行う。`(Check, Key)` で findings テーブルを引き、無ければ **new**、あって Data が変わっていれば **changed**、
前回あって今回無ければ **resolved**、同じなら **still_open**。チェック側は「今の観測」を返すだけで、履歴を意識しない。

決定 (差分判定の詳細):
- `Mode()` を追加。`event` (root_usage / iam_changes / unknown_assume_role など、窓内の事象を報告するもの) と `state` (new_principal / posture / credential_hygiene など、現在の状態を報告するもの)。
- `Fingerprint` が空でなければ changed 判定は Fingerprint の比較のみ (空なら Data 全体を比較)。イベント型は重大度 + 送信元 IP 集合 (+ 対象) のような安定した要素だけを Fingerprint に入れ、count / first_time / last_time は Data に残す。
- `event` の finding は窓内に観測されなくても resolved にせず open のまま沈黙する (レポートの still_open にも出さない)。前回の窓より前が last_seen の finding が再観測されたら **recurred** として報告し Data を更新する。`state` は従来どおり未観測で resolved。
- resolved だった finding が再観測されたら new。acked は再報告しない。snoozed は期日を過ぎた再観測で new として再報告する。
  (event 型は ADR 0103 で次の「証拠」の規則に置き換えた。state 型はこのまま)
- 決定 (ADR 0103。schema 12): 観測ごとに **証拠** (`checks.EvidenceOf`。重大度・名前付きの集合・名前付きの段) を作り、finding に観測した証拠の和 (`evidence`) を持つ。
  「覆われている」は、重大度が重くなく、どの集合も部分集合で、どの段も前の値以下。量そのもの (件数・IP の数) は入れない。
  既定は Fingerprint の重大度より後の部分を位置ごとの集合 (`fp1`・`fp2`…。`,` で分ける) にし、data の `last_time` を段 `through` (最後の記録の時刻)、
  記録の日を集合 `dates` (data の `date` か `day`、無ければ `first_time` から `last_time` までの日) にする。どれも無い観測 (principal_new_source・cost_anomaly) は日を持たない (評価した窓の日は間隔で変わるので使わない。覆いは重大度と日以外の集合で、recurred は下の last_seen の境界で決める)。
  チェックごとの足し方は `evidenceSpecs` (user_multi_source・user_inactive_access・signup_burst・ecs_exec・trap_hit・account_suspension) と playbook の「片付け」の証拠の文 (テストで突き合わせる)。
  集合は 256 個・値は 200 バイトで切り、切った証拠は何にも覆われない
  - event 型の resolved・期日を過ぎた snoozed: 片付け済みの証拠 (`settled_evidence`。resolve・snooze・approve・allowlist による解消の時点の証拠の和) に覆われれば
    **settled** (finding の状態・重大度・証拠を変えず、報告には `summary.settled_seen` の数だけ)。覆われなければ new で開き直し、data に `reopened`・`new_evidence` (片付け済みの証拠に無かった部分) を足す。
    片付け済みの証拠が無い (schema 12 より前・古い版で片付けた) 行は今までどおり new
  - 決定 (ADR 0185): 最も重い窓だけを出すチェック (endpoint_denied_spike・endpoint_error_spike・user_multi_source・dest_fanout・account_suspension・signup_burst の送り元ごとなど) と long_activity は、
    still_open と settled の見出し・data を、その日の新しい数に置き換える。軽い観測では置き換えず、後の窓に無くなった印や ID は data の `earlier_values` に残す。分類は変えないので、知らせは増えない
  - 決定 (ADR 0187): 15 分の部品で読んだ、終わっていない時は、`by_hour` に `partial` と読んだ分 `minutes` を付ける (write_repeat・user_watch・signup_burst の方法の偏り)。
    前が `partial` で、今回が同じか長く読めた時だけ書き換え、60 分で固定する。材料は日の値 `hour_minutes` (key = `<材料>|<時>`。15 分の部品の時だけ。2 つ以上のソースは最も読めていないもの)。1 時間の部品では印も行も付かない
  - 決定 (#384。ADR 0187 の続き): WAF の時の値のチェック (waf_rule_shift の増え・waf_rule_expect・waf_label_spike・waf_collateral) も同じ印を読む。材料は `waf_lines` と `waf_blocks` (waf_collateral の入口と session)。
    減り・解けなかった CAPTCHA と Challenge は、1 時間を読み終えるまで判定しない
  - event 型の open: 重大度が上がれば changed。覆われない観測は、記録の日が前の証拠の日にもその前の日にも無ければ recurred、それ以外は still_open に
    `evidence_grown` を付ける (通知しない)。同じ重大度の Fingerprint の変化では changed にしない (data を書き直すのは Fingerprint が変わったときだけ。重大度は重い側を保つ。`waf_collateral`・`waf_rule_shift`・`waf_rule_expect`・`waf_label_spike`・`user_watch`・`write_repeat` と `signup_burst` の方法の偏りは、data に無い時の数だけを足す。ADR 0159・0161)
  - 決定: recurred を記録の日で決める (前回の窓の始まりで決めると、窓の短い hourly だけが同じ日に再発を出す)。前の証拠か観測に日が無い (移行の前の行、日の分からない観測) ときは下の last_seen の境界
  - 決定: 窓の中の記録だけを見る event 型は、ADR 0103 の表の `records` (記録の識別子) の代わりに `through` を使う。同じ記録を別の窓 (hourly と daily) で評価し直しても変わらず、
    片付けの後の新しい記録は進む。片付けの前に遅れて届いた古い時刻の記録は、片付けの後に来ても覆われる (見落としうるのは片付けた時刻より前の記録だけ)
  - state 型は今までどおり (未観測で resolved、resolved の再観測は new)。未観測で resolved にした時点の証拠を片付け済みの証拠に残す
  - 移行 (`Engine.reconcileEvidence`。評価の初めに毎回): 証拠の無い行は data と重大度から作る。片付け済みの証拠も時刻も無い resolved・snoozed は、その証拠を片付け済みにする
    (この移行は、その run の評価が data の数を直す前に動く)。最後の resolve・snooze・approve の記録が `settled_at` より後の行 (古い版で片付けた) は、片付け済みの証拠を空にする。変えた数を INFO (`finding evidence migrated`) で出す
- 決定 (ADR 0022): acked / 期日前の snoozed でも、観測の重大度が ack / snooze したときの重大度 (`suppressed_severity`) より重ければ **changed** として再報告し open に戻す (全チェック共通)。Data に `escalated_from_suppressed: true`・`suppressed_status`・`suppressed_severity` を、Summary の先頭に「(確認済み (ack) だったが重大度が medium → high に上昇)」を付ける。event 型の recurred の条件と重なっても changed。重大度が同じか軽ければ suppressed のまま。Fingerprint の変化 (IP の増減) では解かない
- 判定に使う時刻は実行時刻 (now)。finding の `first_seen` / `last_changed` もこれで記録する。
- recurred の境界は `last_seen < 今回の窓の From` (last_seen は前回観測した run の実行時刻)。前回の窓と今回の窓が連続していれば still_open、途切れていれば recurred。
  From は再走査 (3 章、ADR 0013) を含まない本来の From。

## 5. ストア設計

### 5-1. 二層構造

- `raw/<source>/<YYYY-MM-DD>.jsonl` — collect が取得した正規化レコード・集計の原本。追記のみ。人が読め、S3 へそのまま退避できる。
- `audit.sqlite` — raw から再構築可能な派生物。差分判定と期間集計のためのインデックス。`arata rebuild` で raw から作り直せる (ただし raw に無いものがある。5-4)。
- `allowlist.yaml` — 人が承認した既知リスト。**git 管理**。エンジンは読むだけ (approve コマンドは書く)。

バックエンドは 2 種類。`dir:///var/lib/arata/<name>` (オンプレ) と `s3://bucket/prefix` (GitHub Actions など毎回消える実行環境。5-5)。
SQLite ファイルは数十 MB 程度に収まる想定 (集計のみ保存するため)。

### 5-2. テーブル

| テーブル | 主なカラム | 用途 |
|---|---|---|
| `runs` | id, profile, window_from, window_to, started_at, status, stats | 実行履歴。欠損 (走らなかった日) の検出にも使う |
| `principals` | arn, kind (user/role/assumed-role/root), first_seen, last_seen, status (unknown/approved/expired/baseline) | 主体の初出判定。決定: `init` のベースライン収集で初出した主体は `baseline` とし new_principal の対象外。evaluate 時に allowlist から approved / expired を同期する |
| `principal_ips` | arn, ip, country, first_seen, last_seen, count | 主体 × IP の初出判定。決定: count は各 run の窓 [From, To) の件数の和 (再走査の重なり区間は行を初めて作るときだけ数える。3 章) |
| `events` | time, source, name, principal_arn, ip, region, resource, data | 「注目イベント」のみ (ルート利用、IAM 変更など)。全 CloudTrail は保存しない。決定: 注目の判定は collector 側 (`cloudtrail.DefaultNotable`) で行い、ルート利用・AssumeRole*・IAM / CloudTrail / GuardDuty / Access Analyzer / Organizations の書き込み・秘匿値取得・SSM セッション・公開設定変更・ECS Exec (`ExecuteCommand`。失敗も。ADR 0072)・aws login のログインと出し直し (`signin.amazonaws.com` の `CreateOAuth2Token`。readOnly でも、失敗も。ADR 0092) を残す。決定 (ADR 0092 の 1 節): 出し直しの記録には `signin_session` (ログインのセッションの ARN)・`grant_type` (authorization_code / refresh_token / other)・`signin_client` (cross-device / same-device / other)・`signin_success`・`signin_extended` ("true" / "false" の文字列のときだけ)・`cli_version` (User-Agent の先頭が `aws-cli/<数字>.<数字>.<数字>` のときだけ。判定には使わない) を、決まった形のときだけ入れる。ほかの記録にも `sessionContext.signInSessionArn` が形 (`arn:aws:signin:<リージョン>:<12 桁>:session/<UUID>`) に合えば `signin_session` を足す。ADR は `notableNames` (名前だけの一覧) に足すと書いたが、同じ名前のほかのサービスの記録を残さないよう eventSource で絞る一覧 (`notableAPIs`) に足した。`UpdateLoginProfile` の `maxSigninSessionDuration` は 0 以上の整数 (秒) のときだけ `max_signin_session_duration`、キーがあれば形に依らず `signin_duration_changed: true`。決定: defense_evasion / public_exposure が見る操作 (ログの削除・保持期間、フローログの削除、Config・Security Hub の停止、WAF のログ設定、S3 のバケットポリシーの削除・ライフサイクル、スナップショットの共有、Lambda の AddPermission など) だけを足し、全書き込みは足さない。一覧はチェック側 (`checks.DefenseEvasionAPIs` / `PublicExposureAPIs`) にあり、collector のテストで突き合わせる。該当する操作だけ requestParameters から判定に要る値を `data` に取り出す (ポリシー全文は残さない。ADR 0026)。決定: 拒否された呼び出し (errorCode が `checks.access_denied.error_codes` に入るもの) も読み取りを含めて残す (access_denied の元。コードは設定から `cloudtrail.NotableWith` に渡す。ADR 0021)。決定 (ADR 0027): 秘匿値の読み取り (GetSecretValue・BatchGetSecretValue・GetParameter(s)・GetParametersByPath) は名前 / ARN・パス・`recursive`・`with_decryption` (常に残す。無いのは以前の版で集めたもの) だけを `data` に取り出す (値は CloudTrail に入らない)。BatchGetSecretValue も注目イベントに足した (一覧は `checks.SecretReadAPIs`)。`event_id` で重複を排除する (複数リージョンを引いた場合の二重も同じ仕組みで防ぐ。collector 側でも同一 Collect 内の event_id は 1 回だけ数える)。決定: `collected_at` (最初に収集した run の時刻) を持ち、再走査で遅れて届いたイベントを見分ける (3 章、ADR 0013)。決定 (ADR 0032): `cloudtrail-unused-regions` のソースは、ふだん使わないリージョンの AWS のサービス以外の主体の書き込みを (失敗を含めて) すべて残す (使っていないリージョンでは 0〜数件)。source 列がそのソースの ID で、unused_region_activity だけが見る (他のチェックの Query は除く) |
| `metrics` | date, source, metric, key, value | 日次集計 (`sign_in_failures` by ip、`admin_404` by ip、`waf_block` by rule)。平常帯の計算元。決定: 集計元のレコード種類 `from` 列を追加。主キーは (date, source, metric, key) で、後から来た値で**置き換える** (3 章の決定により後の値ほど完全)。raw JSONL には追記されるので rebuild は行順に適用すれば同じ結果になる (ソースが主キーに入るので、ソースの中の日付順・行順で足りる。5-4)。日は UTC。決定 (ADR 0027): cloudtrail collector も主体の活動の日次集計を出す: `principal_source` (key `<主体 ARN>\|<送信元の /24・/48>`)、`principal_source_writes` (同じ key の成功した書き込み)、`principal_source_runtime_writes` (そのうち実行環境の下回りの書き込み。ADR 0083)、`principal_write_region` (key `<主体 ARN>\|<リージョン>` の成功した書き込み)、`principal_signin_session` (key `<主体 ARN>\|<ログインのセッションの UUID>`。送信元に依らず、形の合う `signin_session` の載った記録を数える。ADR 0092)。対象は IAM ユーザーとロール (のセッション)、送信元は IP のときだけ。cloudtrail は日の頭から引き直さないので、置き換えの規則のため値は「その日を最後に引いた run が見た件数」(下限) になる。判定は「その日に有ったか」と下限値にだけ使う。期間レポートの推移表には出さない。Yields に metric は足さない (http_access / waf_action のチェックの skip 判定を変えないため)。行数の見積もり: 1 日あたり (主体数 × その日の送信元の数) × 2 + (主体数 × 書き込みのリージョン数)。主体 50・送信元 2 なら 1 日 250 行、400 日で 10 万行 (数十 MB 未満)。Lambda などサービスが引き受けるロールは送信元が多く、数十のロールが 1 日数十の /24 を使う環境では年 100 万行に近づく。多ければ prune を入れるときに `principal_*` の保持を baseline_days の数倍 (例 90 日) に短くする (判定は 30 日しか見ない)。決定 (ADR 0030): cloudwatch-logs の http_access のソースは endpoint_abuse の画面ごとに `endpoint_abuse_count` / `endpoint_abuse_ips` (key `<画面>\|<HH:MM>`。時間幅の始まり、UTC)、`endpoint_abuse_ua_ips` (key `<画面>\|<HH:MM>\|<UA のハッシュ>`。その幅で最も多くの IP にまたがった UA 1 つ、2 IP 以上のときだけ)、`endpoint_abuse_follow` (key `<from>><to>\|<HH:MM>`。1 以上のときだけ) を出す。IP と UA の原文は保存しない。行数の見積もり: 1 日あたり最大で画面数 × 144 (10 分幅) × 3 + 連鎖数 × 144。画面 3・連鎖 1 で 1 日最大 1,440 行、400 日で 58 万行 (実際は来訪のある幅だけなのでずっと少ない) |
| `metrics_hourly` | hour, date, source, metric, key, value | 決定 (ADR 0064。schema 6): 時ごとの集計 (今は主体の活動の `principal_source`・`principal_source_writes`・`principal_source_runtime_writes`・`principal_write_region`・`principal_signin_session`)。同じ (hour, source, metric, key) は置き換える。`Metrics` は日の値を時の和として返し、時ごとの行がある (日, source, metric) では `metrics` の日の行 (前の版が書いた下限の値) を使わない。raw には `hour` の付いた metric の行として残り、rebuild は同じ規則で入れ直す |
| `metric_parts` | source, query, hour, date, rows, minutes | 決定 (ADR 0065。schema 7): 時の単位で読む cloudwatch-logs のソース (`collect: hourly`) の、Logs Insights のクエリが返した行 (部分の行) を (source, query, hour) ごとに丸ごと置き換えて残す。日の値 (`metrics`) はその日の全部の時の行から作る。raw には書かない作業用の行で、rebuild は既存の SQLite から引き継ぐ。確定した日から 3 日より古いものは書くときに消す。決定 (実データで直した): ただし 1 回の収集で読んでいる範囲 (その始まりの日から) の行は消さない。3 日より長い範囲を 1 回で読むと (`collect --window 8d`・追いつき)、後の時を書くときに前の日の行が消え、その日の値が空になった。決定 (ADR 0101 の 1 節。schema 13): 部品の長さ `minutes` (60 か 15。今までの行は 60)。15 分の部品の hour は `YYYY-MM-DDTHH:MM` (1 時間の部品は `YYYY-MM-DDTHH` のまま。文字列の大小が始まりの順になる)。同じ (source, query) の同じ時間の範囲に、別の長さの部品は置けない (二重に数えないため。ストアが拒む) |
| `ip_list_days` | date, source, reason, ip, count | 決定 (ADR 0069。schema 9): 怪しい IP の一覧。収集が成功した cloudwatch-logs のソースについて、読んだ日の一覧を日の値 (`waf_block_ip_suspect`・`waf_allow_probe_ip`・`probe_hits`・`sign_in_failures`) から作り直し、(date, source) ごとに丸ごと置き換える (日の値の作り直しで二重に数えない)。IP は `netip` で読み直した正規の形だけ。allowlist の `source_ips` の IP は載せない。first_seen・last_seen・件数は読むときに組み立てる。raw には書かず、rebuild は既存の SQLite から引き継ぐ。決定: 保持の期間 (`retention.ip_list`) より前の日の行は、書くときに全部のソースについて消す (prune がまだ無いので `metric_parts` と同じく書くときに消す)。run の stats の `ip_list` に理由ごとの載った (日, ソース, IP) の数・読めなかった値の数・既知の送信元の数・sign_in_failure の日 / 窓の載り方の数を残す |
| `user_last_seen` | source, kind, id, first_date, last_date, prev_date | 決定 (ADR 0098 の 4 節。schema 10): 利用者の最後の活動の日 (印 D の材料)。A (2-11) を時ごとに読んだとき、その時のふつうの利用者 (state なし。by の要求は外してある) で進める。持つのは種類・内部の ID・日だけ (時刻・送り元・パスは持たない)。ADR の表に `prev_date` (last_date の前の活動の日) を足した: 同じ日のほかの時を読んでも「その日より前の最後の日」を返すため。読み残した前の日を後で読んだときは last_date を戻さず、分からなければ「?」(休眠と取り違えない)。始まりの日は `meta` の `user_last_seen_since:<source>`。raw には書かず、rebuild は既存の SQLite から引き継ぐ。`retention.user_last_seen` より古い last_date の行は、書くときに消す |
| `ip_user_days` | date, source, ip, users | 決定 (ADR 0099 の 7 節。schema 11): IP ごとの、通った要求をした異なる利用者の数 (`user_multi_source` の止める案の巻き添えの根拠)。`user_multi_source` のソースで、A (2-11) から日の値を作るとき、その日の行から (date, source) ごとに丸ごと置き換える。数えるのは state の無い利用者の通った要求だけ (state・`by` の付いた要求、登録・auth だけの行は数えない)。持つのは IP と数だけ (利用者と IP の組は持たない)。IP は `netip` の正規の形だけ (ストアでも確かめ直す)。raw には書かず、rebuild は既存の SQLite から引き継ぐ。`retention.ip_user_days` より前の日の行は、書くときに全部のソースについて消す |
| `user_ip_metrics` | date, source, from, metric, key, value | 決定 (ADR 0131。schema 16): **利用者の ID と IP の組を持つ日の値**。形は `metrics` と同じ。名前の一覧は `internal/record/userip.go` の 1 か所に持つ: `multi_source_ips`・`multi_source_ip_requests`・`multi_source_ip_passed`・`inactive_first`・`inactive_signal_ips`・`inactive_signal_ip_wide`・`inactive_signal_after_group`・`signup_window_ids`・`signup_window_use`・`signup_ids`・`trap_ip_ids`・`login_ids`・`login_writes`・`login_waf_path_users`・`user_watch_ips`。`Metrics` は名前を指定したときだけ返す (期間レポートの推移表には出ない)。`metric` が `user_ip_recorded` の行は、その (日, ソース, from) を記録し終えた印で、組が 0 件の日と、組の無い日 (期限・作り直し) を分ける。`retention.user_ip_days` より前の日の行は、run・`evaluate`・`collect` のたびに全部のソースについて消す。raw には書かず、rebuild は既存の SQLite から引き継ぐ |
| `multi_source_windows` | date, source, user, starts, cut | 決定 (ADR 0129 の 3 節。schema 15): 利用者ごとの 60 分の窓の始点 (UNIX 秒をカンマでつなぐ。48 まで)。`user_multi_source` の会社と国の判定の材料で、使う設定のときだけ書く。`cut` は窓か IP が上限を超えて全部は残せなかった印。利用者と IP の組を持つので、書く日の 3 日前より前の行は書くときに消す (設定で延ばせない)。raw には書かず、rebuild は既存の SQLite から引き継ぐ |
| `multi_source_window_ips` | date, source, user, ip, windows | 決定 (同上): 窓の IP (利用者・日ごとに 64 まで) と、その IP のいた窓の番号のビットの和。IP は `netip` の正規の形だけ (ストアでも確かめ直す) |
| `suspension_open` | source, id, by_kind, locked_at, last_lock, last_release | 決定 (ADR 0106 の 2 節。schema 14): 凍結の状態。`request.suspension` を書いたソースで、解釈率のクエリの日ごとの結果から、対象の ID ごとの最初と最後の lock と最後の release を当てる (2-16)。開いている (解除されていない) のは `last_lock > last_release` の行。ADR の表に `last_lock`・`last_release` を足した: 行を消さずに最後の時刻の大きい方を残せば、同じ日の作り直しでも前の日を後から当てても結果が変わらない。`locked_at` は閉じていた行が開くときだけ決める。持つのは対象の ID・種類・時刻だけ (操作者の ID は日の値だけ)。始まりの日は `meta` の `suspension_open_since:<source>`。raw には書かず、rebuild は既存の SQLite から引き継ぐ。`retention.suspension_open` より前に最後の動きのある行は書くときに消し、解除されないまま消した数を日の値 `suspension_open_dropped` に残す |
| `findings` | id, check, key, severity, first_seen, last_seen, last_changed, status (open/resolved/acked/snoozed), reported_at, fingerprint, data, suppressed_severity, evidence, settled_evidence, settled_at | 差分判定の中核。決定: `fingerprint` 列を追加 (4-2)。決定: `suppressed_severity` (ack / snooze したときの重大度。open / resolved では空) を追加 (schema 5、ADR 0022)。移行では既存の acked / snoozed の行に今の severity を入れる。決定 (ADR 0103。schema 12): `evidence` (観測した証拠の和。JSON)、`settled_evidence`・`settled_at` (resolve・snooze の時点の証拠と時刻。open・acked では空)。中身は engine が data から作る |
| `posture` | check, resource, value, first_seen, last_changed | 姿勢チェックの現在値。決定: 作らず `snapshot_items` にまとめた (ADR 0015) |
| `snapshot_items` | kind, source, key, data, collected_at | 決定: アカウント単位の状態 (認証情報レポート・GuardDuty・Access Analyzer・姿勢・WAF の WebACL の設定) の最新のスナップショット。収集が成功したときだけ (kind, source) 単位で丸ごと置き換える (ADR 0015)。決定 (ADR 0033): 置き換えたら raw に `snapshot_replaced` の行 (置き換えた収集の時刻と件数) を書く (0 件の置き換えと失敗した収集を rebuild が見分ける) |
| `finding_events` | finding_id, check, key, class, severity, summary, at, run_id, profile, data | 決定: finding の状態遷移 (new / changed / recurred / resolved) の履歴。run の差分判定、人の resolve / approve、allowlist の編集による解消で追記する。期間レポートの元 (ADR 0016) |
| `finding_actions` | finding_id, check, key, action (ack/snooze/resolve/approve), by, reason, forced, severity, status_before, snooze_until, at, evidence, summary | 決定 (ADR 0068。schema 8): 人の片付けの操作の記録。1 回の操作を 1 行で追記し、書き換えない。状態の変更 (findings) と同じトランザクションで書く。`severity` と `status_before` は操作したときの値。最後の操作は finding ごとの最大の seq で引き、`arata review` に `last_action` として出す。`by` は `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (メールアドレス・氏名を受け付けない)、`reason` は 1 行・300 文字まで・制御文字と書式の文字を受け付けない。finding_events (観測による状態遷移。期間レポートが数える) には入れない。raw には無く、rebuild は既存の SQLite から引き継ぐ。schema 8 より前の操作には記録が無い。approve の `--expected-denied` (finding を resolved にしない) と、approve に伴って一緒に解消した他の finding は記録しない (allowlist.yaml の項目と `resolved_reason` が記録)。決定 (ADR 0103。schema 12): `evidence` は操作したときの証拠の和。決定 (#435。schema 20): `summary` は操作したときの見出し。片付けた後に数が増えると `findings.summary` は新しくなる (ADR 0185) ので、`arata review --format json` の `last_action.summary` と並べて比べる。人向けの表には出さない (見出しが 2 つ並んで読みにくい。`reason` も JSON だけ)。前の操作は空で、JSON では省く |
| `watchlist_rows` | id, body, expires | 決定 (ADR 0166。schema 18): 前に読めた見張りの一覧。ファイルを読めない回に、期限まで使う。`body` は行の JSON (**対象の利用者の番号か IP を含む**)。読めた回に丸ごと置き換え、判定しなくなった行は消す。raw には書かず、rebuild は既存の SQLite から引き継ぐ。一覧の版は `meta` の `watchlist_version` (無ければ 1 度も読めていない)。前の版の arata でも開ける |
| `user_signups` | source, kind, id, date | 決定 (ADR 0163 の決定の直し、#406。schema 19): 利用者の登録の日。`login_followup` が、前の活動の記録が無い人を「登録したばかり」と見分けるためだけに使う。`marks` に `dormant` を書き、登録の行を読むソースでだけ書く。残すのは `dormant_days` + 7 日 (それより前の登録は休眠と読んでよい)。残し始めた日は `meta` の `user_signups_since:<ソース>` で、古い行を消したら、消した所まで進める。raw には書かず、rebuild は既存の SQLite から引き継ぐ。前の版の arata でも開ける |
| `meta` | key, value | 決定: `history_since` (schema 4 以降の最初の run の開始時刻。これより前の状態遷移は残っていない)。`user_ip_legacy_to` (schema 16 に上げたときの `metrics` の最後の日。この日までは組が 0 件の日にも印を付ける。rebuild は引き継がない)。`user_ip_expired_before` (組を期限で消した日の境。これより前の日は、期限を延ばしても `metrics` から写さない。ADR 0131) |

### 5-3. 保持期間 (自動削除)

```yaml
retention:
  raw_jsonl: 365d      # 原本
  events:    90d
  metrics:   400d      # 前年同月比較のため 13 か月
  findings:  resolved から 180d
  runs:      400d
  ip_list:   30d       # 怪しい IP の一覧 (ADR 0069)。書くときに消す。ip_list.active 以上
  user_last_seen: 400d # 利用者の最後の活動の日 (ADR 0098)。書くときに消す。日の単位で、user_inactive_access.dormant_days 以上
  ip_user_days: 15d    # IP ごとの利用者の数 (ADR 0099)。書くときに消す。日の単位で 15d 以上 (止める案の根拠は評価する日の前の 14 日)
  suspension_open: 400d # 凍結の状態 (ADR 0106)。最後の動きがこれより古い行は書くときに消す。日の単位
  user_ip_days: 15d    # 利用者の ID と IP の組 (ADR 0131)。run のたびに消す。日の単位
```

**期限で消えるもの**: `ip_list`・`user_last_seen`・`ip_user_days`・`suspension_open`・`user_ip_days` と、時の部品 (`metric_parts`。3 日)、利用者ごとの窓 (`multi_source_windows`。3 日)。書くときか、run のたびに消す。

**まだ消えないもの**: `raw_jsonl`・`events`・`metrics`・`findings`・`runs`。これらを期限で消す `prune` は**まだ無い** (設定の値は読むだけで、何も消さない。`docs/roadmap.md`)。

**大きさの見方**: `arata store stats` が、複製の上で、表と値の名前 (metrics の metric、時の部品のクエリ) ごとの行の数・大きさ・最も古い日を出す。行の中身 (key・ID・IP・ソースの名前) は出さず、決まった形でない名前は `(other)` にまとめる。
値の名前ごとの大きさは、表の大きさ (索引を含む) を行の文字の量で分けた概算。S3 のストアは展開後 8 GB を超えると開けないので、半分を超えたら run が `STORE_LARGE` を警告する。

決定 (ADR 0131): `user_ip_days` は、要る日数より短くできない (設定の誤り)。要る日数は、組を読むチェックのあるプロファイルの max(`window`, `max_catchup`) に最大の `ingest_delay` を足して日に切り上げ、前の日の 1 日を足した日数 (hourly のチェックはいつも前の日も読む。ADR 0147)。`signup_waf_risk` は `follow_days` − 1 日も足す。
書かなければ 15d で、要る日数がそれより長ければ、その日数まで延ばす (延ばしたときは `config check` と doctor が、実際の日数と、決めたプロファイルと値を warn で出す)。残すのは「今日 − N 日」の日から。
消した行の中身がファイルの空いた所に残らないように、SQLite は `secure_delete` で開く。クエリ A の時の部品 (`user_activity`。生の行に組が入る) は、設定から外したソースの分も同じ期限で消す
(どれかのプロファイルの追いつきが読む日と、その前の 3 日は残す)。
一度消した日の組は、後で `user_ip_days` を延ばしても戻らない (延ばした直後は、消した日が窓に入れば「分からない」になる)。
前の版が `metrics` と raw に溜めた組は、自動では消えない。`arata purge-user-ip` で人が消す (手順は `docs/purge-user-ip.md`)。その控えは arata が消さず、消す日を過ぎて残っていれば run と doctor が `USER_IP_BACKUP_OVERDUE` を警告する。
読む組の無い日は、チェックごとの影響を `coverage.notes` に書き、`USER_IP_UNAVAILABLE` を WARN で出す (2-2)。

### 5-4. 再構築 (`arata rebuild`)

決定 (ADR 0033): `arata rebuild` は raw から作れる表だけを作り直し、raw に無いものは既存の `audit.sqlite` から引き継ぐ。

| 表 | raw から | 作り直し方 |
|---|---|---|
| `events` | 作れる | event_id ごとに最初に収集した行 (collected_at が最小。同じ run なら設定で先のソース) を残す。InsertEvent の INSERT OR IGNORE と同じ結果 |
| `principals` / `principal_ips` | 作れる (状態を除く) | first_seen / last_seen は保存と同じ文字列の MIN / MAX。count は Count の和に、(arn, ip) の行を最初に作った記録の rescan_count を足す (ADR 0013)。「最初」は (collected_at, 設定のソースの順, 行順) |
| `metrics` | 作れる | ソースごとに日付順・行順に置き換える |
| `snapshot_items` | 作れる | (kind, source) ごとに、最後の `snapshot_replaced` の収集の項目 |
| `user_ip_metrics` | **作れない** | 既存の SQLite から引き継ぐ (raw に書かない。ADR 0131)。前の版が raw に書いた組の行は読み飛ばす (期限で消した組を戻さない)。版を上げてからまだ run していないストアでは、既存の `metrics` の期限内の組を写す |
| `user_last_seen` | **作れない** | 既存の SQLite から引き継ぐ (時の部品から作る派生の表。過ぎた日の部品は消えているので作り直せない。ADR 0098 の 4 節) |
| `user_signups` | **作れない** | 既存の SQLite から引き継ぐ (時の部品から作る派生の表) |
| `suspension_open` | **作れない** | 既存の SQLite から引き継ぐ (時の部品から作る派生の表。ADR 0106 の 2 節) |
| `runs` / `findings` / `finding_events` / `meta` | **作れない** | 既存の SQLite から引き継ぐ (ack / snooze・`suppressed_severity`・reported_at・期間レポートの履歴を含む) |
| `principals.status` | **作れない** | ARN ごとに既存の SQLite から引き継ぐ。既存に無い主体は unknown (次の run が allowlist と同期する) |

- 決定: raw の行の版の違い。`principal_seen` の `collected_at` と `snapshot_replaced` は ADR 0033 で足したもので、以前の版の raw には無い。
  無いときは時刻の順 (principal_seen) と時刻が最大の収集 (スナップショット。失敗した収集を含み得る、0 件の置き換えは再現できない) で近似し、警告に出す。
  `trail_event` の `collected_at` が無い行 (schema 3 より前の収集) は '' として最も古い扱い (今の SQLite と同じ)。
  知らない種類の行と読めない行 (書き込み途中で止まった最後の行など) は飛ばし、件数と場所 (`raw/<source>/<日付>.jsonl:<行>`) を出す
- 決定: 既存の SQLite は Open と同じ移行 (schema_version) を通してから読む。無い・読めないときは `STORE_CORRUPT` で止め、`--from-scratch` を案内する
- 決定: `--from-scratch` は既存の SQLite を読まない (壊れていてもよい)。runs・findings・finding_events・meta は空から。次の run で未解決の finding が全部 new として
  再報告されるので標準エラーに警告を出す。主体は既定で unknown (監査の安全側。一度全部報告され人が片付ける)、`--baseline` なら baseline (init と同じ扱い)。
  `--baseline` は `--from-scratch` のときだけ使える
  利用者の ID と IP の組 (`user_ip_metrics`) も空から。読み直すまでの日は `USER_IP_UNAVAILABLE` になる (標準エラーの警告にも書く。ADR 0131)
- 決定: 一時ファイル (`audit.sqlite.rebuild-tmp`、journal は DELETE) に作り、元のファイルを `audit.sqlite.bak` にハードリンク (できなければコピー) してから
  rename で入れ替える。途中で失敗・中断しても `audit.sqlite` は元のまま。`.bak` は 1 世代 (次の rebuild で上書き)。利用者の ID と IP の組を含むので、作ってから `retention.user_ip_days` の日数を過ぎたら、run / evaluate / collect が消す (`REBUILD_BACKUP_EXPIRED`。ADR 0131)。ロック (`audit.lock`) を取ってから行う
- 決定: rebuild の規則と記録の規則の一致は、engine を通したテスト (`internal/engine/rebuild_test.go`) で「run を重ねたストアと rebuild したストアの全テーブルが一致する」として固定する

### 5-5. S3 ストア (`store: s3://<bucket>/<prefix>`)

決定 (ADR 0034): 実行のたびに一時ディレクトリへ作業用の複製を出し入れし、読み書きは `dir://` の実装がそのまま担う。`s3://` と書いたときだけ有効で、`dir://` の動きは変わらない。

決定 (ADR 0041): prefix に空の区間 (`//`、先頭の `/`) があればエラー。末尾の `/` 1 つは外す。検査は外す前に行う (`s3://b/p//` を通さない)。

| オブジェクト (prefix の下) | 取得 | 書き戻し |
|---|---|---|
| `audit.sqlite.gz` | 開始時 | 最後に。書けたら確定 |
| `raw/<source>/<日付>.jsonl` | その日のファイルに初めて追記するとき | 変わったものだけ、丸ごと置き換え |
| `reports/<profile>.{json,md}` | 開始時 | 変わったものだけ |

- 決定: 書き戻しはすべて条件付き (`If-Match: <開始時の ETag>`、開始時に無ければ `If-None-Match: *`)。先に SQLite の ETag を HeadObject で確かめ、raw・reports、SQLite の順に送る。
  別の実行が先に書いていたら `STORE_CONFLICT` (終了コード 2) で失敗し、何も上書きしない。もう一度実行すればよい
- 決定: 確定は `Engine.Commit` が行い、書き込み系のコマンド (`init` / `run` / `collect` / `evaluate` / `approve` / `ack` / `snooze` / `resolve`) が成功したときだけ呼ぶ。`rebuild` は自分で書き戻す。
  呼ばずに終われば (失敗・中断・パニック、読むだけの `report` / `review`) S3 は開始前のまま。一時ディレクトリは最後に消す
- 決定: `run` の partial は Commit する。`init` は中断・部分失敗でも Commit する (`--resume` のため)。Commit に失敗したら、その実行の収集が失われたことと再実行の手順を出す
- 決定 (ADR 0038): レポートの出力は 2 段にする。`--out` の一時ファイルまでを準備し、saveReport・報告済みの印・Commit の後に rename で公開する。
- 決定: `run` / `evaluate` は Commit してからレポートを出す。衝突したら `--out` に何も書かないので、aratam が入力の問題として知らせる (`docs/aratam.md` 2 章)
- 決定: S3 に問い合わせられない (権限・通信) ときは `STORE_UNAVAILABLE`。404 だけを「まだ無い」と扱う
- 決定: S3 に SQLite が無いのに raw があれば、消えた可能性が高いので `init` / `run` / `collect` / `evaluate` / `approve` / `ack` / `snooze` / `resolve` は `STORE_CORRUPT` (終了コード 2) で止め、`arata rebuild --from-scratch` (とバージョニングからの復元) を案内する。
  続けると空の SQLite を Commit して findings・承認・ack の状態を空で上書きし、次からは気づけない。止まれば aratam が「実行されていない」と知らせる。`init` も止める (raw があるのに init するのは rebuild の誤用の可能性が高い)。`report` / `review` は警告して続け、doctor は `store_read` を ng にする。`rebuild` は止めない。
  最初の `init` で SQLite の送信だけが失敗したときも同じ状態になる。そのときは `arata rebuild --from-scratch --baseline` で、収集した主体を baseline にして続ける
- 決定: raw だけが先に進む (SQLite の書き込みが失敗する) ことは受け入れる。次の run は古い SQLite から同じ窓を引き直すので SQLite では二重に数えない。
  rebuild でも events・metrics・スナップショットは同じ結果で、`principal_ips.count` だけが増え得る (判定に使わない。ADR 0011・0034)
- 決定: `rebuild` は raw を全部取得して作り直し、SQLite だけを条件付きで置き換える。`.bak` は残さない (世代はバケットのバージョニング)
- 決定: バケットの認証は `store_profile` (省略時は SDK の標準の連鎖) と `store_region` (省略時は `aws.region`) で監査対象の `aws:` と分ける
- 決定: 「読み取り専用」は監査対象のアカウントへの約束で、ストアのバケットは別 (8 章)。必要な権限は `s3:GetObject`・`s3:PutObject`・`s3:ListBucket` で、prefix に限定する
- 決定 (ADR 0049): 試しの実行 (`run --dry-run`) は `audit.sqlite.gz` だけを取得し、何も書き戻さない (raw と `reports/` は取得もしない)。
  S3 のストアにロックは無く (排他は上の条件付きの書き込み)、読むだけの実行は 1 回の取得で整合した SQLite を得るので、何も取らない。
  S3 に SQLite が無く raw があるときは `report` / `review` と同じく警告して続ける (何も書かないので、空の SQLite で上書きする心配が無い)

## 6. 既知リスト (allowlist) と承認フロー (質問 8 への回答)

### 6-1. ファイル形式

```yaml
# allowlist.yaml (git 管理、顧客ごと)
principals:
  - arn: arn:aws:iam::123456789012:role/partner_developers_switch_role
    note: パートナー開発者の switch role。引き受け元ユーザーの増加は別途検知
    approved_by: alice
    approved_at: 2026-10-21
    tags: [deploy]               # 決定: 任意のタグ。deploy を持つ主体の IAM 変更は info に下げる (7 章 iam_changes。下げない変更は ADR 0056)
  - arn: arn:aws:iam::123456789012:user/contractor-x
    approved_at: 2026-10-21
    expires: 2026-12-31          # 期限付き承認。過ぎたら expired として再報告
  - arn: arn:aws:iam::123456789012:role/ai-investigation-readonly
    tags: [ai]
    note: 個人情報を含むロググループは IAM で Deny している。その読み取りの拒否は想定内
    expected_denied: ["logs:StartQuery", "logs:GetLogEvents", "logs:FilterLogEvents"]  # access_denied で数えない拒否 (ADR 0022)
    approved_by: alice
    approved_at: 2026-11-03
source_ips:
  - cidr: 203.0.113.0/24
    note: 本社オフィス
admin_users: [113, 2048]         # アプリ層の管理者 ID
secrets_access:
  - principal: arn:aws:iam::...:role/ProdEcsTaskRoleMyApp
    secrets: ["prod/db/*"]
  - principal_pattern: arn:aws:iam::...:role/example-app-prod-AppTaskDefExecutionRole1A2B3C4D-*   # 末尾の乱数だけを -* に (ADR 0079)
    secrets: ["/example-app/prod/secrets/*"]
    bulk: exempt
    note: 起動時に ECS が読む
assume_destinations:             # 外向きの引き受けで、行き先として既知のアカウント (ADR 0047)。principals (呼び出し元) とは別
  - account: "111122223333"
    note: 運用を受託しているアカウント
    approved_by: alice
    approved_at: 2026-11-13
    expires: 2027-03-31
assume_pairs:                    # 自アカウントの中の引き受けで、既知の「呼び出し元 × ロール」の組 (ADR 0120)。呼び出し元は承認しない
  - caller: arn:aws:iam::123456789012:user/alice
    roles: ["cdk-hnb659fds-deploy-role-123456789012-*", "cdk-hnb659fds-lookup-role-123456789012-*"]
    require_mfa: false
    note: cdk deploy のたびに bootstrap のロールを引き受ける
  - caller_account: "111122223333"   # 内向き (ADR 0121): 外部アカウント × 自アカウントのロール。アカウントは承認しない
    roles: [partner-developers]
    require_mfa: false             # コンソールのスイッチロールはロール側の記録に MFA が残らない。MFA は信頼ポリシーで求める
    note: 取引先の社員がコンソールからスイッチロールする
oidc_subjects:                   # OIDC でのロールの引き受けの、既知の入り口 (ADR 0055)。principals (主体の承認) とは別
  - provider: token.actions.githubusercontent.com
    role: arn:aws:iam::123456789012:role/gha-deploy
    repo: example-org/example-repo
    refs: ["refs/heads/main"]
    note: 本番のデプロイ
shared_sources:                  # NAT の内側に多くの利用者がいる送信元 (ADR 0094 の 1 節)。外さず、別のしきい値で見る
  - cidr: 198.51.100.0/24
    note: 試験の会場
    approved_by: alice
    approved_at: 2026-11-28
    expires: 2026-12-20          # 任意。過ぎたら普通の送信元に戻る
client_fingerprints:             # ブラウザ・アプリの UA を名乗る正規の道具の JA4 (ADR 0100 の 4 節)。client_mismatch で外す
  - ja4: t13d311100_eeeeeeeeeeee_ffffffffffff
    families: [browser]          # 省くと全部の系統
    note: 表示の監視
    approved_by: alice
    approved_at: 2026-12-05
    expires: 2027-06-05          # 任意
```

決定 (client_fingerprints。ADR 0100 の 4 節の実装): `ja4` と `note` は必須。`ja4` は JA4 の全体 (完全一致)、a 部と b 部 (`<a 部>_<b 部>`)、b 部だけ (`'*_<b 部>'`) で書ける (ADR 0100 の追記)。(JA4, 系統) の組で外し、`families` を省くと全部の系統。
`expires` は期限日の終わりまで有効で、過ぎたら `config check` が warn にし、client_mismatch はまた報告する。approve は書かない (人が書く)。

決定 (shared_sources。ADR 0094 の 1 節の実装):
- `cidr` と `note` は必須 (note は「なぜ人が多いのか」で、後から外す判断の材料)。`expires` は期限日の終わりまで有効で、過ぎたら普通の送信元に戻る。
  daily の日の値は、その日の始まり (UTC) で期限を見る (expires の日までが shared)
- `source_ips` とも当たる IP は `source_ips` を優先する (丸ごと外す)。重なる範囲が複数あれば、最も狭い項目の note を使う
- 効くのは login_bruteforce (平常帯の下限を `shared_min_count`、new_top_ip を出さない) と rate_limited_ip (下限を `shared_min_count`、理由 `shared_heavy`)、
  signup_burst (下限を `shared_min_count`。ADR 0098) だけ。
  probe_paths・endpoint_abuse には効かせない
- login_bruteforce の「その日の最多 IP」は shared の IP も含めて決める (shared の IP が最多の日は、ほかの IP も初出の最多にならない)。`source_ips` の IP が最多のときと同じ今の扱い
- `config check` は、`source_ips` との重なり・広すぎる範囲 (IPv4 は /24、IPv6 は /48 より広い。IPv4 射影の IPv6 は IPv4 の広さで見る)・期限切れを warn にする。
  run は広すぎる範囲も受け付ける (手で書いたものを止めない)。`approve --shared` は広すぎる範囲・`source_ips` と重なる範囲・ネットワークの形でない値を書かない
- `approve <id> --shared` (rate_limited_ip・login_bruteforce の、まだ shared でない IP の finding) で追記できる。既定は IP そのもの (/32、IPv6 は /128)、
  `--shared-cidr` で IP を含む範囲、`--expires` で期限 (過去の日付は拒む)。review の `approve_shared` に既定の範囲を出す。LLM は実行しない (人が判断する)
- 決定 (ADR 0095 の 5 節の実装): 設定に `ip_ranges` があれば、`config check` は `shared_sources` の範囲がクラウドの事業者の範囲と重なる項目を warn にする (VPN・プロキシの出口はありうるので ng にしない)。
  `approve --shared` は、足す範囲 (IP そのものか `--shared-cidr`) がクラウドの範囲と重なれば、重なる範囲を示して止め、`--allow-cloud` を付けたときだけ足す。
  見るのは IP でなく足す範囲 (広い範囲の一部がクラウドでも気づけるように。config check と同じ規則)

決定: `allowlist.yaml` が無い場合は空のリストとして扱う (init 直後の運用を許す)。主体 ARN の突合は完全一致。AssumedRole 主体はセッション ARN ではなくロール ARN (`sessionContext.sessionIssuer.arn`) に正規化してから突合する (セッション名に個人名やメールが入るため)。
決定 (ADR 0041): userIdentity の種類が知らないものでも、ARN がセッションの形 (`arn:aws:sts::<アカウント>:assumed-role/<ロール>/<セッション>`) ならロール ARN に寄せる。アカウントの欄が無い壊れた ARN は寄せない。

決定 (principals の指定方法。Step 2):
- 1 エントリの主体の指定は `arn` (完全一致) / `account` (12 桁の文字列。そのアカウントの全主体を承認。監視 SaaS など SaaS 連携用) / `arn_pattern` (glob。`*` は `/` や `:` も含む任意の文字列、`?` は 1 文字) のどれか 1 つ。
  決定 (ADR 0041): glob (`arn_pattern`・`expected_denied`・`secrets`) は UTF-8 として不正ならエラーにする (不正なバイト列どうしが同じものとして一致するため)。
- 複数のエントリに一致するときは、有効な (expires 前の) 承認が 1 つでもあれば approved。返すエントリ (タグの判定に使う) は有効なもののうち最も具体的なもの (arn > arn_pattern > account)。一致したものが全部期限切れなら expired。
- CloudTrail の `userIdentity.type` が `AWSAccount` (他アカウントからのクロスアカウント AssumeRole) の主体は `arn:aws:iam::<アカウント>:root` (kind は unknown) に正規化される。
  レポートの文面ではこれを「外部アカウント NNN」と書き、Data に `external_account` を添える。自アカウントの Root (kind=root、root_usage が扱う) とは区別する。
- 決定 (呼び出し元がアカウントしか分からない主体): 上の `arn:aws:iam::NNN:root` はアカウントそのものを指す ARN で、そのアカウントのルートユーザーが使われたことを表さない
  (引き受けられた側の CloudTrail には呼び出し元のアカウント ID しか残らない。正規の CI や SaaS のロールも同じ形)。
  内向きの unknown_assume_role で、読む人と LLM が「NNN の root から引き受けられた」と読み、ルートユーザーの利用として緊急に扱ったことがあったため、次のとおり区別する。
  - finding の data に、`external_account` と並べて `caller_identity: account_only` (unknown_assume_role) / `principal_identity: account_only`
    (new_principal・access_denied・secret_access・principal_new_source) を足す (`checks.markAccountOnly`)。
    `caller_kind` などの主体の種類 (user / role / assumed-role / root / service / unknown) は変えない。種類の語彙に「分からない範囲」を混ぜず、approve が種類として読む値を保つため
  - unknown_assume_role の見出しは「既知リストに無い外部アカウント 111122223333 (呼び出した主体は記録に無い) が自アカウントのロール Admin を 3 回引き受け (内向き、MFA 不明)」。
    ARN の末尾の `root` を表記に使わない (呼び出し元もロールも自アカウントなら「自アカウント (呼び出した主体は記録に無い)」)
  - report.md は、その finding の data の値がその ARN そのものなら「外部アカウント NNN (呼び出した主体は記録に無い)」と書く (`schema.Finding.AccountOnlyText`)。
    見分けるのは `external_account` (この決定より前の版が作った finding にもある。still_open は data を書き換えない)
  - Key・Fingerprint・data の `caller` / `principal`・report.json の値は ARN のまま。変えると既存の ack / snooze・既知リスト (`account:`)・approve の対象との一致が外れ、
    open の finding が一斉に解消 + 新規になる。却下: Key を `account:NNN->...` に変える (移行が要り、得るものは表記だけ)、`caller_kind` を `account_only` にする (上の理由)
  - LLM の要約の側の守りは aratam (aratam 設計書 3 章。プロンプトと、出力の置換・検査)
- 決定: `userIdentity.type` も `arn` も無い記録は、`invokedBy` があればそのサービス、`sourceIPAddress` か `userAgent` が `AWS Internal` なら `eventSource` のサービスを主体 (kind=service) にする。
  監査対象アカウントの accountId だけが入った ECR の `PolicyExecutionEvent` などが、自アカウントの `:root` (unknown) として new_principal に出るのを避けるため。
  サービスの主体は principal_seen にも new_principal にも出ない。本物の root は `type=Root` で root_usage が扱う。`type=AWSAccount` の外部アカウントは従来どおり `外部アカウント NNN`。
- 決定: AWS のサービスが主体 (root・ロールなど) の代わりに呼んだ記録 (`sourceIPAddress` がサービス名で IP が無い。`userIdentity.invokedBy` も同じ名前) は、
  どのサービス経由かを events の `data.invoked_by` に残す (`invokedBy` を優先、形に合わなければ `sourceIPAddress`。サービスの主体の記録には足さない)。
  root_usage は送信元の IP が無いとき、見出しを「… が AWS のサービス (`<名前>`) 経由で N 件の操作」とし、finding の data に `invoked_by` (一覧) を出す。
- 決定 (ADR 0076): 成功した `sts:AssumeRole` で呼び出し側が `AWSService` の `ecs-tasks.amazonaws.com` の記録には `data.issued_key_hash` (`responseElements.credentials.accessKeyId`)、秘匿値の読み取り (secret_access の対象の 5 つの操作) で `userIdentity.type` が `AssumedRole` の記録には `data.session_key_hash` (`userIdentity.accessKeyId`) を残す。値はキーが一時的な認証情報の形 (`ASIA` + 英大文字・数字 16 桁) のときだけ、SHA-256 の先頭 32 桁 (`record.SessionKeyHash`)。キーそのもの・セッション名・セッショントークンは残さず、report・通知にも出さない
  決定 (ADR 0081。0076 の範囲を広げる): `issued_key_hash` は、役割の連鎖の `sts:AssumeRole` (呼び出し側が `AssumedRole`) と、成功した `sts:AssumeRoleWithWebIdentity` (プロバイダを問わない) にも付ける。
  名前は分けない (どの発行かは記録の名前と主体の種類で分かる。secret_access は ECS の発行だけを引く)。`session_key_hash` は秘匿値の読み取りに限らず、`userIdentity.type` が `AssumedRole` の記録の全部に付ける
  (events に残るのは注目イベントだけ)。役割の連鎖の `AssumeRole` には両方が付く
- 決定 (ADR 0081): unknown_assume_role・iam_changes・defense_evasion・public_exposure は、finding にまとめた記録の `session_key_hash` から、発行の `issued_key_hash` を
  1 段目の `AssumeRoleWithWebIdentity` までたどる (最大 4 段。発行は run の窓によらず保存済みの注目イベントから、記録の時刻の 15 時間前までを引く。発行の寿命は OIDC 12 時間・連鎖 1 時間・ECS 12 時間、±5 秒)。
  たどれたら data の `oidc_origins` (要素は `repo`・`sub_kind`・`ref`・`environment`・`run_id`・`assumed_at`・`role_arn`・`provider`・`chain_depth`。古い順に上限 10 個) と `oidc_origins_total` に出す。
  値は付けるときに形を確かめ直す。重大度・Key・Fingerprint・見出し・既知リストの判定には使わない (`run_id` は呼ぶ側が書ける)。
  たどれなかった理由 `oidc_origin_unmatched` (`no_key` / `no_issuance` / `not_oidc` / `too_deep`) は、一部だけたどれたときと、鎖の上に OIDC の入り口のロール (範囲内の `AssumeRoleWithWebIdentity` の `role_arn`) があるときだけ出す
- 決定 (unknown_assume_role の向き): 引き受けの向きを規則で決め、見出しと data (`direction`: outbound / inbound / internal、`caller_account`、`role_account`) に出す。
  見出しは「既知リストに無い自アカウントの user/alice が外部アカウント 111122223333 のロール partner-admin を 1 回引き受け (外向き、MFA あり)」の形。
  向きが無いと、読む人と LLM が「外部の主体が監査対象のロールを引き受けた」と逆に読むことがあったため。
  - 監査対象のアカウントは、記録の `recipientAccountId` (その記録を受け取ったアカウント = 証跡のアカウント。CloudTrail の文書「record contents」) とする。
    collector が 12 桁の数字のときだけ events の `data.recipient_account` に残す。設定には書かせない (暗黙の既定も足さない。記録ごとに決まる値で足りる)。
    呼び出し元のアカウントは主体の ARN、ロールのアカウントは `requestParameters.roleArn` (無ければ `resources[0].ARN`) から読む。
  - 外向き (outbound): 呼び出し元 = 監査対象、ロール = 別のアカウント。内向き (inbound): 呼び出し元 = 別のアカウント、ロール = 監査対象。内部 (internal): どちらも監査対象。
  - `recipientAccountId` が無い記録 (以前の版で集めたイベントなど) は、AWS の文書 (IAM ユーザーガイド「Logging IAM and AWS STS API calls with AWS CloudTrail」) にある記録の形から決まるときだけ決める:
    同じアカウントどうしは内部 (そのアカウントにしか記録されない)、呼び出し元が `type=AWSAccount` (アカウント ID と principalId だけ。ロール側の記録の形) なら内向き、
    呼び出し元が IAM ユーザーの ARN (呼び出し側の記録の形) なら外向き。ロールからのクロスアカウントは決めない。
  - 決めないとき (推測しない): ARN が決まった形 (12 桁のアカウント、IAM が許す名前の文字、128 文字まで) でない、`recipientAccountId` が呼び出し元とロールのどちらのアカウントでもない、
    上の記録の形と食い違う、1 つの finding のイベントで `recipientAccountId` が揃わない。このとき見出しは従来の形 (ARN のまま) で、`direction` は出さない。
    同じ文書の呼び出し側の記録の例は `recipientAccountId` がロール側のアカウントになっており、定義と合わない。この形の記録は「食い違い」として向きを書かない側に倒れる。
  - 却下: 設定にアカウント ID を書かせる (記録にある値と二重になり、書き忘れ・書き間違いで向きが逆になる)。`sts:GetCallerIdentity` で引く (hourly の収集に API 呼び出しを足す。組織の証跡では実行アカウントと記録のアカウントが違いうる)。
- 決定 (unknown_assume_role の断られた引き受け): 断られた `AssumeRole` (`errorCode` が `AccessDenied` など) の実際の記録は、`requestParameters` が null で `resources` も無く、
  引き受け先が記録の項目に無い。以前は引き受け先を空のまま見出しにし (「既知リストに無い <呼び出し元> が  を 1 回引き受け」)、aratam の LLM が呼び出し元のロールを外部アカウントのロールと読み違えた。
  - 引き受け先は `errorMessage` の文にだけある (`User: <呼び出し元> is not authorized to perform: sts:AssumeRole on resource: <ロールの ARN>`)。
    collector は、`roleArn` が無い sts の `AssumeRole` で `errorCode` があるときだけ、文全体がこの形で終わり、`<呼び出し元>` が `userIdentity.arn` と 1 字も違わず、
    `<ロールの ARN>` がロールの ARN の形 (12 桁のアカウント、IAM が許す名前の文字、128 文字まで) のときに限り、その ARN を events の `data.denied_role_arn` に残す。
    文そのものは残さない (呼び出し元のセッション名 = 利用者名が入る)。後ろに理由が続く文 (`because no identity-based policy allows ...`・`with an explicit deny ...`) は形に合わないとして読まない。
    `role_arn` と分けるのは、`role_arn` を成功した引き受けの値として読む他のチェック (principal_new_source・secret_access など) に混ぜないため。ファズ `FuzzDeniedAssumeTarget` で固定する
  - unknown_assume_role は、引き受け先を `role_arn` → `resources[0]` → `denied_role_arn` (チェックの側でもロールの ARN の形のときだけ) の順に取る。
    `denied_role_arn` から取ったら data に `role_identity: error_message`、見出しの括弧に「断られた引き受け。引き受け先はエラーの文から」と足す。向きは今の規則で決まる
  - どれからも取れなければ、data に `role_identity: not_recorded` を足す。`role_arn` は今までどおり空文字で残す (report.json の data の項目を消すのは互換を壊す変更。ADR 0054)。向きは決めない。
    見出しは「既知リストに無い <呼び出し元> の引き受け 1 回 (引き受け先は記録に無い。断られた引き受け、MFA なし)」(全部が断られた記録でなければ「断られた引き受けを含む」、断られた記録が無ければ句を書かない)
  - Key は `<呼び出し元>-><引き受け先>` のまま。エラーの文から取れた記録は、以前のロールの部分が空の Key (`<呼び出し元>->`) から引き受け先の ARN の Key に変わる
    (新しい finding になり、以前の Key の ack は効かない。以前の Key の finding は event 型なので、観測されなくなっても自動では resolved にならない)。取れない記録の Key と、Fingerprint の作り方は変えない
- 決定 (unknown_assume_role の MFA): data に `mfa` (true / false / unknown / mixed) を出し、見出しに「MFA あり / なし / 不明 / の有無が混在」を付ける。
  - あり: 呼び出しに MFA デバイスを指定した (`requestParameters.serialNumber` がある。STS の AssumeRole は MFA を `SerialNumber` と `TokenCode` で渡し、CloudTrail の記録には呼び出し側・ロール側とも `serialNumber` が載る)、
    または呼び出し元のセッションが MFA で認証済み (`userIdentity.sessionContext.attributes.mfaAuthenticated` が `true`。一時的な認証情報とコンソールのセッションに載る)。
  - なし: `mfaAuthenticated` が `false` と記録にあり、`serialNumber` が無いときだけ。
  - 不明: どちらの項目も無い (長期のアクセスキーでの呼び出し、ロール側の記録など)。項目が無いことを「なし」と書かない。
  - mixed: 1 つの finding のイベントで判定が揃わない (1 件の「あり」で全体を「あり」と書かない)。
  - `serialNumber` の値は残さない (MFA デバイスの ARN に利用者名が入る)。collector は AssumeRole* のときだけ、有無を `data.mfa_serial: true` に残す。
- 決定 (OIDC の引き受けの記録。ADR 0055): `AssumeRoleWithWebIdentity` の記録 (`userIdentity.type` は `WebIdentityUser`) には呼び出し元の ARN が無い。
  主体 (`PrincipalARN`) は空のままにし、sub を主体にしない (`principals`・主体の活動の日次集計に載せない)。collector は data に次を残す。
  - `oidc_provider` (`userIdentity.identityProvider` の `oidc-provider/` より後ろ。ARN でなければ値そのもの。決まった形でなければ `unparsed`)・`oidc_provider_account` (ARN のアカウント)
  - GitHub のプロバイダのときだけ sub (`userIdentity.userName`) を読む。形は `repo:<組織>[@<数字>]/<リポジトリ>[@<数字>]:` の後に `ref:<ref>`・`environment:<名前>`・`pull_request`。
    読めたら `oidc_sub_form: github` と各部分 (`oidc_repo`・`oidc_owner_id`・`oidc_repo_id`・`oidc_sub_kind`・`oidc_ref`・`oidc_environment`) を残し、**sub そのものは残さない**。
    ID 入りの形は ID を外した形で比べる (ID は別の項目)。ref は `refs/` で始まり英数字と `._/@+=-` だけ、environment は英数字と `._-` と途中の空白だけ
    (通知にそのまま出る値なので、git や GitHub が許す文字より狭くする)。外れたら `oidc_sub_form: unparsed` (値は残さない。sub の形をカスタマイズしたリポジトリを含む)
  - GitHub 以外のプロバイダは `oidc_sub_form: not_read` (sub は読まず、残さない。利用者ごとの ID が入るプロバイダがある)
  - `gha_run_id`: `userAgent` が `exec-env/GitHubActions` を名乗るときの `md/run_id#<数字>`。呼ぶ側が書ける値なので判定に使わない (調べる手がかり)。
    実際の記録 (2026-11-21) では付かなかった: 今の configure-aws-credentials の userAgent (`aws-sdk-js/3.x … configure-aws-credentials-for-github-actions` の形) には実行の ID が入らない。
    実行を探す手がかりは、`repo`・`environment` / `ref`・引き受けの時刻が主になる (ADR 0081 の追記)
  - `roleSessionName` は残さない。**`job_workflow_ref` は CloudTrail に記録されない**ので、どのワークフローのファイルからかは残せない
- 決定 (信頼ポリシーの記録。ADR 0056): `UpdateAssumeRolePolicy` (`requestParameters.policyDocument`) と `CreateRole` (`assumeRolePolicyDocument`) の信頼ポリシーを collector が読み、
  判定に使う値だけを data に残す (文書そのものは残さない): `trust_policy` (ok / unreadable。必ず付ける)・`trust_wildcard`・`trust_accounts` (AWS / Federated の主体のアカウント)・
  `trust_federated` (ARN でない Federated の値)・`trust_has_condition`。見るのは `Effect: Allow` の Statement の `Principal` だけ。`"*"`・`"AWS": "*"` は `*`。
  Allow + `NotPrincipal` も `*` として扱う (「挙げた主体以外の全員」。バケットポリシーの判定と同じ。ADR 0056 の本文は「読めない」と書いたが、重い側に寄せた)。
  `Service` は数えない。決まった形でない主体 (消えた主体の ID など)・JSON として読めない・大きすぎる・一覧が上限を超える文書と、`requestParameters` の無い記録
  (拒否された呼び出し) は unreadable。URL エンコードされた文書とオブジェクトのままの文書も読む。`Condition` は判定しない (有無だけ)
- 決定 (unknown_assume_role の送信元): collector は `sourceIPAddress` が IP ならそのまま残し、チェックは finding の `ips` に出す (落としていない)。`ips` が無いのは、
  記録の送信元が AWS のサービス名 (`AWS Internal` など) で IP が無いとき。このとき root_usage と同じく `invoked_by` (経由したサービスの一覧) を出し、IP が無い理由が分かるようにする。
- 決定: unknown_assume_role の Key と Fingerprint は変えない。向きは Key (呼び出し元とロール) から決まる。MFA を Fingerprint に足すと、既存の finding が一斉に changed になる。
  IP もサービス名も無ければ「IP の記録の無い送信元から」。以前は「… が  から N 件」と崩れ、読む人と aratam の LLM が送信元不明の操作と受け取った。
  Key・重大度・Fingerprint は変えない (表示だけの変更。既存の finding は changed にならない)。IP があるときの見出しと data も変えない。
  送信元を見出しに書く他のチェック (principal_new_source・login_bruteforce など) は、送信元が空なら句ごと出さないので崩れない (確認済み)。
- 決定 (ADR 0037・0041): サービス名はログ由来の値なので、見出しと data に出すのは決まった形だけ (`record.ServiceName`)。`AWS Internal` か、
  `<名前>.amazonaws.com` (小文字の英数字・`.`・`-`、64 文字まで)。形に合わない値は捨てる (記法や改行を含む値を見出しに出さない)。ファズ `FuzzServiceName` で固定する。
  中国などのパーティションの `.amazonaws.com.cn` は対象外 (必要になったら足す)。
- 決定 (ADR 0027): 主体の項目の `dynamic_source: true` は「送信元が毎回変わる主体」(CI のランナーなど)。principal_new_source の low (新しい送信元だけ) を出さない (medium 以上は出す)。
- 決定 (ADR 0027): `secrets_access` は「主体 (ARN の完全一致) × 読んでよい秘匿値 (名前・パスの glob)」。secret_access は一致する秘匿値を初出に数えない (一括読み出しの数には数える)。シークレットの ARN はシークレット名の部分でも比べる。空の `secrets`・空の要素・`principal` の無い項目は読み込みエラー。
- 決定 (ADR 0073): `secrets_access` の項目の `bulk: exempt` (明示の opt-in) は、一致する秘匿値を secret_access の一括読み出しの数からも外す (起動のたびに決まった組をまとめて読むロール)。値は `exempt` だけ (書かなければ今までどおり)。`note` は必須、`principal` はロールの ARN (`:role/` を含む)、`secrets` は名前 (`arn:` は不可) で、ワイルドカードがあれば最初のワイルドカードより前に `/` で閉じた空でない区切りが 2 つ以上 (`/a/b/*`・`a/b/*` は可、`*`・`/*`・`a/*`・`/a/b*` は不可)。外れたら読み込みエラー。`approve` は書かない。
- 決定 (ADR 0079): `secrets_access` の項目の主体は `principal` (完全一致) か `principal_pattern` のどちらか 1 つ (両方・どちらも無いのは読み込みエラー)。`principal_pattern` は CloudFormation が付ける末尾の乱数だけを `-*` にしたロールの ARN で、`arn:<パーティション>:iam::<12 桁>:role/` で始まり、ワイルドカードは末尾の `-*` の 1 つだけ、ロールの名前の固定の部分は `-` で区切った空でない部分が 2 つ以上。照合では `*` は英数字の 1 文字以上にだけ一致する (`/`・`:`・`-` を越えない。`principals` の `arn_pattern` より狭い)。`bulk` の有無によらず同じ規則。外すかの判定 (サービスのロールか・ECS の発行との突き合わせ) は読み取りの実際の主体の ARN で行う。一致した主体の finding・info の行の data に `secrets_access_principal_patterns` と、同じ pattern に一致した窓の主体が 2 つ以上なら `principal_pattern_principals` を書く (重大度と Fingerprint は変えない。data を書くのはその run で new・changed・recurred になった行だけなので、前の run から続く still_open の行には付かない。ADR 0079 の 4 節への追記)。
- 決定 (ADR 0076): `bulk: exempt` で窓の側の読み取りを外すのは、ECS (`ecs-tasks.amazonaws.com`) の `AssumeRole` で発行された認証情報が、発行から `checks.secret_access.bulk_exempt_within` (既定 2m、0 より長く 15m 以下) の内に使われたものだけ (secret_access の決定)。Lambda・EC2 のインスタンスプロファイルのロールは外れない
- `tags` の語彙は `deploy` (ADR 0008) と `ai` (決定: Step 3。監査ロール・AI 用の主体。ai_path_usage が利用を毎回 info に出す)。approve は語彙外のタグを拒否する。
- 決定 (ADR 0022): `expected_denied` は access_denied で数えない「想定済みの拒否」(「サービス:操作」の glob。`*` は任意の文字列、`?` は 1 文字、大文字小文字を区別)。
  主体に一致する期限内の項目すべての `expected_denied` の和で判定する (項目ごとに理由と期限が違ってよいため。タグの判定に使う項目の選び方と、同じ arn の重複の後勝ちは変えない)。
  期限切れの項目の分は除かない。空のリスト・空の要素・コロンの無いもの・空白を含むものは読み込みエラー。`expected_denied` を持つ項目は `note` が必須。
  項目そのものは主体も承認する (expected_denied のためだけに項目を作ると new_principal なども止まる)。
- 決定 (ADR 0055): `oidc_subjects` は、OIDC でのロールの引き受け (`AssumeRoleWithWebIdentity`) の「既知の入り口」。oidc_assume_role が (プロバイダ, sub, ロール) の組を比べる。
  - `principals` とは別の節にする (ADR 0047 と同じ理由)。ロールを `principals` で承認しても入り口は既知にならず、ここに書いてもロールは主体として承認されない
  - `provider` (必須) はプロバイダの名前 (ARN の `oidc-provider/` より後ろ。ARN は書けない)、`role` (必須) はロールの ARN の完全一致 (glob は書けない)、`note` は必須
  - GitHub (`token.actions.githubusercontent.com`) の項目は `repo` (組織/リポジトリの完全一致。glob は書けない。大文字小文字は区別しない) が必須で、
    `refs` (ブランチ・タグの glob。`*` か `refs/` で始まる。先頭から末尾までの一致)・`environments` (名前の完全一致)・`pull_request: true` のどれか 1 つ以上を必ず書く
    (「リポジトリの全部」という暗黙の広さを持たせない)。GitHub 以外の項目は `provider` と `role` だけ (sub は読まないので、`repo` などは書けない)
  - `hours` (許す時間帯。UTC の `HH:MM-HH:MM`。終わりは含まない。日をまたぐ書き方も可)・`source_ips` (許す送信元の CIDR) は任意。書かなければ見ない。
    一致する期限内の項目のどれか 1 つが、時間帯と送信元の両方を許せば内
  - `expires` は `assume_destinations` と同じ (期限日の終わりまで有効)。`config check` は、同じ入り口を書いた項目と期限切れの項目を warn にする
  - `arata approve` はこの節を書かない (ADR 0055。人が書く)
- 決定 (ADR 0047): `assume_destinations` は、外向きの引き受けで「行き先として既知のアカウント」。unknown_assume_role は、
  **外向き・行き先のアカウントが期限内で載っている・MFA あり (その組の全イベントで)** の全部を満たす引き受けだけを報告しない。
  知らない行き先、MFA なし・不明・混在、内向き、内部、向きが決まらない引き受けは今までどおり high。
  - `principals` の `account:` (呼び出し元として既知。そのアカウントの全主体を承認する) とは意味が逆なので、節を分ける。
    行き先を既知にしても呼び出し元は承認されず、呼び出し元を承認しても行き先は既知にならない
  - `account` (12 桁。必須) と `note` (必須) を書く。`roles` (任意) はロール名の glob (ARN の `role/` より後ろ。パスを含む。先頭から末尾までの一致) で、
    書けばそのロールだけに絞る。ARN や `arn_pattern` は書けない (アカウントを決めるのは `account` だけ)。`expires` は principals と同じ
  - 同じアカウントの項目は複数書ける (ロールごとに理由と期限を分けられる)。期限内の項目が 1 つでも一致すれば既知
  - 報告しなかった分は、行き先のアカウントごとに info で 1 行出す (Key は `known-destination:<アカウント>`。data に件数・`callers`・`roles`・`ips`)。
    黙って消さない。info は件数・通知に数えない。Fingerprint は固定 (顔ぶれが変わっても changed にしない)
  - 既知にした行き先なのに報告するときは、data に `destination_status` (approved / expired) を出し、見出しの括弧に理由
    (「行き先は既知だが、MFA ありと確かめられないので報告」「行き先の承認は期限切れ」) を足す。Key・重大度・Fingerprint は変えない
  - 却下した案「MFA があれば行き先に関係なく報告しない」: 知らないアカウントへの移動・MFA 後のセッションの奪取・本人の不正が見えなくなる。
    行き先を既知にしても、MFA 後のセッションの奪取は見えない (principal_new_source と、行き先のアカウント側の監査で補う)。契約が終わったら項目を消す
  - `config check` は重なる項目と期限切れを warn にする。`doctor` は監査対象のアカウントそのものを書いた項目を ng にする (sts:GetCallerIdentity で比べる)
- 決定 (ADR 0120): `assume_pairs` は、自アカウントの中の引き受け (内部の向き) で「既知の呼び出し元 × 引き受け先のロール」の組。unknown_assume_role は、
  **内部・呼び出し元とロールの名前が期限内の項目に当たる・項目が `require_mfa: true` なら MFA あり (その組の全イベントで)** の全部を満たす引き受けだけを報告しない。
  組に無いロール、MFA を求める組に MFA なし・不明・混在、期限切れ、外向き、内向き、向きが決まらない引き受けは今までどおり high。
  - `principals` (主体を丸ごと承認する) とは別の節。組は呼び出し元を主体として承認しない (new_principal・iam_changes などは今までどおり)。
    外向きは `assume_destinations` だけ、内部は `assume_pairs` だけが効く
  - 呼び出し元は `caller` (完全一致) か `caller_pattern` (glob) のどちらか 1 つ。自アカウントの主体の形 (12 桁を固定し、`user/`・`role/`・`assumed-role/`・`federated-user/` で始まる) で、
    root は書けず当たらない。`caller_pattern` は種類の後ろに固定の文字が要る。`roles` (必須) は `assume_destinations` の `roles` と同じ形で、`*` `?` `/` だけの glob は書けない。
    `require_mfa` (true / false) と `note` は必須。`expires` は principals と同じ
- 決定 (ADR 0121): `assume_pairs` の項目は、`caller` / `caller_pattern` の代わりに `caller_account` (外部アカウントの 12 桁) を書ける。`caller_account` の項目は内向き
  (外部アカウントが自アカウントのロールを引き受ける) にだけ効き、**内向き・呼び出し元のアカウントとロールの名前が期限内の項目に当たる・`require_mfa: true` なら MFA あり** の全部を満たす引き受けを報告しない。
  `caller` / `caller_pattern` の項目は内向きに効かず、`caller_account` の項目は内部に効かない (外向き・内部・内向きは向きで分かれ、1 つの引き受けに 2 つの節は効かない)。
  - ロール側の記録には呼び出した主体が残らない (呼び出し元は `arn:aws:iam::<外部>:root`) ので、アカウントで当てる。記録が外部の主体の ARN を持つ内向きも、そのアカウントの項目に当てる。外部アカウントを主体として承認しない
  - MFA は記録から決める (内部と同じ規則)。コンソールのスイッチロールのロール側の記録は「不明」なので `require_mfa: true` の項目に当たらず、`pair_status: mfa_required` で high のまま。
    信頼ポリシーの `aws:MultiFactorAuthPresent` では確かめない (arata は今の信頼ポリシーを持たない。CloudTrail の CreateRole・UpdateAssumeRolePolicy の要約だけで、Condition の中身は残さない。ADR 0121 の検討した選択肢)
  - 報告しなかった分は外部アカウントごとに info の 1 行 (Key `known-inbound-pair:<アカウント>`。data は `known_pair`・`caller_account`・`direction: inbound`・`mfa`・`callers`・`roles`・`allowlist_subjects` など)。Fingerprint は固定
  - `config check` は、`principals` の `account:` で承認済みのアカウントを書いた項目を warn にする (組が効かない)
  - 報告しなかった分は、呼び出し元ごとに info で 1 行出す (Key は `known-pair:<呼び出し元の ARN>`。data に `known_pair`・`pair_caller`・`roles`・`count`・`mfa`・`allowlist_subjects`)。
    Fingerprint は固定。`caller` / `role_arn` は持たせない (approve の対象にしない)
  - 組があるのに報告するときは、data に `pair_status` (`mfa_required` / `expired`) を出し、見出しの括弧に理由を足す。Key・重大度・Fingerprint は変えない
  - `arata approve` は組を書かない (人が書く。1 つの finding からロールの束の glob を決められない)。info の行は approve できない
  - `config check` は同じ組の項目・期限切れ・`principals` で承認済みの `caller` (組が効かない) を warn にする

### 6-2. 状態遷移

```
観測 ──(allowlist に無い)──> finding: open (new として報告)
   │
   ├─ arata approve <finding-id> --note "..." [--expires 2026-12-31]
   │     → allowlist.yaml に追記 (approved_by は OS ユーザーか --by)、finding は resolved
   │     → 追記後の allowlist で対象主体が承認済みになる他の finding (new_principal / unknown_assume_role) も resolved
   │     → git への commit は人が行う (--commit で代行も可)
   ├─ arata approve <finding-id> --destination --note "..." [--destination-role glob] [--expires 2027-03-31]
   │     → unknown_assume_role の外向き・MFA ありの finding の行き先のアカウントを assume_destinations に追記 (主体は承認しない)、finding は resolved (ADR 0047)
   │     → 同じ行き先への外向き・MFA ありの他の finding (ack 済みを含む) も resolved
   │     (ack / snooze / resolve / approve は --reason (approve は --note) と --by を finding_actions に残す。ADR 0068)
   ├─ arata ack <finding-id>         → acked。再報告しない。報告には出ず、arata review の未対応一覧に残る (重大度が上がれば changed で再報告)。
   │     週次の「黙らせているもの」に出る (ADR 0068 の 3 節)
   │     (ack / snooze / resolve の --dry-run は、同じ検査をしてストアを書かない。S3 にも送らない。ADR 0068 の 8 節)
   │     → 片付けの表 (checks.TriageRows。正は playbook の「片付け」) が許さなければ止める (ACK_REFUSED。approve / snooze / resolve を案内)。
   │       表は high・critical と、同じ Key で重大度の上がる余地の無い行で ack を許さない (一部の Key だけの行は Key の接頭辞で引く。ADR 0077)。review --format json の triage.allowed に許す操作。--force --reason でだけ通し、記録に forced (守りを越えたときだけ真。--force には --reason が要る。ADR 0068)
   ├─ arata snooze <finding-id> --until 2026-11-01   → 期日まで沈黙、期日に再報告
   ├─ arata resolve <finding-id>     → resolved。その時点の証拠を片付け済みにする。新しい証拠が来たら new (同じ証拠では戻らない。ADR 0103)。resolved への resolve は何もしない
   │     (ack / snooze / resolve は ID を複数取る。全部を確かめてから 1 回で書き、1 件でも通らなければ何も書かない。ADR 0080)
   └─ 放置                              → その run で同じ内容で再び観測されれば still_open として報告に出る (event 型は観測の無い窓では出ない)。
                                           未対応の全部は arata review (ADR 0068 の追記)

allowlist.yaml を人が直接編集して承認 ──> 次の evaluate の冒頭で該当 finding を resolved (reason: allowlisted。行き先を足したときは known_destination、OIDC の入り口を足したときは known_oidc_subject)
expires 到来 ──> その主体の次回観測は new (expired) として再報告
90 日間観測の無い approved 主体 ──> 四半期レポートで「削除候補」
```

`arata review` は open / acked の一覧を対話なしで表示する (組み込み側の LLM が「承認してよいか」を人に聞く材料)。
approve は allowlist を書き換えるので、組み込み側ではなく人 (または人の承認を得た LLM) が実行する前提。

決定 (承認フローの実装。Step 2):
- `approve` の対象: new_principal は Key の主体、unknown_assume_role は呼び出し元、iam_changes は変更した主体 (`--tag deploy` で既知デプロイ主体にする用途)。
  主体が外部アカウントの root なら `account:` で承認する。`--account` で主体のアカウント全体、`--arn-pattern` で glob を承認できる (パターンが主体に一致するときだけ)。
  それ以外のチェック (root_usage やアプリ層) は主体の承認ではないので approve できず、ack / snooze / resolve を使う。ルートユーザーは承認できない。
- `--note` は必須。`approved_by` は `--by`、省略時は OS のユーザー名。`approved_at` は今日 (UTC)。`--expires` は過去日を拒否する。
- allowlist.yaml への書き込みは、元のテキストを保ったまま principals の末尾に行を差し込む (ADR 0010)。同じ対象のエントリが既にあれば拒否する (期限の延長などは人が直接編集する)。
- `--commit` は allowlist.yaml だけをパス指定で commit する (stage 済みの他の変更を巻き込まない)。allowlist.yaml が git の作業ツリーに無ければ、書き込む前に失敗する。push は人が行う。
- 承認による一括解消: approve の直後と evaluate の冒頭で、open / acked / snoozed の new_principal / unknown_assume_role のうち対象主体 (主体 / 呼び出し元) が
  allowlist で承認済みのものを resolved にし、Data に `resolved_reason: allowlisted` と `allowlist_subject` を残す。evaluate で解消したものはレポートの `resolved` に出る。
  unknown_assume_role は event 型で、観測されなくても resolved にならないため、これが無いと承認後も未対応一覧に残り続ける。
  iam_changes は対象外 (承認済みでも deploy タグの無い主体の IAM 変更は報告するチェックなので、承認を理由に解消すると次の観測で new に戻る)。approve した 1 件だけを resolved にする。
- 決定 (ADR 0047): `approve <id> --destination` は、主体ではなく行き先のアカウントを `assume_destinations` の末尾に追記する (差し込み方は principals と同じ。節が無ければ末尾に足す)。
  対象は unknown_assume_role の外向きで MFA ありの finding だけ (MFA が無い・不明の finding は、行き先を足しても報告が続くので断る)。
  アカウントは finding の data (ログ由来) の `role_arn` から取り、12 桁のロールの ARN として読めて `role_account` と一致するときだけ書く。
  `--destination-role <glob>` (複数可) でロールに絞る (finding のロールに一致するものを求める)。`--account` / `--arn-pattern` / `--tag` / `--expected-denied` とは一緒に使えない。
  重なる項目が既にあれば拒否する。`review --format json` は、使える finding に `approve_destination` (行き先のアカウント ID) を出す。
- 決定 (ADR 0068 の 4 節・6 節): `review --format json` の各 finding に `triage` (`allowed` = 許す操作、`escalates` = 同じ Key で重大度が上がりうるか、
  `doc` = `arata help ai playbook <check>`、`section` = `片付け`) を出す。`allowed` は片付けの表 (`checks.TriageRows`) の行から、その finding で approve できなければ approve を除いたもの。
  表の正は各 playbook の「片付け」の節の表 (| 重大度 | 上がる余地 | 許す操作 |) で、`internal/checks` のテストが行の順まで突き合わせる。
  表の決まり (テスト): ack を許すのは上がる余地のある行だけ、high・critical は ack を許さない、approve は `arata approve` が受け付けるチェックだけ、snooze・resolve は常に許す。
  上がる余地ありの行は、同じ Key で軽い観測と重い観測を作るテストで確かめる。一部の Key だけ上がるチェック (iam_changes の信頼ポリシー) は「なし」に倒す。
- 決定 (ADR 0080): ack / snooze / resolve は ID を 1〜100 件取る (引数ごとに空白・タブ・改行・カンマで分ける。`engine.ParseFindingIDs`)。同じ status・理由・期日・force・操作した人を全部に当てる。
  書く前に全部の ID の形・重複・finding の有無と状態・片付けの表・期日を確かめ、1 件でも通らなければ何も書かずに止め、止めた ID を全部出す (ID ごとに ERROR のログ 1 行。
  終了コード 2。code は全部が ack の守りなら ACK_REFUSED、ほかが混ざれば CONFIG_INVALID)。重複はエラー。通れば 1 つのトランザクション (`SetFindingStatuses`) で書き、確定 (Commit) は 1 回。
  `--format json` は ID ごとの結果 (`arata schema triage-result`。止めたときも出す)。上限 100 は、日次の片付けの実例 (42 件) の 2 倍を超え、Summary で人が確かめられる量。
  却下した案 (ID のファイル、ワークフローで 1 件ずつ回す、通った分だけ書く) は ADR 0080
- 決定: run の report.json の各 finding にも、review と同じ `triage` を載せる (項目の追加なので互換。期間の報告の `open` には載せない)。Slack や報告から片付けの案を作る人が review を引かずに済むように。
  report は engine に依存しないので、`report.Input.Triage` に engine の関数を渡す。aratam は triage を LLM に渡さない (同じ表は playbook の「片付け」の節として system に入る。LLM の入力の大きさは変えない。`docs/aratam.md` 3 章)
  表に無い組 (この版が知らない重大度) は ack を許さない
- 決定 (ADR 0047): 行き先による一括解消も、同じ 2 か所 (approve の直後と evaluate の冒頭) でする。open / acked / snoozed の unknown_assume_role のうち、
  外向き・行き先が期限内で既知・finding の `mfa` が true のものを resolved にし、`resolved_reason: known_destination` と `allowlist_subject` を残す。
  ack 済みの finding も同じ (MFA が無い・不明のものは残る)。行き先を消す・期限が切れると、次の引き受けは new として報告される。
  報告しなかった分の info の行は、その行き先の期限内の項目が無くなったら resolved にする (`resolved_reason: destination_removed`)。
- 決定 (ADR 0120): 組 (`assume_pairs`) による解消は evaluate の冒頭でする (approve は組を書かないので、経路は人が既知リストを直したときだけ)。open / acked / snoozed の
  unknown_assume_role のうち、内部で、data の `caller` と `role_arn` が同じ 12 桁のアカウントの ARN として読め `caller_account`・`role_account` と一致し、期限内の項目に当たる
  (`require_mfa` なら finding の `mfa` が true) ものを resolved にし、`resolved_reason: known_pair` と `allowlist_subject` を残す。
  組に当たって報告しなかった分の info の行は、その呼び出し元の期限内の項目が無くなったら resolved にする (`resolved_reason: pair_removed`)。
  決定 (ADR 0121): 内向きの finding も同じ (data の `caller` と `role_arn` が別の 12 桁のアカウントの ARN として読め、`caller_account`・`role_account` と一致し、`caller_account` の期限内の項目に当たる)。
  内向きの info の行 (`known-inbound-pair:`) は、その外部アカウントの期限内の項目が無くなったら resolved にする (`resolved_reason: pair_removed`)。
- 決定 (ADR 0055): `oidc_subjects` による解消も、evaluate の冒頭でする (approve は `oidc_subjects` を書かないので、経路は人が既知リストを直したときだけ)。
  open / acked / snoozed の oidc_assume_role のうち、知らない組として報告した finding (`reasons` が `unknown_subject` だけ) の組が期限内の項目に一致するものを
  resolved にし、`resolved_reason: known_oidc_subject` と `allowlist_subject` を残す。時間帯・送信元の外の finding と平常帯の行は解消しない (入り口は既に既知)。
  報告しなかった分の info の行は、そのロールが期限内の項目から無くなったら resolved にする (`resolved_reason: oidc_subject_removed`)。
  `principals` での承認 (ロールを主体として承認) では解消しない。`approve` は oidc_assume_role の finding を断り、`oidc_subjects` に書くよう案内する。
- 決定 (ADR 0022): access_denied は `approve <id> --expected-denied <glob>` (複数可) でだけ approve できる。主体 (外部アカウントの root なら `account:`) の項目を
  `expected_denied` 付きで追記し、finding は resolved にしない (次の run で除いて数え直す。event 型なので閾値を下回れば open のまま沈黙する)。
  主体の項目が既にあれば書き換えずに止まり、足す行 (`expected_denied: [...]`) をエラーに示す。`--expected-denied` を付けない approve は拒否する。
- 決定 (ADR 0022): ack / snooze はその時点の重大度を `suppressed_severity` に記録する。それより重い観測で再報告される (4-2)。
- `snooze --until YYYY-MM-DD` はその日の 0 時 (UTC) まで沈黙し、以後は resolve と同じ (片付け済みの証拠に無いものが来たら new。event 型。ADR 0103 の 3 節)。
  決定 (ADR 0103 の 3 節): resolved の finding への `ack` / `snooze` は `FINDING_RESOLVED` で止める。`resolve` は何もせずに通す (冪等。記録も書かない。`--format json` の result は `unchanged`)。無い ID は `FINDING_NOT_FOUND`。
- `review` は既定で open / acked を重大度の高い順 → 初出の古い順に出す。`--status` で snoozed / resolved も出せる。approve できるものは対象 (`approve`) を示す。`--format table|json`。

## 7. チェック一覧 (初期セット)

| チェック | 周期 | 必要レコード | 判定 | 重大度 |
|---|---|---|---|---|
| root_usage | hourly | trail_event | Root の利用 | critical |
| defense_evasion (決定: 当初の trail_tampering を置き換え。daily) | daily | trail_event | 監査・検知の仕組み (CloudTrail・GuardDuty・Access Analyzer・ログ・フローログ・Config・Security Hub・WAF のログ・証跡の宛先バケット) を止める・弱める操作の成功。決定: ADR 0026 | critical / high (deploy タグなら 1 段下げる) |
| unknown_assume_role | hourly | trail_event | 呼び出し元 ARN が allowlist に無い AssumeRole。決定 (Issue #161): 重大度は high。同じ組 (Key) の引き受けが全部断られた (errorCode あり) ときは 1 段下げて medium (oidc_assume_role・ecs_exec の失敗の試行と同じ)。1 件でも成功すれば high で、成功が後で加われば medium → high に上がる。決定: AWS サービス主体 (EC2 / Lambda がインスタンスロールを引き受けるもの) は対象外。決定 (ADR 0055): OIDC での引き受け (`AssumeRoleWithWebIdentity`) も名前で対象外にする (oidc_assume_role が扱う)。向き (外向き / 内向き / 内部) と MFA の有無を見出しと data に出す (6 章の決定)。決定 (ADR 0047): 外向きで、行き先のアカウントが allowlist の `assume_destinations` に期限内で載っていて、MFA ありの引き受けは報告しない (行き先ごとに info で 1 行残す)。決定 (ADR 0120): 内部で、呼び出し元とロールが allowlist の `assume_pairs` の期限内の項目に当たる引き受け (`require_mfa` なら MFA あり) は報告しない (呼び出し元ごとに info で 1 行残す) | high (報告しなかった分の行は info) |
| oidc_assume_role | hourly | trail_event | OIDC でのロールの引き受け (`AssumeRoleWithWebIdentity`) を (プロバイダ, sub, ロール) の組にまとめ、allowlist の `oidc_subjects` と比べる。sub を読むのは GitHub のプロバイダだけ (ほかは (プロバイダ, ロール) の組)。既知の入り口の分は報告せず、ロールごとに info で 1 行残す。`job_workflow_ref` は記録に無いので、ワークフローの単位では見られない。決定: ADR 0055 | high (既知のロールに、項目に無い入り口から) / medium (どの項目にも無いロール。既知の入り口だが項目の時間帯・送信元の外) / low・medium (既知の入り口の、その日の回数が平常帯超え) / low (全部失敗) |
| secret_access (決定: 当初の secret_access_unknown を置き換え。daily) | daily | trail_event | 秘匿値 (Secrets Manager・SSM SecureString) の「主体 × 秘匿値」の初出と一括読み出し。決定: ADR 0027 | low / medium / high |
| guardduty_findings | hourly (High) / daily (他)。決定: Step 3 は weekly のみ (state) | guardduty | finding ID 初出、count 増加 | severity 準拠 |
| iam_changes | daily | trail_event | CreateAccessKey / CreateUser / CreateRole / Attach*Policy / Put*Policy / UpdateAssumeRolePolicy / CreateLoginProfile / サインインの長さを変えた UpdateLoginProfile (ADR 0092) | medium (既知デプロイ主体なら info。決定: 既知デプロイ主体 = allowlist の principals で `tags: [deploy]` を持つもの)。決定 (ADR 0056): CreateAccessKey と、信頼ポリシー (UpdateAssumeRolePolicy / CreateRole) に外の主体がある・読めない変更は既知デプロイ主体でも medium、信頼ポリシーが誰でも (`*`) を許す変更は誰でも high |
| access_denied | daily | trail_event | 拒否された API 呼び出しの主体ごとの種類 (幅) と件数 (量) が平常帯超え。権限の列挙の兆候。決定: ADR 0021 | 幅は medium (種類が多ければ high)、量は medium |
| console_login (未実装。ADR 0005 の例にもあるが、チェックは無い。ログインの失敗は login_bruteforce) | daily | trail_event | 失敗が閾値超え、MFA 無し成功 | medium / high |
| new_principal | daily | principal_seen | allowlist にも principals にも無い主体。決定: principals.status が unknown / expired の主体を毎回観測する (承認されるまで still_open として残る)。root は root_usage が扱うので対象外 | medium |
| principal_new_source (決定: 当初の new_source_ip を置き換え。国の判定はしない) | daily | trail_event, principal_seen (+ 主体の活動の日次集計) | 既知の主体の初めての送信元 (/24・/48)・書き込みのリージョン。決定: ADR 0027 | low / medium / high |
| signin_session | daily | trail_event, principal_seen (+ 主体の活動の日次集計) | aws login のログインのセッションの出し直しが、そのセッションでまだ見ていない送信元から来た・失敗した出し直し・1 日のセッションの数の増加。決定: ADR 0092 | high (主体の平常帯の外。平常帯が短い間は medium。`near_prefix: true` なら平常帯と同じ /16・/32 の内は medium。ADR 0126) / low |
| unused_region_activity (決定: 当初の foreign_region を置き換え) | daily | unused_region_event (`cloudtrail-unused-regions`) | ふだん使わないリージョン (有効なリージョン − cloudtrail-lookup の regions) での書き込み。サービスリンクロールの読み取りだけなら low (ADR 0149)。決定: ADR 0032 | critical / high / medium / low |
| cost_anomaly | daily | cost_anomaly (`cost-anomaly`) | AWS Cost Anomaly Detection の異常を予想に対する増加の割合で。決定: ADR 0032 | high / medium |
| public_exposure (決定: 当初の network_exposure を置き換え) | daily | trail_event | SG の 0.0.0.0/0・::/0 開放、S3 の公開 (ポリシー・ACL・Public Access Block)、RDS PubliclyAccessible、スナップショット / AMI の公開共有、Lambda の Principal `*`。決定: ADR 0026。Public Access Block は前の状態と比べる (ADR 0086。posture の snapshot はあれば使う) | high / medium / low / info (deploy タグでも下げない) |
| ecs_exec | hourly | trail_event | 本番のコンテナでシェルを開く操作 (ECS Exec の `ExecuteCommand`) を、主体 × クラスター × コンテナ × UTC の日でまとめて毎回報告する。決定: ADR 0072 | high (知らない主体。root・承認の期限切れを含む) / medium (既知の主体。知らない主体の全部失敗した試行) / low (既知の主体の全部失敗した試行)。deploy タグでも下げない |
| ssm_session (未実装。決定 (ADR 0072): ecs_exec と同じ形で別に作る。`invokedBy: ecs.amazonaws.com` の StartSession (ECS Exec の一部) は除き、人が直接 `ecs:` の target に入ったものを ECS Exec の迂回の印にする) | daily | trail_event | StartSession の主体が allowlist 外、または深夜帯 | medium |
| login_bruteforce | daily | http_access | sign-in 失敗の IP 別件数が平常帯 (14 日中央値 × 係数) 超え、Top IP 初出 | medium |
| probe_paths | daily | http_access | 機密パス探索の 403/404 が平常帯超え | low |
| endpoint_abuse | daily | http_access (+ ログの総行数 `lines_total`) | 設定した画面 (会員登録・メッセージ送信など) への時間幅 (既定 10 分) ごとの異なり IP 数・件数がふだん (過去の幅の p99) 超え、「A の画面のあと B の画面」の連鎖がふだん超え。決定: ADR 0030 | medium / low |
| user_denied | daily | http_user (`checks.user_denied.sources`) | ログインした利用者 1 人への拒否 (既定 401・403) の件数が、本人の平常帯 (14 日中央値 × 3) とアプリの平常帯 (日ごとの最多の利用者の中央値 × 2) の両方を超え (または 7 日の窓で超え)。決定: ADR 0071・0087 | medium |
| user_id_enumeration | daily (`hourly` か `query_ids` を書けば毎時のプロファイルにも入れる) | http_user (`hourly` を書けば http_user_ids) (+ `path_ids`)。`query_ids` は waf_signup | ログインした利用者 1 人が ID を含む型で開いた異なる ID の数が、本人とアプリの平常帯を超え (または窓で超え)。拒否に混ざる成功は high。`hourly` を書けば 60 分の窓でも判定する。`query_ids` は、query の番号を替えた読みを WAF のログから送り元ごとに見る (medium)。決定: ADR 0071・0087・0164・0169 | high / medium |
| user_path_breadth | daily | http_user (+ `path_ids`) | ログインした利用者 1 人が触った型の異なりの数が、本人とアプリの平常帯を超え。決定: ADR 0071 | low |
| rate_limited_ip | daily | http_access (+ `user_sources` を書けば http_user) | アプリの回数の制限 (既定 429) が 1 日に `min_count` (既定 20) 以上返った IP。同じ IP からログインできた利用者の数 (`ip_users`) を添える。平常帯は持たない。決定: ADR 0094 の 2 節 | low |
| signup_burst | hourly | http_signup (`path_sources`・`sources` のソース) | 同じ IP から `window` (既定 10 分) の中に `min_count` (既定 3) 件以上の登録の成功。平常帯は持たない。同じ /24・/48 の束の集中 (`prefix_min_count`。2 つ以上の送り元) は medium、同じ日に方法の偏り・罠の当たりが重なれば high。方法 (`via`) ごとの時の数の平常帯超えは medium。`signup_waf` を書けば、平常で珍しい JA4 の作成の POST の集中も medium (束に重なれば束を high)。`total_surge` を書けば、登録の全体の急な増えも medium (ADR 0176)。hourly と daily の両方に入る。決定: ADR 0098 の 3 節・0106 の 4 節 | high |
| endpoint_denied_spike | hourly | http_denied (`sources` の http_access のソースで、`groups`・`statuses` を書いたとき。日の値 `endpoint_denied_window` など) | 束ごとの 60 分の窓の件数が `min_count` 以上かつ同じ UTC の時の平常帯 (直近 `baseline_days` の読んだ日の最大。超えた印のある日は外す。半分以上なら入れる) の `band_factor` 倍以上で medium、異なる送り元の数も `min_sources` 以上かつ平常帯の `sources_factor` 倍以上で high。読み終えた日の件数が `min_day_count` 以上かつ中央値の `day_factor` 倍を超えたら medium。hourly と daily の両方に入る。決定: ADR 0112 | high |
| endpoint_error_spike | hourly | http_denied (`endpoint_denied_spike` の `sources`・`endpoints` に、`error_statuses` を書いたとき。日の値 `endpoint_error_window` など) | 窓・平常帯・日の判定は endpoint_denied_spike と同じで、5xx を別の系列で数える。件数で medium、送り元の数も超えれば high。`endpoint_error_spike.endpoints` の行は `min_count` (平常帯の 1 の下支えを外す) と `severity` を変えられる。平常帯の日に 1 度も出ていないステータスが窓に `new_status_min_count` 以上で medium (日が足りない間は鳴らさない)。同じ窓で `merge_min_groups` 以上の束が超えたら 1 つにまとめる。件数と送り元の数を必ず両方出す。hourly と daily の両方に入る。決定: ADR 0145 | high |
| dest_fanout | hourly | http_dest (`sources` の request_lines のソースで、`request.dest` を書いたとき。日の値 `dest_window_max` など) | 1 つの IP の 60 分の窓の宛先の数 (アプリの dest の行の 16 ビットの値の異なり) が `min_dests` (案 3) 以上で medium、`high_dests` (案 6) 以上か、匿名のネットワークの出口 (`anonymous`)・怪しい IP の一覧の強い理由 (`strong_ip_reasons`) に当たれば high。`shared_sources` は `shared_min_dests` (案 15) で medium (上げない)。/24・/64 のまとまり (IP が 2 つ以上、中継の出口・shared_sources を除く) は `group_min_dests` (案 8) で medium (まとまりの IP が IP の finding なら出さない)。平常帯は持たない。hourly と daily の両方に入る。決定: ADR 0117 | high |
| user_inactive_access | hourly | http_user_activity (`sources` のソース) | 有効でない利用者 (`states`) の要求。通った要求があれば critical、すべて拒まれたら medium。`states`・`ignore_states` に無い state は medium。`passed_exempt` の入口と、入り直しの後 (`relogin`) だけが通った組は medium。hourly と daily の両方に入る。決定: ADR 0098 の 2 節・0105・0123 | critical |
| user_multi_source | hourly | http_user_activity (`sources` のソース) | 同じ利用者の 1 時間の広い送り元 (/16・/32) が `high_wide` (既定 5) 以上で high、`critical_wide` (既定 4) 以上で印 (state・作ったばかり・R・N・D) があれば critical。N だけなら、重なり (国外・クラウドなどの出どころか、同じ日と窓の始まりから 24 時間のアカウントの変更) があるときだけ critical で、無ければ high (ADR 0099 の追記)。`benign_writes` を書けば、重なりが会社の数だけで、通った書き込みがその口だけのものを high に下げる (ADR 0186)。`high_countries`・`high_orgs` を書けば、クラウド・Tor・国・会社のどれにも当たらない high を medium にする (ADR 0129)。`high_hosting` も書けば、ホスティングの事業者の IP を含むものは high に残す (ADR 0130)。hourly と daily の両方に入る。決定: ADR 0099 | critical |
| trap_hit | hourly | http_user_activity (`sources` のソース) | アプリの罠に当たった送り元。`lock` があれば high、`record` か知らない結果があれば medium。`skip` は報告しない。`names` で数える罠を絞れる。hourly と daily の両方に入る。決定: ADR 0106 の 1 節 | high |
| account_suspension | hourly | http_user (`sources` の request_lines のソースで、`request.suspension` を書いたもの) | 凍結の急増 (by の種類ごとの時の数が、同じ時の平常帯 (凍結の行を読んだ日の中央値 × `factor`、下限 `min_count`) を超えた) は medium。API の鍵の凍結 (鍵ごとの日・時の平常帯を超えた、平常の無い鍵は `api_key_min_count` 以上) は high。hourly と daily の両方に入る。決定: ADR 0106 の 2 節・追記 | high |
| account_suspension_open | daily | http_user (表 `suspension_open`) | `open_days` を過ぎて解除されていない凍結が、種類ごとの `max_open` を超えた (state 型)。low、`system` は medium。設定は `checks.account_suspension` を読む。決定: ADR 0106 の 2 節・追記 | medium |
| signup_waf_risk | hourly | waf_signup (`signup_waf.sources` の wafv2 のソース) と http_signup (signup の行で数えるソースの `signup_ids`) | 危険のラベル (`labels`) の付いた作成の POST の (送り元, 分) と、同じ送り元で前後 `join_window` の中の登録の成功を結んだ。登録の日から `follow_days` の間に、その利用者に trap_hit の当たり・user_multi_source か user_inactive_access の finding があれば high (related)。決定: ADR 0106 の 3 節の 3 段目と追記 | medium / high |
| login_waf_risk | hourly | waf_signup (`signup_waf.sources` の wafv2 のソース) と http_user_activity (`login_ids`・`login_writes`) | 漏れたパスワードの印 (`labels`) の付いたログインの POST と、同じ送り元で前後 `join_window` の中のログインの成功を結んだ (low)。同じ回の評価で、ログインの後 `follow_window` の中の動きを重ねる: メール・連携の変更、別の送り元からの変更、アカウントの変更の後の確かめのリンク、`outbound_min` 件以上の送信、口座の変更、多い退会は high。項目の分からないアカウントの変更だけなら `account_update_severity`。決定: ADR 0140 | low / medium / high |
| user_watch | hourly | http_user_activity (日の値 `user_watch_hour`・`user_watch_country`・`user_watch_hours_read`) | 設定に書いた利用者 (`users`) の時ごとの要求。`countries` に無い国の送り元が 1 つでもあれば `foreign_severity` (国を引けない送り元は国外にせず、数を送り元の全体の数と並べて出す)。要求の数が利用者ごとの `max_requests` を、通った書き込みが `max_writes` (任意) を超えたら `severity`。A が行の上限で切れた時は数が下限で、超えていなければ「分からない」と注記する。`waf_actions` (任意) を書いたら、WAF のログの入口の数 (`user_watch_waf`) を同じ時・同じ送り元 (`user_watch_ips`) で結んで、種類ごとの数が `max_actions` を、結ばない全体の数が `max_total` を超えたら `severity` (共有の送り元でも下げず、`shared_source` とほかの利用者の数を出す。送り元は出さない)。決定: ADR 0144・0146 | 設定に書いた値 (medium / high) |
| write_repeat | hourly | http_user_activity (日の値 `write_repeat_hour`・`write_repeat_peak`・`write_repeat_subjects`・`write_repeat_floor`・`write_repeat_hours_read`・`write_repeat_dropped`) | ログインした利用者の、同じ書き込みの口 (POST・PUT・PATCH・DELETE + 形を整えたパス) の 1 時間のくり返し。口を設定に書かなくてよい。1 人の件数が `min_count` 以上かつ口ごとの平常帯の `factor` 倍を超えたら medium、`high_count` 以上か平常帯の `high_factor` 倍以上なら high、件数 ÷ 異なる実パスの数が `scatter_ratio` 未満なら low (`one_subject`)。同じ時・同じ口で `subject_min` 以上の利用者が `min_subjects` 以上かつふだんの `factor` 倍を超えたら high (`many_subjects`。対象が散っていても下げない)。線を超えた日は平常帯から外し、半分以上の日で超えた口は新しいふだんにする。平常帯が貯まる前は、one_subject は件数の線だけ、many_subjects は `endpoints` の行に `min_subjects` を書いた口だけ。`sources` が空なら skip (ADR 0151)。`subjects` に `ip` を書けば、利用者の番号の無い書き込みを送り元ごとに同じ線で見る (平常帯は別。日の値は `write_repeat_ip_*`。ADR 0154) |
| long_activity | hourly | http_user_activity (日の値 `long_activity_hour`・`long_activity_hours_read`・`long_activity_dropped`) | 1 人の利用者が、UTC の 1 時間に `active_writes` 回以上の通った書き込みをした時 (稼働した時) が、`min_hours` 以上続いたら high (日をまたいでも 1 つの連続。medium の段は無い)。書き込みの数は A が今も数えている `a_n_w` で、`user_inactive_access.after_reset` を書いたソースだけ。読んでいない時・行の上限で切れて線に届かなかった時は連続を切り、挟めば届く利用者の数を注記する。`sources` が空なら skip (ADR 0152)。`subjects` に `ip` を書けば、利用者の番号の無い通った書き込みを送り元ごとに同じ線で見る (日の値は `long_activity_ip_*`。さかのぼるのは 7 日まで。ADR 0154) |
| login_followup | hourly | http_user_activity (日の値 `followup_*`)・表 `user_sources`。`leaked`・`new_device`・`proxy_label` を書けば waf_signup も | ログインの成功に付いた印 (強: `foreign`。中: `new_source`・`dormant`・`after_failures`・`leaked`・`shared_login`。弱: `new_device`・`hosting`・`proxy_label`) と、その後 `follow_window` の操作の組で決める。強 1 つか中 2 つ以上は、重い操作でも軽い操作でも high。中 1 つと弱は、重い操作で high・軽い操作で medium。中 1 つだけは、重い操作で medium。弱だけ・印だけ・操作だけは出さない。ただし、設定の `alone` に書いた印の組は、操作が無くても別の Key で出す (ADR 0171)。操作は秒の窓で数え、high は確かに窓に入る数で決まる時だけ。分からない印は付けず `unknown` に書く。`login_waf_risk` がその回に同じ Key で同じか重い観測を出せば出さない。`sources` が空なら skip (ADR 0163) |
| payment_probe | hourly | http_user_activity (日の値 `payment_probe_cell`・`payment_probe_read`・`payment_probe_dropped`) | `flows`: 1 人の利用者が登録の口 (`register`。失敗も数える) を、窓 `window` の中で `max_without_complete` 回より多くくり返し、確定の口 (`complete`。通った要求だけ) へ進まない。窓の中の件数は、部品の行の最初と最後の時刻から下限と上限で出す。下限が超えれば high、上限だけなら medium。確定が確かに在れば線を `completed_factor` 倍にし、在るかもしれなければ medium まで。登録の後の `window` を読み終えるまでは保留し、人数を注記する。`repeats`: 同じ口の下限が `max_per_user` を超えたら `severity`。`direct`: 番号の無い書き込みが 1 件でも来た口 (通れば `severity`、断られただけなら medium。`payment_probe_direct`)。口の件数は `write_repeat` が集める物で、クエリは変えない。`sources` が空なら skip (ADR 0165) |
| action_surge | hourly | http_user_activity (日の値 `action_surge_op`・`action_surge_read`・`action_surge_cut`・`action_surge_peak`) | 設定に書いた口 (`actions`) に、窓 `window` の中で通った要求をした異なる利用者が、`min_users` 以上で、平常帯 (過去 `baseline_days` の窓の最大) の `factor` 倍より多い。平常帯が無いうちは `min_users` だけ。確かな人数 (下限) が届いた時だけで、上限だけなら `coverage.notes` に出す。重大度は設定の値。同じ続きの次の日は、まだ数えていない人だけで線に届いた時に 2 件目 (ADR 0170) |
| new_account_activity | hourly | http_user_activity (日の値 `new_account_hit`・`new_account_read`・`new_account_cut`・`new_account_rows`) | 登録から `within` の中に、設定に書いた口 (`actions`) へ通った要求を `min_count` 回以上した利用者。確かな数 (下限) が届いた時だけで、上限だけなら `coverage.notes` に出す。重大度は設定の値。1 日 (届いた日) に開く数は重大度ごとに `max_findings_per_day` まで (早い順) で、high が超えた分は 1 件にまとめて出す。allowlist の `source_ips` からの登録は見ない (ADR 0174)。`signup_cluster` を書けば、同じ送り元からの登録の集まりの人には、行に書いた `cluster_min_count` を使う (ADR 0175) |
| page_harvest | hourly | waf_action (日の値 `page_harvest_*`。`collect: hourly` の wafv2 のソースだけ) | 1 つの送り元が、設定に書いた公開の画面 (`endpoints`) を、窓 `window` の中に max(`min_count`, 自分の過去 `baseline_days` の日の最大 × `factor`) 回以上読んだ。通した GET だけ。medium まで (全部の時を読めた過去の日が半分に満たない間は low)。確かな数が届いた時だけで、引けなかった時間・言い切れない送り元は `coverage.notes` に出す。1 日・1 ソースに 20 件まで (届いた時の早い順)。allowlist の `source_ips` は外し、`shared_sources` は `shared_min_count` を使う (ADR 0183) |
| watchlist | hourly | http_user_activity (日の値 `watchlist_op`・`watchlist_login`・`watchlist_built`・`watchlist_parts`・`watchlist_gap`)・表 `user_sources` (読むだけ) | 人が置いた一覧 (`watchlist.path`) の対象の、書いた語の操作とログインの印。重大度は一覧の型の値。事象の時刻が `from`〜`expires` の中の物だけ。見えていない所は報告の `watchlist.unseen` (ADR 0166)。同じ一覧の例外 (`except`) は `write_repeat`・`long_activity`・`login_followup`・`payment_probe` の判定の側で外す (日の値・平常帯・表は変えない)。外した数は `watchlist.excepted` |
| watchlist_unreadable | hourly | (ログを引かない。回の初めに読んだ一覧) | 一覧を読めない・壊れている・誤りの行がある (state 型。いつも high) |
| waf_label_spike | hourly | waf_action (`waf_managed_labels.sources` の `collect: hourly` の wafv2 のソース。日の値 `waf_label_hour`) | `labels` のラベルの時の数 (WebACL をまたいで足す) が、同じ時の平常帯 (収集した日のうち、ラベルの名前空間が初めて付いた日以後の中央値 × `factor`、下限 `min_count`) を超えた。`min_baseline_days` に満たない間は判定しない。同じ日の signup_burst を related。決定: ADR 0106 の 3 節 | medium |
| waf_rule_shift | hourly | waf_action (`collect: hourly` の wafv2 のソース。日の値 `waf_rule_hour`・`waf_rule_hours_read`) | `rules` に書いた終了ルールの時の数 (WebACL と action をまたいで足す) が、同じ時の平常 (その時を読み終えた日の中央値。`since` より前は数えない) より増えた (> 中央値 × `factor`、下限 `min_count`) か、減った (中央値 ≥ `drop_min_median` で ≤ 中央値 × `drop_ratio`)。向きは `rise`・`drop`・`both`。読み終えていない時・行数の上限で切れた時は減りを判定しない。ソースが 2 つ以上なら、そのルールの行が出るソースの全部が読み終えた時だけを読み終えたとする (片方の読み遅れを 0 と数えない)。`min_baseline_days` に満たない間は判定しない。決定: ADR 0141 | rules に書いた値 (medium / high) |
| waf_rule_expect | hourly | waf_action (`collect: hourly` の wafv2 のソース。日の値 `waf_expect_*`・`waf_rule_hour`・`waf_rule_hours_read`) | `rules` のルールが止めた・CAPTCHA や Challenge を出した要求のうち `may_stop` に当たらない物、または `must_stop` の形で `ALLOW` になった物が、`window` (1〜24 時間。その時で終わる窓を 1 時間ごとに見る) の中で `min_count` 以上。ソースと WebACL をまたいで足す。日をまたぐ窓は、前の日の側がもう知らせていれば、その日の分だけで数える。読み終えていない時は下限とし、線に届かなければ「分からない」と注記する。`expires` を過ぎた行は判定しない。決定: ADR 0178 | 行に書いた値 (medium / high) |
| waf_collateral | hourly | waf_action (`collect: hourly` の wafv2 のソース。日の値 `waf_collateral_*`・`waf_label_action_hour`) | 止めてはいけない入口 (`endpoints`。メソッドとパス)・ラベル (`labels`)・ログイン中らしい要求 (`session`。セッションの Cookie の印で推定、`countries` で国を絞る) が、BLOCK された・CAPTCHA や Challenge を出された。時の数は BLOCK の要求の数と、入口と session では次の時の終わりまでに解けなかった送り元の数 (ラベルは出した数)。CAPTCHA・Challenge は次の時を読み終えてから数える (23 時は待たない)。`endpoints`・`labels` は `min_count`、session の行は `min_count` か `min_ips`。`labels[].exclude_rules` の終了ルールの行はそのラベルの数に入れない (`waf_label_rule_hour` から引く。除いた数は data の `excluded`、除かなければ鳴っていた時と、評価した範囲の `waf_rule_hour` に 1 度も出ていない名前は coverage の注記。重大度は付けない)。session は `exclude_paths` (既定はアイコンと `/.well-known/*`) の要求を数えず、別のパスで解いた送り元を解けなかったに数えない (除いた数は data と coverage の注記に残す。ADR 0157)。`session.signed_in` を書けば、止めた送り元から、その日か前の日にログイン中の人がアプリを使っていたか (`ip_user_days`) を数えて添える。`absent: lower` なら、いなかったと分かった送り元を除くと線を超えない時に 1 段下げる。アプリのログを読み終えていない時は「分からない」とし、下げない (ADR 0158)。決定: ADR 0142 (と追記)・0157・0158 | 設定に書いた値 (medium / high)。`absent: lower` で下げた時は 1 段下 |
| client_mismatch | hourly | waf_client (`sources` の wafv2 のソースで、`families` を書いたとき) | アプリを名乗り UA の形が `shape` に合わないか JA4 が `ja4` の一覧に無い (A) で high、ブラウザを名乗り JA4 の ALPN が `00`・`h1` (B) で、前の `baseline_days` 日に無かった束 (新顔) は medium、あった束 (常連) と前の日の記録が `min_baseline_days` に満たない間は low。A・B とも (系統, a 部と b 部) で束ね、束の 1 時間の件数が `min_count` (仮 20) 未満なら判定しない。hourly と daily の両方に入る。決定: ADR 0100 | high |
| request_burst | daily | http_access | IP 別件数が平常帯超え (決済画面など除外パスを設定可) | low |
| waf_block_trend | daily | waf_action | 新規に鳴り始めたルール、Top IP 入れ替わり | low |
| admin_ops_unknown | daily | regex (admin) | 実行ユーザーが admin_users に無い | high |
| ai_path_usage | daily | principal_seen (決定: trail_event ではなく主体 × IP の観測を使う) | allowlist の `tags: [ai]` を持つ主体の利用を主体 × IP で常に 1 行 (info) | info |
| credential_hygiene | weekly | iam_credential_report | 未使用キー 90 日超、MFA 無し、ルートのアクセスキー の増減 (決定: 古いパスワードは後続) | medium (ルートのキーは high) |
| access_analyzer | weekly | access_analyzer | ACTIVE な finding の増減 | medium (公開は high) |
| posture (決定: posture_* ではなく 1 チェックで項目ごとに finding) | weekly | posture_item | CloudTrail 有効・検証 ON、GuardDuty 有効、ルート MFA、S3 Public Access Block、パスワードポリシー、インターネット向けの ALB の WebACL | high (検証・パスワードポリシー・ALB の WebACL は medium) |
| waf_review | weekly | waf_config (+ 保存済みの waf_action の日次集計) | WAF の修正提案の候補を report.json の `proposals` に (finding ではない)。決定: ADR 0023 | 正規の画面での多数の IP の BLOCK だけ low |
| log_hygiene | weekly | log_hygiene (設定に書いた cloudwatch-logs のソース) | ログに残った秘密の値・署名付き URL・隠されていない送信項目・URL のクエリに残った項目・本番の debug の、種類ごとの行数 (値は取り出さない)。決定: ADR 0050・0114 | 秘密の値は high、署名付き URL と送信項目と URL のクエリの項目は medium、debug は low |
| source_hour_gap | hourly | (ログを引かない。ほかのチェックや取得の回が読んだ部品から作った日の値 `waf_rule_hours_read`・`hour_lines`・`hour_lines_truncated`・`activity_part_requests`・`activity_part_truncated` を読む。設定の `sources` に書いた cloudwatch-logs のソース。`all` は、部品ごとの数の残りうるソース (`collect: hourly` か形式が `request_lines`) を全部) | 部品 (1 時間か 15 分) の数が、同じ時刻・同じ長さの部品の、直近 14 日と同じ曜日 4 週の中央値の小さいほうの 30% 以下 (欠けた) か 5% 以下 (止まった)。欠けた部品の一続き (間の「分からない」は 12 時間まで) が合わせて 60 分以上で指摘。読んでいない・切れた・平常が 7 日に満たない・平常が `min_lines` 未満の部品は判定しない。欠けた部品は、重大度の下限に関係なく `coverage.hours_suspect` に、切れた部品は `coverage.hours_unjudged` に出す (判定は止めない)。決定: ADR 0162 | 止まった部品が 60 分以上か、ほかのソースが同じ時刻に欠けていなかった分が `high_after` (2h) 以上で high、ほかは medium |
| source_volume_drop | daily | (ログを引かない。ほかのチェックの収集が残した `lines_total`・`lines_hours` を読む。設定の `sources` に書いた cloudwatch-logs のソース。`all` で全部。窓が 24h 以下のプロファイルが形式を読まないソースは CloudWatch の `IncomingLogEvents` (`incoming_events`) で見る。読めなければ `VOLUME_UNJUDGED`。ADR 0135・0136) | 読み終えた日の行の数が、直近 14 日と同じ曜日 4 週の中央値の小さいほうの 5% 以下 (止まった) か 30% 以下 (大きく減った)。state 型で Key はソースの ID。判定できない日は開いている finding を保つ (ADR 0109)。`rise_ratio` を書けば、大きいほうの平常帯の倍率以上で急増 (Key は `rise:<ソース>`)。止まったには似た名前の新しいロググループ (`successor_candidates`) を添える (ADR 0138) | high (止まった) / medium |
| allowlist_stale | quarterly (report) | principals | 90 日未観測の approved 主体 | info |

決定 (Step 1 の 4 チェックの Mode と Fingerprint。ADR 0005):

| チェック | Mode | Key | Fingerprint |
|---|---|---|---|
| root_usage | event | `<root ARN>\|<ip>` | 重大度 + IP 集合 + MFA の有無 |
| unknown_assume_role | event | `<caller ARN>-><role ARN>` (報告しなかった分の info の行は `known-destination:<行き先のアカウント>`) | 重大度 + IP 集合 + allowlist 状態 (unknown / expired)。info の行は固定 |
| oidc_assume_role | event | `<プロバイダ>\|<正規化した sub。読めなければ unparsed、GitHub 以外は ->\|<ロールの ARN。失敗の記録で無ければ ->` (平常帯の行は先頭に `volume:`、報告しなかった分の info の行は `known:<ロールの ARN>`) | 重大度 + 理由 (+ allowlist 状態・ロールが既知か。平常帯の行は日付)。IP は入れない (GitHub の実行環境の IP は毎回変わる)。info の行は固定 |
| iam_changes | event | `<event name>\|<caller ARN>\|<対象>` | 重大度 + IP 集合 + 対象 + policy ARN (全件拒否のときは denied) |
| new_principal | state | `<ARN>` | 重大度 + IP 集合 + 種類 + allowlist 状態 |
| ecs_exec (ADR 0072) | event | `<主体の ARN>\|<リージョン>/<クラスター名>\|<コンテナ名>\|<UTC の日付>` (取れない部分は `-`) | 重大度 + 既知か + 全部失敗か + その Key に入った記録の event_id の集合の要約 (同じ日に新しいセッションが加われば changed。引き直しでは変わらない) |

決定: iam_changes は集約した呼び出しがすべてエラー (ErrorCode あり) のとき、変更は起きていないので見出しを「IAM 変更の試行 (拒否)」とし、Data に `denied: true` と `error_codes` を残す (重大度と Key は変えない。権限の無い主体が IAM を変えようとしたこと自体が指摘になるため)。成功が混ざるときは「IAM 変更」のまま `has_errors: true`。対象が取れないとき (拒否では requestParameters が記録されない) は表示を「不明」とする。Fingerprint は全件拒否のときだけ `denied` を足す (既存の finding の指紋は変わらない)。

決定 (ADR 0056): iam_changes は、既知デプロイ主体でも次の変更を下げない。`CreateAccessKey` (medium)、信頼ポリシー (`UpdateAssumeRolePolicy` / `CreateRole`) に、そのアカウントの外の主体がある・信頼ポリシーを読めない (medium)、信頼ポリシーが誰でも (`*`) を許す (high。デプロイ主体でない主体も high)。「読めて、`*` も外の主体も無い」と確かめられたときだけ下げる (`trust_policy` の無い、以前の版で集めた記録は「読めない」)。自アカウントは記録を受け取ったアカウント (`recipient_account`。無ければ呼び出した主体のアカウント)。外のアカウントが `principals` の `account:` で承認済みでも下げない (あちらは「呼び出し元として既知」)。`Condition` は判定せず、有無を data (`trust_has_condition`) と見出しに出す。data に `not_lowered` (下げなかった理由: `access_key` / `trust_external` / `trust_unreadable` / `trust_wildcard`。既知デプロイ主体のときだけ)・`trust_policy`・`trust_wildcard`・`trust_external_accounts`・`trust_external_federated` を出し、見出しの末尾に理由の文を足す。1 つの Key にまとめた呼び出しの中で、いちばん重い重大度を採る。Key と Fingerprint の形は変えない (重大度が上がった既存の finding は changed として報告される)。対象の一覧に `CreateRole` を足した (デプロイ主体でない主体は medium、デプロイ主体は読めて `*` も外の主体も無ければ info)。

決定 (ADR 0092 の 3 節): iam_changes は、`UpdateLoginProfile` でサインインの長さ (`maxSigninSessionDuration`) を変えたもの (collector が `signin_duration_changed` を付けた記録) を medium で報告し、既知デプロイ主体でも下げない (`not_lowered: [signin_duration]`。延ばすのは奪った者が居座りを長くする手口)。data の `max_signin_session_duration` (秒) は同じ Key の中でいちばん新しい記録の値 (形が違えば出さず、見出しは「値は読めない」)。延ばしたか縮めたかは、前の値が記録に無いので出さない。パスワードだけの変更は今までどおり報告しない。ロールのサインインの長さ (`UpdateRole`) と既定に戻す操作は記録の形を確かめていないので見ない (未確認の点 2)。

決定 (ADR 0072): ecs_exec の判定。既知は new_principal が報告しない主体と同じ (allowlist で期限内に承認済み、またはストアの状態が `baseline` / `approved`)。root は既知にしない (root_usage が別に critical で報告する)。承認の期限切れは知らない主体。成功が 1 件でもあれば知らない主体は high・既知は medium、すべて失敗なら 1 段下げる (`denied: true`・`error_codes`。成功が混ざれば `has_errors: true`)。失敗した呼び出しも注目イベントに残す (拒否のコードでない `TargetNotConnectedException` なども)。collector は requestParameters と responseElements から `ecs_cluster`・`ecs_container`・`ecs_task` (応答を優先し、ARN でも名前でも最後の部分の名前。決まった形 `record.ECSName` だけ)・`ecs_command` (制御文字を空白に、書式の文字を除いて 1 行にし、256 文字で切る。切ったら `ecs_command_truncated`)・`ecs_interactive`・`ecs_session_id` (ECS Exec の形 `ecs-execute-command-…` だけ。SSM のセッション ID は利用者名から作られることがある) だけを取り出す。応答の `session.tokenValue`・`session.streamUrl` と要求の `dryrun` は取り出さない。チェックはストアから読み戻した値を同じ関数で確かめ直し、外れた名前は `-` にする。見出しにはコマンドを出さない (主体・リージョン/クラスター・コンテナ・シェルかどうか・セッションの数・送信元)。data は `principal`・`principal_kind`・`known`・`principal_status` (approved / baseline / unknown / expired / unseen / root)・`region`・`cluster`・`container`・`date`・`count`・`sessions`・`commands` (最大 10)・`commands_more`・`command_kinds` (`shell`・`shell_c`・`other`。先頭の語の最後の `/` より後ろがシェルの名前か、`-c` を含む短い形の選択肢が付くか)・`interactive`・`tasks` (最大 10)・`session_ids` (最大 10)・`ips`・`first_time`・`last_time`。report.md では commands をコマンドごとにコードの囲みに入れる (値のバッククォートは `'` に置き換え、Markdown として解釈させない)。aratam は commands を LLM にも Slack にも渡さない (aratam の設計書 3 章)。片付けの表は snooze・resolve だけ (ack と approve は許さない。medium・low は上がる余地があるが、ack すると同じ日の次のセッションが見えなくなる)。パラメータは持たない。

決定 (ADR 0055): oidc_assume_role の判定。(1) 組に一致する期限内の項目が無ければ「知らない組」(`reasons: [unknown_subject]`)。ロールが期限内の項目のどれかにあれば high (`role_known: true`)、無ければ medium。一致する項目が期限切れだけなら `allowlist_status: expired` (ロールが既知かは、ほかの期限内の項目で決める)。(2) 組が既知で、一致する期限内の項目のどれも時間帯と送信元の両方を許さない引き受けは medium (`reasons` に `outside_hours` / `unexpected_source`。Key は組のまま。外だった件数だけを数える)。(3) (1)(2) で、まとめた引き受けが全部失敗なら low (`denied: true`。ロールの ARN は秘密ではなく、誰でも自分のリポジトリから試せる)。(4) 既知で内の引き受けは報告せず、ロールごとに info で 1 行 (`known:<ロールの ARN>`。`subjects` に入り口の一覧。Fingerprint は固定)。(5) 平常帯: 窓に既知の組の引き受けがあるときだけ、その組の、窓に重なる UTC の日の回数 (成功した引き受け) を、その日の前日から `baseline_days` 日のうち CloudTrail を収集した日 (収集し終えた日と記録のある日。ADR 0090) の日次の回数 (収集した日で回数の無い日は 0) の中央値 × `factor` (下限 `min_count`) と比べる。超えたら low、その `medium_ratio` 倍を超えたら medium (Key は `volume:<組>`。いちばん超えた日を 1 件)。CloudTrail を収集し終えた過去日が `min_baseline_days` 未満なら判定しない (principal_new_source と同じ数え方)。材料は保存済みの注目イベントで、新しい日次集計は足さない。設定は `checks.oidc_assume_role` (`baseline_days: 14`・`factor: 3`・`min_count: 20`・`min_baseline_days: 7`・`medium_ratio: 3`)。イベントの data はストアから読み戻した値なので、決まった形のときだけ使い、外れたら `unparsed` にまとめる (見出しにそのまま出さない)。失敗した引き受けの記録は `requestParameters` が無く、ロールが記録に無い (実際の記録で確かめた)。ロールは「読めない」ではなく「記録に無い」として扱い (Key のロールの部分は `-`、`role_recorded: false`、`role_arn` は出さない)、見出しは入り口 (sub) で作る (「example-org/example-repo のブランチ・タグ refs/heads/work から OIDC で 3 回試みて全部失敗」)。ロールが分からないので既知にはならず、全部失敗なら low。入り口 (ロールを問わない) が既知リストにあるかを `entrance_known` と見出しに出す。以前の版で集めた記録 (data に `oidc_provider` が無い。collector は今、この操作の記録に必ず付ける) は判定せず、平常帯にも数えない。`unparsed` の finding にすると、版を上げた直後に中身の分からない medium が出るため。件数は report.json の `coverage.notes` に 1 行で出す (黙って捨てない。チェックが注記を返す仕組みは `checks.Noter`)。finding の data は `provider`・`provider_account`・`role_arn`・`repo`・`sub_kind`・`ref`・`environment`・`sub_form`・`owner_id`・`repo_id` (同じ名前で ID が複数なら `owner_ids`・`repo_ids`)・`run_ids`・`reasons`・`role_known`・`allowlist_status`。雛形は hourly と daily のプロファイルに入れる (既存の設定には `CHECK_UNUSED` の警告と `config init --diff` で見える。暗黙には動かない)。

決定 (アプリ層チェック。Step 2 の 3 つ。ADR 0005 の event 型):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| login_bruteforce | event | `<ip>` | 重大度 + 理由 (`above_baseline` / `new_top_ip`) | `sign_in_failures` の日次値が「その IP 自身の直近 14 日の中央値 × factor (既定 3)、ただし min_count (既定 20) 以上」を超えた。または閾値未満でもその日の最多 IP が過去 14 日に一度も無く、top_ip_min_count (既定 5) 件以上。allowlist の `shared_sources` の IP は、下限を `shared_min_count` (既定 min_count の 5 倍) にし、初出は報告せず、data に `shared`・`shared_note` を足す (ADR 0094 の 1 節) |
| probe_paths | event | `<ip>` | 重大度 + 理由 | `probe_hits` について同上 (min_count 既定 10)。Data にその日の多かったパス (全 IP 合計の上位 5) を添える |
| probe_paths (`hits`) | event | `hit\|<ソース>\|<接頭辞>\|<日>` | 重大度 + 件数 + パス | 探索のパスに、アプリが成功の応答を返した。1 件でも。既定は無い (ADR 0181)。Data に当たったパス (20 まで)・断った数・切れた印 |
| waf_block_trend | event | `rule\|<ルール ID>` / `top_ip\|<IP>` | 重大度 + 理由 (`new_rule` / `new_top_ip`) | 過去 14 日に BLOCK の無いルールが new_rule_min_count (既定 1) 件以上 BLOCK した / その日の BLOCK 件数 Top N (既定 5、min_count 10 以上) に過去 14 日合計の Top N に居ない IP が入った |

決定 (利用者ごとの総当たり。ADR 0071・0087。実装の判断は PR の本文と `internal/checks/user_probe.go`):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| user_denied / user_id_enumeration / user_path_breadth | event | `<kind>:<id>` | 重大度 + 理由 (user_id_enumeration は型ごとの理由) | 材料は 2-7 の日の値。1 日の値が下限以上で、本人の平常帯 (`baseline_days` 日の中央値 × `factor`) とアプリの平常帯 (記録のある日の、その日いちばん多かった利用者の値の中央値 × `app_factor`) を超える。user_denied と user_id_enumeration は窓 (`window` 日の和) でも判定する |
| user_id_enumeration (`hourly`) | event | `hourly\|<ソース>\|<kind>:<id>\|<日>\|<型>` | 重大度 + 理由 | 60 分の窓に掛かる部品の、異なる ID の数の下限 (最大) と上限 (和) を `hourly.min_distinct` と比べる (ADR 0164)。日をまたぐ窓は始まりの部品の日。同じ日は 1 つにまとめ重いほう。毎時の重大度が日の判定の重大度以上なら、日の判定からその型を外す |
| user_id_enumeration (`query_ids`) | event | `hourly\|<WAF のソース>\|<送り元>\|<日>\|<口>` | 重大度 + 理由 | WAF が通した要求の、query の番号の異なりの数を、同じ窓の下限と上限で `query_ids[].min_distinct` と比べる (ADR 0169)。medium だけ。止めた数と、その日の利用者の人数を添える。番号も利用者の ID も出さない |
| signup_burst | event | `<ip>\|<日>`、`prefix\|<束>\|<日>`、`via=<方法>\|<日>`、`ja4=<JA4>\|<日>`、`total=<ソース>\|<日>` | 重大度 + shared か (件数は入れない) | 材料は 2-10 の日の値。窓に重なる日ごとに、`signup_window_max` が `min_count` 以上の IP。複数のソースは足さずに大きい方。`source_ips` は対象外。`shared_sources` の IP は下限を `shared_min_count` にし、data に `shared`・`shared_note` |
| endpoint_denied_spike | event | `<ソース>:<束>\|<日>` | 重大度・超えた窓の始まり (`hours`)・理由 (`reasons`。数は入れない) | 材料は 2-18 の日の値。日をまたぐ一続きは最初の窓の日の Key。超えた印は日の値から日の順に作り直す (finding・片付けに依らない。`retention.metrics` は 2 × `baseline_days` + 2 日以上を config check が確かめる)。件数だけの medium は同じ Key のまま high に上がる |
| endpoint_error_spike | event | `<ソース>:<束>\|<日>`、まとめは `<ソース>:*\|<日>` | 重大度・超えた窓の始まり (`hours`)・理由 (`reasons`。数は入れない) | endpoint_denied_spike と同じ部品 (`internal/checks/endpoint_spike.go`)。まとめた窓に入った束の、その窓に続く (始まりの差が 60 分以内の) 窓と、同じ日の日の判定も、まとめに入れる |
| dest_fanout | event | `<ip>\|<日>`、`group=<まとまり>\|<日>` | 重大度 + 理由 (`reasons`。数は入れない) | 材料は 2-19 の日の値。複数のソースは足さずに大きい方。`source_ips` は対象外。決定: まとまりの Key は `via=`・`ja4=` と同じ `<種類>=` の形にする (片付けの表の Key の接頭辞に `\|` を書けないため)。同じ日の同じ送り元の signup_burst と `related` で指し合う。IP の medium は同じ日に `high_dests` に届けば同じ Key のまま high に上がる |
| user_inactive_access | event | `<kind>:<id>\|<日>`、`unknown_state=<値>\|<日>`、`reset_surge=<印>\|<日>` | 重大度 + state の組 (件数は入れない) | 材料は 2-11 の日の値。同じ日の複数のソース・state は 1 つにまとめる。通った要求が来れば同じ Key のまま critical に上がる |
| user_multi_source | event | `<kind>:<id>\|<日>` | 重大度 + 印の理由 (数は入れない) | 材料は 2-12 の日の値。同じ利用者の複数のソースは広い送り元の多い方。印が後から付けば (N だけの high に、同じ日の後の変更が重なったときも、`benign_writes` で下げた high の後にほかの口への書き込みが通ったときも) 同じ Key のまま critical に上がる。会社と国で絞った medium も、同じ日に重い窓が加われば同じ Key のまま high に上がる (ADR 0129) |
| trap_hit | event | `ip\|<ip>\|<日>` | 重大度 + shared か (件数は入れない) | 材料は 2-14 の日の値。複数のソースは足す。`source_ips` は対象外、`shared_sources` は数えて印を付ける。同じ /24・/48 の別の送り元の当たりを `related`・`same_prefix_ips` で指す。record の後に lock が来れば同じ Key のまま high に上がる。証拠の集合 (`names`・`kinds`・`results`・`ids`) を data に置く (ADR 0106 の 6 節) |
| account_suspension | event | `spike\|<種類>\|<日>`、`api_key\|<鍵の ID>\|<日>` | 重大度だけ (数は入れない) | 材料は 2-16 の日の値。複数のソースは足す。同じ Key で重大度は上がらない (ack は止める)。証拠は時 (`hours`) と、API の鍵の日の数の段 (`count`) |
| account_suspension_open | state | `open\|<種類>` | 重大度だけ (数・ID の出入りで changed にしない) | 材料は表 `suspension_open` (5-2)。複数のソースは足す。数が `max_open` 以下に戻れば resolved |
| signup_waf_risk | event | `<kind>:<id>\|<登録の日>` | 重大度・付いていたラベル (`labels`)・後の動きの印 (`later`) | 推定の結びつき (`estimated`)。同じ分に同じ送り元の作成の POST か結んだ登録が複数なら `ambiguous`。後の動きは前の run までに記録した finding を見る |
| login_waf_risk | event | `<kind>:<id>\|<ログインの日>` | 重大度・付いていたラベル (`labels`)・後の動きの印 (`later`) | 推定の結びつき (`estimated`)。評価する日の前の日のログインから見直し、同じ日のログインはまとめて重い方を取る。分からないことは `later_unknown` に出し、重大度は下げない |
| user_watch | event | `<kind>:<id>\|<日>\|<requests・writes・foreign・action:<種類>>`、`*\|<日>\|total:<種類>` | 重大度だけ (数は入れない) | 材料は 2-12 の時の値。証拠は知らせた時 (`hours`) と国外の国 (`countries`)。`by_hour` に要求・書き込み・国ごとの送り元の数、操作の数 (`count`・`shared_source`・`other_users`)。送り元の値は出さない (ADR 0146) |
| write_repeat | event | `one_subject\|<ソース>\|<利用者>\|<日>\|<口>`、`many_subjects\|<ソース>\|<日>\|<口>` | 重大度だけ (数は入れない) | 材料は 2-12 の時の値。証拠は知らせた時 (`hours`) と理由 (`reasons`)。`by_hour` に件数・異なる実パスの数・その比・ステータスの内訳、`baseline` に平常帯 (使っていなければ `none`)。同じ日の後の時で重大度が上がりうる (medium・low は ack できる)。利用者の単位では送り元の値は出さない (ADR 0151)。送り元の単位 (`subjects` の `ip`) の Key は `one_subject\|<ソース>\|ip:<送り元>\|<日>\|<口>`・`many_subjects\|<ソース>\|ip\|<日>\|<口>` で、data に `subject: ip` と `ip` を出し `user` は出さない (ADR 0154) |
| long_activity | event | `<ソース>\|<利用者>\|<連続の始まりの時 (UTC。2006-01-02T15)>` | 重大度だけ | 材料は 2-12 の時の値。続きが伸びても Key は同じ。証拠は連続の終わり (`through`) で、片付けの後に伸びれば出直す。`by_hour` に時ごとの書き込みの数 (最後の 48 時間)。始まりは 31 日前までさかのぼり、超える連続は切って `start_truncated` (Key は日ごとに変わる)。利用者の単位では送り元の値は出さない (ADR 0152)。送り元の単位の Key は `<ソース>\|ip:<送り元>\|<連続の始まりの時>` で、さかのぼるのは 7 日まで (ADR 0154) |
| source_hour_gap | event | `<ソース>\|<欠けの始まり (UTC。2006-01-02T15:04Z)>` | 重大度・最後の欠けた部品・部品の数 | 材料は上の部品ごとの数。続く欠けは Key が同じまま伸び、未対応の間は知らせずに data を置き換える。証拠は欠けた時 (`hours`)。始まりは評価する日の 7 日前の頭まで遡り、超えたら `start_truncated`。`by_part` は新しい側から 96 個 |
| login_followup | event | `<利用者>\|<ログインの日 (UTC)>` | 重大度・印 (`marks`)・操作の名前 (`actions`) | 同じ日のログインはまとめ、いちばん重い組を取る。medium は同じ Key のまま high に上がりうる (ack できる)。数 (`counts` の `min`・`max`) は証拠に入れない。指摘にしたログインの会社は、いつもの送り元の表で止める (ADR 0163) |
| login_followup (印だけの組) | event | `<利用者>\|<ログインの日 (UTC)>\|alone` | 重大度・当たった組 (`alone`) | `alone` に書いた組の印が全部付いたログイン (ADR 0171)。操作との組か login_waf_risk が、同じ利用者・同じ日に同じかそれより重い時は出さない。後で操作が始まれば、上の行の Key でもう 1 件出る |
| login_followup (再設定) | event | `<利用者>\|<再設定の日 (UTC)>\|reset` | 重大度・印 (`marks`)・操作の名前 (`actions`) | `reset: true` の時だけ (ADR 0172)。再設定の後の窓の中のログインが、その日の指摘として同じかそれより重く出ている時と、user_inactive_access が同じ日に同じかそれより重い時は出さない |
| payment_probe | event | `<flows か repeats>\|<ソース>\|<利用者>\|<日>\|<登録の口かくり返しの口の名前>` | 重大度・確定に進んだか (`completed`) | 同じ日は 1 つで、日をまたぐ窓は始まりの日。未対応の間は同じ日の新しい観測で data を置き換える。`flows` の medium は同じ Key のまま high に上がりうる (ack できる)。`repeats` は設定の重大度のまま。`direct` の利用者の所は `ip:<送り元>`・`others`・`refused` (口ごと・日ごとに最大 5 件)。回数 (`count_min`・`count_max`) は証拠に入れない。送り元を持つのは `direct` だけ (ADR 0165) |
| action_surge | event | `<ソース>\|<行の名前>\|<線に届いた日>` | 重大度 | 未対応の間は同じ日の新しい観測で data を置き換える (人が増えただけでは知らせ直さない)。片付けた後は、新しく線に届いた時刻 (`crossed_at`) が在る時だけ出直す |
| new_account_activity | event | `<利用者>\|<登録の日>\|<操作の名前>` | 重大度 | 1 つの Key は 1 度しか届かないので、片付けた後に出直さない。未対応の間は新しい観測で data を置き換える |
| new_account_activity (枠を超えた分) | event | `<ソース>\|<届いた日>\|more` | 重大度 | high の枠を超えた時だけ、日とソースで 1 件。数が増えても知らせ直さない。片付けた後は、残りの数が枠 1 つ分増えるごとに (`more_step`) 出直す。利用者の ID は持たない |
| page_harvest | event | `<ソース>\|<送り元>\|<日>` | 重大度 | 同じ日の数の増加は data を置き換えるだけで知らせ直さない。片付けた後は、次の日に届いた時に出直す |
| watchlist | event | `<id>\|<日>\|<語>` | 重大度・語 | 語ごとに 1 件。同じ日の同じ語の増加は data を置き換えるだけで知らせない。1 つの要求・1 つのログインは 1 つの語だけに出る。証拠は最後の時刻 (`through`) |
| watchlist_unreadable | state | `watchlist` | 重大度・誤りの種類 (`reasons`) | いつも 1 つ。行の番号と数は入れない。読めた回に解消する |
| waf_label_spike | event | `<ラベル>\|<日>` | 重大度だけ (数は入れない) | 材料は wafv2 の `waf_label_hour`。証拠は超えた時 (`hours`)。ACFP のラベルで同じ日に signup_burst があれば `with_signup_burst` |
| waf_rule_shift | event | `<ルール>\|<日>\|<rise か drop>` | 重大度だけ (数は入れない) | 材料は wafv2 の `waf_rule_hour` と `waf_rule_hours_read`。証拠は超えた時 (`hours`)。`by_hour` に数・中央値・しきい値・action ごとの数・その時の行の数 |
| waf_rule_expect | event | `rule=<ルール>\|<日>`・`pass=<名前>\|<日>` | 重大度だけ (数は入れない) | 材料は wafv2 の `waf_expect_*`。証拠は線を超えた時 (`hours`)。`by_hour` に窓の数・想定の内の数・action ごとの数。data に書いた条件を添える |
| waf_collateral | event | `<endpoint・label・session>\|<名前>\|<日>` | 重大度だけ (数は入れない) | 材料は wafv2 の `waf_collateral_*` と `waf_label_action_hour` (`exclude_rules` を書けば `waf_label_rule_hour`)。証拠は鳴らした時 (`hours`)。`by_hour` に止めた・出した・解いた・解けなかった数と終了ルール。送り元の値は出さない。session は `estimated: true` |
| client_mismatch | event | `<系統>\|<JA4 の a 部と b 部>\|<日>` | 重大度 + A の理由 (B は ALPN) | 材料は 2-13 の日の値。複数のソースは足す。同じ Key で重大度は上がらない (ack は止める) |
| rate_limited_ip | event | `<ip>` | 重大度 + 理由 (`suggest_shared` / `few_users` / `shared_heavy`。数えていなくて shared でなければ空) | 材料は 2-8 の日の値。窓に重なる日の `rate_limited` が `min_count` 以上の IP を、件数の多い日で 1 つ。`source_ips` は対象外。U3 の印のある日は `ip_users` (無い IP は 0) を添え、`suggest_min_users` 以上なら `suggest_shared`、未満なら `few_users`。`shared_sources` の IP は下限を `shared_min_count` (既定 200) にし、data に `shared`・`shared_note`、理由に `suggest_shared` の代わりに `shared_heavy` を付ける (数えていて `suggest_min_users` 未満なら `few_users` も) |

- 決定: `sources` が空なら Disabled (skip し、理由を出す)。Disabled のチェックの要る記録は run も doctor も引かない (default-daily に入っても、sources を書くまでユーザー ID のソースを引かない。ADR 0014)
- 決定: 型の要る 2 つは、`sources` に path_ids のあるソースが無ければ skip (`no path_ids`)
- 決定: 本人の平常帯もアプリの平常帯も、平常帯の日々のうちアプリの記録のある日だけから作る (収集の抜けた日を 0 に数えると帯が下がり、誤りの指摘が増える。レビューの指摘)
- 決定: 新しい利用者 (本人の値の残った日が `min_baseline_days` 未満) は本人の平常帯を使わない (`new_user`)。アプリの記録のある日 (`user_requests` のある日) が足りない間は判定せず、`coverage.notes` に残りの日数を出す
- 決定 (2026-11-28 の直し): アプリの記録のある日は、`user_requests` があり、**そのチェックの集計 (U1 か U2) を流した印 (`user_probe_days`) のある日**。
  `user_requests` は http_user の集計で、3 つのチェックより前から貯まりうる。それだけで数えると、U1・U2 の値の無い日を 0 として平常帯に入れ (アプリの平常帯 0)、
  導入の直後に待たずに `min_count` だけで判定してしまう (導入先で起きた)。印を出す前の版で貯めた日は、印が無いので数えない (版を上げた日から待ちが始まる)
- 決定: アプリの平常帯の「いちばん多い利用者の値」は、user_denied・user_path_breadth は残した key の最大、user_id_enumeration は型ごとの `user_ids_dist` の max。窓の帯は残した key の和の最大
- 決定: finding は利用者ごとに 1 つ (評価する日のうち値の大きい日。同じなら新しい日)。`related` は同じ利用者・同じ日に条件を満たしたほかの 2 つ (sources を書いたものだけ)
- 決定: 片付けは user_id_enumeration の medium だけ ack を許す (同じ利用者が拒否に混ざる成功を出せば high で出直す)。ほかは上がる余地が無いので snooze・resolve

決定 (endpoint_abuse。ADR 0030):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| endpoint_abuse | event | `<endpoint 名>` / 連鎖は `<from>><to>` | 重大度 + 理由 (`distributed_burst` / `volume` / `same_user_agent` / `follow_up`) | 時間幅ごとの異なり IP 数が `min_distinct_ips` (既定 10) 以上かつ平常帯 × factor (既定 3) 超えで medium。件数が `min_count` (既定 20) 以上かつ平常帯 × factor 超えで low (両方なら 1 件)。同じ UA が `ua_concentration.min_ips` (既定 5) 以上の IP にまたがり平常帯 × factor も超えれば根拠に添える (単独では報告しない)。連鎖した IP 数が `min_ips` (既定 5) 以上かつ平常帯 × factor 超えで medium |

- 決定: 既定は `endpoints` が空 = 何もしない (Insights のクエリも流さない。ADR 0014)。画面は利用者が設定で増やす (会員登録・ログイン・モバイルアプリの API など、数の上限なし)。画面ごとに数えるソースを `sources: [<ソース ID>]` で選べる (空なら http_access を出す全部。複数のソースが同じ画面を数えると件数が重なる)
- 決定: 今回は http_access のソース (nginx_access・alb_access・json・regex) だけ。wafv2 (ステータスが無く、UA はヘッダーの配列の中) と、アプリのログからの追加フィールド (メールのドメインなど) は次の段階。wafv2 のソースを `sources` に書くと「未対応」の読み込みエラー。対応するときは Needs を設定 (画面ごとのソース) から決める
- 決定: 結果は事実 (件数・異なり IP・同じ UA の広がり・ふだんの上限) として伝え、遮断の提案にしない。重大度は medium まで。IP は保存しない (件数だけ)。UA は sha256 の先頭 8 文字と IP 数だけ (原文は保存・ログ出力しない)
- 決定: 平常帯は評価する最初の日の前日から `baseline_days` (既定 14) 日のうち、ログを収集した日 (http_access のソースの `lines_total` のある日) の全部の時間幅の値 (無い幅は 0) の p99。`lines_total` はロググループ全体の行数なので、画面に来ない日も収集した日として数える (ADR 0027 の「収集し終えた日」の考え方。Web のログに行の無い日はほぼ無いので、run の stats に印を足す方式にはしない)。収集した日が `min_baseline_days` (既定 7) 未満の間は絶対の閾値 (`min_*`) だけで判定し、Data の `baseline_used: false` と Summary に出す。まれにしか使われない画面は p99 が 0 になり、閾値は `min_*` になる
- 決定: 評価する幅は終わりが窓 (From, To] に入るもの (完了した幅を 1 回だけ)。連鎖は幅の終わり + `within` が窓に入るもの (to に来るのを待つ)。窓が 0 時の近くで始まるときは前日の連鎖の幅を前回の run の値 (それより後の to を見ていない) で評価する
- 決定: 連鎖は同じソースの中で突き合わせる (from と to の画面を別々のソースで数えると連鎖は数えない。IP を保存しないため)
- 決定: 報告は run ごとに画面 1 件と連鎖 1 件。Summary は最も異なり IP の多い幅、超えた幅は Data の `bins` (最大 10、`bins_total`)
- 決定: パスはクエリを落とし、数字・UUID の区間を `:id` とみなして照合する (waf_review の正規化と同じ意味)。glob の `*` は 1 区間、`**` は 0 区間以上、`:id` (と数字だけの区間) は数字か UUID。Insights に正規表現の置換が無いので、glob を同じ意味の正規表現にして Insights の filter で絞る。`exclude_paths` も glob
- 決定 (末尾の `/`。ADR 0112 の追記 2 節): glob の全体一致は、パスの末尾の `/` を 1 つだけ無視する (`/signup` は `/signup/` にも当たり、`/signup//` には当たらない)。`/` で終わる glob (根の `/` を含む) は書いた `/` をそのまま要る。glob を使う所 (endpoint_abuse・signup_burst の paths・signup_waf・trap_hit の waf_paths・passed_exempt・再設定の流れ) すべてで同じ。Go の照合は `cwlogs.MatchGlob` (正規表現と同じ意味。`FuzzMatchGlob`)
- 決定: ログインのパスは login_bruteforce と重なってよい (login_bruteforce は IP ごとの失敗、こちらは画面全体への分散した集中を見る)

決定 (access_denied。ADR 0021):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| access_denied | event | `<主体 ARN>` | 重大度 + IP 集合 | 窓の拒否 (errorCode が `error_codes` に完全一致) を主体ごとに数える。拒否された API (`eventSource:eventName`) の種類が min_distinct_apis (既定 5) 以上かつ平常帯超えで medium、high_distinct_apis (既定 20) 以上で high。件数が max(min_count (既定 50), 中央値 × factor) 超えで medium。両方なら重い方を 1 件 |

- 評価するのは窓のイベント (再走査で遅れて届いた分を含む。ADR 0013)。UTC の日では分けない (日をまたぐ列挙が割れないように)。平常帯は窓の始まりの日の前日から baseline_days 日のうち CloudTrail を収集した日 (収集し終えた日と記録のある日。ADR 0090) の、その主体自身の日ごとの件数・種類 (収集した日で拒否の無い日は 0) の中央値 × factor。拒否のある過去日が min_baseline_days 未満なら平常帯 0
- 決定: 平常帯は丸 1 日と比べるので、daily (窓 24h) を前提とする。窓が 24h より短いプロファイル (hourly に入れた場合) では窓が短い分だけ鳴りにくい (いまは daily だけ。hourly は将来の課題)
- 決定: error_codes は保存 (events) の条件なので、周期ごとには変えられない。後から足したコードは、足す前の拒否が保存されていないので平常帯 0 から始まる
- 決定 (ADR 0027 で見直し、変えない): 平常帯を使うかは「拒否のある過去日」で数えたまま (principal_new_source / secret_access の「収集し終えた日」にしない)。拒否の少ない主体は収集済みの日で数えても中央値 0 で同じ閾値になり、拒否の多い主体は拒否のある日が min_baseline_days に届くので結果は実質変わらない (足りない間は平常帯 0 = 絶対の閾値で、鳴りやすい側に倒れる)
- 決定 (ADR 0022): 想定済みの拒否 (allowlist の `expected_denied`。窓の終わりの時点で期限内の項目) は数える前に除く。窓にも平常帯の過去分にも同じく適用する (平常帯に残すと、ふだんの想定内の拒否で平常帯が膨らみ想定外の拒否を吸収するため)。窓で除いた件数は Data の `expected_denied_excluded`
- 決定: サービスリンクロール (主体の ARN が `:role/aws-service-role/` を含む。AWS のサービスだけが引き受け、権限は利用者が変えられない) の拒否は窓にも平常帯にも数えない。仕様由来のノイズ (例: AWS Config のロールが毎日多数の API で拒否される) で、盗んだ認証情報による権限の探索に当たらないため。どの利用者でも同じなので設定にせず固定の規則とする (ADR 0021 の延長)。events への保存は変えない
- サービス主体と root は対象外。allowlist で承認済みでも対象 (想定内の拒否は `expected_denied` で除く。主体ごと止めるなら ack / snooze だが、重大度が上がれば再報告される)。Data: principal, principal_kind, allowlist_status, external_account, principal_identity (`account_only`。主体がアカウントしか分からないときだけ), count, distinct_apis, expected_denied_excluded, apis (件数の多い順に最大 10 個、`iam:ListUsers × 3`), error_codes, ips, first_time, last_time, baseline_median_count, baseline_median_distinct, baseline_days_with_data, baseline_days_collected (中央値に入れた日数。ADR 0090), threshold (`breadth` / `volume`)

決定 (defense_evasion / public_exposure。ADR 0026):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| defense_evasion | event | `<サービス>:<操作>\|<主体 ARN>\|<対象>` | 重大度 + IP 集合 + 対象 + 理由 | 下の表の操作が成功した (errorCode なし) |
| public_exposure | event | `<サービス>:<操作>\|<資源>\|<開いた中身>` (例 `ec2:AuthorizeSecurityGroupIngress\|sg-0abc\|tcp/22 0.0.0.0/0`) | 重大度 + IP 集合 + 資源 + 開いた中身 | 下の表の変更が成功した。同じ資源を同じように開いた呼び出しは主体をまとめて 1 件 (Data の principals) |

| defense_evasion の操作 | 報告する条件 | 重大度 |
|---|---|---|
| cloudtrail: StopLogging / DeleteTrail | 常に | critical |
| cloudtrail: UpdateTrail | isMultiRegionTrail=false / enableLogFileValidation=false / s3BucketName の指定 (それ以外の変更は報告しない) | high |
| cloudtrail: PutEventSelectors | 管理イベントを減らす (基本形: includeManagementEvents=false・readWriteType が All 以外・excludeManagementEventSources。高度な形: Management のセレクタが無い・他の項目で絞る)。データイベントの追加だけなら報告しない | high |
| cloudtrail: PutInsightSelectors | 空にした | high |
| guardduty: DeleteDetector / Disassociate* / DeletePublishingDestination | 常に | high |
| guardduty: UpdateDetector | enable=false か features のどれかが DISABLED | high |
| guardduty: CreateFilter / UpdateFilter | action=ARCHIVE (自動アーカイブ) | high |
| access-analyzer: DeleteAnalyzer / CreateArchiveRule | 常に | high |
| logs: DeleteLogGroup / DeleteSubscriptionFilter | 常に | high (監査対象のロググループなら critical) |
| logs: PutRetentionPolicy | retentionInDays < `min_log_retention_days` (既定 90) | 同上。監査対象で arata の平常帯の日数 (login_bruteforce / probe_paths の baseline_days の大きい方) より短ければ Data に `shorter_than_baseline_days`。監査対象でなく `expected_log_retention` に当たれば low |
| logs: DeleteLogStream | 監査対象のロググループだけ (アプリのストリームの整理はノイズ) | critical |
| ec2: DeleteFlowLogs / config: Stop・DeleteConfigurationRecorder・DeleteDeliveryChannel / securityhub: DisableSecurityHub・BatchDisableStandards / wafv2: DeleteLoggingConfiguration | 常に | high |
| wafv2: PutLoggingConfiguration | LoggingFilter がある (記録を減らせる) | high |
| wafv2: WebACL・ルールグループ・IP の一覧・正規表現の一覧の変更 | `waf` に書いた種類だけ (ADR 0180。Key は `wafv2:<種類>\|<主体>\|<対象>\|<日>`) | 設定の値 |
| cloudfront: 配信の WebACL の付け外し (UpdateDistribution・Associate / DisassociateDistributionWebACL など) | `waf.detached` (外れた)・`waf.changed` (付けた・替えた) を書いた時だけ (ADR 0184。Key は `wafv2:<種類>\|<主体>\|distribution/<ID>\|<日>`) | 設定の値 |
| s3: DeleteBucketPolicy / PutBucketLifecycle | 証跡の宛先バケット (設定の `trail_buckets` と保存済みの CreateTrail / UpdateTrail の宛先) だけ | high |

- 決定: CloudTrail には前の値が残らないので、「弱めた」かは要求の内容だけで判断し、判断できない変更は報告しない (状態は weekly の posture が見る)。保持期間は前の値の代わりに下限と比べる
- 決定 (#423): wafv2 の記録の鍵は小文字始まり (`loggingConfiguration`・`resourceArn`)。API の文書の綴り (大文字始まり) でも読む。前の版は大文字だけを読み、フィルタの設定を見つけられなかった。
  保存済みの行は読み直さない (同じ記録は最初に集めた行を残す)。直した後に初めて集めた記録から効く。鍵の突き合わせは `docs/cloudtrail-event-names.md`
- 決定 (ADR 0182): 成功した記録で、API が必ず送らせる値 (対象の名前や ID) を読めなければ、操作ごとの件数を `coverage.notes` に出す (記録の鍵の形が想定と違うおそれ)。要求の内容が空の記録 (`request_empty`) は別の文にする。指摘と通知は変えない
- 決定 (ADR 0180): WAF の中身の変更は `checks.defense_evasion.waf` に書いた種類 (`detached`・`weakened`・`changed`・`ip_sets`) だけを見る。既定は無く、変更の要約 (`data.waf_change`) を events に残すのも書いた監査だけ。
  前の変更は lockToken のハッシュでたどり、ルールの要約の差で弱めたかを決める。比べられなければ `changed` (書いていなければ注記に件数)。1 日 1 件で、その日の分は窓に依らず全部を数える
- 決定 (ADR 0184): CloudFront の配信の WebACL は、前の変更を版の印 (返事の `eTag` = 次の要求の `ifMatch`) のハッシュでたどる。つながらなければ 90 日の最後に読めた記録と比べ、間の変更かもしれないと添える。
  「付いていない」と言うのは配信の設定を読めた時だけで、読めない・前の記録が無い・同じ秒の順が決まらない時は注記に件数を出す
- 決定: 監査対象のロググループは cloudwatch-logs のソースの log_group から自動で作る (`Config.AuditLogGroups`。checks: のパラメータにしない。Registry に `SetAuditLogGroups` で渡す)
- 決定: allowlist で `tags: [deploy]` の承認済み主体なら 1 段下げる (critical → high、high → medium)。info にはしない。Data に `known_deploy_principal`
- 決定 (ADR 0026 の追記): 想定済みの短い保持期間は `checks.defense_evasion.expected_log_retention` (`[{ log_group, principal, min_days }]`。既定は空) に書く。3 つとも必須で、全部合う PutRetentionPolicy だけを
  low に下げる (消さない。Data に `expected_retention: true` と当たった項目 `expected_log_retention`)。deploy タグと重なっても low のまま。監査対象のロググループ・ほかの操作・`min_days` より短い保持は下げない。
  `log_group` は glob、`principal` は ARN か allowlist の `arn_pattern` と同じ形 (どちらも `allowlist.MatchPattern`)。固定の部分の無い glob (`*`・`/*`・`role/*`)・重複・`min_log_retention_days` 以上の `min_days`・100 件超は読み込みで誤り。
  判定のパラメータ
- 決定 (ADR 0026 の追記): 1 つの Key に重さの違う操作が集まったら、最も重い 1 件の重大度・理由・Data にする (想定済みの 30 日の後に付いた 1 日を low に隠さない)。同じ重さなら後の 1 件。件数・時刻・IP は全件
- 片付けの表: critical・high・medium は snooze・resolve、low は ack も許す (low は、書いた下限より短い保持が同じ Key に来れば重くなって出直す)

| public_exposure の変更 | 条件 | 重大度 |
|---|---|---|
| ec2: AuthorizeSecurityGroupIngress | 0.0.0.0/0・::/0 の ingress で、ポート範囲が `sensitive_ports` (既定 22, 3389, 3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200, 5601, 2375) に重なるか全ポート (protocol -1・0-65535) | high |
| 同上 | その他のポート・ICMP | low |
| ec2: ModifySecurityGroupRules | 同上。記録に向き (ingress / egress) が無いので 1 段下げ、Data に `direction_unknown` (既定の egress の編集を high にしないため) | medium / low |
| s3: PutBucketPolicy | Principal `*` / AWS `*` の Allow で、送信元・組織・アカウントで絞る条件キー (aws:SourceIp・SourceVpce・SourceVpc・PrincipalOrgID・PrincipalOrgPaths・PrincipalAccount・PrincipalArn・SourceAccount・SourceArn・SourceOrgID・SourceOrgPaths) が無い。aws:SecureTransport だけの条件は公開とみなす | high |
| s3: PutBucketAcl | AllUsers / AuthenticatedUsers への付与 (ACL の本文・x-amz-grant-* のヘッダー)、既定 ACL の public-read / public-read-write / authenticated-read | high |
| s3: Delete(Account)PublicAccessBlock | 削除 (前の状態を問わない。`transition: opened`) | high |
| s3: Put(Account)PublicAccessBlock | 前の状態 (posture の snapshot か前の Put / Delete の記録。ADR 0086) と比べて、前に true だった項目が false になった (`opened`) | high |
| 同上 | true → false は無く、false → true がある (`tightened`。Key の中身は `tightened:<項目>=true,...`) | info |
| 同上 | 前の状態が分からず、false の項目がある (`prior_unknown`。Key の中身は `prior_unknown:<項目>=false,...`) | medium |
| 同上 | 何も変わらない・4 項目すべて true・要求が読めない | 報告しない |
| rds: ModifyDBInstance / CreateDBInstance / ModifyDBCluster | publiclyAccessible=true | high |
| ec2: ModifySnapshotAttribute / ModifyImageAttribute、rds: ModifyDBSnapshotAttribute / ModifyDBClusterSnapshotAttribute | `all` (全員) の追加。特定アカウントへの共有は対象外 | high |
| lambda: AddPermission* (eventName に API の版が付く) | principal `*` で、functionUrlAuthType=NONE か送信元の条件 (sourceArn・sourceAccount・principalOrgID) が無い | medium |

- 決定: deploy タグでも下げない (公開は意図していても毎回見るべき)。止めたいときは ack (重大度が上がれば再報告される)
- 決定: 2 つとも成功した呼び出しだけを見る (失敗は access_denied)。注目イベントの追加で既存のチェック・principal_seen の結果が変わらないことをテストで固定する
- 決定 (ADR 0086): Put*PublicAccessBlock の要求から、collector は `pab_parsed` (4 項目を読めた)・`pab_enabled` (true の項目)・`pab_disabled` (false の項目) を残す。
  前の版で集めた記録 (`pab_parsed` が無い) は、`pab_disabled` があれば残りを true とみなし、無ければ前の状態として「分からない」にする。
  前の状態の材料は、窓に該当の操作があるときだけ、チェックの中で 1 回引く (posture の snapshot と、操作の名前で絞った保存済みのイベント)。
  posture の `s3_public_access_block` が複数のソースにあれば、どれが同じアカウントか決められないので「読めない」にする (medium の側)

決定 (principal_new_source / secret_access。ADR 0027):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| principal_new_source | event | `<主体 ARN>` | 重大度 + 新しい送信元の集合 + 新しいリージョンの集合 | 既知の主体 (allowlist で承認済み、または principals が baseline / approved) の窓の日 (UTC) の送信元・書き込みのリージョンが、窓の始まりの日の前日から `baseline_days` (30) 日に無い |
| secret_access | event | `<主体 ARN>` (info の行は `bulk-exempt:<主体 ARN>`、外せない読み取りの medium は `bulk-exempt-unmatched:<主体 ARN>`) | 重大度 + 一括読み出しか + 初めて読む秘匿値の集合 (info の行は固定、medium は重大度 + 理由の集合) | 窓の成功した秘匿値の読み取り (ssm は復号したもの) の初出と異なり数 |

- principal_new_source の重大度: 新しい送信元だけ → low。新しい送信元からの書き込み (窓の日の下限値の和) が `min_writes` (5) 以上、または新しいリージョンでの書き込み → medium。
  新しい送信元 + access_denied の観測に新しい送信元からの拒否が 1 件でもある → high。決定 (ADR 0192): IP の分かる拒否が全部いつもの送信元 (過去に有った /24・/48 か
  `source_ips` の内) からなら上げない (`access_denied_from_known_sources`)。IP の分かる拒否が無い時は、見分けられないので high
- 決定 (ADR 0083): サービスが引き受けるロール (`service_assumed`) では、新しい送信元からの書き込みから、実行環境の下回りの書き込み (`record.RuntimeWrite` の固定の一覧。
  今は `logs.amazonaws.com` の `CreateLogGroup`・`CreateLogStream`。設定では足せない) を差し引いてから `min_writes` と比べる。材料は collector の
  `principal_source_runtime_writes` (すべての主体について数える。行の無い日 = 足す前の版で集めた日は 0)。差し引いた件数は data の `runtime_writes_excluded`
  (`writes_from_new_sources` と `new_sources` の `writes` は差し引く前のまま)。新しいリージョン・access_denied との相関・一覧の外の書き込み、
  IAM ユーザーとサービスが引き受けないロールの判定は変えない。user agent・invokedBy では見分けない (名乗れる・ロールのセッションには付かない)
- 決定: access_denied との相関は、principal_new_source の中で AccessDenied の Evaluate を同じ (store, 窓, allowlist) で呼んで得る (チェックは互いの結果を見られないため。順序にも依らない)。
  access_denied がプロファイルに入っていなくても相関の材料として呼ぶ (読むだけで、access_denied の finding は出さない。ADR 0014 の「設定に書いたものだけ動かす」は finding の話で、判定の材料は含まない)
- 決定: 導入直後 (CloudTrail を収集し終えた過去日が `min_baseline_days` (既定は baseline_days の半分) 未満) は報告しない。
  「収集し終えた日」は、stats に `trail_collected: true` のある run の窓の和で、日の全体が覆われた日を数える (init は stats の `done_until` まで)。
  engine は cloudtrail-lookup のソースの収集が成功した run と init のチャンクにこの印を付ける (CloudTrail を引かない weekly・CloudTrail が失敗した run には付かない)。
  収集済みで日次集計の無い日は「活動なし」。データ (日次集計) のある日で数えると、操作の少ないアカウント (漏れたキーが使われると目立つはずのアカウント) ほどいつまでも判定しないため。
  印の無い過去の版の run は数えないので、版を上げた既存のストアは 15 日経つまで報告しない (日次集計の無い過去を「活動なし」とみなして全部を新しいとしないため。init し直せば即時)
- 決定: 過去 `baseline_days` に活動が無く、その間に初めて現れた主体 (principals.first_seen が期間の始まり以降) は「すべてが初めて」なので報告しない (new_principal と承認の流れが扱う)。
  それより前から居て活動の無かった主体 (休眠していたキー) は報告する (`active_in_baseline: false`)
- 決定: allowlist の `source_ips` の内の送信元は新しい送信元にしない。allowlist の `dynamic_source: true` の主体と、AWS のサービスが引き受けるロール
  (保存済みの AssumeRole の呼び出し元がサービス主体。Lambda・ECS のタスク・EC2 のインスタンスプロファイル。`service_assumed: true`) は low を出さない (medium 以上は出す)。
  サービスのロールの送信元は AWS の管理する NAT などで毎回変わるため。持ち出したセッションの悪用は、書き込み・新しいリージョン・拒否で拾う
- 決定: 送信元が IP でないもの (サービス名・"AWS Internal") と root (root_usage が扱う)・サービス主体は数えない。リージョンは成功した書き込み (readOnly=false、errorCode なし) のあったリージョン
  (送信元が IP でない書き込みも数える)。LookupEvents で引くのは `cloudtrail-lookup` の `regions` だけなので、それ以外のリージョンは見えない (P-D の unused_region_activity で扱う)
- secret_access の対象: 成功した GetSecretValue / BatchGetSecretValue と、`with_decryption=true` の GetParameter / GetParameters / GetParametersByPath。サービス主体と root は除く
- secret_access の重大度: 初めて読む秘匿値 (窓の前 `baseline_days` (14) 日にその主体が読んでいない) → low。その主体が秘匿値を読むこと自体が初めて → medium。
  窓に読んだ異なる秘匿値の数が `max(min_distinct (10), その主体の日ごとの異なり数の中央値 × factor (3))` を超えた → high (一括読み出し)。主体ごとに 1 件 (重い方)。
  中央値は CloudTrail を収集した日 (収集し終えた日と記録のある日) だけで取り、収集した日で読んでいない日は 0 (ADR 0090)
- 決定: GetParametersByPath はパス単位で 1 と数え、Data の `paths` に `(recursive)` を残す。BatchGetSecretValue のフィルタ指定は名前が分からないので `(filters)` を 1 と数える
- 決定: 初出の履歴は日の区切りに依らず窓の直前まで見る。「その名前を読んだことがある」には復号しない読み取りも数え、「秘匿値を読んだことがある」は復号した読み取りか、
  `with_decryption` の無い (以前の版で集めた) ssm の読み取り。導入直後 (CloudTrail を収集し終えた過去日が `min_baseline_days` (7) 未満。数え方は principal_new_source と同じ) は初出を報告しない (一括読み出しは報告する)
- 決定: allowlist の `secrets_access` に一致する秘匿値は初出に数えない。それを読む主体は「初めての読み手」として重くしない。承認済みの主体でも下げない
- 決定 (ADR 0073): `bulk: exempt` の項目に一致する秘匿値は、一括読み出しの数から外す (窓の数と平常帯の日ごとの数の両側)。外すのは、その主体が平常帯の始まりから窓の終わりまでに AWS のサービスに引き受けられたロール (principal_new_source の `service_assumed` と同じ判定) のときだけ。そうでなければ外さず、data に `bulk_exempt_ignored: not_service_role` (鳴る側。人の SSO のロールを書き方で黙らせない)。外した分は data の `bulk_exempted` (外した数)・`bulk_counted` (閾値と比べた数)・`bulk_exempt_patterns` に残し、`distinct_secrets` は外す前の数のまま。外した結果、何も報告しない主体は info の行 (Key は `bulk-exempt:<主体 ARN>`、`bulk_exempt: true`、Fingerprint は固定。件数・通知に数えない) に残す。`userAgent` (エージェントの名乗り) は呼ぶ側が書ける値なので判定にも data にも使わない
- 決定 (ADR 0076): 窓の側で外すのは、読み取りの `data.session_key_hash` と同じ `data.issued_key_hash` を持ち、`role_arn` が主体の、成功した ECS (`ecs-tasks.amazonaws.com`) の `AssumeRole` があり、読み取りの時刻が発行の 5 秒前から `bulk_exempt_within` 後までのものだけ。秘匿値ごとに、窓の読み取りが全部外せるときだけ外す。発行の記録は窓に限らず保存済みのものから引く (窓の始まりの前の発行も組む)。記録が無い・遅れた・窓の外は外さない (鳴る側)。平常帯の側は突き合わせによらず外す (外せない読み取りで閾値を上げない)。外せない読み取りが 1 つでもあれば、閾値を超えなくても medium (Key は `bulk-exempt-unmatched:<主体 ARN>`。data に理由ごとの件数 `bulk_exempt_unmatched` (`no_key` / `no_issuance` / `outside_window`)・`unmatched_secrets`・`bulk_exempt_max_delay_seconds`。Fingerprint は重大度と理由の集合)。一括読み出しの high のときは medium を重ねず、high の data に同じ項目と `bulk_exempt_ignored: session_unmatched` を載せる。この medium は ack を止める (ADR 0077。片付けの表の Key の接頭辞の行)。info の行は外せない読み取りが無いときだけで、`bulk_exempt_sessions`・`bulk_exempt_max_delay_seconds` を足す
- 決定 (ADR 0076 の追記、2026-12-05): 窓の終わりから CloudTrail のソースの `ingest_delay` の最大 (`collect.Window.TrailIngestDelay`。engine の run が渡す。`evaluate` は渡さない) の内の読み取りで、外せない理由が `no_issuance` のものは、その run では決めない (発行待ち。数えず、medium も出さず、data の `bulk_exempt_pending` に件数)。発行と読み取りの記録は別に配信され、発行だけが遅れることがあるため。
  次の run は [前の窓の終わり − `ingest_delay`, 前の窓の終わり) の、前の評価の前に保存した読み取りのうち、前の run から見えた発行 (前の評価の前に保存し、時刻が前の窓の終わり + 5 秒より前) では `no_issuance` になるものだけを、今ある発行と突き合わせ直す。外せれば外し、外せなければ今の規則で数える (data の `bulk_exempt_rechecked`)。前の run が決めた読み取りは数え直さない。待たせるのは高々 1 回の run (`TestSecretAccessBulkExemptPendingNeverMissed` で固定)。突き合わせる発行は読み取りの 12 時間前 (STS の一時的な認証情報の最長) までに固定する (理由がほかの読み取りの有無で変わらないように)
- 決定: 保存量 (秘匿値の読み取りとして出した trail_event の数) を run の stats の `secret_read_events` に残す。GetParameter はアプリの起動ごとに呼ばれて多い
- 2 つとも追加の権限は要らない (`cloudtrail:LookupEvents` だけ)。日次集計と秘匿値の取り出しで既存のチェックの結果が変わらないことをテストで固定する

決定 (signin_session。ADR 0092 の 2 節):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| signin_session | event | `<主体 ARN>\|<セッションの UUID>\|new_prefix`、`<主体 ARN>\|<UTC の日>\|failures`、`<主体 ARN>\|<UTC の日>\|sessions` | 重大度 + 新しい送信元の集合 (new_prefix)、重大度 + 日 (ほか) | 下のとおり |

- 対象は IAM ユーザーの `CreateOAuth2Token` (signin)。ストアから読み戻した `signin_session` も形を確かめ、外れた記録はセッションの判定に使わない
- new_prefix: そのセッションの成功した記録 (最初のログインを含む) を、窓の始まりから `session_lookback` 遡った所から時刻の順に並べ、成功した `refresh_token` の出し直しが、それまでに見ていない /24・/48 から来たら新しい送信元。
  新しい送信元のどれかが主体の平常帯 (窓の始まりの日の前日から `baseline_days` (14) 日の `principal_source`) に無ければ high、全部あれば low。
  そのセッションの記録が lookback の中にも窓の前にも無く、窓の最初の記録が出し直しなら (`first_outside_lookback`)、その出し直しは平常帯だけと比べる (無ければ high、あれば報告しない)。
  失敗した出し直しは送信元の移動に数えない。最初のログインは報告しない (principal_new_source が見る)。送信元が IP でない記録は判定しない。allowlist の `source_ips` は使わない (ADR に無い)
- failures: `signin_success: false` か errorCode のある記録を、主体 × UTC の日で数える (窓に重なる日の頭から。窓に 1 件以上あるときだけ報告)。`min_failures` (3) 以上で low。
  セッションの無い記録も数える。失敗の記録の形は実際の記録で確かめていない (ADR 0092 の未確認の点 1)
- sessions: 窓の日の `principal_signin_session` の異なる UUID の数 (`:user/` の主体だけ) が、平常帯の日の最大より多く `min_sessions` (3) 以上で low。
  平常帯の日は、収集した日のうち、`principal_signin_session` がストアに初めて現れた日以後の日 (足す前の版で集めた日を 0 と数えない)。それが `min_baseline_days` 未満なら判定しない
- 平常帯の日は ADR 0090 のとおり、CloudTrail を収集し終えた日と、`principal_source` の値のある日。`min_baseline_days` (7) 未満なら high を medium にし、data に `baseline_short: true`、sessions は判定しない
- `session_lookback` は既定を持たない (ADR 0014)。書かなければ skip (`checks.Disabler`)。雛形は `3d` を書き、`config init --diff` は動くチェックの設定に無ければ節ごと無くても `missing_param` で出す。`arata profiles` は「書いていない」と出す。上限は 90d
- 片付けの表: high・medium は snooze・resolve、low は ack も許す (low の new_prefix は、同じセッションが平常帯の外に移れば high で出直す)
- 決定 (ADR 0126): `near_prefix: true` を書いたときだけ、平常帯に無い新しい送信元が、全部、平常帯の送信元と同じ広い帯 (IPv4 は /16、IPv6 は /32。`record.SourceWidePrefix`) の中なら、
  high でなく medium にし、data に `in_principal_baseline_wide` を足す (書かなければ項目も足さない)。新しい送信元の 1 つでも広い帯の外なら high のまま。平常帯にある /24 の low は変えない。
  `first_outside_lookback` の形にも同じ規則。広い帯は、その主体の平常帯だけから作る (ほかの主体の平常帯は使わない)。幅は設定にしない
  - `baseline_short` と重なっても medium (2 段は下げない。data には両方が出る)
  - 既定を持たない (ADR 0014)。雛形は `near_prefix: false` を書き、`config init --diff` は設定に無ければ `missing_param` (書くまで使わない) で出す
  - `min_severity: high` を書いたプロファイル (雛形の hourly) では medium は記録も報告もしない。下限の無いプロファイル (daily) の回で出る
  - 片付けの表は変えない (medium は「上がる余地なし」で snooze・resolve)。`near_prefix` の medium は同じ Key のまま high に上がりうるが、平常帯が短い間の medium は上がらないので、
    行ごと守りの側に倒す (`triage.go` の決まり)。上がった high は重大度と Fingerprint が違うので、snooze 中でも resolve の後でも出直す (ADR 0022・0103)。テストで固定
  - 弱くなる所: 控えを盗んだ者が、本人の平常帯と同じ /16・/32 から使うと medium になる
- 2 つとも (iam_changes の変更も) 追加の権限は要らない (`cloudtrail:LookupEvents` だけ)

決定 (unused_region_activity / cost_anomaly。ADR 0032):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| unused_region_activity | event | `<リージョン>\|<主体 ARN>` | 重大度 + 操作 (`<サービス>:<操作>`) の集合 | `cloudtrail-unused-regions` のソースのイベントのうち、サービスの主体と `ignore_event_sources` を除いた書き込み。成功すれば high、`compute_apis` (計算資源の作成) なら critical。計算資源の作成の失敗 (試行) は medium、他の失敗は報告しない。deploy タグの承認済み主体なら 1 段下げる。サービスリンクロールの読み取りだけなら low (ADR 0149) |
| cost_anomaly | event | 異常の ID | 重大度 | 直近 `lookback_days` (7) 日に終わった異常で、影響額が `min_impact_usd` (10 USD) 以上。予想に対する増加の割合 (TotalImpactPercentage、無ければ影響額 / 予想額) が `medium_impact_ratio` (0.5) 以上で medium、`high_impact_ratio` (1.0) 以上で high。予想額が無ければ medium。Feedback が NO / PLANNED_ACTIVITY のものは報告しない |

- 決定: 主体がサービスリンクロール (`arn:aws:iam::<アカウント>:role/aws-service-role/<サービス名>/<ロール名>`。`record.ServiceLinkedRole`) のとき、
  見出しの末尾に「主体は `<サービス名>` のサービスリンクロール (人の操作に付随することが多い)」と書き、data に `service_linked_role`・`service_linked_service` を出す。
  利用者が機能を有効にした結果として AWS が書き込むことが多いが、書き込みの重大度は下げない (有効にしたのが正規の人かはこのチェックでは分からない。確かめ方は対処手順に書く)。
  Fingerprint にも入れない。ロールの ARN がセッションの ARN からの復元 (パスが落ちる) のときは見分けられない
- 決定 (ADR 0149): 主体がサービスリンクロールで、成功していて、API の名前が `service_linked_read_prefixes` の語で始まる (語の切れ目まで見る) イベントだけなら low にし、data に `service_linked_read: true` を付ける
  (AWS が一覧の API を `readOnly: false` で記録することがあるため)。`compute_apis` を先に見る。書き込みが 1 件でもあればその重大度。
  既定を持たない (ADR 0014)。雛形は `[List, Describe, Get]` を書き、`config init --diff` は無ければ `missing_param` で出す
  - low で出た後 (開いたまま・ack・snooze・resolve) に書き込みが来れば high で知らせる。読み取りが進めた `through` に、遅れて届いた書き込みが埋もれないよう、
    証拠に書き込みだけの最後の時刻 `write_through` (data の `last_write_time`) を持つ。どちらも設定を書いたときだけ
  - 周期は daily のまま。雛形の hourly には入らないので、high は次の日次で出る。hourly の `checks` に書けば毎時に出る
- 決定: ふだん使わないリージョンは毎回 `account:ListRegions` (ENABLED / ENABLED_BY_DEFAULT) から全 cloudtrail-lookup の `regions` を除いて決める (設定に active_regions を書かせない。opt-in したリージョンは次の run から対象)。
  cloudtrail-lookup のソースが無ければ設定の誤り。各リージョンで LookupEvents を `ReadOnly=false` で窓 (再走査を含む) の分だけ引く (使っていないリージョンはふつう 1 回。レート制限は共有)
- 決定: 未使用リージョンのイベントは events に残すが、source 列 (`cloudtrail-unused-regions` のソースの ID) で分け、unused_region_activity だけが見る。
  engine は他のチェックに source を除いた Query を渡す (defense_evasion・public_exposure・access_denied などの二重の報告と、平常帯・結果の変化を防ぐ)。principal_seen と主体の活動の日次集計も出さない。
  run の stats に `unused_region_events` と `unused_regions_scanned` を残す (`denied_events` / `secret_read_events` には数えない)
- 決定: cost_anomaly の重大度は固定の金額ではなく予想に対する増加の割合で決める (同じ 100 USD でもサービスの規模で意味が変わる)。金額は小さすぎる異常を除く下限にだけ使う (1 USD → 5 USD の +400% のような誤報を防ぐ)。
  Data と Summary に予想額・実際の額・割合・影響額を並べる。critical は出さない (費用だけでは侵害と言えない)。費用の削減の提案はしない
- 決定: cost-anomaly はスナップショット (ADR 0015)。モニターが無ければ Unavailable でチェックを skip し、GetAnomalies は呼ばない。`lookback_days` と `min_impact_usd` は GetAnomalies の問い合わせの条件
  (`min_impact_usd` はサーバー側の TotalImpact の絞り込み) なので、周期ごとには変えられない。連結アカウントの名前 (LinkedAccountName) は残さない (ID だけ)
- 費用: LookupEvents は無料。Cost Explorer の API は公式の料金表で 1 リクエスト 0.01 USD (GetAnomalies / GetAnomalyMonitors が対象かは明記が無いので対象とみなす)。
  1 回の run で GetAnomalyMonitors 1 回 + GetAnomalies 1 ページ (多くは 1 ページ) = 約 0.02 USD、daily だけなら月 0.6 USD ほど。doctor も約 0.02 USD。SDK のリトライの再試行も課金されうる

決定 (週次チェックと ai_path_usage。Step 3、ADR 0015):

| チェック | Mode | Key | Fingerprint | 判定 |
|---|---|---|---|---|
| credential_hygiene | state | `unused_key\|<user>\|<n>` / `no_mfa\|<user>` / `root_access_key\|<n>` | 重大度 + ユーザー (+ キー番号) | 有効なアクセスキーの最終使用 (使われていなければ作成・ローテーション) から `checks.credential_hygiene.unused_days` (既定 90) 日超 / パスワード有効で MFA 無し / ルートに有効なキー。経過日数は Data |
| guardduty_findings | state | finding ID | 重大度 + count | アーカイブされていない finding。GuardDuty の重大度 7 以上 → high、4 以上 → medium、他は low。count の増加は changed |
| posture | state | `cloudtrail_logging` / `cloudtrail_log_validation` / `guardduty_enabled\|<region>` / `root_mfa` / `s3_public_access_block` / `password_policy` / `alb_waf\|<region>\|<ALB の名前>` | 重大度 + 問題の中身 (無効な項目・最小文字数など) | 記録中のマルチリージョン証跡が無い (high)、ログファイル検証が無効な証跡 (medium)、GuardDuty 無効 (high)、ルート MFA 無し (high)、PAB 未設定 / 無効な項目 (high)、パスワードポリシー未設定 / 最小文字数 < `checks.posture.min_password_length` (既定 14) (medium)、インターネット向けの ALB に WAFv2 の WebACL が付いていない (medium。ALB ごと。Data は region・name・arn。決定 (ADR 0048): 最低限の防御として推奨するが、無くても直ちに侵害の兆候ではないので medium)。取れなかった項目は前回の finding を維持 (ALB はリージョン単位) |
| access_analyzer | state | finding ID | 重大度 + リソース + 許可先 + action | ACTIVE な外部アクセスのアナライザーの ACTIVE な finding。公開は high、他は medium |
| log_hygiene | state | `<ソースの id>\|<種類>` | 重大度 + 種類 (+ unfiltered_param・url_param では当たった項目名の集合) | 窓 (7 日) の行数が 1 以上 (下の「log_hygiene」。ADR 0050) |
| ai_path_usage | event | `<ARN>\|<ip>` | info + IP | allowlist の `tags: [ai]` を持つ承認済みの主体で、principal_ips.last_seen が窓内の組を毎回 info に 1 行 (件数は累計) |

決定 (waf_review。ADR 0023): 週次に、daily が貯めた wafv2 の日次集計 (2 章) と `waf-config` の設定から、決まった規則で WAF の修正提案の候補を作る。
arata は LLM を使わず候補だけを作り、aratam の LLM は候補を文章と設定例に書き起こすだけ (候補に無い提案を作らない)。適用は人が判断する。

| 候補 (`kind`) | 段階 (`stage`) | 条件 (閾値はすべて `checks.waf_review`) |
|---|---|---|
| `false_positive` (誤検知の疑い) | count_first (パスだけで止める自作のルールは review。ADR 0084) | 探索パスではない正規化パスで、ルールの BLOCK の異なり IP (日ごとの最大) が `min_distinct_ips` (10) 以上。`finding_distinct_ips` (50) 以上は low の finding にも (key `false_positive\|<WebACL>\|<ルール>\|<method> <path>`、state 型。review のものは finding にしない) |
| `probe_allowed` (すり抜けている探索) | count_first | 探索パスへの ALLOW が直近 `days` (7) 日で `min_count` (10) 件以上 (WebACL ごとに 1 件、パスは上位 10) |
| `rate_limit_missing` (レート制限の不足) | count_first | パスの群を受け持つレートベースのルールが無く、5 分あたりの最大が p99 の `rate_factor` (10) 倍超え、かつ提案する limit より大きい。limit = max(p99 × `rate_margin` (3), `rate_floor` (100)) |
| `rate_limit_loose` / `rate_limit_tight` | review | 受け持つルールが 1 つで解釈できるとき、limit (5 分あたりに換算) が観測の最大の `rate_loose_factor` (10) 倍より高い / 観測の p99 より低い |
| `challenge_on_app_path` (正規の画面に Challenge / CAPTCHA。ADR 0028) | review | 探索パスではない GET の正規化パスで、出した異なり IP (日ごとの最大) が `challenge_min_distinct_ips` (10) 以上、解かれた割合 (解いた IP / 出した IP、日ごとの値の合計の比) が `challenge_solve_ratio` (0.5) 以上。sign-in のパス・レートベース・送信元の評判のグループは observation (`excluded_by_rule`) |
| `unused_rule` (使われていないルール) | review | 直近 `unused_days` (30) 日すべてにデータがあり、終了ルールにもカウントの一致にもならなかった (COUNT のルールは除く)。削除は勧めない |
| `observation` (提案なし) | none | 下の「不審な事実は必ず伝える」。`about` (関わる候補) と `reason` (提案しなかった理由) を持つ |
| `observation` / about `challenge_impact` (Challenge / CAPTCHA の状況。ADR 0028) | none | 毎回、出した数の多い `challenge_top_rules` (10) 個のルール (`reason: informational`)。出した数・解かれた割合・GET 以外の件数・主なパス。事実だけを書く |
| `observation` / about `count_rule_status` (COUNT のルールの状況) | none | COUNT で動いているルール (グループ全体の COUNT、グループの中の COUNT の上書きを含む) ごとに毎回 1 件 (`reason: informational`)。直近 `days` 日の一致件数・怪しい通信の割合・一致した日数。一致 0 も載せる |
| `observation` / about `label_rule` (目印のルール。ADR 0070) | none | COUNT のルールのうち、付けるラベルを後ろのルールの LabelMatchStatement が使っているもの。`count_rule_status` の代わりに 1 件 (`reason: informational`)。ラベル (`labels`)・件数・使っているルール (`consumers`)。決定: 見分け方は ADR 0070 (WebACL のラベルは名前空間の規則で照合、マネージドのグループはラベルの名前空間の下をルール名と突き合わせる)。見分けられなかったものは `count_rule_status` のまま `label_rule: undetermined`。決定: マネージドのグループの名前空間を読めなかった理由を、収集した側がスナップショットの `label_namespace_unknown_reason` (`empty` = 呼べたが空、`deserialize` = AWS は返したが SDK が読めなかった (CloudTrail には成功として残る)、拒否は `ACCESS_DENIED`、ほかは API の code、code の無い失敗は `error`) に残し、evidence に同じ名前で添える (ログの属性が落ちる環境でも report で読める。`WAF_LABELS_UNKNOWN` の WARN の `reason` も同じ値) |

- 決定: COUNT → BLOCK の切り替えは提案しない (当初の `count_to_block` は廃止)。切り替えは運用で計画して行う作業 (COUNT で入れるときに期間を決めて様子を見る) で、
  アプリの事情も絡むので、ログの数字だけで勧めると正規の利用者を止める危険がある。代わりに COUNT のルールの状況を計画の材料として毎回載せ、Summary は事実だけを書く
  (例「COUNT の X: 直近 7 日で 6 件一致、うち怪しい通信 100%、一致した日 1 / 7 日」)。怪しい通信 = 探索パスへの一致か、レート制限・既定の action・sign-in のパス以外で BLOCK されたリクエストでの一致 (ADR 0067)。
  COUNT のルールは一致 0 でも count_rule_status に載るので、`unused_rule` の対象から外す (重ならないように)。
  決定 (ADR 0069 の 4 節): `ip_list.count_suspect` があれば、怪しい通信に一覧の IP からの一致 (`waf_rule_count_match_listed`) も足す。listed を流した日があれば、evidence に
  `listed_matches`・`listed_days`・`listed_is_lower_bound`・`listed_min_block_share`・`listed_coverage` (低い日があれば `low`) を足し、Summary に「一覧の IP からの一致 N 件を含む (上位の IP で数えた下限…)」を添える。
  listed は、確定した日の直近 2 日 (`waf_listed_ips_total` が無い日) だけを、run・collect・`collect --incremental` が流す (init は流さない。導入した日に古い日を何日も読み直さない)。
  渡す IP は一覧の並べ方 (理由の数・直近 N 日の waf_block の件数・全部の件数・last_seen・文字列) の上位 min(`max_ips`, `max_queries` 本に収まる数) 個。問い合わせの失敗はソースの失敗にせず `LISTED_QUERY_FAILED` (次の run で流し直す)。
  決定 (実データで直した): 流す (印の `waf_listed_ips_total` を書く) のは、その日の日の値がそろった日だけ。時の単位で読むソースは部分の行が 24 時間分ある日、
  日の頭から読み直すソースはその収集でその日の 0 時から読んだ日。読んでいない日に空の一覧で印を書くと、後でその日を集めても listed が流れない。
  決定 (実データで直した): 文は 10,000 文字の上限まで詰めず 9,000 文字に収める。実 AWS で 9,988〜9,993 バイト (ASCII だけ) の文が「10,000 以下であること」で断られ、
  同じ文を送り直すと通ることもあった (数え方は公式の文書から分からない)。断られたら (QUERY_INVALID)、8,000 文字に短くして 1 度だけ流し直す (渡せる IP は 1 割ほど減る)閾値 `count_days` / `count_ratio` / `count_min_matches` は設定から外した
  (書いたままの設定は `config init --diff` で unknown_key と出る。Load は未知のキーで止まるので消す)
- 決定: 「迷ったら提案しない」。設定と突き合わせられない (WebACL が waf-config に無い・同じ名前の WebACL が複数ある・ルールが設定に無い)、scope-down を解釈できない、
  IP 以外の集約のレートベースのルール、複数の条件の scope-down、群の一部だけを受け持つルール、データの日数が足りない、のどれでも提案しない
- 決定: 誤検知の候補から外すもの: 探索パス、sign-in のパス (`login_bruteforce.endpoints` の口。多数の IP からの BLOCK はクレデンシャルスタッフィングかもしれない)、
  レートベースのルール (レート制限の候補で扱う)、送信元の評判で止めるグループ (`IpReputation` / `AnonymousIp`)、既定の action (`Default_Action`)
- 決定 (ADR 0084): 前提で止める自作のルール (waf-config の `block_basis: premise`。国・IP セット・Host 名の照合を、止める条件に必ず含む) も外し、observation (`excluded_by_rule`) に残す。
  Or の一部だけが前提のもの (`premise_partial`) と文を読めないもの (`unknown`) は、どの条件で止めたか分からないので提案せず observation (`undetermined`)。
  `checks.waf_review.intended_block_rules` (ルール名か `<グループ>/<中のルール>`。既定は空) に書いたルールも外し、observation (`excluded_by_config`)。
  決定 (ADR 0084 の追記): あるパスだけが意図なら `checks.waf_review.intended_block_paths` (`[{ rule, path, method }]`。既定は空) に書く。当たった BLOCK (ルール × パス、method があればそれも) だけを外し、
  observation (`excluded_by_config`) に残す。同じルールが止めたほかのパスは候補のまま。`path` は完全一致で、候補に出るパスの形 (`strip_path_prefix` を外し、クエリを落とし、数字・UUID の区間を `:id` にした形) で書く
  (glob・接頭辞・クエリ・数字の区間は読み込みで誤り)。`method` は任意 (無ければ全メソッド)。100 件まで。ほかの項目や `intended_block_rules` に含まれて意味を失う項目は誤り。判定のパラメータ。
  パスの照合だけで止める自作のルール (`block_basis: path`) は提案を `review` に下げ (「止めるのが意図かを見直す」。COUNT は勧めない)、low の finding にしない。
  evidence に `block_basis`・`statement_kinds` を添える。前の版の snapshot (項目が無い) は今までどおり。2xx / 3xx を返したパスだけを正規らしいとする案は別の ADR で扱う
- 決定 (不審な事実は必ず伝える): 規則が提案に至らなかったが不審な観測があれば、`kind: observation` で理由 (`below_threshold` 閾値未満 / `undetermined` 判断できない /
  `excluded_by_config` 除外設定に一致 / `excluded_by_rule` 決まった除外に一致 / `position_limit` 数え漏れの可能性) と根拠の数字を添えて残す。
  対象は、異なり IP が足りない BLOCK (2 IP 以上・`min_count` 件以上)、除外に当たった多数の IP の BLOCK、閾値未満の許可された探索、日数が足りないが不審な一致ばかりのカウントルール、
  判断できない・除外したパスの群の突出、配列の位置の上限超え。正規の通信にも当たっているカウントルール (割合が足りない) は不審ではないので出さない。
  攻撃そのものの検知は既存のチェック (waf_block_trend・probe_paths・login_bruteforce) の finding が担い、observation は「WAF の設定の観点で気づいたこと」に限る
- 決定: 異なり IP 数は日ごとの値の最大 (日をまたいで足せない。下限の見積もり)。Evidence に `distinct_ips_is_lower_bound: true` を付ける
- 決定: `expected_high_rate_paths` (決済など、リクエストが多いのが仕様のパス) はレート制限の候補から外す (突出していれば observation に残る)。判定のパラメータ
- 決定: 候補は種類ごとに `max_proposals` (20) まで (根拠の強い順)。候補は差分判定に乗せず毎週その時点の候補を出す
- 決定 (Challenge / CAPTCHA。ADR 0028): 解かれた割合が高い = 人が解いている = 正規の利用者が巻き込まれている疑い、と読む (仮説。検証方法と前提は ADR)。
  止めるのではなく緩める提案なので stage は review。GET 以外は解けない構造なので提案の対象にせず、challenge_impact に「GET 以外 N 件」を添える。
  割合が低いものは提案しない (ボットを止めているのか、解けない通信なのかを区別できない)
- 決定: waf_review は保存済みの日次集計だけを読む (`StoredNeeds`)。weekly の run は wafv2 のソースを引かない (Insights の費用)。wafv2 のソースが設定に無ければ skip (`no waf_action source`)。
  候補を見るには daily が回っている必要がある

- 評価する日は窓に重なる UTC の日。key ごとに件数が最大の日を 1 件にまとめる。複数ソースが同じ metric を出す場合は合算する。
- 決定 (ADR 0090): 平常帯の中央値は、ログを収集した日 (http_access のソースの `lines_total` のある日と、その metric の値のある日) だけで取る。収集した日で値の無い IP は 0、収集していない日は数えない。中央値に入れた日数は Data の `baseline_days_collected`
- 件数・日付・中央値・閾値は Data に残し、Fingerprint には入れない (翌日も同じ IP が続けば still_open で沈黙し、窓が途切れてから再び現れたら recurred)。
- 「初出」系 (`new_top_ip` / `new_rule`) は過去にデータのある日が min_baseline_days (既定 7) 未満の間は判定しない (導入直後に全部が初出になるのを防ぐ)。閾値超えは導入直後から判定する。
- allowlist の `source_ips` に含まれる IP は 3 チェックとも対象外。
- パス・メソッド・ステータス・閾値は設定の `checks:` で顧客ごとに変える (examples/arata.yaml)。既定: sign-in は `POST` で `/users/sign_in`, `/login`, `/signin` へ 401 / 403 / 422、
  機密パスは `/.env`, `/.git/`, `/wp-login.php` などへの 403 / 404。`probe_paths.exclude_paths` で正規の管理画面などを外す。

決定 (log_hygiene。ADR 0050): アプリのログ (CloudWatch Logs) に残った「載せるべきでない値」を、ロググループ × 種類の**行数だけ**で報告する (weekly、状態型)。
値もサンプルの行も引かない・保存しない・通知しない。種類・重大度・finding の形・保持期間・誤検知・限界は ADR 0050 のとおり。ここには実装で固定したことを書く。

- 設定は `checks.log_hygiene` の `sources` (cloudwatch-logs のソースの id)・`kinds`・`param_fields`。既定は 3 つとも空で、空ならチェックは skip
  (理由は `checks.log_hygiene.sources is empty` のように、何を書けば動くかを書く。doctor の「skip される」の行も同じ)。
  3 つとも収集の条件なので、周期ごとには変えられない (スナップショットは全プロファイルで共有)
- 決定: `kinds` に `unfiltered_param` があって `param_fields` が空、またはその逆は `CONFIG_INVALID`。前者は何も数えないのに「0 件」に見え、
  後者は書いた項目名が見られていないのに見ているように読める。`url_param` と `url_param_fields` も同じ (ADR 0114)
- 決定 (url_param。ADR 0114): `url_param_fields` (既定は空) に書いた名前が、URL のクエリ (`?` / `&` の後ろ) に値付きで残っている行を数える (medium)。
  名前の形と数は `param_fields` と同じ。値・値を伏せた例の行・パスは引かない (`unfiltered_param` とそろえる)。どの画面かは名前で分かり、場所は playbook の手順で探す。
  条件は既存のクエリ 1 本に足すだけで、Insights の料金は読んだ量で決まるので、同じソースなら費用は増えない。
  ログから消す直し (nginx の `log_format`、トークンを URL に載せない設計) は利用者の判断で、playbook に書く
- `format: text` は行を解釈しない形式 (正規化レコードを出さない。`yields`・`regex`・`fields` は書けない)。log_hygiene だけが読む。
  `sources` に無い text のソースはどのチェックにも読まれない (doctor が warn にする)
- 決定 (必要な種類だけを流す): 1 つのソースが形式の集計 (http_access / waf_action) と log_hygiene の両方を出せる。run はプロファイルのチェックが必要とする種類だけを流す
  (`cwlogs.Collector.Select`)。weekly は衛生のクエリ 1 本だけ、daily は今までどおりの集計だけで、必要としない側のスナップショット・日次集計は置き換えない。
  種類を絞らない収集 (`arata collect`・`arata init`) は log_hygiene を流さない (過去の期間を区切って引く用途で、状態のスナップショットを古い期間の値で置き換えないため)
- 決定 (範囲): run の窓 (weekly なら 7 日)。ingest_delay の再走査と、失敗したソースの追いつき (ADR 0038) の分は足さない。状態を見るチェックなので追いつく必要が無く、
  足すと読み取りが倍になって `max_scan_gb` を超え、1 度の失敗から抜けられなくなる。
  そのプロファイルが log_hygiene のためだけに読むソースは、追いつきの対象にもしない (`SOURCE_CATCHUP` を出さず、run の窓も広げない)。cron が遅れて窓そのものが延びたとき・試しの実行 (`--window`) では、その窓を読む。
  見た範囲は data の `window_hours` に残し、見出しの「直近 7 日」はそこから書く (ADR の Data に足した項目)
- クエリの形 (1 ソース 1 本):

  ```
  fields (@message like /<種類の正規表現>/) as f_<種類>, …, (@message like /"<項目>"…/) as f_param_<番号>, …, (@message like /[?&]<名前>…/) as f_urlp_<番号>, …
  | stats count(*) as n_lines, sum(f_<種類>) as n_<種類>, …, sum(f_param_<番号>) as n_param_<番号>, …, sum(f_urlp_<番号>) as n_urlp_<番号>, …
  ```

  - 一時フィールドの名前は種類の名前と番号から作る (設定の値を識別子に入れない。同じ名前を 2 度定義しない)
  - 決定: `stream_prefix` のあるソースは、先頭に `filter @logStream like /^<接頭辞>/` を 1 段だけ足す (同じロググループを分けた 2 つのソースを別に数えるため)。
    `filter` は行を絞るだけで、結果に値を出さない。wafv2 の `resources` は見ない (資源で絞るには行を解釈する必要がある。1 ソース = 1 ロググループ)
  - 決定: `stats` に `count(*) as n_lines` (見た行数) を足す。値ではなく数で、「何行を見て 0 件だったか」を標準エラーのログに残す (0 行なら WARN)。finding には載せない
  - 項目名は設定の検査 (1〜64 字の英数字・`_`・`-`、32 個まで) を通っていても、クエリの組み立てでもう一度形を確かめ、`regexLiteral` を通す。
    形に合わない名前・制御文字を含む `stream_prefix` はクエリに入れず `QUERY_INVALID` にする (検査が緩んでも段が増えない)
- 正規表現 (先読み・後方参照を使わない。Go の regexp でも同じ意味になることを `TestHygieneConditions` と `FuzzHygieneQuery` が固定する。`<NP>` は下の説明):

  ```
  secret_aws_access_key        <NP>AKIA[A-Z0-9]{16}([^A-Z0-9]|$)
  secret_slack_token           (xox[abeprs]|xapp)-[0-9A-Za-z-]{10,}
  secret_private_key           -----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----
  presigned_url_long_term_key  X-Amz-Credential=AKIA
  presigned_url                X-Amz-Signature=        (かつ X-Amz-Credential=AKIA に当たらない行)
  unfiltered_param             "(<項目>|<項目>|…)"\s*(=>|:)\s*"[^"\[]     (項目ごとの行数は "<項目>"\s*(=>|:)\s*"[^"\[] )
  url_param                    [?&](<名前>|<名前>|…)=[^&#\s"\[]           (名前ごとの行数は [?&]<名前>=[^&#\s"\[] 。ADR 0114)
  debug_sql                    \(\d+(\.\d+)?m?s\)(\s|.\[[0-9;]*m)*(SELECT|INSERT|UPDATE|DELETE)\s
  ```

  - 決定 (`<NP>`): 署名付き URL の中のキー ID を除くのは「直前が `X-Amz-Credential=` でない」という条件で、後方参照の否定が要る。これを選択肢の並び
    `((^|[^=])|(^|[^l])=|(^|[^a])l=|…|(^|[^X])-Amz-Credential=)` で書く (`notPrecededBy`。素直な判定と同じ意味になることを `FuzzNotPrecededBy` が確かめる)。
    行ではなくキー ID ごとの判定なので、同じ行に URL の外のキー ID もあれば両方の種類に数える。キー ID の後ろに英大文字・数字が続くもの (もっと長い並び) は数えない
  - 決定 (Slack): 接頭辞は `xoxb-`・`xoxp-`・`xoxa-`・`xoxr-`・`xoxs-`・`xoxe-`・`xapp-`、続きは英数字とハイフン 10 字以上
  - 決定 (debug_sql): 実行時間 (`(0.5ms)`・`(0.000435s)`) の後ろに、空白と色付けのエスケープを任意で挟んで文が続く形。エスケープは ESC の字を書かず
    「任意の 1 字 + `[`・数字と `;`・`m`」で表す (`\x1b` の書き方が Insights で通るかに依らない)。文は値を持ち得る SELECT / INSERT / UPDATE / DELETE だけ (BEGIN・COMMIT は数えない)
  - 限界 (ADR の限界に加えて): URL エンコードされた署名付き URL (`X-Amz-Credential%3DAKIA…`) は署名付き URL に数えず、キー ID は `secret_aws_access_key` (high) に数える。
    JSON の中の文字列として入った JSON (`\"name\":\"x\"`) と、シンボルの鍵 (`:name=>`・`name:`) は `unfiltered_param` に数えない。
    `url_param` は、値の 1 字目が `&`・`#`・`"`・空白・`[` か、値が無いものを数えない。`&amp;`・`\u0026`・`%26` の後ろの名前、入れ子の名前 (`user[token]`)、パスに入ったトークンも数えない
    (`TestHygieneConditions` と `FuzzHygieneURLParam` が固定する)
- 結果の読み方: 行は 1 つ。各列を「10 進の数字、任意で小数部と指数」の書き方の、負でない整数 (2^53 − 1 以下) として、浮動小数を経ずに桁で読む
  (`12`・`12.0`・`1.2E3` は受け取る。符号・空白・16 進・小数・NaN・無限大は受け取らない)。列が無い・読めない・行が 2 つ以上なら `COLLECT_FAILED` で、
  エラーの文には列の名前だけを書く (結果の値を写さない)。行が 0 (ログが 1 行も無い) と、範囲がロググループの作成前・保持期間の外は、全部 0
- スナップショット (`log_hygiene`): ソースごとに、設定の種類 1 つにつき 1 項目 (key = 種類。0 件も 0 として残す)。成功した収集だけがソース単位で置き換える。
  失敗したソースは前回のままで、チェックは前回の項目を読み直すので finding が維持される (全部のソースが失敗した週はチェックが skip)
- チェックは、設定から外したソース・種類・項目名を、前のスナップショットに残っていても報告しない。finding に載せる文字列は設定の値と決まった語だけで、
  スナップショットの中の文字列はロググループの名前 (名前の形のときだけ) を除いて写さない (`FuzzLogHygieneSnapshot`)
- 決定 (表示): 見出しの行数は 3 桁区切りで書く (`403,003 行`。data の `count` は数のまま)。「が」の前の空白は、種類の呼び名が `)` や英字で終わるときだけ置く
  (「… (name, tel) が」「署名付き URL が」「…の出力が」)。report.md は、入れ子の data (`fields`: 項目名 → 行数) を Go の map の書式ではなく
  「名前 数」を名前順に並べて書く (`fields: address 137, name 175`。`internal/report/testdata/log_hygiene.md` で固定)
- doctor: text のソースには解釈率とサンプルのクエリ (生の行を引く) を流さず、log_hygiene のクエリの構文検査 (`QUERY_INVALID`) だけを行う。
  費用は `cost` の行を別に 1 つ出す (run ごとに 1 本・範囲は窓。ロググループの量は測らず単価を示す。wafv2 のソースは実測した 1 日の量から見積もる)。
  `max_scan_gb` が無ければ warn
- 未確認: 上の正規表現が Insights の方言でそのまま通るか (`{16}`・`{10,}`・`\s`・`\d`・`<NP>` の長い選択肢、条件を 40 個ほど並べた `fields`)。
  開発では実際の AWS に接続しないので、実際のロググループで doctor と weekly の run を流して確かめ、通らなければ表現を直してここに残す

決定 (対処手順。ADR 0025): チェックごとに `docs/ai/playbooks/<check>.md` (見出しは固定: この指摘の意味 / まず確かめること / 判断の分かれ目 / 対処の選択肢 / やってはいけないこと / 関連する事例) を書き、
`arata help ai playbook <check>` で出す。登録済みのチェックすべてに playbook が要る (テストで固定)。新しいチェックを足すときは playbook も書く。封じ込めは人が判断して実行し、LLM は提案まで。

決定 (攻撃の事例との対応表。ADR 0058): 公開された攻撃の事例ごとに `docs/ai/threats/<id>.md` (見出しは固定: 概要 / 出典 / 攻撃の段階と arata で見えるもの / arata では見えないもの / 予定している改善) を書き、
`arata help ai threats [<id>]` で出す。人向けの入口は `docs/threats.md`。段階ごとに、出典が「観測した」と書くのか「スクリプトにその機能がある」とだけ書くのかを分け (観測 / 機能 / 推定 / 記述 / 想定)、
見えない段階とその理由を必ず書く。一覧とチェックごとの表は事例の本文から作る。playbook の最後の節「関連する事例」は、事例への案内か「対応する公開の事例はまだ無い」。
テストで固定: 各事例に公開日と日付付きの出典の URL がある / 表のチェックが実在する / playbook の案内と事例の表が食い違わない / `docs/threats.md` の表が生成したものと一字一句同じ。
事例の本文も playbook の「関連する事例」の節も、aratam の LLM の system には入れない (`ai.PlaybookProcedure` が節を除く)。入れると上限 (24 KiB) に入る playbook が 1 つ減ることをテストで確かめた。
`arata help ai playbook` を自分で引く LLM には節が見えるので、playbook の使い方に「その攻撃だと断定する材料ではない」と書く。

## 8. CLI

```
arata config init --audit-account <12 桁の ID>|none [--by NAME] [--out FILE|-] [--force] | --diff
                               # 推奨設定の雛形を書き出す (既定 ./arata.yaml。監査する側のアカウントは必須。ID なら既知リストにも書く。ADR 0045) / 雛形との差分 (3 章、ADR 0014)
arata repo init --owner O --repo R --accounts a,b --audit-account <12 桁の ID>|none --store-bucket B --region REGION
                --alert-channel <チャンネル ID>|none [--channel a=<ID>,…] [--urgent-channel a=<ID>|same,…] --out DIR
                [--schedule [--collect-every 15m|1h|2h|3h|4h|6h|8h|12h [--flash]]] [--force] | --diff [--format text|json]
                               # 監査を回すリポジトリの一式を書き出す / 今ある一式とこの版の一式を比べる (9 章、ADR 0059・0060)。違いがあれば終了コード 1。
                               # チャンネル ID は、端末から打って足りないときだけ聞く。端末でなければ CONFIG_INVALID
arata repo check <repo init と同じ引数> [--github] [--format table|json]
                               # 一式 (手元のファイル) と、--github なら GitHub の environment と秘密の名前を、読むだけで確かめる (9 章、ADR 0060)。
                               # 足りない秘密には、登録のコマンドを出す。ng があれば終了コード 2 (warn だけなら 0)
arata config check [--format text|json]   # 設定と allowlist.yaml の形をオフラインで検査 (AWS・ストアに繋がない。問題があれば終了コード 2。3 章、ADR 0042)
arata profiles  [--format table|json]   # プロファイルごとに実際に効いているチェックとパラメータ、その由来
arata init      [--window 7d | --resume]   # ストア作成、設定検証、ベースライン収集 (findings は出さない)
arata doctor                   # 権限・ロググループ・形式プロファイルの解釈率を検査
arata run       --profile daily [--out dir]   # collect → evaluate → report
arata run       --profile daily --dry-run [--window 1h] [--out dir]   # 試しの実行。ストアに何も書かない (3 章、ADR 0049)
arata collect   --window 24h [--source id]
arata collect   --incremental                 # 全プロファイルが要る CloudTrail のソースの続きだけを、共有の位置から集める (ADR 0064)
arata evaluate  --profile daily
arata report    --from 2026-10-01 --to 2026-10-31 --format md|json [--template monthly]
                # 決定: --month 2026-10 を糖衣にし、--template は作らない。収集せずストアだけから作る (ADR 0016)
                # 決定: 期間を指定せず、そのプロファイルの run がまだ無ければ REPORT_NOT_FOUND を 1 行出して終了コード 2 (--out のディレクトリも作らない)
arata review    [--status open|acked]
arata approve   <finding-id> --note "..." [--expires date] [--tag deploy] [--by name] [--commit] [--account | --arn-pattern glob]
arata approve   <finding-id> --destination --note "..." [--destination-role glob] [--expires date] [--by name] [--commit]   # 行き先のアカウントを既知にする (ADR 0047)
arata ack|snooze|resolve <finding-id>...     # snooze は --until date。ID は空白かカンマで区切って 100 件まで (ADR 0080)。--format text|json
arata help ai [report|approve|runtime|onboarding|logs|playbook [check]|threats [id]] [--format json]   # LLM 向けの使い方 (arata ai と同じ)。playbook はチェックごとの対処手順、threats は攻撃の事例との対応表
arata schema [名前]            # 機械が読む出力の JSON Schema (引数なしで名前の一覧。arata help schema も同じ。ADR 0054)
# arata prune   [--dry-run]    まだ無い (5-3)
arata rebuild   [--from-scratch [--baseline]] [--format text|json]   # raw JSONL から SQLite を再構築 (5-4、ADR 0033)
arata store stats [--format text|json]   # ストアの SQLite の大きさを、表と値の名前ごとに出す (読むだけ。行の中身は出さない。5-3)
arata purge-user-ip [--apply] [--restore <控え>] [--format text|json]   # 前の版が溜めた利用者の ID と IP の組を数える / 消す / 控えから戻す (既定は何も書かない。5-3、ADR 0131)
arata iporgs build --asn dbip-asn-lite-YYYY-MM.csv.gz --country dbip-country-lite-YYYY-MM.csv.gz --out FILE [--force]
                               # 手元に取った DB-IP Lite の 2 つの一覧を、設定の ip_orgs が読む 1 つの表にまとめて確かめる (2-12、ADR 0129。取りには行かない)
arata watchlist check FILE [--against FILE] [--format json]
                               # 見張りの一覧 (watchlist.yaml) の形をオフラインで検査する。--against は今のファイルとの違い (id と項目の名前だけ。ADR 0166)
arata ipranges build [--aws F] [--gcp F] [--azure ServiceTags_Public_YYYYMMDD.json] [--oci F] --out FILE
                               # 手元に取ったクラウドの事業者の一覧を、設定の ip_ranges が読む 1 つのファイルにまとめる (2-9、ADR 0095。取りには行かない)
                # --format json のある出力 (doctor・profiles・rebuild・help ai・ack / snooze / resolve) は、最上位に schema / schema_version を持つ (arata schema <名前>)
```

- 決定 (ADR 0054): **機械が読む出力は `--format json` と report.json で、読んでよい項目は JSON Schema (`schemas/<名前>.schema.json`) に書いたものがすべて。**
  人向けの出力 (table / text / md、ログの `msg` の文言) は版をまたいで変えてよく、機械で読ませない。
  - スキーマは出力の Go の型から標準ライブラリで作り (`internal/jsonschema`)、ゴールデンとして `schemas/` に置いて埋め込む (`arata schema [名前]`)。手で編集しない。
    型を変えるとテストが落ちる。実際の出力がスキーマに合い、型に無い項目を持たないことも、コマンドを通したテストで確かめる (`schematest`)
  - 最上位に `schema` (名前) と `schema_version` (整数) を出す。項目を足すのは互換 (版はそのまま)。消す・名前や型や意味を変える・閉じた語彙 (`enum`) に値を足すときは
    版を上げ、Release の本文に書く。スキーマは開いた形 (`additionalProperties` を縛らない) で、古いスキーマで新しい出力を確かめても足した項目では落ちない
  - 読む側の決まり: 知らない項目は無視する。`enum` のある項目で知らない値を見たら止める。`schema_version` が知る版より大きければ止める
  - スキーマで固定している出力 (`arata schema` の一覧): `report`・`report-period` (report.json)、`doctor`・`profiles`・`rebuild`・`purge-user-ip`・`store-stats`・`help-ai`・`arata-config-check`・`arata-watchlist-check`・
    `review`・`config-diff`・`repo-diff` (arata のそれぞれの `--format json`)、`aratam-config-check`・`aratam-doctor`・`aratam-dry-run` (aratam)、`log` (ログの行)。
    `--format json` を持つ出力は、これで全部
  - 決定 (ADR 0137): `config` は出力でなく、設定ファイル (arata.yaml) のスキーマ (`schemas/config.schema.json`)。項目の説明・既定値・範囲は設定の型のタグに書き、雛形のコメントも同じ説明から作る。
    知らないキーを断る閉じた形。`default` は書かないときに効く値だけに付け、書かなければ見ない項目は `x-arata-unset` に動きを文で、雛形が書く勧める値は `x-arata-template` に置く (0014)。
    `config check` が通る設定はスキーマにも合う (例外は 3 つ。ADR 0137 の 5 節)。逆は求めず、項目どうしの規則は `config check` だけが見る
  - 決定: 設定の項目の一覧は、このスキーマから作る (手書きの一覧は持たない)。`arata help ai config` は読み方・最上位の項目・節の一覧、`arata help ai config <節>` はその節の表
    (項目は 400 を超え、1 トピック 150 行の目安 (ADR 0012) に収まらないので、playbook と同じく分ける)。`docs/config.md` は同じ関数で全部の節を 1 ファイルに並べ、ずれたらテストが落ちる。
    雛形が書く値は「書かないとき」の列に出さず、説明の後ろに「既定ではない」と添える (0014)
  - 決定: 既知リスト (`allowlist`) と aratam の設定 (`aratam-config`) のスキーマも、同じやり方で型のタグから作る (0137)。通るファイルがスキーマにも合うことを、値の総当たりとファズで確かめる。
    例外は、0137 の 3 つのうち「並びの中の null」だけ。既知リストは必須の節が無く、空のファイルも読めるので、スキーマも最上位の null を通す。
    キーが null の行 (`~: 5`。読み込みは黙って捨てる) は、`.nan`・`.inf` と同じく JSON で表せないので、突き合わせの対象の外 (外すのは、それを含む入力だけ)。設定 (`config`) も同じ
    読み込みとスキーマを突き合わせる部品は `schematest.Input` に 1 つだけ置き、3 つのファイルで使う
  - 決定: この 2 つの項目の一覧も、同じ部品でスキーマから作る。`arata help ai allowlist`・`arata help ai aratam-config` (名前はスキーマと同じ) と `docs/allowlist.md`・`docs/aratam-config.md`。
    どちらも 1 トピック 150 行に収まるので、`config` のように節ごとには分けない。書く人も時期も違うので、docs のファイルも分ける
  - 決定: `arata config init`・`aratam config init`・`arata repo init` が新しく書く arata.yaml・allowlist.yaml・aratam.yaml の 1 行目に、エディタがスキーマを見つける行
    (`# yaml-language-server: $schema=…`。`schemas.EditorLine`) を書く。コメントなので、読み込みの結果は変わらない。
    - URL は、書き出した版のタグのファイル。版の付かないビルド (dev、`git describe` の形、`-dirty`) には対応するタグが無いので `main` を指す
    - 既にあるファイルは書き直さない (既知リストの末尾に足すときも、この行は足さない)
    - `config init --diff` は、arata.yaml の行が別の版を指すときだけ `schema_url` を 1 件出す (古いスキーマは、新しい項目をエディタで誤りと示すため)。
      行が無いこと、手元のファイルや別の URL を指すこと、版の付かないビルドでは出さない。`repo init --diff` は、この 3 つを利用者が育てるファイルとして中身を比べないままにする
  - **`review` と `config init --diff` は、最上位が配列のまま版 1 として固定した** (`schema` / `schema_version` の項目は無い)。オブジェクトで包むのは互換を壊す変更で、
    `review --format json` は playbook が LLM に読ませている。包むのは、ほかの理由でその出力の版を上げるときに一緒に行う。これから足す出力は、最上位を必ずオブジェクトにする
  - `arata config check --format json` (`arata-config-check`): text と同じ行を `rows` (`status`・`item`・`path`・`line`・`message`) に出す。text の「ファイル:行」は `path` と `line` に分かれる。
    ng の行が無ければ `ok: true`。終了コードと標準エラーの code は text と同じ。text の出力は変えていない
  - `doctor` の `rows[].status` (ok / warn / ng / skip) は閉じた語彙。`rows[].item`・`rows[].code`・`rows[].kind`、`profiles` の `cadence`・`mode`・`via`・`origin` は開いた語彙。
    `rows[].detail`・`rows[].hint`・`warnings`・`sections[].body` は人向けの文で、文言は固定しない。`rows[].samples` はログ由来の値 (マスク済み) なので、公開されるログに出さない
  - 必須の項目は `null` で出さない (配列は `[]`、対応表は `{}`)。`doctor` の `required_actions` は、最初から `[]` で持つようにした (ソースが無い設定でも `null` にならない)
  - report.json の `schema` / `schema_version` は、書き出すときに必ず今の版にする (`arata report` が保存済みの古い報告を読み直して出すときも)。
    重大度 (`severity`・`summary.max_severity`) は閉じた語彙としてスキーマに書く。`status`・`check`・proposal の `kind`・`code` は開いた語彙
- 決定: 設定ファイルのパスには既定を持たせる。解決順は `-c` (`--config`) > 環境変数 `ARATA_CONFIG` > カレントディレクトリの `./arata.yaml`。
  どれも無ければ探した場所を並べて `CONFIG_INVALID` (終了コード 2)。`-c` や `ARATA_CONFIG` で指したファイルが無いときは次へ落ちずに設定エラーにする
  (指定の打ち間違いで別の設定が黙って使われるのを防ぐ)。`config init` の `--out` の既定も `./arata.yaml` (既存ファイルは `--force` が無ければ上書きしない。
  標準出力へは `--out -`)。`run --out` などデータの出力先には既定を足さない。サンプルは `examples/arata.yaml`。aratam の設計とそろえる
- 終了コード: 0 = 正常 (findings の有無に関係なく)、2 = 設定 / 権限エラー、3 = 収集の一部失敗 (レポートは出す)。
  組み込み側は終了コードと `report.json` の `summary.new_count` / `summary.max_severity` で通知を分岐する。
- 出力は `report.json` (機械向け、LLM 要約の入力) と `report.md` (人向け)。Slack / Issue への投稿はしない。

決定 (`doctor`):
- 決定 (ADR 0034): `s3://` のストアでは `store_scope` (読み取り専用は監査対象への約束で、ストアのバケットは別という表示)、`store_read` (ListObjectsV2 と HeadObject。書き込みは試さない。読めなければ ng)、`store_versioning`・`store_encryption`・`store_public_access` (推奨。満たさなければ warn、確かめる権限が無ければ skip) を足す。バケットに要る action は監査用の action とは別に出す (`store_actions`)
- ストアを開かない (ロックを取らないので run と並行でき、ストアが無くても動く)。`--window` (既定 24h) は解釈率のサンプルを探す範囲、`--format table|json`。
- 検査項目: `permission` (LookupEvents を 1 件だけ引く / 各 API の AccessDenied に不足 action を添える)、`log_group` (DescribeLogGroups で完全一致を探す)、
  `match_rate` (直近 100 行を `fields @timestamp, @message, ispresent(<判定フィールド>) as arata_matched | sort @timestamp desc | limit 100` で取り、手元で数える。生ログを引くのはここだけ)、
  `requests` (`request_lines` のソースだけ。解釈率のクエリを `--window` に 1 本流し、まとめられた割合・鍵の取り違えの検査・使い回し・行の種類ごとの当たった数を出す。
  まとめられた割合が閾値未満・鍵の取り違えは ng、当たらない行の種類・使い回し・タグの無い最初の行は warn。2-4。
  `request.user_id` / `request.auth` を書いたソースには ID の付いたリクエストの割合・種類・捨てた数・auth の数も出し、`from: debug_sql` の間・ID が 0 件・形に合わない値を捨てたときは warn。2-5)、
  `queries` (集計・解釈率・サンプル・doctor 自身のクエリを StartQuery して直ちに StopQuery し、Insights の構文検査だけを受ける。match_rate より先に行う)、`check` (必要なレコードを出すソースが無いチェック = warn)、`config` (allowlist の検証)。
- ng が 1 つでもあれば終了コード 2。ng の行は標準エラーに固定語彙の `code` 付きで 1 行ずつ出す。warn だけなら 0。
- 表の最後に、設定のソースに必要な IAM action (`cloudtrail:LookupEvents`, `logs:DescribeLogGroups`, `logs:StartQuery`, `logs:GetQueryResults`, `logs:StopQuery`) を列挙する。
- 決定 (ADR 0053): 監査のロールにも読ませないロググループは、配布用のロール (`deploy/iam/readonly-role.yaml`) のパラメータ `DeniedLogGroupNames`
  (名前のカンマ区切り。既定は空で、文を出さない) に書き、中身を読む操作 (`logs:StartQuery`・`GetQueryResults`・`GetLogRecord`・`GetLogEvents`・`FilterLogEvents`・
  `StartLiveTail`・`GetLogGroupFields`・`Unmask`) を明示の Deny で止める。Allow から外すだけにしない (ほかのポリシーが付いても効く)。
  - 決定: ARN は名前ごとに `arn:*:logs:*:*:log-group:<名前>` と `…:<名前>:*` の 2 つ。リージョンは `*` にする (ロールはリージョンを持たず、ソースはリージョンごとに書けるので、
    どのリージョンの同じ名前も読ませない。止めすぎる側に倒す)。アカウントとパーティションも `*` (素の CloudFormation では、名前の並びに関数の値を含む接頭辞を付けられないため)。
    名前は完全一致で、ワイルドカード・空白・ARN は AllowedPattern で弾く。
  - 複数のロググループを 1 回で問い合わせる StartQuery は、1 つでも Deny に当たれば問い合わせ全体が拒否される (IAM は明示の Deny を優先する。
    この場合を明記した AWS の文書は見つけられなかったので、IAM のポリシーシミュレーターで確かめた。ADR 0053)。arata は 1 回の StartQuery に 1 つのロググループ (`logGroupName`) しか渡さないので、ほかのソースには影響しない。
  - 読ませないロググループは `sources` に書かない。書くと、run はそのソースだけを `ACCESS_DENIED` で失敗にして続ける。
  - 決定: doctor は、クエリの検査で StartQuery が拒否されたら、クエリごとの `queries` の行を並べず、`permission` の 1 行
    (`logs:StartQuery が拒否された (<ロググループ>): ロールに action が無いか、読ませない設定 (AllowedLogGroupNames に無い・DeniedLogGroupNames にある)。…: <AWS のエラー>`) にまとめ、
    そのソースの残りの検査 (ほかのクエリ・解釈率・費用) は行わない。`log_group` の行は ok のまま (一覧は止めないため)。
    action が無いのか明示の Deny なのかは、AWS のエラーの文言でしか分からないので、arata は判定せず両方を書く。
- 決定 (ADR 0062): ログの中身を読めるロググループは、配布用のロールのパラメータ `AllowedLogGroupNames` (名前のカンマ区切り。完全一致) に並べたものだけ。
  既定は無い (更新でも値が要る)。全部を読ませるなら `*`、どのロググループも読ませないなら `none` を書く (どちらも値の全体がその 1 語のときだけ予約語。
  `none` という名前のロググループは読ませられない。`none` は `StartQuery`・`GetQueryResults` の文を出さない)。`logs:StartQuery`・`GetQueryResults` の Allow をその ARN (ADR 0053 と同じ 2 つの形) に絞り、
  `DescribeLogGroups`・`StopQuery` (リソースの型を持たず、中身を返さない) は `*` のまま。`DeniedLogGroupNames` と併用でき、Deny が勝つ。
  - 決定: 値は設定から `arata config role-params` (`--format json`、スキーマ `arata-role-params`) で作る。cloudwatch-logs のソースの `log_group` を重複を除いて設定の順に並べる。
    決定: ソースが無ければ `none` を出す (error にしない。repo init の設定はロググループのソースがコメントだけ)。ロールが受け付けない名前 (`none` を含む) がある・値が 4,096 バイト (CloudFormation のパラメータの上限) を超えるときは `CONFIG_INVALID`。
    インラインポリシーが 10,240 文字 (IAM の上限。空白は数えない) の 9 割を超える見込みなら `ROLE_POLICY_LARGE` (警告。値は出す。Deny の分は入れない)。`*` は出さない (利用者が選ぶ)。
  - 食い違い (ソースにあるのに一覧に無い) は、run の `ACCESS_DENIED` (通知と coverage) と doctor の `permission` の行で分かる。arata はロールのパラメータを読まない。
  - `GetQueryResults` は、そのクエリが問い合わせたロググループの ARN で評価される (開発用のアカウントで確かめた。一覧の外のロググループのクエリの結果は、クエリの ID を知っていても取れない)。
- 決定 (Step 3): アカウント単位のソースは、collector の読み取り API を 1 回ずつ試して action ごとに permission 行を出す (拒否は ng / ACCESS_DENIED)。
  必要な action: iam-credential-report = `iam:GenerateCredentialReport` (書き込み系。doctor では試さない)・`iam:GetCredentialReport`、
  guardduty = `guardduty:ListDetectors`・`ListFindings`・`GetFindings`、access-analyzer = `access-analyzer:ListAnalyzers`・`ListFindings`、
  posture = `cloudtrail:DescribeTrails`・`GetTrailStatus`、`guardduty:ListDetectors`・`GetDetector`、`iam:GetAccountSummary`・`GetAccountPasswordPolicy`、`s3:GetAccountPublicAccessBlock`、`elasticloadbalancing:DescribeLoadBalancers`・`wafv2:GetWebACLForResource`
  (ADR 0048。インターネット向けの ALB が無ければ GetWebACLForResource は試せないので「未確認」と出す)、
  waf-config = `wafv2:ListWebACLs`・`GetWebACL`・`GetLoggingConfiguration`・`ListResourcesForWebACL` (決定: ADR 0023。WebACL があれば最初の 1 つで残りを試す)、
  cloudtrail-unused-regions = `account:ListRegions`・`cloudtrail:LookupEvents` (有効なリージョンの数と対象のリージョンを出し、対象の各リージョンで 1 件だけ引く。`cost` の行は「無料」)、
  cost-anomaly = `ce:GetAnomalyMonitors`・`ce:GetAnomalies` (モニターが無ければ warn。`cost` の行に Cost Explorer の API の 1 日・30 日の見込み。ADR 0032)。
  doctor の `queries` は wafv2 の新しい集計のクエリも構文検査する。`check` の warn は waf_review が読む日次集計の元 (wafv2 ソース) が無いときも出す。
- 決定 (ADR 0028): wafv2 のソースには `cost` の行を出す。1 日のログの量 (直近 24h に解釈率の集計を流して実測。実測した範囲・読み取り量・その費用も出す。`--no-measure-scan` なら解釈率のサンプルのクエリのスキャン量を 24h に換算した推定。
  sort+limit のスキャン量は sandbox で約 75% に少なく出たので推定は既定にしない) ×
  範囲 (窓 + ingest_delay + 24h) × クエリの本数で 1 回の run を見積もり、wafv2 を引くプロファイルの 1 日の run 数を掛けて、東京の単価 (0.0076 USD/GB) で 1 日・30 日の概算を出す。
  決定 (ADR 0031): 範囲は実行時刻で決まる (範囲の始まり = 窓の終わり − 窓 − ingest_delay の、UTC の時刻の分だけ長くなる) ので、最小になる時刻
  (UTC 0 時 + 窓 + ingest_delay + 余裕 15 分。daily なら UTC 00:20 = JST 09:20、約 24.3 時間) とその時の 1 回の量・30 日の概算も出す。直近の run の時刻は
  保存したレポート (`reports/<profile>.json` の窓の終わり) から読み、あればその範囲と量も出す (ストアは開かない)。
  `max_scan_gb` が無い・見積もりより小さいときは warn (推奨値は見積もりの 1.5 倍)。`resources` があれば `resources` の行で、ログの宛先が同じ WebACL の資源と照合する
  (httpSourceId の形は公式文書で食い違うので候補を複数作る。当たらなければ warn。waf-config のソースが無くても読む)
  run では、権限の無いソースのチェックだけが skip され (posture は取れた項目で評価)、他のチェックは続行する。

### report.json の骨子

```json
{
  "profile": "daily", "window": {"from": "...", "to": "..."}, "name": "example",
  "summary": {"new": 3, "changed": 1, "recurred": 0, "resolved": 2, "still_open": 7, "max_severity": "high", "collect_errors": []},
  "findings": {"new": [...], "changed": [...], "recurred": [...], "resolved": [...], "still_open": [...]},
  "already_reported": [...],
  "info": [{"check": "ai_path_usage", ...}],
  "coverage": {"sources_ok": [...], "sources_failed": [...], "checks_skipped": [{"check": "...", "reason": "no http_access source"}]}
}
```

`coverage` を必ず出す。「静かだったのは平和だからか、取れていなかったからか」を区別するため。

決定 (report.json の詳細):
- `findings.recurred` を追加 (4-2 の event 型の再観測)。`summary.recurred` も出す。
- `summary.max_severity` は new / changed / recurred の最大。still_open を含めると毎回鳴るため含めない。
- severity=info の finding は new / changed でも `findings` には入れず `info` に入れ、summary のカウントにも含めない。
- `already_reported` は still_open のうち first_seen が窓内かつ reported_at が付いているもの (hourly で報告済みの事象が daily に現れた場合)。
- acked / snoozed 中の finding はレポートの findings に出さない。決定 (ADR 0022): ただし重大度が ack / snooze したときより上がったものは `changed` に出す (Data の `escalated_from_suppressed`)。
- 決定 (ADR 0068 の 3 節・9 節): プロファイルに `silenced: true` を書いたときだけ (雛形では weekly)、`silenced` (黙らせているもの) を足す。
  ストアの acked / snoozed の finding 全部 (このプロファイルのチェックに限らない)、`snooze_expiring` (7 日以内に期日)、`snooze_expired` (期日を過ぎても snoozed のまま。event 型は観測されなければ残る)、
  `allowlist_expiring` (principals・assume_destinations・assume_pairs・oidc_subjects の `expires` が 30 日以内か過ぎたもの。期限の日は有効)、`summary` (件数)。
  high 以上は今の重大度と黙らせたときの重大度の重いほうで決め、並びはその重大度の高い順 → 黙らせた時刻の古い順。各 finding に最後の片付けの操作 (`last_action`: 理由・人・日時・forced)。
  Key・要約・理由・allowlist の対象は findings と同じく個人を特定できる値を伏せる。7 日・30 日は固定値 (設定は足さない)。状態は変えない。
  report.md には「黙らせているもの」の節を出し、理由はコードの中に入れる (Markdown として解釈させない)。`silenced` が無い報告は今までと 1 バイトも変わらない
- 決定 (ADR 0101 の 3 節): 雛形に `fast` (`window: 1h`・`min_severity: high`、チェックは hourly と同じ。ADR 0106 の 6 節の候補の `trap_hit`・`account_suspension` も入る。ADR 0106 の追記) を入れる。
  15 分の取得 (`--collect-every 15m --flash`) で判定するプロファイルで、アプリのチェックはソースに `parts: 15m` を書いたときに早まる。既存の設定には `config init --diff` の `missing_profile` で見える (暗黙には動かない)。
  決定 (CloudTrail の 4 つと trap_hit・account_suspension も fast に入れ、15 分の回は fast の 1 回の run だけにする。2026-12-07 の実測): `--collect-every 1h --flash` の一式の 24 回のジョブで、
  `arata run --profile hourly` は 24〜41 秒 (中央値 29 秒)、取得は 20〜32 秒 (中央値 23 秒)、準備は 5 秒ほどで、ジョブは 1 分弱。
  15 分の回に hourly と fast の 2 回の run を置くと 85 秒ほどで、分への切り上げで 2 分 (1 アカウント 30 日で 5,760 分)。1 回にまとめれば 1 分前後 (2,880 分)。
  run の時間の大半はチェックの数でなくストアの取り出しと確定なので、チェックを足しても 1 回の run の時間はほとんど変わらない見込み
- 決定 (ADR 0082): プロファイルに `min_severity` (`critical | high | medium | low`。雛形では hourly に `high`) を書いたときだけ、下限より下の観測を差分判定に渡す前に捨てる。
  findings に書かず (first_seen も reported_at も付かない)、報告にも出さない。次の下限なしの run (daily) が同じ観測を新規として報告する。ack / snooze の状態も触らない。
  入れられるのは event 型のチェックだけ (state 型は観測を捨てると既存の finding を解消してしまう。`run` は `CONFIG_INVALID`、`config check` と `doctor` は ng)。
  空文字・null (`min_severity: ""`・`~`) は `CONFIG_INVALID` (書いたのに下限なし、を受け取らない)。`config init --diff` と `repo check --flash` も、書いていないのと同じに扱って足す行を出す
  報告には `min_severity` と `summary.deferred` (捨てた観測の数) を足し、report.md の冒頭に 1 行を出す (中身は出さない)。
  捨てた観測の検査・重大度・Key は、report.json の `deferred_items` にだけ出す (重い順に 500 件まで、落とした数は `deferred_items_dropped`。Key に利用者の ID と IP が入りうるので、aratam は LLM にも通知にも渡さない。ADR 0163 の 5 節)。書かない報告は今までと 1 バイトも変わらない。
  決定 (#416): `deferred_items` の行に、観測の data の `marks` (ログインに付いた印) と `alone` (当たった印の組) を写す。試しの件数を組ごとに数えて、残す組を決めるため。
  写すのは印の語彙 (`config.LoginFollowupMarks`) にある名前だけで、ほかの値は落とす。却下: data を全部出す (送り元の IP などが報告の保存先に増える)。印を持たない観測の行は変わらない
  決定 (#437): `trial: true` の行に、線を決めるための数 `values` を写す。写すのは、線と比べた数・線・平常帯の数だけ。数の線が無い検査は写さない。
  `action_surge` は `users_min`・`users_max`・`line`・`day_peak_users`・`baseline_max_users`・`baseline_days`、`payment_probe` は `count_min`・`count_max`・`line`、
  `new_account_activity` は `count_min`・`count_max`・`line`・`minutes_after_signup`・`cluster_signups` (まとめの行は `more_findings`・`max_findings_per_day`)、`page_harvest` は `count`・`line`・`usual_max`・`baseline_days_read`、
  `user_watch` (国外を除く)・`waf_rule_expect` は `count` (最も多い時)・`line`、`user_id_enumeration` は 60 分の窓なら `ids_min`・`ids_max`・`line`・`ids_denied_min`・`high_min_denied`、
  1 日なら `ids`・`ids_denied`・`app_band`・`user_band`・`templates_matched`・`window_sum`・`window_app_band`・`window_user_band`。
  写す項目は検査ごとの表 (`internal/checks/trial_values.go`) に書いた数だけ。写さない検査も表に「無い」と書き、新しい検査の書き忘れはテストが落とす。取れなかった数は項目ごと無い。試しでない行は変わらない
  窓の追いつき (遅れ・飛び・`max_catchup`) は今の規則のまま。`max_catchup` を超えた分は hourly で評価しないが、記録もしないので daily が新規として報告する
- 決定 (ADR 0168): プロファイルに `trial: [<検査>]` (試しの検査。`checks` にも書く) を書いたときだけ、その検査の観測を、重大度によらず差分判定に渡さない。記録も報告も通知もせず、次の run でも出ない。
  報告には `trial_checks` (走った試しの検査)・`summary.trial` (観測の数) と、`deferred_items` の `trial: true` の行 (検査・重大度・Key) を足し、report.md の冒頭に名前と数の 1 行を出す。`summary.deferred` には入れない。
  検査が持つ表 (`user_sources`) は試しの間も育つ。`coverage` (読めなかった所・欠けた部品) は試しの検査の分もふだんどおり出す。
  書けるのは、そのプロファイルで走る event 型の検査だけ (`checks` に無い名前・2 度書いた名前・state 型は、`run` が `CONFIG_INVALID`、`config check` と `doctor` が ng)。書かない報告は今までと 1 バイトも変わらない
- `coverage.checks_run` を追加し、実際に走ったチェック名を出す。
- 決定 (Step 3): `coverage.sources_failed` / `summary.collect_errors` に `action` (不足した IAM action) と `partial` (一部の項目だけ取れず、取れた項目で評価した) を足す。
- 決定 (ADR 0023): `proposals` (WAF の修正提案の候補と observation。waf_review が走った run だけ。無ければ節ごと出さない) を足す。1 件は `kind` / `stage` / `web_acl` / `scope` / `region` /
  `rule` / `rule_in_group` / `method` / `path` / `summary` / `evidence` (根拠の数字と提案する値) / `finding_key` (low の finding にもした候補)、observation は `about` / `reason`。
  aratam は未知のフィールドを無視するので、古い aratam でも止まらない (テストで固定)。`coverage.formats[].truncated` (行の上限に当たった集計) も足す。report.md には「WAF の修正提案の候補」の節を出す

- 決定 (ADR 0049): 試しの実行 (`run --dry-run`) の報告には `"dry_run": true` を足す。`window` は実際に見た範囲。`coverage.notes` (人が読む文の配列) に、
  見た範囲が定時の実行より狭いこと (入っていない期間) と、日次集計を使うチェックが評価しなかった UTC の日を書く。どちらも定時の実行の報告には出さない (`omitempty`。
  既存の報告は 1 バイトも変わらない)。新規の finding の id は複製の中で振ったもので、ストアには無い (定時の実行で付け直される)。
  report.md は冒頭に試しの実行であることを、カバレッジに注記 (改行は空白にする) を出す

決定 (期間レポート。ADR 0016): `report --from --to` (`--month`) は `"kind": "period"` の別の形を出す。
決定 (ADR 0041): 期間レポートの report.md でも、summary と主体の表示 (ログ由来) の改行は空白にする (run の report.md と同じ。抜けていて、改行で偽の見出しや指摘の行を作れた)。
`period` / `notes` (履歴の無い期間の注意) / `summary` (new / changed / recurred / resolved / by_severity / open) / `events` / `new_principals` / `open` /
`metrics` (日 × 指標の合計、UTC) / `runs_missing` (partial / failed / RUN_MISSED) / `profiles` (プロファイルごとの run 数)。info は数えない。

## 9. 組み込み方 (エンジンの外側)

| 方式 | 構成 | 向く顧客 |
|---|---|---|
| オンプレ cron | `cron → arata run → 終了コードと report.json で Slack 投稿 / claude -p で要約` | CircleAround が運用を預かる顧客。監視対象の外で動く |
| Lambda | `EventBridge Scheduler → arata-lambda (S3 ストア) → SNS` | 顧客アカウント内で完結させたい顧客。**ストアと SNS は別の監査用アカウントか Object Lock バケット**に置き、侵害時に改ざんされにくくする |
| GitHub Actions | `schedule → arata run (S3 ストア。5-5) → aratam notify` | サーバーを持たずに定期実行したい顧客。ストアのバケットは監査対象とは別のアカウントが望ましい。同時実行は `concurrency:` でも止める (衝突しても後のほうが失敗するだけ)。見本は [examples/github-actions](../examples/github-actions/README.md)、実行の仕組みは `deploy/github-actions/runner.yaml` |
| ECS の定時のタスク | `EventBridge Scheduler → ECS (Fargate) のタスク → arata run / aratam notify / arata collect (S3 ストア)` | AWS の中で完結させたく、コンテナの基盤をすでに持つ顧客。報告は別の置き場へ写し、止まったことには外 (GitHub Actions) から気づく。ひな形は [deploy/ecs](../deploy/ecs/README.md) (ADR 0156) |
| AgentConsole タイマー | 一時的な追跡のみ | 恒常運用には使わない |

決定 (GitHub Actions のワークフロー。`arata repo init` が書き出す): 認証は OIDC の実行用ロール 1 つから分ける。監査は `aws.profile` で読み取り専用ロールへ連鎖し、ストアは `store_profile` を書かず実行用ロールのまま書く (`credential_source` は `role_arn` なしでは使えない)。
Actions のログには arata / aratam の `level`・`code`・`source` と終了コードだけを出す。`::add-mask::` で値を列挙する案は、監査の結果に何が出るかを列挙できないので採らない。

決定 (監査を回すリポジトリの一式。ADR 0059・0060): GitHub Actions で動かすリポジトリの一式 (ワークフロー、GitHub の設定の Terraform、
アカウントごとの設定の雛形、README) は `arata repo init` が引数から書き出す。見本 (`examples/audit-repo`) は、決まった架空の引数での出力そのもので、テストが雛形との一致を固定する。
- 決定: 引数に既定値は無い。値は YAML・HCL・シェルに入るので、書く前に形で絞る (`internal/repoinit` の `Validate`。アカウントの名前は、引用符なしの YAML で文字列にならない語
  (`true`・`null` など) と、数字で始まるものも拒む)。差し込みは決まった印 (`@@…@@`) の置換だけで、テンプレートの言語は使わない。ファズテストが、形を通った引数なら生成物が YAML として読め、
  値が決まった場所に入ることを固定する
- 決定: ワークフローの `ARATA_VERSION` は、そのバイナリの版。リリース版 (`vX.Y.Z`) ではほかの版を指定できず、版の付かないビルドでは `--arata-version` を書いたときだけ進む
- 決定: ファイルは 2 種類。生成物 (`.github/`、`github/`、`README.md`、`.gitignore`) は手で直さないもので、`--force` で書き直し、`--diff` で比べる。
  利用者が育てるもの (`aws/<アカウント>/`) は、無いときだけ作り、どの指定でも書き直さない。既定では 1 つも上書きしない
- 決定: 終了コード 1 は「一式がこの版と揃っていない」(`--diff` で差がある・`--force` なしで違う生成物がある)。設定の誤り (2) と分け、エラーのログは出さない。
  `config init --diff` は差があっても 0 だが (差は誤りではない)、一式の生成物は手で直さない前提なので、差を CI で止められるようにした。`--diff --format json` のスキーマは `repo-diff`
- 決定: 書く先がふつうのファイルでない (シンボリックリンク、ディレクトリ)・途中がシンボリックリンクなら、何も書かずに止まる。先に全部を確かめてから書く。
  今あるファイルは 1 MiB までしか読まず、行の差分を出すときは制御文字を置き換える (端末の制御列を、今あるファイルから画面に運ばない)
- 決定: 定時 (`schedule`) は `--schedule` を付けたときだけ入れる。最初の PR で定時まで入ると、ベースラインの収集の前に監査が走り、溜まっていた指摘が一度に通知される (`help ai onboarding`)
- 決定: 既知リストの `approved_at` だけは書き出した日 (`config init` と同じ)。ほかは時刻を読まず、同じ版と同じ引数なら同じバイト列
- 決定 (GitHub の設定の Terraform): provider (`integrations/github`) は完全な版で固定し、lock (linux / darwin の amd64・arm64) を一緒に書き出す。宣言はセキュリティに効く項目だけ
  (非公開、fork の禁止、main のルールセット、Actions の許可と SHA の固定、`GITHUB_TOKEN` の既定、environment `audit` のデプロイできるブランチ)。ほかは `ignore_changes`。
  リポジトリは `prevent_destroy`。当てるのは人が手元で、state も手元
- 決定 (秘密は書き出さない・登録しない。ADR 0060。ADR 0059 の「秘密の箱」を置き換える): Terraform は environment とデプロイできるブランチまでで、秘密に触れない。
  最初は、秘密は 1 つも登録されていない。足りない名前と、そのまま打てる登録のコマンド (`gh secret set <名前> --env audit -R <owner>/<repo>`) は `arata repo check --github` が出し、人が打つ。
  仮の値で箱を作る形は、仮の値が残る (一覧からは本物と見分けられない)・作成が上書きの API で本物の値を置き換え得る・使わない箱のための検査が増える、ので採らない
- 決定 (送り方は bot だけ。秘密は 3 つ。ADR 0060・0061): 書き出す `aratam.yaml` は bot トークンの方式だけで、ワークフローが使う秘密は、どの引数でも
  `ARATA_RUNNER_ROLE_ARN`・`ARATA_AUDIT_ROLE_ARNS`・`ARATAM_SLACK_BOT_TOKEN` の 3 つ (`internal/repoinit` の `SecretNames`)。送り方を実行のときに判別しない (スクリプトは書き出さない)。
  認証に使う 2 つが空 (未登録) なら、実行用ロールを引き受ける前に、名前を出して止める。トークンが空なら、aratam が `CONFIG_INVALID` で止まる
- 決定 (チャンネル ID。ADR 0060): 決めるのはチャンネル ID だけで、既定値は無い。「分けない」は `same`、「知らせない」は `none` と書かせる (書かないことを既定にしない)。
  通常用・緊急用 (`--channel`・`--urgent-channel`) は、`aratam.yaml` を新しく作るアカウントにだけ要り、書き出した後は `aratam.yaml` だけが持つ (README のコマンドにも、ワークフローにも入れない。
  変えるときは `aratam.yaml` の 1 行を直す。書き換えるコマンドは作らない)。空のまま書き出さない: 足りなければ、1 つも書かずに止まる。
  知らせのチャンネル (`--alert-channel`) はワークフローに入るので、README のコマンドに載る
- 決定 (カンマ区切りの引数は、繰り返してもよい): `--accounts`・`--channel`・`--urgent-channel` は、繰り返して渡されたら、つなげて受け取る
  (`--channel prod=C… --channel staging=C…` は `--channel prod=C…,staging=C…` と同じ)。文字列のフラグのままだと、最後の 1 つだけが残り、ほかは黙って捨てられる
  (打ったものと合わない「足りない」のエラーになる。`--accounts` は、片方だけで書き出してしまう)。同じアカウントを 2 度書いたとき・空の項目は、片方を選ばずに `CONFIG_INVALID` で止める。
  arata のほかのカンマ区切りの引数 (`review --status`) は、元から同じ受け取り方
- 決定 (対話): 端末 (標準入力が文字デバイスで、`/dev/null` でない) から打って、チャンネル ID が足りないときだけ聞く。端末でなければ聞かずに `CONFIG_INVALID` (CI や LLM が、黙って既定で進まない)。
  判定は標準ライブラリだけ (依存を足さない)。聞き直しは 3 回までで、形の合う答えが無ければ何も書かない。問いは標準出力に出す (標準エラーは JSON のログだけ)。
  打った値は写さない。`--diff` と `repo check` は聞かない
- 決定 (定時の通知が送れなかったことの知らせ。ADR 0060): 別の Webhook をやめ、同じ bot トークンで `chat.postMessage` を `curl` で直接呼ぶ (aratam を通さない)。
  トークンは標準入力のヘッダーで渡し (引数に書かない)、応答の `ok` が `true` のときだけ届いたとみなす。`error` は形の合うコードだけをログに出す。
  送る部分は、監査の `alert` と、試しの通知の `route: alert` で同じ断片 (テストが一致を固定する)。`--alert-channel none` なら、段階ごと書き出さない。
  引き受けること: トークンそのものが使えないとき (未登録・失効) は、知らせも届かない (定時の前に `repo check --github` と `arata-notify-test` で確かめる)
- 決定 (ADR 0060 の記述の訂正): ADR 0060 は「`github/` の fmt・validate・偽の API への apply は残す」と書いたが、**`github/` を偽の API に apply するテストは、元から無い**
  (偽の GitHub API は、秘密の箱 `github/secrets/` のためだけのものだった)。秘密の箱をやめたので、Terraform のテストは fmt と validate だけで、plan も apply もしない。
  `github/` の apply は、実際の GitHub で人が plan を読んで確かめる (書き出す README の 3)
- 決定 (取得だけのワークフロー。ADR 0078): `--collect-every <間隔>` (24 時間を割り切る `1h`〜`12h` と `15m`。`--schedule` と一緒にだけ) を付けたときだけ、
  `.github/workflows/arata-collect.yml` (`arata collect --incremental` だけ。判定・報告・通知はしない) を書き出す。既定は書き出さない (ADR 0014)。
  cron の分は 25 に固定 (`25 * * * *` / `25 */N * * *`。毎時ちょうどを避け、CloudTrail の `ingest_delay` の既定より後、daily の 15 分前に 0 時の回が入る)。
  concurrency は監査と同じ group (`arata-audit-<アカウント>`、`cancel-in-progress: false`、`queue: max`) で、同じストアへの書き込みを順番にする (別の group だと STORE_CONFLICT で後の方を失う)。
  準備の step は監査と同じ (テストで一致を固定)。秘密は認証の 2 つだけ。Slack には送らない (失敗しても daily が位置から追いつく)。
  終了コード 3 (一部・`max_collect`) は警告にして成功、ほかの失敗は赤。`repo check` は同じ引数を取るだけで、項目は足さない
- 決定 (取得の回の hourly の判定と通知。ADR 0082): `--flash` (`--collect-every` と一緒にだけ) を付けたときだけ、`arata-collect.yml` の取得の前に
  `arata run --profile hourly` (15 分) と `aratam notify` (5 分) を足し、取得 (35 分) は `always()` で続ける。付けなければ出力は 1 バイトも変わらない (テストが前の版の出力と比べる)。
  Slack のトークンは aratam と知らせの step の `env` にだけ渡す (ADR 0078 の「秘密は認証の 2 つだけ」を、この場合に限り置き換え)。
  判定が 0・3 のときだけ aratam を呼ぶ (ほかは確定していないので、次の回か daily が報告する。「実行されていない」を毎時に送らない)。
  知らせ (`--alert-channel` があるとき) は、通知が失敗し、report.json の new・changed・recurred が 1 以上の回だけ送る (その指摘は報告済みなので)。
  `repo check --flash` は各アカウントの `arata.yaml` の `profiles.hourly.min_severity` (15 分の取得の一式では `profiles.fast`。ADR 0101 の 3 節) を確かめ、無ければ `REPO_FLASH_PROFILE` の ng にして足す行を出す (項目 `flash`)
- 決定 (15 分の取得。ADR 0101 の 6 節): `--collect-every 15m` の cron は `10,25,40,55 * * * *` (`1h` の 25 分を含み、毎時ちょうどを避ける)。`--flash` なら判定は `fast` で、
  step の id・ログの名前・知らせの文 (「15 分ごとの通知」) も fast と 15 分にする (1 時間以上の間隔の出力は変えない)。00:40 の回は daily と重なるが、同じ group (`queue: max`) で順に動き、daily が 1 回分遅れるだけなので、daily の時刻は動かさない
- 決定 (`arata repo check`。ADR 0060): 引数は `repo init` と同じ。何も書かない。出力は doctor と同じ ok / warn / ng / skip の行で、`--format json` のスキーマは `repo-check`
  (`missing_secrets` に、足りない秘密のコマンド・値の形・取得元)。ng があれば終了コード 2、warn だけなら 0。ng と warn の行は、標準エラーにも code 付きで出す
  - ファイルの検査 (いつも): この版の一式との差 (`--diff` と同じ比べ方。`github/` の下は `terraform` の項目)、ワークフローが参照する秘密 (YAML として読み、式 `${{ }}` の中の
    `secrets.<名前>` だけを拾う。`secrets[…]`・`toJSON(secrets)`・`secrets: inherit` は ng)、アカウントごとの `aratam.yaml` が bot トークンの方式か (違えば、`slack` の節に書く行を出す)。
    `aratam.yaml` は arata が自分で読む (`slack` の項目だけ。`internal/notify` につながない)。aratam の判別と同じであることは、テストが固定する
  - GitHub の検査 (`--github` のときだけ): 呼ぶのは決まった 5 つの GET (リポジトリ、environment、デプロイできるブランチ、environment の秘密の一覧、リポジトリの秘密の一覧)。
    鍵は環境変数 `GITHUB_TOKEN` (無ければ `GH_TOKEN`) だけから受け取り、`gh` は起動しない。向き先は `https://api.github.com` に固定 (環境変数では変えない)。リダイレクトは追わない。
    応答は信用しない: 1 MiB・10 ページまで、秘密の名前は形の合うものだけを出力とコマンドに運ぶ (ファズで固定)。応答の本文・日時・鍵は出さない。
    一覧を読めなかったときは、API の失敗 (`GITHUB_API_FAILED`) にし、「足りない秘密」としては出さない
  - リポジトリの (environment でない) 秘密は、この一式と、これまでの一式の名前なら ng (どのブランチのジョブにも渡り、environment の守りを抜ける)、ほかは warn
  - `repo init` は、書き出しの最後に同じファイルの検査を流し、ng があれば表を出して終了コード 2 (Webhook の `aratam.yaml` を持ち込んだときに、その場で分かる)
  - PR の検査 (`arata-check.yml`) は、書き出したときの引数で `arata repo check` を流す (`--github` は付けない)
- 決定 (監査のリポジトリは会社ごと): 監査のリポジトリは、会社 (監査を任される組織) ごとに 1 つにすることを勧める。実行用ロール・リポジトリ・秘密の 1 組が複数の会社に届くと、
  乗っ取りや取り違え (ある会社の指摘が別の会社の Slack に届く) の被害が全部の会社に及ぶ。1 つのリポジトリで複数のアカウントを回す matrix の形は残す (同じ会社の prod / staging など)。
  実行用ロールも会社ごとに分ける: `runner.yaml` を、スタックの名前と `RoleName` を変えて別のスタックにし、OIDC プロバイダは `OIDCProviderArn` で共有し、`AuditRoleArns` はその会社のロールだけにする。
  ストアのバケットは、スタックごとに別に作られる (テンプレートは必ずバケットを作るので、別のスタックの実行用ロールからは読み書きできない)。手順は、書き出す README の 1。
  Slack の bot トークンは、リポジトリごとの environment に置く (アカウントごとのトークンを 1 つの JSON にまとめる案は採らない。リポジトリを分ければ要らない)。
  残ること: 同じアカウントに置いた実行用ロールは、既知リストの `account:` では見分けられない (絞るのは読み取り専用ロールの信頼ポリシー)。同じ bot トークンを複数のリポジトリに置けば、被害は分かれない
- 決定 (`--diff` と `repo check` が見る残りもの): `.github/workflows`・`.github/scripts` の `arata-` で始まるファイルに加えて、`github`・`github/secrets` の `.tf` も「この版の一式に無い」として出す
  (`.github/scripts` と `github/secrets` は、この版は書き出さない。これまでの版の残りを見つけるために見る。ADR 0060)。
  Terraform は同じ root の `.tf` を全部当てるので、手で作った宣言が残っていると、書き出した宣言と二重になる・緩い設定が当たる (ADR 0059 の一覧に足した)
- 決定 (既にあるリポジトリ): `import` ブロックは `github/` に書かない (無いリソースの取り込みはエラーになり、新しく作る場合に通らない)。取り込みは、書き出す README の
  「既にあるリポジトリを取り込む」の `terraform import` で人が行う。古い state は使わず、新しい state に取り込み直す (古い state のまま当てると、宣言の名前が違うリソースを消す計画になる)。
  plan の「destroy」が 0 であることを確かめてから当てる
- 決定 (テスト): Terraform は、偽の GitHub API (`httptest`) に実際の provider を向けて apply し、「既にある秘密に 1 度も書き込まない・2 回目に変化が無い・人が値を入れた後も変化が無い・
  destroy が止まる・state を失っても取り込むだけ」を固定する。provider の取得にネットワークが要るので、`ARATA_TEST_TERRAFORM=1` のときだけ動く (CI の `terraform` のジョブ、`make test-terraform`)。
  provider の版の待機は `tools/tfprovidergate` が確かめる。**実際の GitHub では確かめていない** (`github/` の apply、空のリポジトリへの最初の PR、`sha_pinning_required`。ロードマップ)
- 決定: aratam の設定の雛形の本文は `internal/aratamscaffold` (標準ライブラリだけ) に出した。arata は `internal/notify`・`internal/llm`・`internal/slack` につながない (テストで固定)

決定 (GitHub Actions の実行の仕組み。ADR 0040): OIDC プロバイダ・ストアのバケット・実行用ロールは、素の CloudFormation (`deploy/github-actions/runner.yaml`) で 1 コマンドで置く。
監査対象には `deploy/iam/readonly-role.yaml` を置き、`TrustedPrincipalArn` に実行用ロールを渡す (2 つの `aws cloudformation deploy`。同じアカウントでも別のアカウントでも同じ手順)。
- 決定: 信頼は `StringEquals` だけで、`aud` = `sts.amazonaws.com` と `sub` = `repo:<リポジトリ>:ref:refs/heads/<ブランチ>` の完全一致。パラメータの `AllowedPattern` がワイルドカードとコロンを拒む。
  リポジトリは `sub` の `repo:` の部分をそのまま受ける (2026-07-15 より後に作ったリポジトリは `owner@ID/repo@ID` の形になるため、両方の形を受け付ける)
- 決定 (environment。ADR 0057): 任意のパラメータ `GitHubEnvironment` を指定すると、`sub` = `repo:<リポジトリ>:environment:<名前>` と `ref` = `refs/heads/<ブランチ>` の完全一致に変わる
  (environment の `sub` にはブランチが入らないので、AWS の側でも `ref` でブランチに絞る)。既定は空で、これまでと同じ。見本は environment (`audit`) を前提にする。
  既に動いているスタックを止めずに移すために、`KeepBranchSubject=true` の間だけ、ブランチの `sub` も並べて受ける
- 決定: `job_workflow_ref` の条件は任意のパラメータ (`GitHubWorkflowRef`) にし、既定では足さない。AWS は GitHub 固有の条件キーとしてこれを受け付けるが、
  GitHub の文書は値を「再利用ワークフローへの参照」としか定めておらず、ふつうのワークフローでの値が保証されていない。既定で足すと、文書に無い挙動に定時の監査が依存する。
  実際のトークンで値を確かめてから、既定にするかを決め直す
- 決定: 監査ロールの ARN は一覧 (`AuditRoleArns`) で受ける。複数のアカウントを 1 つのリポジトリ・1 つの実行用ロールで監査できる。ワイルドカードは拒む
- 決定: 権限はストアの `s3:GetObject`・`s3:PutObject` (`StorePrefix` の下。空ならバケット全体)・`s3:ListBucket` (バケット。`s3:prefix` で絞らない。5-5) と、監査ロールへの `sts:AssumeRole` だけ。
  doctor の `store_actions` と一致することをテストで固定する。削除の権限と、doctor の推奨の確認に使うバケットの設定の読み取りは付けない (doctor は権限が無ければ飛ばす)
- 決定 (aratam の `provider: bedrock`): 任意のパラメータ `BedrockInferenceProfileArn` を指定したときだけ、`bedrock:InvokeModel` を足す (aratam は Converse を 1 回ずつ呼ぶだけで、ストリーミングは使わない)。
  対象は、その推論プロファイルと、`bedrock:InferenceProfileArn` がそのプロファイルに完全に一致する基盤モデルの呼び出し。振り分け先のリージョンの基盤モデルは列挙しない
  (テンプレートから分からず、AWS が足すこともある)。基盤モデルを直接は呼べない。読み取り専用ロールには足さない (Bedrock を呼ぶのは aratam で、arata は読み取り専用のまま)
- 決定: バケットとバケットポリシーは `Retain` (監査の状態と原本を失わない)。OIDC プロバイダはアカウントに 1 つなので、既存の ARN を渡せば作らず、作ったものも `Retain` (ほかのロールが後から使い始め得る)
- 決定: バケットは古い版を既定 90 日で消す (SQLite は run のたびに置き換わり、版が増え続ける)。`StoreDatabaseKey` を書けば、SQLite の古い版だけを既定 14 日で消す
  (書かなければ今までどおり。ひな形を上げただけで古い版を消さない。原本と、変更の記録を古い版に頼るファイルは短くしない)。暗号化は SSE-S3 (鍵の管理と費用を足さない)
- 決定: 説明に日本語を書けるのはパラメータの `Description` まで。IAM の `Description` と `ConstraintDescription` は ASCII にする (後者は日本語がエラーの表示で `?` に化ける。実機で確かめた)
- 決定: テンプレートの守りは Go のテスト (`internal/engine/runner_template_test.go`) で固定する。cfn-lint は CI に足さない (Python の依存と待機期間の検査が増えるわりに、守りたい性質 (信頼の条件・権限の範囲) は見ない)
- 決定 (複数のアカウント): 見本は `arata-audit-multi.yml`。アカウントごとに matrix のジョブ・`aws/<名前>/` の設定・ストアの prefix・`concurrency` の group を分ける。
  監査ロールの ARN は 1 つの secret (名前から引く JSON) にまとめ、step の中で取り出して `::add-mask::` で隠す。`secrets[...]` で動的に選ぶ形は、ジョブにすべての secrets が渡るので採らない。
  2 つの見本の step は、この取り出しのほかは同じであることをテストで固定する
- 決定 (利用者のリポジトリの前提): 監査のリポジトリの守り (非公開・fork の禁止、fork の PR と `pull_request_target` を使わない、ID 入りの `sub`、main の保護、
  書き込み権限の最小化、Actions の許可リストと SHA 固定) を、見本の README「実行するリポジトリと環境を堅くする」と `arata help ai runtime` (LLM が点検するときのチェックリスト) に書く。
  `sub` を 1 つのブランチに絞っているので「main に入れられる人 = 実行用ロールを使える人」になり、main の保護が権限の境界になる。
  確かめる `gh api` は読み取りだけを載せ、設定を変えるのは人とする (テストが書き込みの例を拒む)。
  見本が前提を満たすこと (secrets か OIDC を使う見本は定時と手動だけ、action は 2 つだけ、secrets か OIDC を使うジョブは `environment: audit` で動き、PR の検査には付けない) はテストで固定する
- 決定 (secrets と environment。ADR 0057): リポジトリの secrets は書き込み権限のある人 (と、そのアカウントを乗っ取った人) なら別のブランチのワークフローで読み出せる。
  読み出されて困るのは Slack の bot トークン (`docs/aratam.md` 4-1 章)。見本は、秘密を GitHub の environment (`audit`) の secrets に置き、
  デプロイできるブランチを main だけにする。秘密か OIDC を使うジョブに `environment: audit` を付け、実行用ロールも同じ environment に絞る (`GitHubEnvironment`)。
  秘密の守りは GitHub の側の設定 (デプロイできるブランチ) だけなので、確かめ方を README と `arata help ai runtime` に書く。
  非公開のリポジトリで environment を使えないプランのときは、environment を使わない形 (これまでの形。書き込み権限を持つ人を最小にすることで守る) を残す
- 決定 (最初の run と Slack の疎通): 最初の run は手元で実行して `aratam notify --dry-run` で中身を見てから、定時の実行に任せる (見本の README の手順 6)。
  run は finding を報告済みとしてストアに確定するので (ADR 0038)、以後の定時の実行は新しく起きたことだけを報せる。
  見本のワークフローに「通知しない」入力や test-notify の入力は足さない: 初回の収集で手元にストアを書ける認証が既にあり、Actions では中身を見る場所が無い
  (ログと Summary に finding の中身を出さない方針)。入力を増やすと、定時の監査と同じワークフローに分岐とテストが増える。
  Slack の疎通は手元の `aratam test-notify` (実際に送る。`doctor` は送らない) と、最初の `workflow_dispatch` (`on_quiet: short` の 1 行) で確かめる
- 決定 (送信だけを確かめる見本): 監査のワークフローには入力を足さないまま、別の見本 `arata-notify-test.yml` (`workflow_dispatch` だけ) を足す。
  通知先を足したとき・トークンを入れ替えたときに、Actions の secrets とリポジトリの `aratam.yaml` の組み合わせで届くかを、監査を回さずに確かめるため
  (bot トークンを手元に持たない人は、手元の `test-notify` では確かめられない。監査の `workflow_dispatch` は収集に時間がかかり、finding を報告済みとして確定する)。
  `test-notify` は設定を読んで Slack に送るだけで、AWS にも LLM にも繋がない。そのため OIDC を使わず、権限は `contents: read` だけにする。ストアに触れないので排他も置かない。
  secrets の渡し方・バイナリの取得と照合・版は監査の見本と同じにし、テストで固定する。
  ログは監査と同じ方針 (`level`・`code`・`source` だけ) に、bot トークンの方式の Slack の error コード (`not_in_channel` など) だけを足す。
  このコードは aratam が形を確かめた値 (`[a-z0-9_]` で 64 字まで。`docs/aratam.md` 4-1 章) で、何を直せばよいかがこれで決まる。エラーの文・チャンネル ID・Webhook の応答の本文は出さない
- 決定 (組織と国の表の取り直し。ADR 0129 の 7 節): 一式に `arata-iporgs.yml` も、いつも書き出す (毎月 3 日と 10 日。`arata-ipranges.yml` と分けるのは、片方の取得の失敗でもう片方を止めないため)。
  その月の版が無ければ (404) 前の月に戻して警告、10 日以降は失敗。build の確かめの結果を Issue の本文に書く。表の差分を GitHub の画面で畳む `.gitattributes` は、無いときだけ作る (既にあれば触らず、足す行を README で示す)
- 決定 (クラウドの事業者の範囲の取り直し。ADR 0095 の 7 節): 一式に `arata-ipranges.yml` を、いつも書き出す (月に 1 度・数分で、AWS の認証も秘密も使わない)。
  毎月 1 日の 03:17 UTC と `workflow_dispatch` で、4 つの公開の一覧を curl で取り (https だけ・TLS 1.2 以上・64MB まで。Azure は頁から URL を 1 つだけ拾う)、
  `arata ipranges build --out ip-ranges.tsv` (リポジトリの直下。各 `arata.yaml` から `../../ip-ranges.tsv`) を流す。差分があれば枝 `arata-ipranges/update` に上書きで push し、
  題「[arata-ipranges] IP の範囲の一覧の更新」・ラベル `arata-ipranges` の Issue に PR を作る URL を書く (同じ題の Issue が開いていればコメント。ラベルが無ければ作る)。
  決定: リポジトリの Issue が無効なら、PR を作る URL をエラーに書いて失敗にする。知らせが届かないまま成功で終わらせないため (Issue の無効な監査のリポジトリがあった。2026-12)。
  権限は `contents: write` と `issues: write` だけ。PR は人が作り、人がマージする (GITHUB_TOKEN が作った PR では必須のチェックが動かず、Actions に PR を作らせる設定は承認も許す)。
  取れない事業者があれば何も push せずに失敗する。既定の枝の上でだけ動く。取得するのは arata だけ (aratam は使わないので取らない)。取得の再試行と照合・版は監査の見本と同じにし、テストで固定する
aratam は arata の失敗後も動かす (`if: always()`)。実行環境が毎回消えるので report.json が無く、`max_age` を待たずに緊急用に届く。`waf-proposals.md` は実行環境と一緒に消えるのでストアの `reports/` に置く。artifacts はリポジトリを読める人に見えるので使わない。

LLM 要約は `arata help ai report` (バイナリに埋め込んだ手順) に従い、`report.json` を入力に「新規 / 変化 / 再発 / 解消 / 未対応 / 取れなかったもの」の順で書く。
approve は人の判断を経て実行する。

決定 (LLM 向けの使い方の配り方。ADR 0012): skill ファイル (`skills/aws-audit/SKILL.md`) を別に配る案は取りやめ、`docs/ai/*.md` を embed で
バイナリに入れて `arata help ai` / `arata help ai report` / `arata help ai approve` / `arata help ai runtime` (利用者の環境のチェックリスト) で出す (`--format json` で `{topic, title, sections: [{title, body}]}`)。
組み込み側の LLM には「最初に `arata help ai` を読む」とだけ指示すればよく、手順とエンジンの版がずれない。
引数なしの `arata` (ルートのヘルプ) は、人向けの手順 (config init → doctor → init → run。決定: Step 3 で config init を先頭に足した。ADR 0014) と `arata help ai` への案内を最初に出す。

決定 (導入の流れを arata から引けるようにする): init は finding を出さず、その後の最初の run で溜まっていた指摘が一度に出る。
それを通知に流さず、run → review → 1 件ずつ approve / 設定で直す / snooze / ack で片付け、CloudTrail の遅れ (最大 15 分) の後にもう一度 daily を流して
導入作業の記録を拾ってから定時の通知を始める。この流れを `arata help ai onboarding` (docs/ai/onboarding.md) に書き、次の 3 か所から案内する。

- `arata init` が最後まで終わったとき、標準出力に次の手順を 3 行で出す (標準エラーは JSON 行なので使わない。途中で止まった init・再開するものが無い init には出さない)。
  run に渡すプロファイルは設定に書いたものを窓の短い順に並べる (暗黙の既定の名前を出さない。ADR 0014)
- ルートのヘルプの手順に 5 行目 (`arata review`) を足す
- README の「はじめての手順」と aratam の節から参照する
- ack と snooze の選び方も同じ文書に置く: 直すつもりなら snooze (期日以降に再報告される。直れば解消)、ack は正規の動きか終わった出来事にだけ使い、
  報告が来なくなると困るものを ack にしない。規則 (6 章の状態遷移) は変えず、使い方の基準だけを書く
- 却下: init が run まで続けて行う (init が finding を出さない前提が崩れ、通知をつないだ実行と区別できない)。
  「最初の run は通知しない」を arata の機能にする (arata は通知を知らない。ADR 0018)。README だけに書く (版とずれる。ADR 0012)
- 決定 (同じ文書に、理由・後から足すときの流れ・設定の値の決め方を足す): 手順だけでは「なぜ通知の前に片付けるか」が伝わらないので、冒頭に理由 (通知が雑音ばかりだと読まれなくなる) を書く。
  チェックやソースを後から足すときも、足した後の最初の run は溜まっていた指摘を一度に出すので、最初の導入と同じ順 (doctor → 試しの実行 → 定時の実行が読む設定に入れる → 通知なしのふつうの run → 片付け → 定時) を書く。
  設定の値 (`failure_statuses`・`request.id`・`param_fields`) は実データとアプリのコードで決めると書き、読み方の詳細は `arata help ai request_lines` / `logs` に任せて書き写さない (二重に持つとずれる。Devise のログの 401 も、onboarding からは案内するだけにする)。
  見本のワークフローの入力は `dry_run` と `window` だけで、通知を止めたふつうの run の入力は無いので、記録の run は手元で流すと書く (入力を足すかは別に決める)

決定 (記録の集め方を arata から引けるようにする): どの記録があればどのチェックが動くか、その記録をどう出すかは 2 章と ADR (0006・0028・0046 など) に散らばり、
利用者が読む場所が無かった。`arata help ai logs` (docs/ai/logs.md) にまとめる。

- 中身: チェックと記録の対応表、記録ごとの勧める出し方 (CloudTrail・ALB・WAF・nginx・アプリの JSON 行ログ・ECS)、保存期間と Logs Insights の費用の目安、設定の例、doctor の読み方、よく詰まる点、外部の基準への案内
- 対応表は「要るソースの組」ごとに 1 行。Registry のチェックの `Needs` / `StoredNeeds` とソースの種類 (`kindsOf`) からテスト (`internal/engine` の `TestLogsGuideTable`) が同じ表を作り、
  文書の表と一字一句比べる。チェックを足す・`Needs` を変える・ソースの種類や形式を足すと落ちる。却下: 表を実行時に作って埋め込む (playbook の一覧と違い、前後の説明と一緒に読む表なので、文書に置いてテストで縛る)
- doctor は足りない記録の行 (`LOG_GROUP_MISSING`、`FORMAT_MISMATCH`、行が無い、ソースが無くチェックが skip) に、読む節を添える。
  JSON では行の `hint` (`arata help ai logs (「<節>」)`)、表では後ろに「記録の集め方: ...」を節ごとに 1 行 (DETAIL は長くしない)。節の名前が文書に実在することをテストで固定する。
  権限・クエリの不備・費用の行には付けない (記録の出し方の問題ではない)
- よく詰まる点は一般化して書く (特定の利用者の構成は書かない)。Devise のログイン失敗のステータス (responder の `error_status` の既定は 200) のように、
  既定の `failure_statuses` では数えられない構成があることを書く。既定値そのものは変えない (失敗を 200 で返すかはアプリの設定次第で、200 を既定に入れると正常な応答を失敗と数える)
- ALB の CloudWatch Logs への配信は 2-3 の提案 (ADR 0046) の第 1 段を「動作を確かめた形」として案内する。
  決定: 実環境 (2 つ) で確かめた。配信の形式を plain、項目を既定にしたログを既存の `alb_access` で読み、doctor の解釈率は約 0.96、Logs Insights の集計も合った (2026-11)。
  ほかの形 (json、項目の変更) は未確認なので「doctor の解釈率で確かめる」と書く。2-3 の「未確認」のうち plain・既定の項目の行の形は、これで確かめたものとして扱う
- 外部の文書の URL は実在を確かめたものだけを書く (確認日 2026-11-13)
- 入口: ルートのヘルプ、`arata help ai` の表と「次に読むもの」、`arata help ai onboarding` の doctor の手順、README

### 9-1. report.json から通知までの LLM の仕事

決定 (ADR 0018): この章の仕事と規則は `aratam` (`docs/aratam.md`) が実装する。arata 自体は変えない。

エンジンは「新規かどうか」と規則ベースの重大度までを決める。LLM はその先の **トリアージと説明** を担う。

1. **相関と文脈付け**: 個々の finding を横断して読む。「新規主体 + 国外 IP + 秘匿値取得」が同じ主体なら 1 件のインシデント候補にまとめる。allowlist のメモ、前回レポート、時間帯 (デプロイ時刻、メンテ時間) を踏まえ、規則では判断できない「怪しさ」を評価する。
2. **追加の裏取り (任意)**: high 以上の finding については、同じ読み取りロールで追加照会を行い根拠を足す (`alert-investigation` の流儀)。追加照会は読み取りのみ。
3. **分類**: 各 finding を「要対処 (今動く)」「確認依頼 (人が判断する)」「情報 (記録のみ)」に分け、理由を根拠付きで書く。
4. **人向け文章の生成**: 新規 / 変化 / 解消 / 未対応 / 取れなかったもの (coverage) の順で日本語の要約を書く。個人特定値は書かない。
5. **承認の提案**: 新規主体のうち正当と思われるものは「approve してよいか」を人に提案する。**LLM 自身は approve しない**。

LLM がやらないこと、組み込み側で規則として固定すること:

- **重大度の下限**: `summary.max_severity` が high 以上なら LLM の判断に関係なく緊急チャンネルへ通知する。LLM が critical を「情報」に格下げして沈黙させる経路を作らない。
- **フォールバック**: LLM 呼び出しが失敗したら `report.md` をそのまま投稿する。LLM の障害で監査が止まって見えないようにする。
- **実行の有無の監視**: `RUN_MISSED` やエンジンの終了コードは LLM を経由せず直接通知する。

つまり LLM の役割は「危険の判定を代行する」より「人が 1 分で判断できる材料に整える」こと。判定の責任は規則 (エンジン) と人に置く。

## 10. 実装順

1. config / store (dir backend) / cloudtrail collector / `root_usage`, `unknown_assume_role`, `new_principal`, `iam_changes` / report.json — ここで日次が最小構成で回る
2. cwlogs collector と形式プロファイル (`nginx_access`, `wafv2`, `regex`) / `login_bruteforce`, `probe_paths`, `waf_block_trend` / `doctor`
3. guardduty / iam credential report / posture / weekly チェック / allowlist の approve フロー (決定: Step 3 で実装。設定の雛形 config init / profiles / overrides も。ADR 0014・0015)
4. `report --from --to` と monthly テンプレート / prune / rebuild (決定: 期間レポートは Step 3 で実装。ADR 0016。rebuild は 5-4・ADR 0033 で実装。prune は後続)
5. Lambda ハンドラと S3 backend / deploy テンプレート (決定: skill 同梱は `arata help ai` に置き換えて Step 2 で実装済み)

## 11. 未決事項

- 国判定 (IP → 国) をどうするか。MaxMind のオフライン DB を同梱するか、GuardDuty の `remoteIpDetails` に頼るか。
- Logs Insights の費用上限。1 日あたりのスキャン量に上限を設け、超えたら daily チェックを縮退させるか。
  (Step 2 でソース単位・1 回の収集単位の `max_scan_gb` を入れた。1 日あたり・顧客全体の上限と縮退は未決)
- 顧客間での allowlist の雛形共有 (CircleAround の switch role 等は全顧客共通になり得る)。

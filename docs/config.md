# 設定ファイル (arata.yaml) の項目の一覧

<!-- 手で直さない。設定の型 (internal/config) のタグ → schemas/config.schema.json から作る。
     作り直し: go test ./internal/config -run TestConfigSchema -update の後に go test ./docs/ai -run TestConfigDocIsGenerated -update -->

同じ内容を、使っている版の arata から節ごとに引ける (`arata help ai config <節>`)。エディタの補完には JSON Schema (`arata schema config`) を使う。
書いた後は `arata config check` で確かめる。

## 表の読み方

| 列 | 意味 |
|---|---|
| 項目 | `親.子` は入れ子、`親[].子` は並びの 1 つずつ、`親.<名前>.子` は自分で付ける名前ごと |
| 型と範囲 | 受け取る値。期間は `7d`・`24h`・`1h30m` の形 (取れる幅と、項目どうしの決まりは `arata config check` が確かめる) |
| 書かないとき | **必須**: 書かなければ誤り (入れ子の中なら、親を書いたとき)。既定: 書かなくても効く値。ほかの文: 既定の値は無く、書かないときの動き (見ない・skip する・ほかの項目から決まる、など) |
| 説明 | 何を決める項目か。「雛形 (config init) が書く値」とあるのは勧める値で、**既定ではない** (書かなければ効かない) |

- 0・空文字・null を書くのは、多くの項目で「書かない」のと同じ
- チェックは profiles に書いたものだけが動く。checks に条件を書いても、それだけでは動かない

## 最上位の項目

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `name` | 文字列 | **必須** | 監査対象の名前。レポートと通知に出る |
| `store` | 文字列 (形 `^(dir://\|s3://[^/])`) | **必須** | ストア (JSONL 原本 + SQLite) の場所。dir:///&lt;ディレクトリ&gt; か s3://&lt;バケット&gt;/&lt;接頭辞&gt;。毎回消える実行環境 (GitHub Actions など) では s3:// に置く |
| `store_profile` | 文字列 | SDK の標準の認証の連鎖 (実行用のロールなど) を使う。aws.profile は使わない | s3:// のストアのバケットに使う AWS のプロファイル。dir:// のストアでは書けない |
| `store_region` | 文字列 | aws.region と同じ | s3:// のストアのバケットのリージョン。dir:// のストアでは書けない |
| `allowlist` | 文字列 | 既定 `allowlist.yaml` | 既知リスト (人が承認した主体・送信元) のファイル。相対パスはこの設定ファイルから。ファイルが無ければ空として扱う |
| `audit_account` | 文字列 (形 `^(none\|[0-9]{12})$`) | 選んでいない扱い。run は止まらず、arata config init --diff が選ぶよう知らせる | 監査する側のアカウント。別のアカウントのロールが読み取り専用ロールを引き受けて監査するなら 12 桁の ID (引用符で囲む)、外から監査しないなら none。判定には使わず、既知リストとの食い違いを config check と doctor が確かめる (ADR 0045) |
| `aws` | 節 | 中の項目による | 監査対象の AWS への繋ぎ方 |
| `sources` | 節の並び | **必須** | 記録の収集元。1 つ以上 |
| `profiles` | 対応表 (名前 → 節) | **必須** | 周期ごとの窓と、実行するチェック。key はプロファイルの名前 (arata run --profile で選ぶ。/ と \\ は使えない)。実行されるのはここに書いたチェックだけ (ADR 0014) |
| `retention` | 節 | 中の項目による | ストアの保持の期間 |
| `ip_list` | 節 | 怪しい IP の一覧を作らない | 怪しい IP の一覧 (ADR 0069)。日の値から決まった規則で作り、ストアに持つ。報告と通知には IP を出さない |
| `watchlist` | 節 | 見張りの一覧を読まない (チェック watchlist・watchlist_unreadable は skip) | 人が置く見張りの一覧 (ADR 0166)。対象・見る操作・期限を書いたファイルを、ストアの隣から回ごとに読む |
| `ip_ranges` | 文字列 | 引かない (data に cloud を添えず、クラウド・中継・Tor の出口を見分けない) | クラウドの事業者などの IP の範囲のファイル (arata ipranges build の出力。ADR 0095)。相対パスはこの設定ファイルから |
| `ip_orgs` | 文字列 | 引かない (user_multi_source は high を絞らない。user_watch は国外を判定できない) | IP の組織 (会社名) と国の表 (arata iporgs build の出力。ADR 0129)。相対パスはこの設定ファイルから |
| `endpoints` | 対応表 (名前 → 節の並び) | 口を定義しない (口を引く検査は書けない) | 名前付きの口。key は口の名前 (英数字・\_・- の 64 文字まで。検査によっては小文字と \_ だけ)、値は [{ methods, front_methods, paths, any_extension }] (例 { login: [{ methods: [POST], paths: [/sign_in] }] })。口は、扱いを変えうる一番細かい単位で分ける (Web とアプリの口は分ける)。線・単位・除外・重大度・ソースは書けない (検査の行に書く)。同じメソッドとパスを 2 回定義すると誤り。どの検査からも使われない口も誤り |
| `endpoint_groups` | 対応表 (名前 → 文字列の並び) | 束を定義しない | 束。key は束の名前、値は口の名前の一覧 (例 { password_reset: [password_reset_web, password_reset_app] })。束の中に束は書けない。口と同じ名前は付けられない。1 つの口を 2 つ以上の束に入れてよい |
| `checks` | 節 (チェックごと) | 中の項目による | チェックの条件と閾値。すべてのプロファイルに効く。ここに書いてもチェックは実行されない (実行するものは profiles に書く) |

## 節の一覧

条件を持たないチェックには、節が無い。

| 節 | 書く場所 | 内容 |
|---|---|---|
| [aws](#aws) | `aws` | 監査対象の AWS への繋ぎ方 |
| [sources](#sources) | `sources` | 記録の収集元。1 つ以上 |
| [profiles](#profiles) | `profiles` | 周期ごとの窓と、実行するチェック。key はプロファイルの名前 (arata run --profile で選ぶ。/ と \\ は使えない)。実行されるのはここに書いたチェックだけ (ADR 0014) |
| [retention](#retention) | `retention` | ストアの保持の期間 |
| [ip_list](#ip_list) | `ip_list` | 怪しい IP の一覧 (ADR 0069)。日の値から決まった規則で作り、ストアに持つ。報告と通知には IP を出さない |
| [watchlist](#watchlist) | `watchlist` | 人が置く見張りの一覧 (ADR 0166)。対象・見る操作・期限を書いたファイルを、ストアの隣から回ごとに読む |
| [endpoints](#endpoints) | `endpoints` | 名前付きの口。key は口の名前 (英数字・\_・- の 64 文字まで。検査によっては小文字と \_ だけ)、値は [{ methods, front_methods, paths, any_extension }] (例 { login: [{ methods: [POST], paths: [/sign_in] }] })。口は、扱いを変えうる一番細かい単位で分ける (Web とアプリの口は分ける)。線・単位・除外・重大度・ソースは書けない (検査の行に書く)。同じメソッドとパスを 2 回定義すると誤り。どの検査からも使われない口も誤り |
| [login_bruteforce](#login_bruteforce) | `checks.login_bruteforce` | login_bruteforce (sign-in の失敗の急増) の条件と閾値 |
| [probe_paths](#probe_paths) | `checks.probe_paths` | probe_paths (機密パスの探索) の条件と閾値 |
| [waf_block_trend](#waf_block_trend) | `checks.waf_block_trend` | waf_block_trend (WAF の BLOCK の変化) の閾値 |
| [waf_review](#waf_review) | `checks.waf_review` | wafv2 の日次集計の条件と、waf_review (WAF の改善の提案) の閾値 (ADR 0023) |
| [access_denied](#access_denied) | `checks.access_denied` | access_denied (拒否された API 呼び出しの急増) の条件と閾値 (ADR 0021) |
| [defense_evasion](#defense_evasion) | `checks.defense_evasion` | defense_evasion (監査・検知の仕組みを止める操作) の条件 (ADR 0026) |
| [public_exposure](#public_exposure) | `checks.public_exposure` | public_exposure (外部に開く設定の変更) の条件 (ADR 0026) |
| [principal_new_source](#principal_new_source) | `checks.principal_new_source` | principal_new_source (既知の主体の初めての送信元) の閾値 (ADR 0027) |
| [secret_access](#secret_access) | `checks.secret_access` | secret_access (秘匿値の読み取りの異常) の閾値 (ADR 0027) |
| [signin_session](#signin_session) | `checks.signin_session` | signin_session (aws login のセッションの出し直し) の条件と閾値 (ADR 0092) |
| [oidc_assume_role](#oidc_assume_role) | `checks.oidc_assume_role` | oidc_assume_role (OIDC でのロールの引き受け) の、既知の入り口の回数の平常帯 (ADR 0055) |
| [endpoint_abuse](#endpoint_abuse) | `checks.endpoint_abuse` | endpoint_abuse (画面への短時間の集中と連鎖) の条件と閾値 (ADR 0030) |
| [unused_region_activity](#unused_region_activity) | `checks.unused_region_activity` | unused_region_activity (ふだん使わないリージョンでの書き込み) の条件 (ADR 0032) |
| [cost_anomaly](#cost_anomaly) | `checks.cost_anomaly` | cost_anomaly (AWS Cost Anomaly Detection の異常) の条件と閾値 (ADR 0032) |
| [user_denied](#user_denied) | `checks.user_denied` | user_denied (利用者ごとの拒否の多さ) の条件と閾値 (ADR 0071) |
| [user_id_enumeration](#user_id_enumeration) | `checks.user_id_enumeration` | user_id_enumeration (利用者ごとの ID の総当たり) の条件と閾値 (ADR 0071) |
| [user_path_breadth](#user_path_breadth) | `checks.user_path_breadth` | user_path_breadth (利用者ごとの触ったパスの型の多さ) の条件と閾値 (ADR 0071) |
| [rate_limited_ip](#rate_limited_ip) | `checks.rate_limited_ip` | rate_limited_ip (429 の集まった IP) の条件と閾値 (ADR 0094) |
| [signup_burst](#signup_burst) | `checks.signup_burst` | signup_burst (短い時間の登録の集中) の条件と閾値 (ADR 0098) |
| [endpoint_denied_spike](#endpoint_denied_spike) | `checks.endpoint_denied_spike` | endpoint_denied_spike (入口の束ごとの拒否の急増) の条件と閾値 (ADR 0112) |
| [endpoint_error_spike](#endpoint_error_spike) | `checks.endpoint_error_spike` | endpoint_error_spike (入口の束ごとの 5xx の急増) の条件と閾値 (ADR 0145) |
| [user_inactive_access](#user_inactive_access) | `checks.user_inactive_access` | user_inactive_access (有効でない利用者の身元で来た要求) の条件 (ADR 0098) |
| [user_multi_source](#user_multi_source) | `checks.user_multi_source` | user_multi_source (同じ利用者が 1 時間に多数の送り元から使われた) の条件と閾値 (ADR 0099) |
| [trap_hit](#trap_hit) | `checks.trap_hit` | trap_hit (アプリの罠に当たった送り元) の条件 (ADR 0106) |
| [dest_fanout](#dest_fanout) | `checks.dest_fanout` | dest_fanout (送り元ごとの宛先の数) の条件と閾値 (ADR 0117) |
| [account_suspension](#account_suspension) | `checks.account_suspension` | account_suspension (凍結の急増) と account_suspension_open (解除されないまま残る凍結) の条件と閾値 (ADR 0106) |
| [client_mismatch](#client_mismatch) | `checks.client_mismatch` | client_mismatch (TLS の指紋と User-Agent の名乗りの食い違い) の条件と閾値 (ADR 0100) |
| [waf_managed_labels](#waf_managed_labels) | `checks.waf_managed_labels` | WAF のマネージドのルールグループのラベルの件数を記録する条件 (ADR 0106)。チェックではない |
| [waf_label_spike](#waf_label_spike) | `checks.waf_label_spike` | waf_label_spike (WAF のラベルの時の数の急増) の条件と閾値 (ADR 0106) |
| [waf_rule_shift](#waf_rule_shift) | `checks.waf_rule_shift` | waf_rule_shift (WAF の終了ルールごとの時の数の増え・減り) の条件と閾値 (ADR 0141) |
| [waf_rule_expect](#waf_rule_expect) | `checks.waf_rule_expect` | waf_rule_expect (WAF のルールが、想定と違う物を止めた・止めるはずの物を通した) の条件 (ADR 0178) |
| [waf_collateral](#waf_collateral) | `checks.waf_collateral` | waf_collateral (WAF が止めてはいけない要求を止めた・CAPTCHA や Challenge を出して解けなかった) の条件 (ADR 0142) |
| [signup_waf](#signup_waf) | `checks.signup_waf` | WAF のログとの突き合わせのクエリを流す条件 (ADR 0106)。チェックではない |
| [signup_waf_risk](#signup_waf_risk) | `checks.signup_waf_risk` | signup_waf_risk (危険のラベルの付いた登録の要求と、登録の成功を結ぶ) の条件 (ADR 0106) |
| [login_waf_risk](#login_waf_risk) | `checks.login_waf_risk` | login_waf_risk (漏れたパスワードの印の付いたログインの成功と、その後の書き込み) の条件 (ADR 0140) |
| [login_signup_stop](#login_signup_stop) | `checks.login_signup_stop` | ログイン・登録の成功の数を、部品 (1 時間か 15 分) ごとに残す条件 (ADR 0148)。今は値を残すだけで、知らせない。チェックではない (プロファイルの checks には書かない) |
| [user_watch](#user_watch) | `checks.user_watch` | user_watch (決めた利用者の、国外の送り元・要求の数・通った書き込みを時ごとに見張る) の条件 (ADR 0144) |
| [write_repeat](#write_repeat) | `checks.write_repeat` | write_repeat (1 人が同じ書き込みの口を短い時間にくり返す・同じ口で多くの利用者がそれぞれくり返す) の条件 (ADR 0151) |
| [long_activity](#long_activity) | `checks.long_activity` | long_activity (1 人の利用者の書き込みが、休みなく何時間も続く動き。ADR 0152) |
| [login_followup](#login_followup) | `checks.login_followup` | login_followup (ふだんと違うログインの成功の後に、アカウントの変更や送信・支払いなどの操作が続いた) の条件 (ADR 0163) |
| [payment_probe](#payment_probe) | `checks.payment_probe` | payment_probe (カードの登録をくり返して支払いの確定へ進まない・1 人が同じ支払いの口をくり返す動き) の条件 (ADR 0165) |
| [action_surge](#action_surge) | `checks.action_surge` | action_surge (同じ重い操作をした異なる利用者の数が、窓の中で平常より増えた) の条件 (ADR 0170)。窓・線・重大度に既定は無い |
| [new_account_activity](#new_account_activity) | `checks.new_account_activity` | new_account_activity (登録したての利用者が、出金・送信・カードの登録などの操作を早すぎる時期にした) の条件 (ADR 0174)。時間・回数・重大度に既定は無い |
| [page_harvest](#page_harvest) | `checks.page_harvest` | page_harvest (1 つの送り元が、公開の画面を短い間に大量に読んだ) の条件 (ADR 0183)。窓・線・上限に既定は無い |
| [credential_hygiene](#credential_hygiene) | `checks.credential_hygiene` | credential_hygiene (認証情報の衛生) の閾値 |
| [posture](#posture) | `checks.posture` | posture (アカウントの設定の不備) の閾値 |
| [log_hygiene](#log_hygiene) | `checks.log_hygiene` | log_hygiene (アプリのログに残った、載せるべきでない値) の条件 (ADR 0050) |
| [source_volume_drop](#source_volume_drop) | `checks.source_volume_drop` | source_volume_drop (ログの量の急落) の条件と閾値 (ADR 0109) |
| [source_hour_gap](#source_hour_gap) | `checks.source_hour_gap` | source_hour_gap (ログの一部が欠けた時。読んだ部品ごとの数を、ふだんの同じ時刻と比べる) の条件と閾値 (ADR 0162) |

## aws

監査対象の AWS への繋ぎ方。

設定ファイルの最上位の `aws:`。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `aws.region` | 文字列 | 既定 `ap-northeast-1` | 監査対象のリージョン。regions を書かないソースの既定になる |
| `aws.profile` | 文字列 | SDK の標準の認証の連鎖 (環境変数・ロールなど) に従う | 監査の読み取りに使う AWS のプロファイル |

## sources

記録の収集元。1 つ以上。

設定ファイルの最上位の `sources:`。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources[].id` | 文字列 (形 `^[^/\\\x00]+$`) | **必須** | ソースの名前。設定の中で重ならない。checks の sources から指し、ストアのディレクトリの名前にもなる (/ と \\ は使えない) |
| `sources[].kind` | `access-analyzer` / `cloudtrail-lookup` / `cloudtrail-s3` / `cloudtrail-unused-regions` / `cloudwatch-logs` / `cost-anomaly` / `guardduty` / `iam-credential-report` / `posture` / `waf-config` | **必須** | 収集元の種類。cloudtrail-\* は CloudTrail、cloudwatch-logs はアプリと WAF のログ、ほかはアカウント単位の状態 |
| `sources[].regions` | 文字列の並び | 種類ごとの既定。cloudtrail-lookup は [aws.region, us-east-1]、cloudwatch-logs とアカウント単位の状態は aws.region、cost-anomaly は us-east-1。cloudtrail-s3 では誤り (必須) | 引くリージョン。cloudwatch-logs は 1 つだけ。cloudtrail-unused-regions には書けない。IAM・ConsoleLogin・STS の一部は us-east-1 にしか記録されない |
| `sources[].region` | 文字列 | regions の書き方に従う | 引くリージョンを 1 つだけ書くときの、regions の別の書き方。regions と一緒には書けない |
| `sources[].log_group` | 文字列 | cloudwatch-logs では誤り (必須) | 読むロググループの名前 (例 prod-nginx-access)。cloudwatch-logs 用 |
| `sources[].stream_prefix` | 文字列 | すべてのストリームを読む | 読むログストリームの名前の接頭辞 (例 web/)。混在したロググループを絞る。cloudwatch-logs 用 |
| `sources[].format` | `alb_access` / `json` / `nginx_access` / `regex` / `request_lines` / `text` / `wafv2` | cloudwatch-logs では誤り (必須) | ログの形式。nginx_access・alb_access・wafv2 は決まった形、json は fields、regex は regex、request_lines は request で読み方を書く。text は行を解釈せず log_hygiene だけが読む。cloudwatch-logs 用 |
| `sources[].regex` | 文字列 | format: regex では誤り (必須) | format: regex の、行を読む正規表現 (RE2)。名前付きキャプチャ (?P&lt;ip&gt;...) と (?P&lt;path&gt;...) は必須 |
| `sources[].yields` | `http_access` / `http_user` / `http_user_activity` / `waf_action` | 形式が出す種類の 1 つ目 (request_lines は http_access) | ソースが出す記録の種類 (ソースが何を出せるか)。検査の名前は書かない。どの検査が読むかは、検査の sources で決まる。request_lines だけが選べ、http_user ならユーザー ID の集計だけを出す (ADR 0075)。http_user_activity なら、利用者を読まないソースの、番号の無い書き込みの集計 (write_repeat・long_activity の subjects: [ip]) だけを出す (ADR 0154。ほかの検査はこのソースを読まない。解釈率は測らないので、ログの形が変わって読めなくなると 0 件に見える。形は arata doctor で確かめる) |
| `sources[].fields` | 対応表 (名前 → 文字列) | format: json では誤り (ip と path が必須) | format: json の、項目の対応表。key は arata の項目 (ip・path・method・status・ua・duration・time・user_id)、値はログの項目の名前 |
| `sources[].expected_match_rate` | 数 (0 より大きく、1 以下) | 既定 `0.8` | 解釈できた行の割合の閾値。下回ると FORMAT_MISMATCH。別の行が混ざるロググループでは下げる。cloudwatch-logs 用 |
| `sources[].sample_lines` | 真偽値 | 既定 `true` | FORMAT_MISMATCH のログに、解釈できなかった行の例 (伏せたもの) を添えるか。個人情報を含み得るログでは false。cloudwatch-logs 用 |
| `sources[].strip_path_prefix` | 文字列 (形 `^/[\s\S]*[^/]$`) | 何も外さない | パスの判定の前に外す接頭辞 (例 /prod。API Gateway の REST API のステージの名前)。/ で始まり / で終わらない。集計条件。format: wafv2 用 |
| `sources[].method_view` | `front` / `app` | 形式から決める (nginx_access・alb_access・wafv2 は front、request_lines は app)。json・regex は、front_methods を書いた口を当てる検査があれば誤り | ログに出るメソッドの見え方。front はアプリの手前のログ (\_method 付きのフォームの送信が POST に見える)、app はアプリのログ (PUT・PATCH・DELETE に読み替えた後)。format が json・regex のソース用 |
| `sources[].resources` | 文字列 (形 `^[A-Za-z0-9\-_.:/#@*?]+$`) の並び | すべての資源を集計する | 集計する資源 (ログの httpSourceId。glob 可。例 ["app/app-alb/\*"])。WebACL を本番と staging で共有するときに絞る。読む量と費用は減らない。集計条件。format: wafv2 用 |
| `sources[].max_scan_gb` | 数 (0 以上) | 上限なし | 1 回の収集で Logs Insights に読ませてよい量 (GB)。超えたら QUERY_LIMIT。cloudwatch-logs 用 |
| `sources[].request` | 節 | format: request_lines では誤り (必須) | format: request_lines の、複数行のログを 1 リクエストにまとめる書き方 (ADR 0051) |
| `sources[].request.id` | 文字列 | **必須** | 行をまとめる鍵を取り出す正規表現 (RE2)。名前付きキャプチャは (?P&lt;request_id&gt;...) だけ |
| `sources[].request.max_duration` | 期間 | 既定 `60s` | 1 リクエストの行が出終わるまでの長さの見込み (0s〜1h)。問い合わせの範囲の後ろに足す |
| `sources[].request.lines` | 節の並び (8 個まで) | **必須** | 行の種類ごとの取り出し方。ip と path は同じ行で取り出す (その行でリクエストを数える) |
| `sources[].request.lines[].name` | 文字列 (形 `^[a-z][a-z0-9_]{0,31}$`) | **必須** | 行の種類の名前 (小文字で始まる小文字・数字・\_ の 32 文字まで) |
| `sources[].request.lines[].regex` | 文字列 | **必須** | 行を読む正規表現 (RE2)。取り出せる項目は ip・method・path・status・ua・duration。同じ項目を 2 つの行で取り出せない |
| `sources[].request.lines[].set` | 対応表 (名前 → 整数 (100〜599)) | 補わない | この行があり、ほかの行から値が取れなかったリクエストに補う値。key は status だけ (例 { status: 404 }) |
| `sources[].request.user_id` | 節 | ユーザー ID を読まない (要るチェックは skip する) | ユーザー ID を出す行の読み方 (ADR 0052)。書いたソースは http_user も出す |
| `sources[].request.user_id.from` | `none` / `app_line` / `debug_sql` | **必須** | ユーザー ID の取り方。app_line はアプリが意図して出す行 (勧める)、debug_sql は debug の SQL の行 (予告なく消えうる)、none は取らない |
| `sources[].request.user_id.regex` | 文字列 | from: none のほかは誤り (必須) | 行を読む正規表現 (RE2)。user_kind と user_id を取り出し、$ で終える。user_state・by_kind・by_id は任意 |
| `sources[].request.auth` | 節 | 読まない | ログインの結果の行の読み方 (ADR 0052) |
| `sources[].request.auth.regex` | 文字列 | **必須** | 行を読む正規表現 (RE2)。auth_result を取り出し、$ で終える。auth_kind・auth_id・auth_via・auth_by_kind・auth_by_id・auth_reason は任意 |
| `sources[].request.signup` | 節 | 読まない | 登録の行の読み方 (ADR 0098)。user_id が要る |
| `sources[].request.signup.regex` | 文字列 | **必須** | 行を読む正規表現 (RE2)。signup_result・signup_kind・signup_id を取り出し、$ で終える。signup_via・signup_by_kind・signup_by_id は任意 |
| `sources[].request.trap` | 節 | 読まない | 罠の当たりの行の読み方 (ADR 0106)。user_id が要る。trap_hit が使う |
| `sources[].request.trap.regex` | 文字列 | **必須** | 行を読む正規表現 (RE2)。trap_result・trap_name・trap_kind・trap_id を取り出し、$ で終える。trap_reason は任意 |
| `sources[].request.suspension` | 節 | 読まない | 凍結・解除の行の読み方 (ADR 0106)。user_id が要る。account_suspension が使う |
| `sources[].request.suspension.regex` | 文字列 | **必須** | 行を読む正規表現 (RE2)。susp_action・susp_id・susp_by_kind・susp_by_id を取り出し、$ で終える |
| `sources[].request.dest` | 節 | 読まない | 宛先の行の読み方 (ADR 0117)。dest_fanout が使う |
| `sources[].request.dest.regex` | 文字列 | **必須** | 行を読む正規表現 (RE2)。dest_op と dest_h を取り出し、$ で終える |
| `sources[].request.rejected_paths` | 文字列 (形 `^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`) の並び (5 個まで) | 3xx をすべて今までどおり数える | アプリが弾いた要求の行に書くパス (例 [/unauthenticated]。最後の区間は決まった文字)。当たった 3xx を「通った」に数えない (ADR 0122) |
| `sources[].path_ids` | 節 | パスの型の要るチェック (user_id_enumeration・user_path_breadth) を skip する | パスの中の ID の位置 (ADR 0071)。http_access か http_user を出すソース用 |
| `sources[].path_ids.segments` | 文字列の並び (8 個まで) | 形では見分けない (templates が要る) | 区間の全体に当たれば ID とみなす正規表現 (例 '[0-9]{1,20}')。^ と $ は arata が付ける |
| `sources[].path_ids.templates` | 文字列 (形 `^/`) の並び (50 個まで) | 位置では見分けない (segments が要る) | 区間の形では分からない位置 (例 /users/:id/profile)。:id は ID、:any は形を問わない区間 |
| `sources[].path_ids.formats` | 文字列の並び (20 個まで) | 拡張子を外さない | 最後の区間の末尾から外す拡張子 (例 [json, csv]。小文字と数字の 8 文字まで、点は書かない) |
| `sources[].path_ids.max_segments` | 整数 (1〜12) | **必須** | これより深い区間は /… にまとめる |
| `sources[].expected_complete_rate` | 数 (0 より大きく、1 以下) | 既定 `0.8` | まとめられた割合 (最初の行のあるリクエスト / request_id の数) の閾値。下回ると FORMAT_MISMATCH。format: request_lines 用 |
| `sources[].bucket` | 文字列 (形 `^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`) | cloudtrail-s3 では誤り (必須) | trail の配信先のバケットの名前 (ARN や s3:// ではない)。cloudtrail-s3 用 |
| `sources[].prefix` | 文字列 (形 `^[A-Za-z0-9!_.'()/-]*$`) | 接頭辞なし | trail の S3 キーの接頭辞 (AWSLogs/ の手前まで)。cloudtrail-s3 用 |
| `sources[].organization_id` | 文字列 (形 `^o-[a-z0-9]{10,32}$`) | 組織の trail ではないものとして読む | 組織の trail のキーに入る組織の ID (o- で始まる)。cloudtrail-s3 用 |
| `sources[].account_id` | 文字列 (形 `^\d{12}$`) | cloudtrail-s3 では誤り (必須) | 記録を読むアカウント (監査されるアカウント) の 12 桁の ID。引用符で囲む。cloudtrail-s3 用 |
| `sources[].bucket_region` | 文字列 | aws.region と同じ | バケットのリージョン。cloudtrail-s3 用 |
| `sources[].collect` | `hourly` | run のたびに日の頭から読み直す | ログの読み方。hourly なら時の単位で続きだけを読む (ADR 0065)。request_lines と text には書けない。cloudwatch-logs 用 |
| `sources[].parts` | `15m` / `1h` | 既定 `1h` | 続きから読む部品の長さ。15m なら 15 分ごとの判定が早まる (ADR 0101)。cloudwatch-logs 用 |
| `sources[].max_collect` | 期間 | 上限なし | 1 回の収集で集める範囲の上限 (1h 以上)。超えたら上限まで集めて run は partial になる (ADR 0064)。CloudTrail の種類と、collect: hourly の cloudwatch-logs 用 |
| `sources[].ingest_delay` | 期間 | 種類ごとの既定。CloudTrail の種類は 15m、cloudwatch-logs は 5m、ほかは 0 | 記録が届くまでの遅れの見込み。run は窓の前をこの分だけ引き直す (0 で引き直さない。ADR 0013) |

## profiles

周期ごとの窓と、実行するチェック。key はプロファイルの名前 (arata run --profile で選ぶ。/ と \\ は使えない)。実行されるのはここに書いたチェックだけ (ADR 0014)。

設定ファイルの最上位の `profiles:`。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `profiles.<名前>.window` | 期間 | **必須** | run が評価する窓の長さ (例 1h・24h・7d) |
| `profiles.<名前>.max_catchup` | 期間 | 既定 `7d` | 実行が遅れたとき、前回の窓の終わりから追いつく上限 |
| `profiles.<名前>.checks` | 文字列の並び | **必須** | 実行するチェックの名前。default-&lt;周期&gt; (default-daily など) はその周期のチェック全部になり、版を上げると増えたチェックも入る |
| `profiles.<名前>.trial` | 文字列の並び | 試しの検査なし | 試しの検査の名前。checks にも書く。判定はするが、指摘の記録・報告・通知をせず、report.json の deferred_items に trial の印を付けて数えるだけにする。新しい検査の数を見てから知らせ始めるときに使う。event 型の検査だけに書ける (ADR 0168) |
| `profiles.<名前>.records` | `http_user` の並び | チェックが必要とする種類だけを引く | チェックが必要としなくても、この run で引く記録の種類 (ADR 0075) |
| `profiles.<名前>.silenced` | 真偽値 | 節を出さない | 報告に「黙らせているもの」(ack・snooze 中の finding、期日の近い snooze、期限の近い allowlist の項目) の節を出すか (ADR 0068) |
| `profiles.<名前>.min_severity` | `critical` / `high` / `medium` / `low` | 下限なし | 重大度の下限。これより下の観測は、この run では記録も報告もしない (ADR 0082)。event 型のチェックだけのプロファイルに書ける。空の値は誤り |

## retention

ストアの保持の期間。

設定ファイルの最上位の `retention:`。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `retention.raw_jsonl` | 期間 | 既定 `365d` | 取った記録の原本 (JSONL) |
| `retention.events` | 期間 | 既定 `90d` | CloudTrail の注目イベント |
| `retention.metrics` | 期間 | 既定 `400d` | 日ごと・時ごとの集計の値。endpoint_denied_spike・endpoint_error_spike を使うなら 2 × baseline_days + 2 日以上 |
| `retention.findings` | 期間 | 既定 `180d` | 解消した finding (resolved になってからの長さ) |
| `retention.runs` | 期間 | 既定 `400d` | run の記録 |
| `retention.ip_list` | 期間 | 既定 `30d` | 怪しい IP の一覧。これより前の日の行は書くときに消す。ip_list.active より短くできない |
| `retention.user_last_seen` | 期間 | 既定 `400d` | 利用者の最後の活動の日 (user_inactive_access の休眠の材料)。日の単位。dormant_days より短くできない |
| `retention.ip_user_days` | 期間 | 既定 `15d` | IP ごとの、通った要求をした利用者の数 (user_multi_source の止める案の根拠)。日の単位で 15d 以上 |
| `retention.user_ip_days` | 期間 | 15 日。プロファイルの window・max_catchup に最大の ingest_delay を足して日に切り上げ、前の日の 1 日を足した日数 (signup_waf_risk は follow_days − 1 日も足す)のほうが長ければ、その日数 | 利用者の ID と IP の組。日の単位。これより前の日の行は run のたびに消す (ADR 0131) |
| `retention.suspension_open` | 期間 | 既定 `400d` | 解除されていない凍結の状態。日の単位。最後の動きがこれより古い行は消す |
| `retention.user_sources` | 期間 | 既定 `90d` | いつもの送り元 (login_followup の、利用者ごとの回線の会社と端末の形)。日の単位。最後に見てからこれを過ぎた行は消す |

## ip_list

怪しい IP の一覧 (ADR 0069)。日の値から決まった規則で作り、ストアに持つ。報告と通知には IP を出さない。

設定ファイルの最上位の `ip_list:`。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `ip_list.active` | 期間 | 既定 `7d` | 判定に使う期間。最後に見てからこれを過ぎた IP は使わない。日の単位で、retention.ip_list 以下 |
| `ip_list.reasons` | 節 | **必須** | 一覧に載せる理由。書いた理由だけで載せる。1 つ以上 |
| `ip_list.reasons.waf_block` | 節 | この理由では載せない | wafv2 の BLOCK (レートベース・既定の action・sign-in のパス・trusted_cidrs は除く) が多い IP |
| `ip_list.reasons.waf_block.min_count` | 数 (1 以上) | waf_block は 1、probe は 3 | 日の件数の下限 |
| `ip_list.reasons.probe` | 節 | この理由では載せない | 機密パスの探索 (http_access の探索と、wafv2 が許可した探索) が多い IP |
| `ip_list.reasons.probe.min_count` | 数 (1 以上) | waf_block は 1、probe は 3 | 日の件数の下限 |
| `ip_list.reasons.sign_in_failure` | 節 | この理由では載せない | sign-in の失敗が多い IP。日の件数か、直近 active の窓の合計のどちらかで載る |
| `ip_list.reasons.sign_in_failure.min_count` | 数 (1 以上) | 既定 `20` | 日の失敗の件数の下限。その IP の平常帯も超えたときに載せる |
| `ip_list.reasons.sign_in_failure.baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯 (その IP の日の値の中央値) に使う過去の日数 |
| `ip_list.reasons.sign_in_failure.factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の倍率 |
| `ip_list.reasons.sign_in_failure.min_baseline_days` | 整数 (0 以上) | 既定 `7` | 平常帯を使うのに要る、データのある過去の日数。足りなければ件数だけで判定する |
| `ip_list.reasons.sign_in_failure.min_count_window` | 数 (1 以上) | 既定 `50` | 直近 active の窓の失敗の合計の下限 (ゆっくりした総当たり) |
| `ip_list.reasons.sign_in_failure.min_days` | 整数 (1 以上) | 既定 `3` | 窓の中で失敗のあった日の数の下限。active の日数以下 |
| `ip_list.count_suspect` | 節 | 問い合わせない | 一覧の IP からの一致を、waf_review の count_rule_status に足す問い合わせ。1 本ごとに wafv2 の 1 日分を読む |
| `ip_list.count_suspect.reasons` | `waf_block` / `probe` / `sign_in_failure` の並び | ip_list.reasons に書いた理由の全部 | 使う理由。ip_list.reasons に書いたものだけ |
| `ip_list.count_suspect.max_ips` | 整数 (1 以上) | 既定 `1000` | 渡す IP の数の上限 (並べた上位から) |
| `ip_list.count_suspect.max_queries` | 整数 (1〜10) | 既定 `2` | 1 日に流す問い合わせの本数の上限 |
| `ip_list.count_suspect.min_block_share` | 数 (0〜1) | 既定 `0.5` | 渡した IP が占める BLOCK の割合がこれより低い日は、下限の意味が弱いと報告に書く |

## watchlist

人が置く見張りの一覧 (ADR 0166)。対象・見る操作・期限を書いたファイルを、ストアの隣から回ごとに読む。

設定ファイルの最上位の `watchlist:`。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `watchlist.path` | 文字列 | **必須** | 一覧のファイルの場所。ストア (store) の直下からの相対 (例 watchlist.yaml)。.. と先頭の /、ストアが使う名前 (audit.\*・raw/・reports/) は誤り。arata は読むだけで書かない |

## endpoints

名前付きの口。key は口の名前 (英数字・\_・- の 64 文字まで。検査によっては小文字と \_ だけ)、値は [{ methods, front_methods, paths, any_extension }] (例 { login: [{ methods: [POST], paths: [/sign_in] }] })。口は、扱いを変えうる一番細かい単位で分ける (Web とアプリの口は分ける)。線・単位・除外・重大度・ソースは書けない (検査の行に書く)。同じメソッドとパスを 2 回定義すると誤り。どの検査からも使われない口も誤り。

設定ファイルの最上位の `endpoints:`。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `endpoints.<名前>[].methods` | 文字列 (形 `^[A-Z]{1,16}$`) の並び (8 個まで) | メソッドを問わない | アプリのログに出る HTTP メソッド (大文字。例 [PUT, PATCH])。Rails のフォームの更新・削除は、アプリのログでは PUT・PATCH・DELETE、手前のログ (nginx・ALB・WAF) では POST に見える。手前で見えるメソッドは front_methods に書く |
| `endpoints.<名前>[].front_methods` | 文字列 (形 `^[A-Z]{1,16}$`) の並び (8 個まで) | 手前のログでも methods だけに当てる | アプリの手前のログ (nginx・ALB・WAF) で見えるメソッド (例 [POST]。\_method 付きのフォームの送信)。手前のソースを読む検査が methods に足して当てる。アプリのログを読む検査は使わない。同じパスの別の口の methods と重なると誤り |
| `endpoints.<名前>[].paths` | 文字列 (形 `^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`) の並び (20 個まで) | **必須** | パスの glob (全体一致。\* は 1 区間か区間の一部、\*\* は 0 区間以上、:id は数字か UUID の区間)。クエリは見ない |
| `endpoints.<名前>[].any_extension` | 真偽値 | 書いたパスだけに当てる | 最後の区間の拡張子 1 つを落としても比べるか (/account が /account.json にも当たる)。広げると見逃す側 (flow.request・flow.link・passed_exempt) と、パスだけを読む検査では使えない |

## login_bruteforce

login_bruteforce (sign-in の失敗の急増) の条件と閾値。

`checks.login_bruteforce:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `endpoints` | 文字列、または節の並び (20 個まで) | http_access を出すソースがあれば誤り (必須。既定のパスは持たない) | sign-in の送信先の口 (endpoints: の名前。例 [login])。パスは glob でなく決まった文字で書いた口だけ (完全一致。クエリ文字列は除いて比べる)。メソッドの組は 1 つ。Devise のスコープ付きパス (/admin/users/sign_in など) は実際のパスに合わせる。集計条件 |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `failure_statuses` | 整数の並び | 既定 `[401, 403, 422]` | 失敗とみなすステータス (Devise の再表示は、生成された initializer の既定なら 422、古い initializer のままなら 200。arata help ai logs の「よく詰まる点」。成功は 302 / 303) |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯 = その IP 自身の直近 baseline_days 日の中央値 × factor |
| `factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の倍率 |
| `min_count` | 数 (0 以上) | 既定 `20` | 平常帯の下限 (中央値 0 の IP もこの件数までは鳴らさない) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 「初出」判定に要る、データのある過去日数 (導入直後に全部が初出になるのを防ぐ) |
| `top_ip_min_count` | 数 | 既定 `5` | その日の最多 IP が初出なら、この件数以上で報告 |
| `shared_min_count` | 数 (0 以上) | checks: の min_count の 5 倍 | allowlist の shared_sources (人の多い送信元) の IP の平常帯の下限 (min_count の代わり。書かなければ min_count の 5 倍)。その IP の初出は報告しない |

## probe_paths

probe_paths (機密パスの探索) の条件と閾値。

`checks.probe_paths:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `paths` | 文字列 (形 `^/`) の並び | 既定 `[/.env, /.git/, /.aws/, /.ssh/, /wp-login.php, /wp-admin, /xmlrpc.php, /phpmyadmin, /pma, /server-status, /actuator, /config.json, /backup, /.DS_Store]` | 機密パスの接頭辞。集計条件なので 周期ごとには変えられない |
| `exclude_paths` | 文字列 (形 `^/`) の並び | 何も外さない | 対象から外す接頭辞 (正規の管理画面など) |
| `statuses` | 整数の並び | 既定 `[403, 404]` | 探索とみなすステータス |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯の日数 |
| `factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の倍率 |
| `min_count` | 数 (0 以上) | 既定 `10` | 平常帯の下限 |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 「初出」判定に要る過去日数 |
| `top_ip_min_count` | 数 | 既定 `5` | その日の最多 IP が初出なら、この件数以上で報告 |
| `hits` | 節 | 当たり (成功の応答) を見ない | 探索のパスに、アプリが成功の応答を返した事を知らせる (ADR 0181)。1 件でも知らせる。クエリも読む量も増えない。ふだん 200 を返すパスが無いかを確かめてから書く。早く知るには、collect: hourly のソースにして、min_severity: high のある hourly のプロファイルの checks にも probe_paths を足す (書かなければ日次だけ) |
| `hits.statuses` | 整数の並び | **必須** | 当たりとみなすステータス (200〜299 と 304。例 [200, 206]) |
| `hits.severity` | `low` / `medium` / `high` | **必須** | 当たりの重大度 (low・medium・high) |
| `hits.paths` | 文字列 (形 `^/`) の並び | probe_paths.paths の全部 | 当たりを見るパスの接頭辞。probe_paths.paths のどれかで始まること。正規に 200 を返すパス (ログインの画面など) を外すために書く |

## waf_block_trend

waf_block_trend (WAF の BLOCK の変化) の閾値。

`checks.waf_block_trend:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `top_n` | 整数 (1 以上) | 既定 `5` | BLOCK 件数の Top IP の入れ替わりを見る数 |
| `min_count` | 数 | 既定 `10` | Top IP の新顔として報告する BLOCK 件数の下限 |
| `new_rule_min_count` | 数 | 既定 `1` | 新しく鳴り始めたルールとして報告する BLOCK 件数の下限 |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 過去と比べる日数 |
| `min_baseline_days` | 整数 | 既定 `7` | 「初出」判定に要る過去日数 |

## waf_review

wafv2 の日次集計の条件と、waf_review (WAF の改善の提案) の閾値 (ADR 0023)。

`checks.waf_review:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `top_paths` | 整数 (1 以上) | 既定 `50` | wafv2 の BLOCK / 許可された探索のパスを日ごとに残す数 (件数の多い順)。集計条件なので 周期ごとには変えられない |
| `rate_path_groups` | 文字列 (形 `^/`) の並び | 既定 `[/login, /api/]` | 1 IP あたりの件数を分けて測るパスの接頭辞 (どれにも当たらなければ「その他」)。集計条件 |
| `trusted_cidrs` | 文字列の並び | 何も外さない | 監視・開発会社などの正規の送信元 (例 [203.0.113.0/24])。wafv2 の新しい集計と候補から外す。集計条件 |
| `expected_high_rate_paths` | 文字列 (形 `^/`) の並び | 何も外さない | リクエストが多いのが仕様のパスの接頭辞 (決済など)。レート制限の候補から外す (observation には残る) |
| `intended_block_rules` | 文字列 (形 `^[0-9A-Za-z_-]{1,128}(/[0-9A-Za-z_-]{1,128})?$`) の並び | どのルールも候補から外さない | 多数の IP を止めるのが意図のルール名 (グループの中は &lt;グループ&gt;/&lt;中のルール&gt;)。そのルールが止めるパスすべてを誤検知の候補にしない (observation には残る)。あるパスだけが意図なら下の intended_block_paths に書く |
| `intended_block_paths` | 節の並び (100 個まで) | どのパスも候補から外さない | あるルールがあるパスを止めるのは意図、と書く一覧 (例 [{ rule: block-unused-paths, path: /old-admin }])。当たった BLOCK だけを誤検知の候補にしない (observation には残る)。同じルールが止めたほかのパスは候補のまま。path は完全一致で、候補 (通知・report の proposals) に出たパスの形のまま書く (数字・UUID の区間は :id。glob・接頭辞は書けない)。method は任意 (無ければ全メソッド)。理由はコメントに書く。100 件まで (ADR 0084 の追記) |
| `intended_block_paths[].rule` | 文字列 (形 `^[0-9A-Za-z_-]{1,128}(/[0-9A-Za-z_-]{1,128})?$`) | **必須** | ルールの名前。グループの中は &lt;グループ&gt;/&lt;中のルール&gt;、グループの名前だけなら中のルールすべて |
| `intended_block_paths[].path` | 文字列 (形 `^/[A-Za-z0-9._~!$&'()+,;=:@%/<>-]*$`) | **必須** | 止めるのが意図のパス。完全一致で、候補 (proposals) に出た形のまま書く (数字・UUID の区間は :id) |
| `intended_block_paths[].method` | 文字列 (形 `^[A-Z]{1,16}$`) | すべてのメソッド | HTTP メソッド (大文字。例 GET) |
| `days` | 整数 (1 以上) | 既定 `7` | 候補を作るのに見る直近の日数 (daily が貯めた日次集計を読む。weekly は wafv2 を引かない) |
| `min_distinct_ips` | 数 (1 以上) | 既定 `10` | 誤検知の疑いに要る異なり IP 数 (日ごとの最大。下限の見積もり) |
| `finding_distinct_ips` | 数 (1 以上) | 既定 `50` | 誤検知の疑いを low の finding にもする異なり IP 数 |
| `min_count` | 数 (1 以上) | 既定 `10` | すり抜けている探索の件数の下限。誤検知の observation (異なり IP が足りない) の件数の下限にも使う |
| `rate_factor` | 数 (1 より大きい) | 既定 `10` | レート制限が無いとみなす条件: 1 IP の 5 分あたりの最大が p99 のこの倍を超える |
| `rate_margin` | 数 (0 より大きい) | 既定 `3` | 提案する limit = max(p99 × rate_margin, rate_floor) (5 分あたり) |
| `rate_floor` | 数 (1 以上) | 既定 `100` | 提案する limit の下限 |
| `rate_loose_factor` | 数 (1 より大きい) | 既定 `10` | 既存のレート制限が観測の最大のこの倍より高ければ緩すぎる (p99 より低ければ厳しすぎる) |
| `unused_days` | 整数 (1 以上) | 既定 `30` | 使われていないルールとみなす一致 0 の日数 (この日数分のデータが要る) |
| `max_proposals` | 整数 (1 以上) | 既定 `20` | 候補の種類ごとに出す上限 (根拠の強い順) |
| `challenge_min_distinct_ips` | 数 (1 以上) | 既定 `10` | 正規の画面への Challenge / CAPTCHA の提案に要る、出した異なり IP (日ごとの最大) |
| `challenge_solve_ratio` | 数 (0 より大きく、1 以下) | 既定 `0.5` | 同じ提案に要る、解かれた割合 (解いた IP / 出した IP) の下限。高い = 人が解いている |
| `challenge_top_rules` | 整数 (1 以上) | 既定 `10` | Challenge / CAPTCHA の状況 (challenge_impact) を毎回載せるルールの数 |

## access_denied

access_denied (拒否された API 呼び出しの急増) の条件と閾値 (ADR 0021)。

`checks.access_denied:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `error_codes` | 文字列の並び | 既定 `[AccessDenied, AccessDeniedException, UnauthorizedOperation, Client.UnauthorizedOperation]` | 拒否とみなす CloudTrail の errorCode (完全一致)。events に残す条件なので 周期ごとには変えられない。後から足したコードは過去分が無いので平常帯 0 から始まる |
| `min_distinct_apis` | 整数 (1 以上) | 既定 `5` | 拒否された API の種類がこれ以上 (かつ平常帯超え) で報告 (medium) |
| `high_distinct_apis` | 整数 (1 以上) | 既定 `20` | 種類がこれ以上なら high (列挙ツールは数十種類を叩く) |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯 = その主体自身の直近 baseline_days 日の中央値 × factor (件数・種類それぞれ) |
| `factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の倍率 |
| `min_count` | 数 (0 以上) | 既定 `50` | 件数の条件の下限 (同じ API を叩き続ける設定ミスなど。medium 止まり) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 平常帯を使うのに要る、拒否のある過去日数 (それ未満は平常帯 0 として絶対の閾値だけで判定) |

## defense_evasion

defense_evasion (監査・検知の仕組みを止める操作) の条件 (ADR 0026)。

`checks.defense_evasion:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `min_log_retention_days` | 整数 (1 以上) | 既定 `90` | ロググループの保持期間の下限。PutRetentionPolicy でこれより短くしたら報告 (arata の監査対象のロググループなら critical) |
| `trail_buckets` | 文字列の並び | 保存済みの CreateTrail / UpdateTrail の宛先だけを見る | CloudTrail の証跡の宛先バケット (例 [example-trail-bucket])。バケットポリシーの削除・ライフサイクルの設定を報告する。保存済みの CreateTrail / UpdateTrail の宛先も自動で加わる |
| `expected_log_retention` | 節の並び (100 個まで) | どれも下げない | 想定済みの短い保持期間の一覧 (例 [{ log_group: /example-app/staging/\*, principal: "arn:aws:iam::123456789012:role/example-deploy", min_days: 30 }])。作り直すたびに短い保持が付く試験環境など。3 つとも必須で、全部合う PutRetentionPolicy だけを low に下げる (消さない)。log_group は glob、principal は ARN か allowlist の arn_pattern と同じ形、min_days は想定する日数の下限 (min_log_retention_days より小さく)。arata の監査対象のロググループとほかの操作は下げない。理由はコメントに書く。100 件まで (ADR 0026 の追記) |
| `expected_log_retention[].log_group` | 文字列 (形 `^[A-Za-z0-9_./#*?-]+$`) | **必須** | ロググループの名前の glob (例 /example-app/staging/\*。\* は / も含む) |
| `expected_log_retention[].principal` | 文字列 (形 `^[A-Za-z0-9+=,.@_/:*?-]+$`) | **必須** | 主体の ARN か、allowlist の arn_pattern と同じ形の glob (アカウントは 12 桁で書く) |
| `expected_log_retention[].min_days` | 整数 (1 以上) | **必須** | 想定する保持の期間の下限 (日)。これより短い保持は下げない。min_log_retention_days より小さく |
| `waf` | 節 | WAF の中身の変更を見ない | WAF の中身の変更を知らせる重大度 (ADR 0180)。書いた項目だけを見る。tags: [deploy] の主体は 1 段下がる |
| `waf.detached` | `low` / `medium` / `high` | 見ない | 外す・消す操作 (DisassociateWebACL・DeleteWebACL・DeleteRuleGroup と、CloudFront の配信から外す変更) の重大度 (low・medium・high)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `high` |
| `waf.weakened` | `low` / `medium` / `high` | 見ない (changed を書いていれば、そちらに入る) | 前の変更と比べて、弱めたと言える変更 (止めるルールが消えた、止める → 数える・通す など) の重大度 (low・medium・high)。比べられない変更は changed に入るので、changed も書く。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `high` |
| `waf.changed` | `low` / `medium` / `high` | 見ない (比べられなかった変更の数を注記に出す) | 弱めたと言えない・分からない変更 (正規表現の一覧を変えた UpdateRegexPatternSet も) と、WebACL を付けた・CloudFront の配信で付け替えた操作の重大度 (low・medium・high)。日に何度も直す所では low にするか、書かない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `low` |
| `waf.ip_sets` | `low` / `medium` / `high` | 見ない | IP の一覧を変えた操作 (UpdateIPSet) の重大度 (low・medium・high)。止める一覧か通す一覧かは分からない。自動で直す仕組みがある所では書かない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `low` |

## public_exposure

public_exposure (外部に開く設定の変更) の条件 (ADR 0026)。

`checks.public_exposure:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sensitive_ports` | 整数 (0〜65535) の並び | 既定 `[22, 3389, 3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200, 5601, 2375]` | 0.0.0.0/0・::/0 に開けたら high にするポート (範囲が重なれば該当。全ポートは常に high、他のポートは low) |

## principal_new_source

principal_new_source (既知の主体の初めての送信元) の閾値 (ADR 0027)。

`checks.principal_new_source:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `baseline_days` | 整数 (1 以上) | 既定 `30` | 「初めて」とみなすために比べる過去の日数 (送信元は /24・/48、リージョンは書き込みのあったもの) |
| `min_baseline_days` | 整数 (1 以上) | baseline_days の半分 (切り上げ) | 判定に要る、CloudTrail を収集し終えた過去日数 (活動の無い日も数える (導入直後は報告しない。既定は baseline_days の半分) |
| `min_writes` | 整数 (1 以上) | 既定 `5` | 新しい送信元からの書き込みがこれ以上なら medium (未満は low。allowlist の dynamic_source: true の主体は low を出さない) |

## secret_access

secret_access (秘匿値の読み取りの異常) の閾値 (ADR 0027)。

`checks.secret_access:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 「主体 × 秘匿値」の初出と、一括読み出しの平常帯に使う過去の日数 |
| `min_baseline_days` | 整数 (1 以上) | baseline_days の半分 (切り上げ) | 初出の判定に要る、CloudTrail を収集し終えた過去日数 (活動の無い日も数える (導入直後は初出を報告しない。一括読み出しは報告する) |
| `factor` | 数 (0 より大きい) | 既定 `3` | 一括読み出しの平常帯 = その主体の日ごとの異なる秘匿値の数の中央値 × factor |
| `min_distinct` | 整数 (1 以上) | 既定 `10` | 1 日に読んだ異なる秘匿値の数がこれを超えたら一括読み出し (high)。GetParametersByPath はパス単位で 1 と数える |
| `bulk_exempt_within` | 期間 | 既定 `2m` | allowlist の bulk: exempt で外すのは、ECS が認証情報を発行してからこの時間内の読み取りだけ (上限 15m。ADR 0076) |

## signin_session

signin_session (aws login のセッションの出し直し) の条件と閾値 (ADR 0092)。

`checks.signin_session:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 主体の平常帯 (送信元の /24・/48 と 1 日のセッションの数) に使う過去の日数 |
| `min_baseline_days` | 整数 (1 以上) | 7 と baseline_days の小さいほう | 平常帯を使うのに要る、CloudTrail を収集し終えた過去日数 (足りない間は high を medium に下げ、セッションの数は判定しない) |
| `session_lookback` | 期間 | signin_session を skip する | そのセッションの過去の出し直しを遡って見る長さ。既定は無い (書かなければ skip)。そのアカウントの IAM ユーザーのサインインの長さの上限に合わせる (上限 90d)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `3d` |
| `min_failures` | 整数 (1 以上) | 既定 `3` | 主体 × 日の失敗した出し直しがこれ以上なら low (失敗の記録の形は未確認) |
| `min_sessions` | 整数 (1 以上) | 既定 `3` | 主体の 1 日のログインのセッションの数が、平常帯の最大より多く、これ以上なら low |
| `near_prefix` | 真偽値 | 下げない (high のまま) | true なら、平常帯に無い新しい送信元が、平常帯の送信元と同じ広い帯 (IPv4 は /16、IPv6 は /32) の中のとき high でなく medium にする (携帯の回線のように /24 が日ごとに変わる利用者の誤報を減らす。同じ /16 からの悪用も medium になり、min_severity: high の回には出ない。ADR 0126)。既定は無い (書かなければ下げない)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `false` |

## oidc_assume_role

oidc_assume_role (OIDC でのロールの引き受け) の、既知の入り口の回数の平常帯 (ADR 0055)。

`checks.oidc_assume_role:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 既知の入り口の回数の平常帯 = その組 (プロバイダ・sub・ロール) 自身の直近 baseline_days 日の日次の回数の中央値 × factor |
| `factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の倍率 |
| `min_count` | 数 (0 以上) | 既定 `20` | 平常帯の下限 (1 日の回数がこれ以下なら、中央値が小さくても報告しない) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 回数の判定に要る、CloudTrail を収集し終えた過去日数 (導入直後は回数を判定しない。既知リストとの比較は導入直後からする) |
| `medium_ratio` | 数 (1 より大きい) | 既定 `3` | 回数が平常帯のしきい値のこの倍を超えたら medium (超えただけなら low) |

## endpoint_abuse

endpoint_abuse (画面への短時間の集中と連鎖) の条件と閾値 (ADR 0030)。

`checks.endpoint_abuse:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `endpoints` | 文字列、または節の並び (30 個まで) | 何もしない (Logs Insights も流さない) | 見る口の行。口 (endpoints:) か束 (endpoint_groups:) の名前だけか、{ use: 名前, min_count, min_distinct_ips, statuses } (例 [login, { use: card_register, min_count: 40 }])。名前ごとに集計し、報告に出し、follow_ups から指す。束は 1 つにまとめて数える。1 つの要求は、上から最初に当たった 1 行だけに数える (広い口は下に書く)。1 行に、メソッドの違う口や any_extension の口も入れられる。行に出した名前の平常帯は 0 から貯まる。集計条件 |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `endpoints[].min_count` | 数 (1 以上) | endpoint_abuse.min_count | この行の、時間幅ごとの件数の下限 |
| `endpoints[].min_distinct_ips` | 数 (1 以上) | endpoint_abuse.min_distinct_ips | この行の、時間幅ごとの異なり IP 数の下限 |
| `endpoints[].statuses` | 整数の並び | すべてのステータス | この行で数えるステータス。集計条件 |
| `sources` | 文字列の並び | http_access を出すソース全部 | 数えるソースの id。複数のソースが同じ口を数えると件数が重なる。集計条件 |
| `window` | 期間 | 既定 `10m` | 集計の時間幅 (1 日を割り切る 1m〜1h)。集計条件 |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯 = 過去 baseline_days 日の全部の時間幅の p99 |
| `min_baseline_days` | 整数 (0 以上) | baseline_days の半分 (切り上げ) | 平常帯を使うのに要る、ログを収集した過去日数 (足りない間は min\_\* の絶対の閾値だけで判定) |
| `factor` | 数 (0 より大きい) | 既定 `3` | 閾値 = 平常帯 × factor (と min\_\* の大きいほう) |
| `min_distinct_ips` | 数 (1 以上) | 既定 `10` | 時間幅ごとの異なり IP 数の下限 (分散した集中。medium) |
| `min_count` | 数 (1 以上) | 既定 `20` | 時間幅ごとの件数の下限 (量。low) |
| `ua_concentration` | 節 | 中の項目による | 同じ UA が min_ips 以上の IP にまたがり平常帯も超えたら根拠に添える (単独では報告しない。UA はハッシュだけ保存) |
| `ua_concentration.min_ips` | 数 (2 以上) | 既定 `5` | 同じ User-Agent が時間幅の中でこれ以上の異なる IP から来て、平常帯も超えたら根拠に添える |
| `follow_ups` | 節の並び | 連鎖を見ない | 「A のあと B」の連鎖 (例 [{ from: signup, to: message, within: 30m, min_ips: 5 }])。集計条件 |
| `follow_ups[].from` | 文字列 | **必須** | 先に来た画面の名前 (endpoints の name) |
| `follow_ups[].to` | 文字列 | **必須** | 後に来た画面の名前 (endpoints の name)。from と違うもの |
| `follow_ups[].within` | 期間 | 既定 `30m` | from の後 to に来るまでの長さの上限 (1m〜24h) |
| `follow_ups[].min_ips` | 数 (1 以上) | 既定 `5` | 連鎖した異なり IP 数の下限 |
| `exclude_paths` | 文字列 (形 `^/`) の並び | 何も外さない | endpoints に当たっても数えないパス (glob)。集計条件 |

## unused_region_activity

unused_region_activity (ふだん使わないリージョンでの書き込み) の条件 (ADR 0032)。

`checks.unused_region_activity:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `compute_apis` | 文字列 (形 `^[a-z0-9-]+:[A-Za-z0-9]+$`) の並び | 既定 `[ec2:RunInstances, ec2:RequestSpotInstances, ec2:RequestSpotFleet, ec2:CreateFleet, lambda:CreateFunction, ecs:CreateCluster, ecs:RunTask, ecs:CreateService, eks:CreateCluster, eks:CreateNodegroup, batch:CreateComputeEnvironment, sagemaker:CreateNotebookInstance, sagemaker:CreateTrainingJob, lightsail:CreateInstances, autoscaling:CreateAutoScalingGroup]` | 計算資源の作成とみなす操作 (&lt;サービス&gt;:&lt;操作&gt;。Lambda の版の接尾辞は吸収)。成功は critical、失敗 (試行) は medium |
| `ignore_event_sources` | 文字列の並び | 既定 `[iam.amazonaws.com, sts.amazonaws.com, signin.amazonaws.com, organizations.amazonaws.com, support.amazonaws.com, health.amazonaws.com, ce.amazonaws.com]` | 数えない eventSource (グローバルサービス。記録が us-east-1 に入るので、us-east-1 を cloudtrail-lookup の regions に入れていないときの誤報を防ぐ) |
| `service_linked_read_prefixes` | 文字列 (形 `^[A-Z][A-Za-z0-9]*$`) の並び | 下げない (high のまま) | AWS のサービスリンクロール (role/aws-service-role/…) の成功した操作のうち、API の名前がこの語で始まるものを読み取りとみなし、high でなく low にする (CloudTrail が一覧の API を書き込みと記録する誤報を減らす。人と普通のロール、ほかの名前、計算資源の作成は下げない。ADR 0149)。既定は無い (書かない・空なら下げない)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `[List, Describe, Get]` |

## cost_anomaly

cost_anomaly (AWS Cost Anomaly Detection の異常) の条件と閾値 (ADR 0032)。

`checks.cost_anomaly:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `lookback_days` | 整数 (1〜90) | 既定 `7` | 直近何日に終わった (続いている) 異常を引くか。問い合わせの条件 |
| `min_impact_usd` | 数 (0 より大きい) | 既定 `10` | 影響額 (USD) がこれ未満は割合が大きくても報告しない (1 USD → 5 USD の +400% のような誤報を防ぐ)。問い合わせの絞り込みにも使う |
| `medium_impact_ratio` | 数 (0 より大きい) | 既定 `0.5` | 予想に対する増加の割合 (影響額 / 予想額) がこれ以上で medium (0.5 = 予想の 1.5 倍)。固定の金額ではなく比で見る |
| `high_impact_ratio` | 数 (0 より大きい) | 既定 `1` | これ以上で high (1.0 = 予想の 2 倍) |

## user_denied

user_denied (利用者ごとの拒否の多さ) の条件と閾値 (ADR 0071)。

`checks.user_denied:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (チェックは何も報告しない) | 数えるソースの id (request_lines で request.user_id のあるもの)。空なら数えない (Logs Insights も流さない)。集計条件 |
| `statuses` | 整数 (400〜599) の並び | 既定 `[401, 403]` | 拒否として数えるステータス (4xx・5xx。3xx は書けない)。集計条件 |
| `store_min` | 整数 (1 以上) | 既定 `3` | ストアに残す利用者の日の件数の下限。集計条件 |
| `store_top` | 整数 (1〜10000) | 既定 `200` | 日ごとに残す利用者の数 (件数の多い順)。集計条件 |
| `min_count` | 数 (1 以上) | 既定 `30` | 1 日の拒否の件数の下限 (仮の値。実データで見直す) |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯 = 直近 baseline_days 日の日の値の中央値 |
| `min_baseline_days` | 整数 (1 以上) | 既定 `7` | アプリの記録のある日がこれに満たない間は判定しない。本人の値の残った日がこれに満たない利用者は、本人の帯を使わない |
| `factor` | 数 (0 より大きい) | 既定 `3` | 本人の平常帯の倍率 |
| `app_factor` | 数 (0 より大きい) | 既定 `2` | アプリの平常帯 (ふだんの日の、いちばん多い利用者の値の中央値) の倍率 |
| `window` | 期間 | 既定 `7d` | ゆっくりした試しを見る窓 (日の値を足し上げる日数) |
| `min_count_window` | 数 (1 以上) | 既定 `100` | 窓の和の下限 (仮の値) |
| `min_days` | 整数 (1〜31) | 既定 `3` | 窓の中で値のあった日の数の下限 |

## user_id_enumeration

user_id_enumeration (利用者ごとの ID の総当たり) の条件と閾値 (ADR 0071)。

`checks.user_id_enumeration:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (チェックは何も報告しない) | 数えるソースの id (path_ids も要る)。空なら数えない。集計条件 |
| `success_statuses` | 整数 (200〜399) の並び | 既定 `[200]` | 成功として数えるステータス。集計条件 |
| `denied_statuses` | 整数 (301〜599) の並び | 既定 `[401, 403, 404]` | 拒否として数えるステータス。拒否を転送で返すアプリは 302 などを足せる (GET と HEAD だけ数える)。集計条件 |
| `store_min` | 整数 (1 以上) | 既定 `5` | ストアに残す (利用者, 型) の日の異なる ID の数の下限。集計条件 |
| `store_top` | 整数 (1〜10000) | 既定 `200` | 日ごとに残す (利用者, 型) の数 (異なる ID の多い順)。集計条件 |
| `min_distinct` | 数 (1 以上) | 既定 `50` | (利用者, 型) の 1 日の異なる ID の数の下限 (仮の値) |
| `high_min_denied` | 数 (1 以上) | 既定 `10` | 拒否のあった ID がこれ以上で、成功が 1 つ以上あれば high |
| `exclude_templates` | 文字列 (形 `^/`) の並び | 何も外さない | 数えない型 (glob。\* は 1 区間。例 [/courses/\*])。だれでも見られる公開の画面 |
| `hourly` | 節 | 毎時の判定をしない (日次の U2 のまま) | (利用者, 型) の異なる ID の数を時の部品で読み、60 分の窓でも判定する (例 { min_distinct: 40 })。日次の U2 の代わりに流し、読む量は 1 日分 + 部品ごとの余白 (max_duration ÷ 部品の長さ。1 時間の部品で約 2%、15 分で約 7%)。書くと日の値は部品の和 (本当の数より大きくなりうる) になり、ゆっくりした試しに鈍くなる。書いた後 min_baseline_days の間は日の判定が止まる。毎時に知らせるには、毎時のプロファイルの checks にも user_id_enumeration を書く。空なら見ない。集計条件 (ADR 0164) |
| `hourly.min_distinct` | 数 (1 以上) | hourly のほかの項目を書いたら誤り (必須) | 60 分の窓の、(利用者, 型) の異なる ID の数の線。窓に掛かる部品の最大 (下限) か和 (上限) がこれ以上なら報告する |
| `hourly.new_user_min_distinct` | 数 (1 以上) | 新しい利用者にも min_distinct を当てる | 登録から new_user_within の中の利用者に当てる線 (min_distinct より小さい値)。sources のソースに request.signup があり、signup_burst.sources にも書いてあること (登録の時刻を貯まった値から読む) |
| `hourly.new_user_within` | 期間 | new_user_min_distinct を書いたら誤り (必須) | 新しい利用者とみなす、登録からの長さ (日の単位で 1d〜14d)。長いほど retention.user_ip_days が要る |
| `query_ids` | 文字列、または節の並び (5 個まで) | 数えない (クエリ signup_waf の文も変わらない) | 番号がパスでなく query にある口 (?recipient_id=42 など) を、WAF のログから送り元ごとに 60 分の窓で数える (例 [{ use: message_new, param: recipient_id, min_distinct: 20 }])。重大度は medium。signup_waf.sources が要る (その問い合わせに列を足すだけで、本数も範囲も増えない。ただし signup_waf を読む検査がほかに 1 つも動いていなければ、WAF のログ 1 日分の読みが始まる)。読むのは書いた口の、書いた名前の値だけで、値は保存も報告もしない。sources と hourly を書かなくても使える。毎時のプロファイルの checks にも user_id_enumeration を書く。集計条件 (ADR 0169) |
| `query_ids[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。signup_waf の列の名前と指摘の Key になる (小文字・数字・\_ の 1〜32 字)。WAF のログで見えるメソッドで当てる |
| `query_ids[].param` | 文字列 (形 `^[A-Za-z0-9_-]{1,64}$`) | **必須** | 番号の入る query の名前 (1 つ。大文字と小文字を区別する。例 recipient_id)。トークンやパスワードの入る名前は書かない (値が Logs Insights の結果に出て、AWS の側に残る) |
| `query_ids[].min_distinct` | 数 (2 以上) | **必須** | 60 分の窓の、(送り元, 口) の異なる値の数の線。窓に掛かる部品の最大 (下限) か和 (上限) がこれ以上なら報告する |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯 = 直近 baseline_days 日の日の値の中央値 |
| `min_baseline_days` | 整数 (1 以上) | 既定 `7` | アプリの記録のある日がこれに満たない間は判定しない |
| `factor` | 数 (0 より大きい) | 既定 `3` | 本人の平常帯の倍率 |
| `app_factor` | 数 (0 より大きい) | 既定 `2` | アプリの平常帯 (その型の、ふだんの日のいちばん多い利用者の値の中央値) の倍率 |
| `window` | 期間 | 既定 `7d` | ゆっくりした試しを見る窓 |
| `min_count_window` | 数 (1 以上) | 既定 `150` | 窓の和の下限 (仮の値) |
| `min_days` | 整数 (1〜31) | 既定 `3` | 窓の中で値のあった日の数の下限 |

## user_path_breadth

user_path_breadth (利用者ごとの触ったパスの型の多さ) の条件と閾値 (ADR 0071)。

`checks.user_path_breadth:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (チェックは何も報告しない) | 数えるソースの id (path_ids も要る)。空なら数えない。集計条件 |
| `store_min` | 整数 (1 以上) | 既定 `20` | ストアに残す利用者の日の型の数の下限。集計条件 |
| `store_top` | 整数 (1〜10000) | 既定 `200` | 日ごとに残す利用者の数 (型の多い順)。集計条件 |
| `min_templates` | 数 (1 以上) | 既定 `50` | 1 日に触った型の数の下限 (仮の値) |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯 = 直近 baseline_days 日の日の値の中央値 |
| `min_baseline_days` | 整数 (1 以上) | 既定 `7` | アプリの記録のある日がこれに満たない間は判定しない |
| `factor` | 数 (0 より大きい) | 既定 `3` | 本人の平常帯の倍率 |
| `app_factor` | 数 (0 より大きい) | 既定 `2` | アプリの平常帯の倍率 |

## rate_limited_ip

rate_limited_ip (429 の集まった IP) の条件と閾値 (ADR 0094)。

`checks.rate_limited_ip:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `statuses` | 整数 (400〜599) の並び | 既定 `[429]` | 数えるステータス (アプリの回数の制限が返すもの)。集計条件 |
| `paths` | 文字列 (形 `^/`) の並び | すべてのパスを数える | 数えるパスの接頭辞。空なら全パス。集計条件 |
| `user_sources` | 文字列の並び | ip_users を数えず、材料に添えない | 同じ IP からログインできた利用者の数 (ip_users) を数えるソースの id (request_lines で request.user_id と ip のあるもの)。空なら数えない。集計条件 |
| `ip_users_store_min` | 整数 (1 以上) | 既定 `3` | ストアに残す ip_users の下限 (人)。集計条件 |
| `ip_users_store_top` | 整数 (1〜10000) | 既定 `200` | 日ごとに残す IP の数 (ip_users の多い順)。集計条件 |
| `min_count` | 数 (1 以上) | 既定 `20` | 報告する 1 日の件数の下限 (仮の値。平常帯は持たない) |
| `shared_min_count` | 数 (1 以上) | 既定 `200` | allowlist の shared_sources (人の多い送信元) の IP の下限 (仮の値。超えたら shared_heavy) |
| `suggest_min_users` | 数 (1 以上) | 既定 `10` | ip_users がこれ以上なら suggest_shared (shared_sources の IP には付けない)、未満なら few_users (仮の値) |

## signup_burst

signup_burst (短い時間の登録の集中) の条件と閾値 (ADR 0098)。

`checks.signup_burst:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | signup の行では数えない | 登録の成功を signup の行 (request.signup) で数えるソースの id (作った ID の異なりで数える。path_sources と同じソースは書けない)。集計条件 |
| `path_sources` | 文字列の並び | パスでは数えない | 登録の成功をパス・メソッド・ステータスで数えるソースの id (http_access で ip・path・method・status を取り出すもの)。空なら読まない。集計条件 |
| `endpoints` | 文字列、または節の並び (20 個まで) | path_sources を書いたら誤り (必須) | 登録の口 (endpoints: の名前。例 [signup])。メソッドの組は 1 つ。path_sources を書いたら必須。集計条件 |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `success_statuses` | 整数 (100〜599) の並び | path_sources を書いたら誤り (必須) | 登録の成功のステータス (アプリが登録の成功に返すもの)。path_sources を書いたら必須。集計条件 |
| `window` | 期間 | 既定 `10m` | 数える窓 (分の単位、1m〜1h。1 分の箱をずらして数える)。集計条件 |
| `min_count` | 数 (2 以上) | 既定 `3` | 窓の中の登録の成功の下限 (仮の値。平常帯は持たない) |
| `shared_min_count` | 数 (2 以上) | 既定 `15` | allowlist の shared_sources (人の多い送信元) の IP の下限 (仮の値) |
| `prefix_min_count` | 数 (2 以上) | 既定 `6` | 同じ IPv4 の /24・IPv6 の /48 の束の、窓の中の登録の成功の数の下限 (2 つ以上の送り元のときだけ。medium、方法の偏り・罠の当たりが重なれば high。ADR 0106) |
| `via_baseline_days` | 整数 (1 以上) | 既定 `14` | 登録の方法 (signup の行の via) ごとの時の数の平常帯に使う過去の日数 (登録を読んだ日の、同じ時の中央値。sources のソースだけ) |
| `via_min_baseline_days` | 整数 (0 以上) | 既定 `7` | 方法の偏りの判定に要る、登録を読んだ過去の日数 |
| `via_factor` | 数 (0 より大きい) | 既定 `3` | 方法の平常帯の中央値に掛ける倍率 |
| `via_min_count` | 数 (0 以上) | 既定 `10` | 方法の平常帯の下限 (時の数がこれ以下なら鳴らさない) |
| `total_surge` | 節 | 全体の増えを見ない | 登録の全体の急な増え (ADR 0176)。窓の数が min_count 以上で、平常 (同じ時刻の直近 14 日の中央値と、同じ曜日・同じ時刻の 4 週の中央値の大きいほう) の factor 倍を超えたら medium。login_signup_stop.signup_sources にも書いたソースだけを見る (読む量は増えない)。例 { window: 1h, factor: 3, min_count: 30 } |
| `total_surge.window` | 期間 | **必須** | 登録の全体の数を足す窓 (1 時間の単位で 1h〜24h)。読む単位 (1 時間か 15 分) ずつずらして数える |
| `total_surge.factor` | 数 (1 より大きく、1000 以下) | **必須** | 平常に掛ける倍率。窓の数がこれを超え、min_count 以上なら知らせる |
| `total_surge.min_count` | 数 (2〜1e+06) | **必須** | 窓の数の下限。平常が 0 に近いソースでは、この数だけで決まる |
| `total_surge.countries` | 文字列 (形 `^[A-Z]{2}$`) の並び (50 個まで) | 国外の割合を出さない | ふだんの国 (2 文字の大文字。例 [JP])。書けば、増えた窓の登録のうち、これ以外の国からの数と割合を指摘に添える (知らせるかどうかは変わらない。ip_orgs が要る。ADR 0179)。作った ID と送り元を残すソース (sources に書き、signup_waf_risk.labels か user_id_enumeration.hourly.new_user_min_distinct も書いたもの) だけで、ほかは「分からない」と出す |
| `ja4_min_count` | 数 (2 以上) | 既定 `5` | 同じ TLS の指紋 (JA4) の作成の POST の、窓の中の数の下限 (signup_waf を書いたときだけ。medium。ADR 0106) |
| `ja4_min_ips` | 数 (2 以上) | 既定 `3` | JA4 の束ねに要る、その窓の異なる送り元の数 |
| `ja4_common_share` | 数 (0 より大きく、1 以下) | 既定 `0.05` | 束ねない JA4 の、平常の作成の POST に占める割合 (これ以上はふつうのブラウザとみなす) |
| `ja4_baseline_days` | 整数 (1 以上) | 既定 `14` | JA4 の平常の割合に使う過去の日数 (signup_waf を読んだ日だけ) |
| `ja4_min_baseline_days` | 整数 (0 以上) | 既定 `7` | JA4 の束ねの判定に要る、signup_waf を読んだ過去の日数 |

## endpoint_denied_spike

endpoint_denied_spike (入口の束ごとの拒否の急増) の条件と閾値 (ADR 0112)。

`checks.endpoint_denied_spike:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 読まない | 入口の束ごとの拒否を数えるソースの id (http_access で ip・path・method・status を取り出すもの。束ごとに 1 つのソースを勧める)。空なら読まない。集計条件 |
| `statuses` | 整数 (400〜499) の並び | sources と groups を書いたら誤り (必須) | 数える拒否のステータス (400〜499。404 と 429 は書けない。alb_access はターゲットのステータスで数える)。集計条件。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `[400, 401, 403, 422]` |
| `endpoints` | 文字列、または節の並び (8 個まで) | 読まない | 拒否を数える口の行 (口か束の名前。例 [login, password_reset])。名前ごとに数える。束は 1 つにまとめて数える。8 行まで、パスは行ごとに 10 個まで。パスが重なる行は、先に書いた行に入れる (広い口は下に書く)。1 行に、メソッドの違う口や any_extension の口も入れられる。endpoint_error_spike も同じ行で数える。行に出した名前の平常帯は 0 から貯まる。集計条件 |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `baseline_days` | 整数 (1〜60) | 既定 `14` | 平常帯 (同じ UTC の時の最大) に使う過去の日数。超えた印を作り直すのに 2 倍の日を読む (retention.metrics は 2 × baseline_days + 2 日以上) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 判定に要る、クエリ B を読んだ過去の日数 |
| `min_count` | 数 (1 以上) | 既定 `30` | 60 分の窓の件数の下限 (これと平常帯の band_factor 倍の両方以上で medium) |
| `band_factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の件数 (1 で下支え) に掛ける倍率 |
| `min_sources` | 数 (1 以上) | 既定 `20` | 窓の異なる送り元の数の下限 (medium に加え、これと平常帯の sources_factor 倍の両方以上で high) |
| `sources_factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の送り元の数 (1 で下支え) に掛ける倍率 |
| `min_day_count` | 数 (1 以上) | 既定 `100` | 日の件数の下限 (これ以上かつ平常の日の中央値の day_factor 倍を超えたら medium) |
| `day_factor` | 数 (0 より大きい) | 既定 `2` | 平常の日の件数の中央値に掛ける倍率 |

## endpoint_error_spike

endpoint_error_spike (入口の束ごとの 5xx の急増) の条件と閾値 (ADR 0145)。

`checks.endpoint_error_spike:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `error_statuses` | 整数 (500〜599) の並び | 読まない・判定しない | 数える失敗のステータス (500〜599。例 [500, 502, 503, 504])。ソースと束は endpoint_denied_spike の sources・groups を使う (無ければ誤り)。空なら読まない。集計条件 |
| `alb_own_errors` | 真偽値 | 数えない | alb_access のソースで、ターゲットに届いていない 502・503・504 (ALB 自身の応答) も数えるか。ほかの形式では何も変わらない。集計条件 |
| `baseline_days` | 整数 (1〜60) | 既定 `14` | 平常帯 (同じ UTC の時の最大) に使う過去の日数。超えた印を作り直すのに 2 倍の日を読む (retention.metrics は 2 × baseline_days + 2 日以上) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 判定に要る、5xx を数えてクエリ B を読んだ過去の日数 (新しい種類の判定にも要る) |
| `min_count` | 数 (1 以上) | 既定 `30` | 60 分の窓の件数の下限 (これと平常帯の band_factor 倍の両方以上で medium) |
| `band_factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の件数 (1 で下支え) に掛ける倍率 |
| `min_sources` | 数 (1 以上) | 既定 `20` | 窓の異なる送り元の数の下限 (medium に加え、これと平常帯の sources_factor 倍の両方以上で high。多くの利用者に及ぶ失敗) |
| `sources_factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の送り元の数 (1 で下支え) に掛ける倍率 |
| `min_day_count` | 数 (1 以上) | 既定 `100` | 日の件数の下限 (これ以上かつ平常の日の中央値の day_factor 倍を超えたら medium) |
| `day_factor` | 数 (0 より大きい) | 既定 `2` | 平常の日の件数の中央値に掛ける倍率 |
| `new_status_min_count` | 数 (1 以上) | 既定 `5` | 新しい種類 (平常帯の日に 1 度も出ていない 5xx のステータス) の、60 分の窓の件数の下限 (medium) |
| `endpoints` | 文字列、または節の並び (8 個まで) | 上書きしない | 口ごとの上書き (例 [{ use: signup, min_count: 1, severity: high }])。use は endpoint_denied_spike.endpoints の行に書いた名前。min_count と severity の少なくとも 1 つ。普段の件数を数えてから書く |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | endpoint_denied_spike.endpoints の行に書いた名前 (口か束) |
| `endpoints[].min_count` | 数 (1 以上) | 全体の min_count | この行の 60 分の窓の件数の下限。書いた行では平常帯の 1 の下支えを外す (平常帯が 0 なら、この件数だけで鳴る) |
| `endpoints[].severity` | `medium` / `high` | 件数だけなら medium、送り元の数も超えれば high | この行の窓の件数が条件を満たしたときの重大度 (medium・high)。送り元の数を問わない |
| `merge_min_groups` | 整数 (2 以上) | 既定 `3` | 同じソースの同じ 60 分の窓で、これ以上の束が超えたら 1 つの finding にまとめる |

## user_inactive_access

user_inactive_access (有効でない利用者の身元で来た要求) の条件 (ADR 0098)。

`checks.user_inactive_access:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 読まない | 有効でない利用者の要求を数えるソースの id (request_lines で request.user_id に user_state を書いたもの)。空なら読まない。集計条件 |
| `states` | 文字列 (形 `^[a-z_]{1,32}$`) の並び | sources を書いたら誤り (必須) | 有効でない状態 (アプリが state= に出す値)。通った要求は critical、すべて拒まれたら medium。案の値。アプリの値に合わせる。集計条件。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `[withdrawn, suspended, deleted]` |
| `ignore_states` | 文字列 (形 `^[a-z_]{1,32}$`) の並び | states に無い状態はすべて unknown_state になる | 数えるだけの状態 (アプリが通す作りの状態。例 [unconfirmed])。states にもここにも無い値は unknown_state (medium)。集計条件 |
| `dormant_days` | 整数 (1〜365) | 既定 `90` | 休眠 (印 D) の日数。前回の活動の日がこれより前か、記録が無い利用者。D だけでは報告せず、数を coverage に出す。user_last_seen の始まりから、この日数が過ぎるまでは分からない。集計条件 |
| `reset_window` | 期間 | 既定 `1h` | 再設定の後の利用 (印 R) と、認証の行なしの復帰 (印 N) の窓 (5m〜24h)。R と強い印 1 つか弱い印 2 つで high・弱い印 1 つで medium、N と D と強い X で high (ADR 0107)。集計条件 |
| `return_gap` | 期間 | 既定 `24h` | 印 N の「間を空けて」(日の単位。1d〜dormant_days)。前の活動の日がその日 − 1 日 − この日数より前で、戻った最初の要求の前の reset_window に auth の成功が無い。集計条件 |
| `suspect_ip_reasons` | `waf_block` / `probe` / `sign_in_failure` の並び | 怪しい IP の一覧を印 X に使わない | 怪しい送り元 (印 X) に使う、怪しい IP の一覧 (ip_list) の理由。ip_list.reasons に書いたものだけ。空なら使わない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `[waf_block, probe, sign_in_failure]` |
| `cloud_ranges` | 真偽値 | クラウドの範囲を印 X に使わない | 怪しい送り元 (印 X) にクラウドの事業者の範囲 (ip_ranges) を使う。ip_ranges が無ければ使わない (coverage に出す)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `true` |
| `relay_ranges` | 真偽値 | 中継の出口も、ほかの IP と同じに扱う | 中継の出口 (ip_ranges の icloud_relay) を、怪しい送り元 (印 X) の ip_list・cloud の理由にしない (共有の出口。外した理由は data の relay に残す)。中継の一覧が無ければ何もしない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `true` |
| `strong_ip_reasons` | `waf_block` / `probe` / `sign_in_failure` の並び | 一覧の理由はすべて弱い X にする | suspect_ip_reasons のうち強い X にする理由 (攻撃の一覧の送り元。中継・共有の送り元なら弱い)。ほかの理由は弱い X。R と強い印 1 つ、または弱い印 2 つで high、弱い印 1 つは medium (ADR 0107)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `[waf_block, probe]` |
| `anonymous` | 真偽値 | 匿名のネットワークの出口は弱い X にする | 匿名のネットワークの出口 (ip_ranges の tor_exit) を強い X にする。false なら弱い X。一覧が無ければ使わない (coverage に出す)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `true` |
| `passed_exempt` | 文字列、または節の並び (10 個まで) | どの入口も除外しない | その状態の利用者にもアプリが通す口 (サインアウト・版の確認など。例 [{ use: sign_out, states: [suspended] }])。当たって通った要求は passed に数えない。states は必須。any_extension の口と、メソッドを書かない口は使えない (広げると見逃す)。集計条件 |
| `passed_exempt[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前 |
| `passed_exempt[].states` | 文字列 (形 `^[a-z_]{1,32}$`) の並び | **必須** | この入口を通してよい状態。user_inactive_access.states に書いたもの |
| `flow` | 節 | 再設定の流れを見ない (本人の形・no_link・update_repeat を決めない) | 再設定の流れの入口 (sources と、request・link・update の段ごとの [{ method, path }]、window、link_window、max_update_attempts)。書けば本人の形 (同じ送り元のまとまりから申し込み → リンク → 更新が窓の中に順に) で弱い X を 1 段下げ、no_link・update_repeat を強い印にする。画面と API の両方の経路を書く。update の行は after_reset と同じく methods と any_extension も書ける。link_window (申し込みとリンクを遡る窓。書かなければ window と同じ) は再設定トークンの有効時間に合わせる。書かなければ見ない。集計条件 (ADR 0107・0113・0124) |
| `flow.sources` | 文字列の並び | flow のほかの項目を書いたら誤り (必須) | 段の数を数えるソースの id (ip・path・method・status を取り出すもの) |
| `flow.request` | 文字列、または節の並び (20 個まで) | flow のほかの項目を書いたら誤り (必須) | 再設定の申し込みの口 (口か束の名前)。画面と API の両方を書く。any_extension の口は使えない |
| `flow.request[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `flow.link` | 文字列、または節の並び (20 個まで) | flow のほかの項目を書いたら誤り (必須) | メールのリンクを開く口。any_extension の口は使えない |
| `flow.link[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `flow.update` | 文字列、または節の並び (20 個まで) | flow のほかの項目を書いたら誤り (必須) | 新しいパスワードを送る口 |
| `flow.update[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `flow.window` | 期間 | flow のほかの項目を書いたら誤り (必須) | 再設定の成功の前に update を数える窓 (分の単位で 1m〜1h。例 15m) |
| `flow.link_window` | 期間 | window と同じ | 再設定の成功の前に request と link を遡って探す窓 (分の単位で window〜24h)。再設定トークンの有効時間に合わせる (ADR 0113) |
| `flow.link_elsewhere_window` | 期間 | 見ない (no_link のまま) | 同じまとまりにリンクが無いとき、別のまとまりの申し込みとリンクの対を探す窓 (分の単位で 1m〜15m、link_window 以下)。見つかれば no_link の代わりに弱い link_elsewhere (ADR 0134) |
| `flow.max_update_attempts` | 整数 (1〜100) | flow のほかの項目を書いたら誤り (必須) | 窓の中の update がこの数以上なら update_repeat (強い印) |
| `after_reset` | 節 | 再設定の後の書き込みを数えない | 再設定の後 reset_window の中に数える書き込みの入口 (outbound・email_change・password_change・link_change・account_update・payout_change・account_close ごとの [{ method, path }])。account_update は名前・メール・パスワードなどを 1 つの入口で更新するアプリ用で、項目を問わない (アカウントの変更として扱う)。通った要求は印 sensitive_after (強い。本人の形の再設定なら弱い、ただし別のまとまりからのアカウントの変更は強いまま。ADR 0115)。件数と種類だけを data に出す。書いた種類だけ数える。PUT と PATCH の両方を受ける入口は methods: [PUT, PATCH]、/account.json も同じ処理に届くアプリ (Rails など) は any_extension: true を行に足す (例 { methods: [PUT, PATCH], path: /account, any_extension: true })。集計条件 (ADR 0107・0124) |
| `after_reset.outbound` | 文字列、または節の並び (20 個まで) | この種類を数えない | 他人に届く書き込み (メッセージの送信など) の口 |
| `after_reset.outbound[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `after_reset.email_change` | 文字列、または節の並び (20 個まで) | この種類を数えない | メールアドレスの変更の口 |
| `after_reset.email_change[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `after_reset.password_change` | 文字列、または節の並び (20 個まで) | この種類を数えない | パスワードの変更の口 |
| `after_reset.password_change[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `after_reset.link_change` | 文字列、または節の並び (20 個まで) | この種類を数えない | 外部の ID の連携の付け外しの口 |
| `after_reset.link_change[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `after_reset.account_update` | 文字列、または節の並び (20 個まで) | この種類を数えない | 名前・メール・パスワードなどを 1 つの口で更新するアプリの、アカウントの情報の更新の口 (項目を問わない) |
| `after_reset.account_update[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `after_reset.payout_change` | 文字列、または節の並び (20 個まで) | この種類を数えない | お金の受け取り先 (振込先の口座など) の変更の口。アカウントの変更として扱う |
| `after_reset.payout_change[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `after_reset.account_close` | 文字列、または節の並び (20 個まで) | この種類を数えない | 退会 (アカウントを閉じる手続き) の口。アカウントの変更とは別に扱う (ADR 0150) |
| `after_reset.account_close[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `relogin` | 節 | 入り直しの後も下げない (critical のまま) | 自動でロックされた本人が、ロック中に外部の ID の連携で入り直した後の通った要求を、critical から medium に下げる条件 (例 { states: [locked], via: [oauth], window: 1h })。同じ利用者・同じ IP の auth の成功の後 window の中だけ。via は oauth だけ。前の 24h に after_reset.link_change の要求があれば下げないので、link_change も書く。空なら下げない。集計条件 (ADR 0123) |
| `relogin.states` | 文字列 (形 `^[a-z_]{1,32}$`) の並び | relogin のほかの項目を書いたら誤り (必須) | 下げてよい状態 (例 [locked])。user_inactive_access.states に書いたもの |
| `relogin.via` | `oauth` の並び | relogin のほかの項目を書いたら誤り (必須) | 入り直しと認めるログインの手段。oauth だけ |
| `relogin.window` | 期間 | relogin のほかの項目を書いたら誤り (必須) | ログインの成功の後、入り直しの後と数える窓 (分の単位で 5m〜24h) |
| `contention` | 節 | 再設定を印の強弱で見る (今までの見方) | 再設定の成功の後 24 時間を、アカウントの取り合い (別の場所からの、同じ利用者のログインの失敗か別の再設定) と、別の場所からのアカウントの変更で見る (例 { ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 })。取り合いと変更か退会、または別の場所からの変更で high、取り合いと送信だけで medium。ほかの再設定は 1 件ずつ出さず、日次の coverage に件数と一覧を出す。after_reset にアカウントの変更の入口が 1 つは要る。書かなければ今までの見方。集計条件 (ADR 0150) |
| `contention.ipv4_prefix` | 整数 (8〜32) | contention のほかの項目を書いたら誤り (必須) | 別の場所とみなす IPv4 のまとまりの長さ (例 16。16 なら /16 が違えば別の場所) |
| `contention.ipv6_prefix` | 整数 (16〜64) | contention のほかの項目を書いたら誤り (必須) | 別の場所とみなす IPv6 のまとまりの長さ (例 48。32 にすると粗くなる) |
| `contention.surge_baseline_days` | 整数 (1〜14) | contention のほかの項目を書いたら誤り (必須) | no_link・update_repeat の数を比べる過去の日数 (例 7) |
| `contention.surge_min_baseline_days` | 整数 (1〜14) | contention のほかの項目を書いたら誤り (必須) | 比べるのに要る、全部の時を読めた過去の日数 (例 5)。足りない間は知らせず、分からないと注記する |
| `contention.surge_factor` | 整数 (1〜100) | contention のほかの項目を書いたら誤り (必須) | 過去の日の最大のこの倍以上で medium を 1 件出す (例 3) |
| `contention.surge_min` | 整数 (1〜100000) | contention のほかの項目を書いたら誤り (必須) | 急増とみなす数の下限 (例 5) |

## user_multi_source

user_multi_source (同じ利用者が 1 時間に多数の送り元から使われた) の条件と閾値 (ADR 0099)。

`checks.user_multi_source:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 読まない | 同じ利用者の送り元を数えるソースの id (request_lines で request.user_id に user_state を書いたもの)。空なら読まない。集計条件 |
| `high_wide` | 整数 (3〜64) | 既定 `5` | 1 時間の広い送り元 (/16・/32) がこれ以上で high (1 つのアプリの実データで、正規の利用者は 4 日で計 2 人。ほかのアプリでは日の値 multi_source_dist で見直す) |
| `critical_wide` | 整数 (3〜64) | 既定 `4` | これ以上で、id に印 (state・作ってから new_within 以内・user_inactive_access の R・N・D) があれば critical (3〜high_wide) |
| `new_within` | 期間 | 既定 `24h` | 作ったばかりの id (登録の時刻からの長さ。1h〜7d)。集計条件 |
| `relay_ranges` | 真偽値 | 中継の出口をまとめず、1 つずつの送り元として数える | 同じ中継の事業者の出口 (ip_ranges の icloud_relay) を、まとめて 1 つの広い送り元として数える (data の relay_sources)。中継の一覧が無ければ何もしない (coverage に出す)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `true` |
| `high_countries` | 整数 (2〜64) | 国と組織で絞らない (high_wide 以上はすべて high) | high_wide 以上を high にするのを、クラウド・Tor の出口があるか、国がこれ以上のときに絞る (ほかは medium。組織と国の表 ip_orgs と ip_ranges が要る。材料が欠けたら high のまま)。high_orgs と一緒に書く。消せば絞らない。2〜64。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `3` |
| `high_orgs` | 整数 (3〜64) | 国と組織で絞らない (high_wide 以上はすべて high) | 1 時間の送り元の組織 (会社名) がこれ以上で high (広い送り元が high_wide 未満でも)。high_countries と一緒に書く。3〜64。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `8` |
| `high_hosting` | 真偽値 | ホスティングの事業者を見ない | high_wide 以上で、ホスティング (VPS・レンタルサーバー) の事業者の IP を 1 つでも含めば high に残す (arata に埋め込んだ AS 番号の一覧。high_countries・high_orgs と一緒のときだけ書ける)。消せば見ない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `true` |
| `origin_max_age` | 期間 | 既定 `62d` | 組織と国の表の月の 1 日 (と Tor の一覧を取った日) からの期限。過ぎたら絞らず、今までの判定 (high) に戻す。31d〜92d |
| `benign_writes` | 文字列、または節の並び (20 個まで) | 下げない | 正規の一括の作業の書き込みの口 (endpoints: か endpoint_groups: の名前。例 [schedule_create])。印が N だけで、重なりが会社の数だけの critical を、その日の通った書き込みがこの口だけのときに high に下げる。会話・決済など、乗っ取った人が使う口は書かない。sources は 1 つだけで、write_repeat・user_inactive_access.after_reset・high_hosting が要る。パスはふつうの語と :id だけ |
| `benign_writes[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |

## trap_hit

trap_hit (アプリの罠に当たった送り元) の条件 (ADR 0106)。

`checks.trap_hit:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 読まない | 罠の当たりの行 (request.trap) を読むソースの id (request_lines で request.user_id と request.trap を書いたもの)。空なら読まない。集計条件 |
| `names` | 文字列 (形 `^[a-z0-9_-]{1,64}$`) の並び (50 個まで) | 形に合う罠を全部数える | 数える罠の名前 (小文字・数字・\_・- の 64 文字まで。50 個まで)。空なら形に合う全部 |
| `waf_paths` | 文字列 (形 `^/[A-Za-z0-9/_.~%:@*-]{0,200}$`) の並び (20 個まで) | 送り元の JA4 を引かない | 罠の入口のパス (glob の全体一致・大小文字を問わない。メソッドは問わない)。signup_waf で送り元の JA4 を引く。signup_waf.sources が要る |

## dest_fanout

dest_fanout (送り元ごとの宛先の数) の条件と閾値 (ADR 0117)。

`checks.dest_fanout:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 読まない | 送り元ごとの宛先の数を数えるソースの id (request_lines で request.dest を書き、ip を取り出すもの)。空なら読まない。宛先の値は部品の行にだけ残す。集計条件 (ADR 0117。arata help ai dest) |
| `ops` | 文字列 (形 `^[a-z_]{1,32}$`) の並び (16 個まで) | sources を書いたら誤り (必須) | 数える入口 (アプリの dest の行の op。例 [reset_request, confirm_resend, login_failure]。小文字と \_ の 32 文字まで、16 まで)。sources を書いたら要る。集計条件 |
| `min_dests` | 数 (2〜10000) | 既定 `3` | IP の 60 分の窓の宛先の数がこれ以上で medium (ふつうの送り元は 2 まで。案の値) |
| `high_dests` | 数 (2〜10000) | 既定 `6` | IP の窓の宛先の数がこれ以上で high |
| `group_min_dests` | 数 (2〜10000) | 既定 `8` | まとまり (IPv4 の /24・IPv6 の /64。窓の IP が 2 つ以上) の宛先の数がこれ以上で medium (携帯の網は多くの利用者が同じ /24 にいるので高めに)。中継の出口・shared_sources はまとまりに入れない |
| `shared_min_dests` | 数 (2〜10000) | 既定 `15` | shared_sources (人の多い送信元) の IP の下限 (medium。上げない) |
| `strong_ip_reasons` | `waf_block` / `probe` / `sign_in_failure` の並び | 怪しい IP の一覧では上げない | min_dests 以上の IP を high に上げる、怪しい IP の一覧 (ip_list) の理由。ip_list.reasons に書いたものだけ。空なら使わない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `[waf_block, probe]` |
| `anonymous` | 真偽値 | 匿名のネットワークの出口でも上げない | 匿名のネットワークの出口 (ip_ranges の tor_exit) の min_dests 以上の IP を high に上げる。中継の出口は上げない。一覧が無ければ使わない (coverage に出す)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `true` |

## account_suspension

account_suspension (凍結の急増) と account_suspension_open (解除されないまま残る凍結) の条件と閾値 (ADR 0106)。

`checks.account_suspension:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 判定しない | 凍結を判定するソースの id (request_lines で request.suspension を書いたもの)。空なら判定しない (行の読み取りは request.suspension で決まる) |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯に使う過去の日数 (凍結の行を読んだ日だけ。同じ時の値の中央値) |
| `factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の中央値に掛ける倍率 |
| `min_count` | 数 (0 以上) | 既定 `5` | 平常帯の下限 (時の凍結の数がこれ以下なら鳴らさない) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 急増の判定に要る、凍結の行を読んだ過去の日数 (満たない間は coverage.notes に残りの日数) |
| `api_key_min_count` | 数 (1 以上) | 既定 `20` | 直近 baseline_days に凍結の無い API の鍵の、日の凍結の数の下限 (これ以上で high) |
| `open_days` | 整数 (1 以上) | 既定 `30` | account_suspension_open が数える、凍結から解除されないまま過ぎた日数 |
| `max_open` | 節 | 中の項目による | account_suspension_open の、by の種類ごとの上限 (超えたら報告する。other は知らない種類) |
| `max_open.admin` | 整数 (0 以上) | 既定 `50` | 管理者による凍結の、残ってよい数 |
| `max_open.api_key` | 整数 (0 以上) | 既定 `50` | API の鍵による凍結の、残ってよい数 |
| `max_open.other` | 整数 (0 以上) | 既定 `50` | 知らない種類による凍結の、残ってよい数 |
| `max_open.system` | 整数 (0 以上) | 既定 `200` | アプリの自動の凍結の、残ってよい数 |

## client_mismatch

client_mismatch (TLS の指紋と User-Agent の名乗りの食い違い) の条件と閾値 (ADR 0100)。

`checks.client_mismatch:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 読まない | JA4 と UA の名乗りを数える wafv2 のソースの id。空なら読まない。集計条件 |
| `families` | 節の並び (8 個まで) | 何もしない | 名乗りの系統 (8 つまで。例 [{ name: app_ios, kind: app, claim: 'ExampleApp/[^ ]\* \\([^)]\*ios', shape: '&lt;UA の全体の正規表現&gt;', ja4: [&lt;本物のアプリの JA4&gt;] }, { name: browser, kind: browser, claim: 'Mozilla/5\\.0 ' }])。空なら何もしない。選び方は playbook。集計条件 |
| `families[].name` | 文字列 (形 `^[a-z][a-z0-9_]{0,31}$`) | **必須** | 系統の名前 (小文字で始まる小文字・数字・\_ の 32 文字まで) |
| `families[].kind` | `app` / `browser` | **必須** | app は本物のアプリ (shape と ja4 も必須)、browser はブラウザ (claim だけ) |
| `families[].claim` | 文字列 | **必須** | この系統を名乗る User-Agent の、頭からの正規表現 (RE2。/ はそのまま書く。" と名前付きキャプチャは書けない) |
| `families[].shape` | 文字列 | kind: app では誤り (必須) | 本物のアプリの User-Agent の全体の正規表現 (RE2)。kind: app だけ |
| `families[].ja4` | 文字列の並び | kind: app では誤り (必須) | 本物のアプリの JA4。全体、a 部と b 部 (&lt;a&gt;\_&lt;b&gt;)、b 部だけ ('\*\_&lt;b&gt;') のどれかで書く。kind: app だけ |
| `min_count` | 整数 (1 以上) | 既定 `20` | 1 時間の束 (系統, JA4 の a 部と b 部) の件数の下限。これより少ない束は判定しない (仮の値。日の値 client_mix_hour で見直す) |
| `max_ip_lookups` | 整数 (1〜24) | 既定 `6` | 止める案の IP を知るために WAF のログを 1 時間分引き直す、1 日・1 ソースの回数の上限 (1〜24。high を先に。仮の値)。集計条件 |
| `baseline_days` | 整数 (1〜90) | 既定 `14` | ブラウザの束が常連か (前の日に 1 時間 min_count 以上の時があったか) を見る日数。常連は low、新顔は medium |
| `min_baseline_days` | 整数 (1〜90) | 既定 `7` | 常連かを決めるのに要る、記録のある前の日の数。足りない間のブラウザの束は low |
| `exclude_waf_labels` | 文字列 (形 `^[0-9A-Za-z_:-]+$`) の並び (20 個まで) | ラベルでは外さない | ブラウザの束 (B) から外す要求の WAF のラベル (完全な名前。例 [awswaf:managed:aws:bot-control:bot:verified]。Bot Control の検証済みのボット)。外した数は client_mix_excluded に残る。空なら外さない。集計条件 |
| `exclude_waf_rules` | 文字列 (形 `^[0-9A-Za-z_-]+$`) の並び (20 個まで) | 規則では外さない | ブラウザの束 (B) から外す要求を終わらせた WAF の規則の名前 (terminatingRuleId。例 [allow-good-bots])。空なら外さない。集計条件 |

## waf_managed_labels

WAF のマネージドのルールグループのラベルの件数を記録する条件 (ADR 0106)。チェックではない。

`checks.waf_managed_labels:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない | マネージドのルールグループのラベルの件数を数える wafv2 のソースの id。空なら数えない (クエリは今の形のまま)。チェックではない (日の値 waf_label と coverage の waf_labels。ADR 0106)。集計条件 |
| `labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (60 個まで) | 数えない | 数えるラベルの完全な名前 (awswaf: から。60 個まで)。雛形は ATP と ACFP の推奨 (入れていないグループのラベルは 0 のまま)。CloudFront の WebACL なら応答の検査のラベル (…:failed_login_response:high など) も足せる。集計条件。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `[awswaf:managed:aws:atp:signal:credential_compromised, awswaf:managed:aws:atp:signal:missing_credential, awswaf:managed:aws:atp:aggregate:volumetric:session:creation:low, awswaf:managed:aws:atp:aggregate:attribute:compromised_credentials, awswaf:managed:aws:atp:aggregate:attribute:username_traversal, awswaf:managed:aws:atp:aggregate:attribute:password_traversal, awswaf:managed:aws:atp:aggregate:volumetric:ip:high, awswaf:managed:aws:atp:aggregate:volumetric:session, awswaf:managed:aws:atp:aggregate:volumetric:session:token_reuse:ip, awswaf:managed:aws:acfp:signal:registration_page, awswaf:managed:aws:acfp:signal:creation_page, awswaf:managed:aws:acfp:signal:missing_credential, awswaf:managed:aws:acfp:risk_score:high, awswaf:managed:aws:acfp:risk_score:medium, awswaf:managed:aws:acfp:signal:automated_browser, awswaf:managed:aws:acfp:signal:browser_inconsistency, awswaf:managed:aws:acfp:signal:credential_compromised, awswaf:managed:aws:acfp:aggregate:volumetric:ip:creation:high, awswaf:managed:aws:acfp:aggregate:volumetric:session:creation:high, awswaf:managed:aws:acfp:aggregate:volumetric:session:creation:token_reuse:ip, awswaf:managed:aws:acfp:aggregate:attribute:username_traversal:creation:high]` |
| `missing_credential_share` | 数 (0 より大きく、1 以下) | 既定 `0.95` | 守りの設定のずれ: 名前空間 (ATP・ACFP) の要求のうち missing_credential の付いた割合がこれ以上の日に、doctor の warn と waf_review の observation (label_config_drift)。割合は coverage に毎回出る |
| `missing_credential_min` | 数 (1 以上) | 既定 `20` | 割合を見る分母 (ATP はどれかの ATP のラベルが付いた要求、ACFP は signal:creation_page の要求) の下限 |

## waf_label_spike

waf_label_spike (WAF のラベルの時の数の急増) の条件と閾値 (ADR 0106)。

`checks.waf_label_spike:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (60 個まで) | 判定しない | 急増を見るラベル (waf_managed_labels.labels の部分集合。例 ACFP の risk_score:high・signal:automated_browser、ATP の aggregate:volumetric:ip:high)。空なら判定しない |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常帯に使う過去の日数 (ソースを読んだ日のうち、ラベルの名前空間が初めて付いた日以後だけ) |
| `factor` | 数 (0 より大きい) | 既定 `3` | 平常帯の中央値に掛ける倍率 |
| `min_count` | 数 (0 以上) | 既定 `20` | 平常帯の下限 (時の数がこれ以下なら鳴らさない) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 急増の判定に要る、平常帯に数える過去の日数 |

## waf_rule_shift

waf_rule_shift (WAF の終了ルールごとの時の数の増え・減り) の条件と閾値 (ADR 0141)。

`checks.waf_rule_shift:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `rules` | 節の並び (100 個まで) | 判定しない | 見る終了ルール (例 [{ rule: block-example, direction: drop, severity: high }])。direction は rise (増え)・drop (減り)・both、severity は medium・high (必ず書く)、since は任意の日付 (わざと変えたルールの平常を、その日から数え直す)。同じルールを、向きを変えて複数の行に書ける。collect: hourly の wafv2 のソースが要る。空なら判定しない |
| `rules[].rule` | 文字列 (形 `^[0-9A-Za-z_-]{1,128}$`) | **必須** | 終了ルールの名前 (terminatingRuleId)。ルールグループで止めるなら、WebACL に置いたグループの名前。既定の action は Default_Action |
| `rules[].direction` | 文字列 | **必須** | 見る向き。rise (増え)・drop (減り)・both (両方) |
| `rules[].severity` | 文字列 | **必須** | 報告の重大度 (medium・high)。上げも下げもしない |
| `rules[].since` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | 記録のある日をすべて数える | 平常を数え直す始まりの日 (UTC。YYYY-MM-DD)。この日より前の日は平常に数えない。わざと変えたルールに書く |
| `baseline_days` | 整数 (1 以上) | 既定 `14` | 平常に使う過去の日数 (その時を読み終えた日だけを数える) |
| `factor` | 数 (0 より大きい) | 既定 `3` | 増え: 時の数が、平常の中央値のこの倍 (下限 min_count) を超えたら報告 |
| `min_count` | 数 (0 以上) | 既定 `20` | 増えのしきい値の下限 (時の数がこれ以下なら鳴らさない) |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 判定に要る、平常に数える過去の日数 |
| `drop_ratio` | 数 (0 より大きく、1 より小さい) | 既定 `0.2` | 減り: 時の数が、平常の中央値のこの割合以下なら報告 |
| `drop_min_median` | 数 (1 以上) | 既定 `20` | 減りを見る、平常の中央値の下限 (ふだんからこれより少ない時は、減りを判定しない) |

## waf_rule_expect

waf_rule_expect (WAF のルールが、想定と違う物を止めた・止めるはずの物を通した) の条件 (ADR 0178)。

`checks.waf_rule_expect:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `window` | 期間 | 誤り (rules か must_stop を書いたら必須) | 数を足す窓の長さ (1h〜24h。1 時間の単位)。1 時間ごとに、その時で終わる窓の数を線と比べる |
| `rules` | 節の並び (20 個まで) | 巻き添えを見ない | ルールが止めてよい形 (例 [{ rule: block-tool-example, may_stop: { methods: [GET, HEAD], countries_not: [JP] }, min_count: 5, severity: high }])。このルールが止めた・CAPTCHA や Challenge を出した要求のうち、may_stop に当たらない物が min_count 以上なら知らせる |
| `rules[].rule` | 文字列 (形 `^[0-9A-Za-z_-]{1,128}$`) | **必須** | 終了ルールの名前 (terminatingRuleId)。ルールグループなら、WebACL に置いたグループの名前。1 つのルールに 1 行 |
| `rules[].may_stop` | 節 | **必須** | 止めてよい形。書いた項目の全部に当たった要求だけを想定の内とする |
| `rules[].may_stop.methods` | 文字列 (形 `^[A-Z]{1,16}$`) の並び (20 個まで) | メソッドを問わない | HTTP メソッド (大文字。例 [GET, HEAD]) |
| `rules[].may_stop.countries` | 文字列 (形 `^[A-Z]{2}$`) の並び (20 個まで) | 国を問わない | WAF のログの国 (httpRequest.country。2 文字の大文字) がこのどれか |
| `rules[].may_stop.countries_not` | 文字列 (形 `^[A-Z]{2}$`) の並び (20 個まで) | 国を問わない | 国がこのどれでもない (例 [JP] で国外)。国の分からない要求は当たらない。countries と一緒には書けない |
| `rules[].may_stop.endpoints` | 文字列、または文字列の並び | 口を問わない | 口 (endpoints:) か束 (endpoint_groups:) の名前のどれか。WAF のログのメソッド (methods と front_methods) とパスで当てる |
| `rules[].may_stop.ja4` | 文字列の並び (20 個まで) | JA4 を問わない | JA4 のどれか。全体、a 部と b 部 (&lt;a&gt;\_&lt;b&gt;)、b 部だけ ('\*\_&lt;b&gt;') のどれかで書く |
| `rules[].may_stop.clients` | 文字列 (形 `^[a-z][a-z0-9_]{0,31}$`) の並び (20 個まで) | User-Agent を問わない | User-Agent の名乗りのどれか (client_mismatch.families の名前。claim で当てる。本物かは見ない) |
| `rules[].may_stop.labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (20 個まで) | ラベルを問わない | WAF のラベルの完全な名前 (awswaf: から) のどれかが付いている |
| `rules[].min_count` | 整数 (1 以上) | **必須** | 窓の中の、想定の外の要求がこの数以上なら知らせる |
| `rules[].severity` | 文字列 | **必須** | 報告の重大度 (medium・high)。上げも下げもしない |
| `rules[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | いつまでも見る | この行を見る最後の日 (UTC。YYYY-MM-DD)。過ぎた行は判定せず、coverage の注記に出す |
| `must_stop` | 節の並び (20 個まで) | すり抜けを見ない | 通ってはいけない形 (例 [{ name: tool-a, match: { methods: [POST], labels: ['awswaf:managed:aws:bot-control:signal:automated_browser'] }, min_count: 3, severity: high }])。match に当たる要求が min_count 以上 ALLOW で通ったら知らせる (どのルールが通したかは問わない) |
| `must_stop[].name` | 文字列 (形 `^[0-9A-Za-z_-]{1,64}$`) | **必須** | 形の名前 (報告の Key に出る。1〜64 文字の英数字・\_・-) |
| `must_stop[].match` | 節 | **必須** | 通ってはいけない形。書いた項目の全部に当たった要求だけを数える |
| `must_stop[].match.methods` | 文字列 (形 `^[A-Z]{1,16}$`) の並び (20 個まで) | メソッドを問わない | HTTP メソッド (大文字。例 [GET, HEAD]) |
| `must_stop[].match.countries` | 文字列 (形 `^[A-Z]{2}$`) の並び (20 個まで) | 国を問わない | WAF のログの国 (httpRequest.country。2 文字の大文字) がこのどれか |
| `must_stop[].match.countries_not` | 文字列 (形 `^[A-Z]{2}$`) の並び (20 個まで) | 国を問わない | 国がこのどれでもない (例 [JP] で国外)。国の分からない要求は当たらない。countries と一緒には書けない |
| `must_stop[].match.endpoints` | 文字列、または文字列の並び | 口を問わない | 口 (endpoints:) か束 (endpoint_groups:) の名前のどれか。WAF のログのメソッド (methods と front_methods) とパスで当てる |
| `must_stop[].match.ja4` | 文字列の並び (20 個まで) | JA4 を問わない | JA4 のどれか。全体、a 部と b 部 (&lt;a&gt;\_&lt;b&gt;)、b 部だけ ('\*\_&lt;b&gt;') のどれかで書く |
| `must_stop[].match.clients` | 文字列 (形 `^[a-z][a-z0-9_]{0,31}$`) の並び (20 個まで) | User-Agent を問わない | User-Agent の名乗りのどれか (client_mismatch.families の名前。claim で当てる。本物かは見ない) |
| `must_stop[].match.labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (20 個まで) | ラベルを問わない | WAF のラベルの完全な名前 (awswaf: から) のどれかが付いている |
| `must_stop[].min_count` | 整数 (1 以上) | **必須** | 窓の中で、この数以上が ALLOW で通ったら知らせる |
| `must_stop[].severity` | 文字列 | **必須** | 報告の重大度 (medium・high)。上げも下げもしない |
| `must_stop[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | いつまでも見る | この行を見る最後の日 (UTC。YYYY-MM-DD)。過ぎた行は判定せず、coverage の注記に出す |

## waf_collateral

waf_collateral (WAF が止めてはいけない要求を止めた・CAPTCHA や Challenge を出して解けなかった) の条件 (ADR 0142)。

`checks.waf_collateral:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `endpoints` | 文字列、または節の並び (30 個まで) | 入口を見ない | 止めてはいけない口の行 (例 [{ use: payment_notify, severity: high }])。severity (medium・high) は必須で、上げも下げもしない。名前が報告の Key と時の値の key に出る。WAF のログで見えるメソッドで当てる |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) の名前。パス 1 つ・メソッドの組 1 つの口だけ |
| `endpoints[].severity` | `medium` / `high` | **必須** | 報告の重大度 (medium・high)。上げも下げもしない |
| `labels` | 節の並び (60 個まで) | ラベルを見ない | 止めてはいけない要求に付くラベル (例 [{ label: awswaf:managed:aws:bot-control:bot:verified, severity: medium }])。waf_managed_labels.labels にあるものだけ。CAPTCHA・Challenge は出した数で数える (解いたかを結べない) |
| `labels[].label` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) | **必須** | ラベルの完全な名前 (awswaf: から)。waf_managed_labels.labels にあるもの |
| `labels[].severity` | 文字列 | **必須** | 報告の重大度 (medium・high)。上げも下げもしない |
| `labels[].exclude_rules` | 文字列 (形 `^[0-9A-Za-z_-]{1,128}$`) の並び (10 個まで) | どの終了ルールの行も数える | このラベルの数に入れない終了ルール (terminatingRuleId の完全一致。ルールグループなら WebACL に置いたグループの名前。例 [crawler-limit-example])。わざと制限をかけている確かめ済みのクローラーなどを巻き添えに数えない。WebACL をまたいで名前だけで当てる。除いた数は data の excluded に出し、除かなければ鳴っていた時と、評価した範囲のログに 1 度も出ていない名前は coverage の注記に出す |
| `min_count` | 整数 (1 以上) | 既定 `1` | endpoints と labels の時の数 (BLOCK は止めた要求の数、CAPTCHA・Challenge は入口では解けなかった送り元の数、ラベルでは出した数) がこれ以上で報告 |
| `session` | 節 | ログイン中らしい要求を見ない | ログイン中らしい要求 (セッションの Cookie を持つ要求) が止まった・解けなかったのを数える (推定。例 { match: cookie_name, cookie: \_example_session, countries: [JP], lines: [{ name: rate, rules: [rate-example], min_ips: 3, severity: medium }] })。match と lines を書く。クエリ waf_blocks・waf_challenges に印の列を 1 つ足す (Cookie の値は結果に出さない)。集計条件 |
| `session.match` | 文字列 | 見ない (session のほかの項目を書いたら誤り) | 見方。cookie_name (Cookie のヘッダーに cookie の名前があるか。ログイン中らしい要求の推定) か cookie_header (Cookie のヘッダーがあるかだけ。WAF のログで Cookie の値を伏せているとき。前に来たことのあるブラウザーらしいという弱い推定) |
| `session.cookie` | 文字列 (形 `^[A-Za-z0-9_.-]{1,64}$`) | match: cookie_name なら誤り (必須) | セッションの Cookie の名前 (match: cookie_name のとき。英数字・\_・.・- の 1〜64 文字)。値は結果に出さない |
| `session.countries` | 文字列 (形 `^[A-Z]{2}$`) の並び (30 個まで) | 国で絞らない | WAF のログの国 (httpRequest.country。2 文字の大文字。例 [JP]) がこのどれかの要求だけを数える。海外からの収集の要求を混ぜない |
| `session.exclude_paths` | 文字列 (形 `^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`) の並び (20 個まで) | 既定 `[/favicon.ico, /apple-touch-icon*, /.well-known/*]` | session の行で数えないパスの glob (全体一致。\* は 1 区間か区間の中の続き、\*\* は 0 区間以上)。画面ではなく、ブラウザーや端末が自動で取りに行く要求 (止まっても人は困らず、解く画面も出ない)。除いた数は報告に残る。endpoints と labels の行、ほかの検査には効かない。[] なら何も除かない |
| `session.lines` | 節の並び (20 個まで) | match を書いたら誤り (必須) | 数える行 (例 [{ name: rate, rules: [rate-example], min_ips: 3, severity: medium }])。rules (終了ルール。空ならどのルールでも)、min_count (要求の数。CAPTCHA・Challenge は解けなかった送り元の数) か min_ips (送り元の数) の少なくとも 1 つ、severity (medium・high) を書く |
| `session.lines[].name` | 文字列 (形 `^[0-9A-Za-z_-]{1,64}$`) | **必須** | 行の名前 (報告の Key と時の値の key に出る。1〜64 文字の英数字・\_・-) |
| `session.lines[].rules` | 文字列 (形 `^[0-9A-Za-z_-]{1,128}$`) の並び (20 個まで) | どの終了ルールでも数える | この終了ルール (terminatingRuleId。ルールグループなら WebACL に置いたグループの名前) で止まった・出されたときだけ数える |
| `session.lines[].min_count` | 整数 (1 以上) | 要求の数では鳴らさない (min_ips を書く) | 時の要求の数 (CAPTCHA・Challenge は解けなかった送り元の数) がこれ以上で報告 |
| `session.lines[].min_ips` | 整数 (1 以上) | 送り元の数では鳴らさない (min_count を書く) | 時の送り元の数 (止めた送り元と、解けなかった送り元を合わせた異なりの数) がこれ以上で報告。1 人が短い時間に多く開くと正しく止まる量のルール用 |
| `session.lines[].severity` | 文字列 | **必須** | 報告の重大度 (medium・high)。下げるのは signed_in の absent: lower だけ |
| `session.signed_in` | 節 | 見ない (重大度は行に書いたまま) | 止めた送り元から、その日か前の日に、ログイン中の利用者がアプリを使っていたかを見て、数を知らせに添える (例 { sources: [app], absent: lower })。absent: lower なら、使っていなかったと分かった送り元を除くと行の線を超えない時に、重大度を 1 段下げる。クエリは増えない |
| `session.signed_in.sources` | 文字列の並び (10 個まで) | signed_in のほかの項目を書いたら誤り (必須) | ログイン中の利用者を読むソースの ID。user_multi_source.sources にあるもの (送り元ごとの利用者の数 ip_user_days を使う) |
| `session.signed_in.lookback_days` | 整数 (1〜14) | 既定 `1` | その日に加えて、前の何日を見るか (UTC の日。sources を書いたとき)。長くすると、いなかったと言いにくくなる |
| `session.signed_in.absent` | 文字列 | 既定 `keep` | いなかった送り元を除くと行の線を超えない時の重大度 (sources を書いたとき)。keep (変えない。数を添えるだけ) か lower (1 段下げる。high → medium、medium → low)。アプリのログを読み終えていない時は、lower でも下げない |

## signup_waf

WAF のログとの突き合わせのクエリを流す条件 (ADR 0106)。チェックではない。

`checks.signup_waf:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | クエリを流さない | WAF のログとの突き合わせのクエリ signup_waf を流す wafv2 のソースの id (1 日に WAF のログ 1 日分を多く読む。時の単位で続きから読む。ADR 0106) |
| `endpoints` | 文字列、または節の並び (20 個まで) | sources を書いたら誤り (必須) | 作成の口 (endpoints: の名前。例 [signup])。WAF のログで見えるメソッド (methods と front_methods) に POST がある口だけ。パスは大小文字を問わずに当て、POST だけを数える |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |

## signup_waf_risk

signup_waf_risk (危険のラベルの付いた登録の要求と、登録の成功を結ぶ) の条件 (ADR 0106)。

`checks.signup_waf_risk:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (20 個まで) | 判定しない | 危険のラベルの完全な名前 (awswaf: から。signup_waf の列になる。例 ACFP の risk_score:high・signal:automated_browser) |
| `join_window` | 期間 | 既定 `2m` | 危険な作成の要求と登録の成功を結ぶ、時刻の差の上限 (分の単位で 1m〜10m) |
| `follow_days` | 整数 (1〜14) | 既定 `3` | 後の動き (trap_hit・user_multi_source・user_inactive_access) を見る、登録の日からの日数 (1〜14) |

## login_waf_risk

login_waf_risk (漏れたパスワードの印の付いたログインの成功と、その後の書き込み) の条件 (ADR 0140)。

`checks.login_waf_risk:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `endpoints` | 文字列、または節の並び (20 個まで) | 判定しない | ログインの口 (endpoints: の名前。例 [login])。WAF のログで見えるメソッドに POST がある口だけ。パスは大小文字を問わずに当て、POST だけを数える |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (20 個まで) | 判定しない | 漏れたパスワードなどの印のラベルの完全な名前 (awswaf: から。例 ATP の signal:credential_compromised)。signup_waf の列になる |
| `join_window` | 期間 | 既定 `1m` | 印の付いたログインの要求とログインの成功を結ぶ、時刻の差の上限 (分の単位で 1m〜10m) |
| `follow_window` | 期間 | 既定 `60m` | ログインの後の動き (アカウント・口座の変更、退会) を見る窓 (分の単位で 1m〜24h)。確かめのリンク (email_confirm) は、ログインの後 follow_window の中で、アカウントの変更より後のものを数える |
| `outbound_window` | 期間 | 既定 `30m` | ログインの後の送信 (after_reset の outbound) を数える窓 (分の単位で 1m〜follow_window) |
| `outbound_min` | 整数 (1 以上) | 既定 `5` | outbound_window の中の送信がこの数以上なら high |
| `waf_paths` | 節 | 数えない | WAF のログで送り元ごとに数える口 (種類ごとに、口の名前か { use: 名前, user_in_path })。WAF のログで見えるメソッド (methods と front_methods) で当てる |
| `waf_paths.account_update` | 文字列、または節の並び (20 個まで) | 数えない | メール・パスワード・名前などを同じ入口で変えるアカウントの更新の口 |
| `waf_paths.account_update[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前 |
| `waf_paths.account_update[].user_in_path` | 真偽値 | 比べない | パスの :id (1 つだけ書く) が利用者の ID か。ログインした利用者と同じかを data の path_user_match に出す (重大度は変えない) |
| `waf_paths.account_change` | 文字列、または節の並び (20 個まで) | 数えない | 振込の口座などの変更の口 (high) |
| `waf_paths.account_change[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前 |
| `waf_paths.account_change[].user_in_path` | 真偽値 | 比べない | パスの :id (1 つだけ書く) が利用者の ID か。ログインした利用者と同じかを data の path_user_match に出す (重大度は変えない) |
| `waf_paths.withdraw` | 文字列、または節の並び (20 個まで) | 数えない | 退会の口 |
| `waf_paths.withdraw[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前 |
| `waf_paths.withdraw[].user_in_path` | 真偽値 | 比べない | パスの :id (1 つだけ書く) が利用者の ID か。ログインした利用者と同じかを data の path_user_match に出す (重大度は変えない) |
| `waf_paths.email_confirm` | 文字列、または節の並び (20 個まで) | 数えない | メールの確かめのリンクの口。アカウントの変更の後に来たときだけ印にする |
| `waf_paths.email_confirm[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前 |
| `waf_paths.email_confirm[].user_in_path` | 真偽値 | 比べない | パスの :id (1 つだけ書く) が利用者の ID か。ログインした利用者と同じかを data の path_user_match に出す (重大度は変えない) |
| `withdraw_min` | 整数 (1 以上) | 既定 `4` | 同じ送り元の退会の要求がこの数以上なら high (人の数でなく要求の数。1 人の退会でも確認と実行の 2 件になりうる) |
| `account_update_severity` | `low` / `medium` / `high` | labels と endpoints を書いたら誤り (必須) | アカウントの更新 (after_reset か waf_paths の account_update。メールとパスワードなどを同じ入口で変えるアプリ用) だけが重なったときの重大度 (low・medium・high)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `medium` |
| `max_logins_per_day` | 整数 (1〜100000) | 既定 `5000` | 1 日に残すログインの成功 (利用者と送り元と分) の数の上限。超えた数は login_ids_dropped に残す |

## login_signup_stop

ログイン・登録の成功の数を、部品 (1 時間か 15 分) ごとに残す条件 (ADR 0148)。今は値を残すだけで、知らせない。チェックではない (プロファイルの checks には書かない)。

`checks.login_signup_stop:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `login_sources` | 文字列の並び | 残さない | ログインの成功の数を、部品 (1 時間か 15 分) ごと・手段ごとに残すソースの id。user_inactive_access・user_multi_source・trap_hit のどれかの sources に書いてあり、request.user_id が user_state を、request.auth が auth_kind と auth_id を取り出すものだけ。クエリは増えない。集計条件 |
| `signup_sources` | 文字列の並び | 残さない | 登録の成功の数を、部品ごとに残すソースの id。signup_burst.path_sources に書いたソースか、利用者の要求を読むソース (signup_burst・user_inactive_access・user_multi_source・trap_hit の sources) で request.signup を書いたものだけ。クエリは増えない。集計条件 |
| `judge` | 真偽値 | 値を残すだけ | 止まり・急な減りを判定して知らせるか。判定はまだ無く、false だけ書ける (値を貯めてから、判定を別に足す)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `false` |

## user_watch

user_watch (決めた利用者の、国外の送り元・要求の数・通った書き込みを時ごとに見張る) の条件 (ADR 0144)。

`checks.user_watch:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `users` | 節の並び (20 個まで) | 判定しない | 見張る利用者 (例 [{ user: 'admin:1001', max_requests: 2000 }])。クエリ A を流すソース (user_inactive_access・user_multi_source・trap_hit の sources で、request.user_id に user_state を書いたもの) が要る。空なら判定しない。集計条件 |
| `users[].user` | 文字列 (形 `^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`) | **必須** | 利用者 (&lt;種類&gt;:&lt;ID&gt;。例 admin:1001)。アプリの actor の行の kind と id |
| `users[].max_requests` | 整数 (1 以上) | **必須** | 1 時間の要求の数がこれを超えたら知らせる。普段の量を数えて、利用者ごとに書く |
| `users[].max_writes` | 整数 (0 以上) | 数えるだけで知らせない | 1 時間の通った書き込み (POST・PUT・PATCH・DELETE の 2xx・3xx) の数がこれを超えたら知らせる (0 なら 1 件でも)。user_inactive_access.after_reset を書いたソースが要る |
| `users[].max_actions` | 対応表 (名前 → 整数 (0 以上)) | 数えるだけで知らせない | waf_actions の種類ごとの、1 時間の数の閾値 (例 { deletes: 3, exports: 0 })。0 なら 1 件でも知らせる。書かない種類は数えるだけ |
| `severity` | `medium` / `high` | users を書いたら誤り (必須) | max_requests・max_writes・max_actions・waf_actions の max_total を超えたときの重大度 (medium・high)。上げも下げもしない (同じ送り元にほかの利用者がいても下げない)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `high` |
| `countries` | 文字列 (形 `^[A-Z]{2}$`) の並び (50 個まで) | users を書いたら誤り (必須) | ふだんの国 (2 文字の大文字。例 [JP])。送り元の国がこれ以外なら国外として、1 件から知らせる。国を引けない送り元は国外にせず、分からない数として出す。国は ip_orgs の表で引く |
| `foreign_severity` | `medium` / `high` | users を書いたら誤り (必須) | 国外の送り元からの要求の重大度 (medium・high)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `high` |
| `waf_actions` | 文字列、または節の並び (10 個まで) | 数えない (クエリ signup_waf の文も変わらない) | WAF のログの口の数で数える操作の種類 (口か束の名前か、{ use: 名前, max_total }。例 [exports, { use: member_delete, max_total: 5 }])。名前 (小文字と \_ の 1〜32 字) が種類の名前になり、日の値の key と知らせに出て、users[].max_actions の key になる。WAF のログで見えるメソッドで当てる |
| `waf_actions[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。種類の名前になる (小文字と \_ の 1〜32 字) |
| `waf_actions[].max_total` | 整数 (0 以上) | 全体の数では知らせない | 見張る利用者と結ばずに、1 時間のこの種類の全体の数 (WAF が通した要求) がこれを超えたら知らせる (0 なら 1 件でも) |

## write_repeat

write_repeat (1 人が同じ書き込みの口を短い時間にくり返す・同じ口で多くの利用者がそれぞれくり返す) の条件 (ADR 0151)。

`checks.write_repeat:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (クエリ A の文も変わらない) | 口ごとのくり返しを数えるソースの id。クエリ A を流すソース (user_inactive_access・user_multi_source・trap_hit の sources で、request.user_id に user_state を書いたもの) だけ。空なら数えない。集計条件 |
| `subject_min` | 整数 (1 以上) | 既定 `20` | many_subjects で「くり返した利用者」に数える、1 利用者・1 時間・1 つの口の件数の下限。変えると、口ごとの利用者の数の平常帯は貯め直しになる。集計条件 |
| `store_min` | 整数 (1 以上) | 既定 `10` | 日の値に残す口の下限 (1 利用者・1 時間の件数の最大がこれ以上の口だけ残す)。残っていない日の口は、0 でなくこの値とみなす。subject_min と min_count 以下。集計条件 |
| `exempt_users` | 節の並び (50 個まで) | 除外しない | 数えない利用者 (連携のアカウント・代行など。例 [{ user: 'user:42', reason: '在庫の連携', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで、日の値にも平常帯にも入れない。集計条件 |
| `exempt_users[].user` | 文字列 (形 `^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`) | **必須** | 利用者 (&lt;種類&gt;:&lt;ID&gt;。例 user:42)。アプリの actor の行の kind と id |
| `exempt_users[].reason` | 文字列 | **必須** | 除外する理由 (200 文字まで。個人を特定できる値を書かない) |
| `exempt_users[].expires` | 文字列 | **必須** | 除外の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたら、また数える |
| `baseline_days` | 整数 (1〜60) | 既定 `14` | 口ごとの平常帯 (1 利用者・1 時間の件数の最大) に使う過去の日数。線を超えた日を外すのに 2 倍の日を読む |
| `min_baseline_days` | 整数 (0 以上) | 既定 `7` | 平常帯を使うのに要る、過去の読んだ日数。満たない間は、one_subject は件数の線だけで判定し (根拠に平常帯なしと出す)、many_subjects は endpoints の行に min_subjects を書いた口だけ判定する |
| `min_count` | 数 (1 以上) | 既定 `100` | one_subject の件数の下限 (1 利用者・1 時間・1 つの口。これ以上かつ平常帯の factor 倍を超えたら medium) |
| `high_count` | 数 (1 以上) | 既定 `300` | one_subject を high にする件数 (これ以上かつ平常帯の factor 倍を超えたら high)。min_count 以上 |
| `factor` | 数 (0 より大きい) | 既定 `3` | 平常帯 (件数にも、利用者の数にも) に掛ける倍率。これを超えたら、ふだんと違うとみなす |
| `high_factor` | 数 (0 以上) | 既定 `10` | one_subject を、件数が high_count に届かなくても high にする倍率 (min_count 以上かつ平常帯のこの倍以上)。0 なら使わない。factor より大きい値 |
| `scatter_ratio` | 数 (0 以上) | 既定 `2` | 対象が散った一括作業とみなす線。件数 ÷ 異なる実パスの数がこれ未満なら one_subject を low にする (many_subjects は下げない)。0 なら下げない。1 以上 |
| `min_subjects` | 整数 (2 以上) | 既定 `3` | many_subjects の利用者の数の下限 (同じ時・同じ口で subject_min 以上くり返した利用者がこれ以上、かつ、その口のふだんの数の factor 倍を超えたら high) |
| `subjects` | `user` / `ip` の並び | 既定 `[user]` | 数える単位。user は利用者 (アプリの actor の行の番号)、ip は送り元 (利用者の番号の無い書き込みだけを、IP で数える。ログインの前の口・番号を出さないアプリ用。IPv6 は /64)。線は同じで、平常帯は単位ごとに別に持つ。ip を足すと、番号の無い書き込みも集める (クエリ A の条件が少し広がる)。利用者を読まないソース (request.user_id の無い request_lines) は [ip] だけ。ログの源ごとにメソッドの見え方が違う (口の methods はアプリのログのメソッド)。集計条件なので 周期ごとには変えられない |
| `endpoints` | 文字列、または節の並び (50 個まで) | どの口も同じ線で見る | 既定と違う扱いの口の行 (例 [{ use: payment_notify, exclude: true }, { use: card_register, min_count: 30, high_count: 100 }])。上から最初に当たった 1 行を使う (全部に当たる口は最後に書く)。どの行にも当たらない口は、検査の既定の線で見る。パスは finding の endpoint の形 (ID は :id) に当てる。アプリのログのメソッド (methods) で当て、front_methods は使わない |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びでも束でも、当たる口に同じ扱いをする (日の値の鍵は、ログから作った口のまま) |
| `endpoints[].exclude` | 真偽値 | 除外しない | この口を判定しない (日の値には残る)。線の上書きと一緒には書けない |
| `endpoints[].min_count` | 数 (1 以上) | write_repeat.min_count | この口の one_subject の件数の下限 |
| `endpoints[].high_count` | 数 (1 以上) | write_repeat.high_count | この口の one_subject を high にする件数 |
| `endpoints[].subjects` | `user` / `ip` の並び | write_repeat.subjects | この口を数える単位 (user・ip。例 [ip])。subjects だけの行も書ける。行にだけ ip を書いても、番号の無い書き込みを集める (数えるのは、ip を選んだ口だけ) |
| `endpoints[].min_subjects` | 整数 (2 以上) | write_repeat.min_subjects (平常帯が貯まるまで、この口の many_subjects は判定しない) | この口の many_subjects の利用者の数の下限。書いた口は、平常帯が貯まる前もこの線で判定する |

## long_activity

long_activity (1 人の利用者の書き込みが、休みなく何時間も続く動き。ADR 0152)。

`checks.long_activity:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (チェックは skip) | 連続した書き込みを数えるソースの id。クエリ A が通った書き込みを数えるソース (user_inactive_access.sources に書き、user_inactive_access.after_reset を書いたもの) だけ。空なら数えない。集計条件 |
| `active_writes` | 整数 (1 以上) | 既定 `20` | 稼働した時とみなす、1 利用者・1 時間 (UTC) の通った書き込み (POST・PUT・PATCH・DELETE) の数の下限。これ以上の時だけ日の値に残す。集計条件 |
| `min_hours` | 整数 (2〜72) | 既定 `6` | 稼働した時がこれ以上続いたら high (日をまたいでも 1 つの連続に数える) |
| `subjects` | `user` / `ip` の並び | 既定 `[user]` | 数える単位。user は利用者、ip は送り元 (利用者の番号の無い、通った書き込みだけを IP で数える。IPv6 は /64)。線は同じ。利用者を読まないソース (request.user_id の無い request_lines) は [ip] だけ。集計条件なので 周期ごとには変えられない |
| `endpoints` | 節の並び (50 個まで) | どの口も数える | 数えない口の行 (例 [{ use: payment_notify, exclude: true }])。書けるのは exclude だけ。送り元の単位 (subjects の ip。番号の無い書き込み) にだけ効く (利用者の単位は口を分けずに数える。外すのは exempt_users)。外のサービスからの通知の受け口など、同じ送り元から続くのが正常な口を外す。集計条件なので 周期ごとには変えられない |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前 |
| `endpoints[].exclude` | 真偽値 | 誤り (この行に書けるのは exclude: true だけ) | この口を、送り元の単位では数えない |
| `exempt_users` | 節の並び (50 個まで) | 除外しない | 数えない利用者 (連携のアカウントなど。例 [{ user: 'user:42', reason: '在庫の連携', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで、日の値に入れない。集計条件 |
| `exempt_users[].user` | 文字列 (形 `^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`) | **必須** | 利用者 (&lt;種類&gt;:&lt;ID&gt;。例 user:42)。アプリの actor の行の kind と id |
| `exempt_users[].reason` | 文字列 | **必須** | 除外する理由 (200 文字まで。個人を特定できる値を書かない) |
| `exempt_users[].expires` | 文字列 | **必須** | 除外の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたら、また数える |

## login_followup

login_followup (ふだんと違うログインの成功の後に、アカウントの変更や送信・支払いなどの操作が続いた) の条件 (ADR 0163)。

`checks.login_followup:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (チェックは skip) | ログインの成功と、その後の操作を読むソースの id。クエリ A を流すソース (user_inactive_access・user_multi_source・trap_hit の sources) で、request.user_id の user_state と request.auth の auth_kind・auth_id を取り出すもの。空なら数えない。集計条件 |
| `marks` | `foreign` / `new_source` / `dormant` / `after_failures` / `leaked` / `shared_login` / `new_device` / `hosting` / `proxy_label` の並び | sources を書いたら誤り (必須) | ログインに付ける印。書いた物だけを見る。強: foreign (ふだんの国の外)。中: new_source (初めての回線の会社)・dormant (長く動きの無かった利用者)・after_failures (直前の失敗の続き)・leaked (漏れたパスワードの印)・shared_login (同じ IP から 10 分に 3 人以上のログイン)。弱: new_device (いつもの会社だが初めての端末の形)・hosting (クラウド・匿名の出口)・proxy_label (踏み台の回線の印。proxy_labels)。new_device は signup_waf の文を変え、ログインの POST を全部残す (行が増える。今ある行を先に残す並べ替えも足す) |
| `countries` | 文字列 (形 `^[A-Z]{2}$`) の並び (50 個まで) | marks に foreign を書いたら誤り (必須) | ふだんの国 (2 文字の大文字。例 [JP])。ログインの送り元の国がこれ以外で、その利用者のいつもの送り元でなければ foreign。国は ip_orgs の表で引く |
| `follow_window` | 期間 | 既定 `60m` | ログインの後の操作を見る窓 (分の単位で 1m〜24h) |
| `known_after` | 期間 | 既定 `24h` | 送り元 (回線の会社と端末の形) を、最初に見てから「いつもの」と数えるまでの時間 (時の単位で、follow_window 以上)。乗っ取ったセッションがそのまま使われても、すぐには「いつもの」にしない |
| `min_history_days` | 整数 (1〜90) | 既定 `7` | いつもの送り元の表の始まりからこの日数の間は、new_source・new_device を「分からない」とし、印に数えない (残りの日数を coverage.notes に出す) |
| `dormant_days` | 整数 (1〜365) | 既定 `30` | 前の活動の日からこの日数以上あいた利用者のログインに dormant を付ける。活動の記録が無い利用者は、登録の行 (request.signup) を読むソース (signup_burst.sources) でだけ、記録の始まりから数える。retention.user_last_seen より長くできない |
| `min_failures` | 整数 (1 以上) | marks に after_failures を書いたら誤り (必須) | ログインの前の failure_window の中の、同じ利用者のログインの失敗がこの数以上なら after_failures |
| `failure_window` | 期間 | marks に after_failures を書いたら誤り (必須) | after_failures が失敗を数える、ログインの前の時間 (分の単位で 1m〜24h) |
| `heavy` | `outbound` / `email_change` / `password_change` / `link_change` / `account_update` / `payout_change` / `account_close` の並び | 重い操作を見ない | 重い操作 (user_inactive_access.after_reset に書いた種類。例 [email_change, password_change, link_change, payout_change])。ログインの後の窓に 1 件でもあれば数える。集計条件 |
| `light` | 節の並び (20 個まで) | 軽い操作を見ない | 軽い操作の行 (例 [{ use: order_cancel, min_count: 20, known_source: skip }])。口は endpoints: の名前で、write_repeat が集める口 (メソッドと形を整えたパス) に当てる。1 つの要求は上から最初に当たった 1 行だけ。集計条件 |
| `light[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。finding の操作の名前になる |
| `light[].min_count` | 整数 (1 以上) | **必須** | ログインの後の窓の中の、この行の口への通った書き込みがこの数以上なら、軽い操作として数える |
| `light[].known_source` | `count` / `skip` | **必須** | いつもの送り元 (new_source も foreign も付かないログイン) の後の扱い。count は数える、skip は数えない (正規の一括の片付けがよくある口) |
| `reset` | 真偽値 | 再設定の成功を起点にしない | true なら、パスワードの再設定の成功 (auth の via=reset) も起点にし、ログインとは別の指摘で出す。数える印は foreign・new_source・shared_login・hosting だけ (忘れた本人は、失敗の後に再設定し、久しぶりの人ほど忘れている) |
| `proxy_labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (20 個まで) | marks に proxy_label を書いたら誤り (必須) | 踏み台の回線 (住宅の回線を使う中継など) だと WAF のルールグループが付けるラベルの完全な名前 (awswaf: から)。既定は完全一致で、: で終わる行だけは、その名前で始まるラベルの全部に当てる (業者や回線の種類ごとに末尾の違うラベル)。広すぎる名前空間 (グループの名前までを書いていない行。aws のグループは、その下のもう 1 段まで) と、login_waf_risk.labels に当たる行は誤り。signup_waf の文が変わる |
| `reset_endpoints` | 文字列、または節の並び (20 個まで) | 再設定では proxy_label を見ない | proxy_label を見る再設定の口 (endpoints: の名前。例 [password_reset])。再設定のメールを申し込む口ではなく、新しいパスワードを送って入る口を書く。パスで当て、WAF のログの POST・PUT・PATCH のどれでも結ぶ (フォームの \_method で、WAF には POST に見えるアプリがある)。reset: true と marks の proxy_label が要る |
| `reset_endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `alone` | 節の並び (16 個まで) | 操作が続いた時だけ知らせる | 操作が無くても知らせる、印の組の行 (例 [{ marks: [leaked, dormant], severity: medium }])。組の印が全部付いたログインだけを、操作との組とは別の指摘で出す。印が 1 つだけの行は書けない |
| `alone[].marks` | `foreign` / `new_source` / `dormant` / `after_failures` / `leaked` / `shared_login` / `new_device` / `hosting` / `proxy_label` の並び | **必須** | 全部付いたら知らせる印 (2 つ以上。login_followup.marks に書いた物だけ) |
| `alone[].min_failures` | 整数 (1 以上) | login_followup.min_failures と同じ | この行の after_failures を、失敗が何回から付けるか。操作との組の判定は変えない |
| `alone[].severity` | `medium` / `high` | **必須** | 報告の重大度 (medium・high) |
| `max_logins_per_day` | 整数 (1〜100000) | 既定 `5000` | 1 日に残すログインの成功 (利用者と送り元と時刻) の数の上限。超えた数は日の値に残り、coverage.notes に出る。集計条件 |
| `max_sources_per_user` | 整数 (4〜256) | 既定 `32` | いつもの送り元の表に、利用者ごとに残す行 (会社と端末の形) の数の上限。超えたら最後に見たのが古い行から消す。消した利用者の、表に無い送り元は「初めて」と言わず「分からない」にする |

## payment_probe

payment_probe (カードの登録をくり返して支払いの確定へ進まない・1 人が同じ支払いの口をくり返す動き) の条件 (ADR 0165)。

`checks.payment_probe:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (チェックは skip) | 数えるソースの id。write_repeat.sources にも書いたソースだけ (口ごとの件数は、そこに書いたソースで集める。読む量は増えない)。空なら数えない。集計条件 |
| `window` | 期間 | 既定 `10m` | 回数を数える窓の長さ (分の単位で 1m〜60m)。集計条件 |
| `flows` | 節の並び (20 個まで) | 見ない | 登録をくり返して確定へ進まない動きの行 (例 [{ register: card_register, complete: payment_charge, max_without_complete: 4 }]) |
| `flows[].register` | 文字列 (形 `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`) | **必須** | 登録の口 (endpoints:) か束 (endpoint_groups:) の名前。失敗した要求も数える (試しの多くは失敗する)。流れの名前にもなる |
| `flows[].complete` | 文字列 (形 `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`) | **必須** | 確定の口か束の名前。通った要求 (2xx と、転送の 3xx) だけを「進んだ」と数える。断りも転送で返すアプリでは、ソースの request.rejected_paths に断りの転送先を書く (書かないと、失敗した確定も「進んだ」と数える) |
| `flows[].max_without_complete` | 整数 (1 以上) | **必須** | 確定に進まないまま、窓 window の中で登録してよい回数。これより多ければ知らせる |
| `completed_factor` | 数 (1 以上) | 既定 `3` | 確定に進んだ利用者の線を、max_without_complete の何倍にするか (少額を 1 度通してから試しを続ける形を落とさないため、外さずに線を上げる) |
| `repeats` | 節の並び (20 個まで) | 見ない | 1 人が同じ口をくり返す動きの行 (例 [{ use: payment_charge, max_per_user: 4, severity: medium }]) |
| `repeats[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ |
| `repeats[].max_per_user` | 整数 (1 以上) | **必須** | 1 人が窓 window の中で呼んでよい回数 (失敗も数える)。確かにこれより多い時だけ知らせる |
| `repeats[].severity` | `medium` / `high` | medium | 報告の重大度 (medium・high) |
| `direct` | 節の並び (20 個まで) | 見ない | ログインの無い要求が来てはいけない口の行 (例 [{ use: payment_failure_callback, severity: medium }])。利用者の番号の無い書き込みが 1 件でも来れば知らせる。write_repeat か long_activity の subjects に ip のあるソースだけ |
| `direct[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ |
| `direct[].severity` | `medium` / `high` | medium | 報告の重大度 (medium・high) |
| `exempt_users` | 節の並び (50 個まで) | 除外しない | 数えない利用者 (正規の連携・運営のアカウントなど。例 [{ user: 'user:42', reason: '決済の確かめ', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで数えない。集計条件 |
| `exempt_users[].user` | 文字列 (形 `^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`) | **必須** | 利用者 (&lt;種類&gt;:&lt;ID&gt;。例 user:42)。アプリの actor の行の kind と id |
| `exempt_users[].reason` | 文字列 | **必須** | 除外する理由 (200 文字まで。個人を特定できる値を書かない) |
| `exempt_users[].expires` | 文字列 | **必須** | 除外の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたら、また数える |

## action_surge

action_surge (同じ重い操作をした異なる利用者の数が、窓の中で平常より増えた) の条件 (ADR 0170)。窓・線・重大度に既定は無い。

`checks.action_surge:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 数えない (チェックは skip) | 数えるソースの id。write_repeat.sources にも書いたソースだけ (口ごとの行は、そこに書いたソースで集める。読む量は増えない)。空なら数えない。集計条件 |
| `baseline_days` | 整数 (0〜60) | 誤り (sources を書いたら必須) | 平常帯 (1 日の窓の最大の人数) に使う過去の日数 (1〜60) |
| `min_baseline_days` | 整数 (0〜60) | 誤り (sources を書いたら必須) | 平常帯を使い始めるのに要る、読んだ日数 (1〜baseline_days)。これに届くまでは min_users だけで知らせる |
| `actions` | 節の並び (20 個まで) | 誤り (sources を書いたら必須) | 見る操作の行 (例 [{ use: account_close, window: 60m, min_users: 5, factor: 3, severity: high }]) |
| `actions[].use` | 文字列、または文字列の並び | **必須** | 書き込みの口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ (人数は名前ごとに数える) |
| `actions[].window` | 期間 | **必須** | 利用者の数を数える窓の長さ (分の単位で 15m〜24h) |
| `actions[].min_users` | 整数 (2 以上) | **必須** | 窓の中で、通った要求をした異なる利用者がこの数以上なら知らせる (平常帯があれば factor も要る)。同じ人は何度でも 1 人 |
| `actions[].factor` | 数 (1 以上) | **必須** | 平常帯 (過去の日の、同じ長さの窓の最大の人数) の何倍より多ければ知らせるか |
| `actions[].severity` | `medium` / `high` | **必須** | 報告の重大度 (medium・high) |
| `exempt_users` | 節の並び (50 個まで) | 除外しない | 数えない利用者 (一括の処理・運営のアカウントなど。例 [{ user: 'user:42', reason: '月末の一括の処理', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで数えない。除いた人数は報告に出す |
| `exempt_users[].user` | 文字列 (形 `^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`) | **必須** | 利用者 (&lt;種類&gt;:&lt;ID&gt;。例 user:42)。アプリの actor の行の kind と id |
| `exempt_users[].reason` | 文字列 | **必須** | 除外する理由 (200 文字まで。個人を特定できる値を書かない) |
| `exempt_users[].expires` | 文字列 | **必須** | 除外の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたら、また数える |

## new_account_activity

new_account_activity (登録したての利用者が、出金・送信・カードの登録などの操作を早すぎる時期にした) の条件 (ADR 0174)。時間・回数・重大度に既定は無い。

`checks.new_account_activity:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 見ない (チェックは skip) | 見るソースの id。signup_burst.sources (登録の行) と write_repeat.sources (口ごとの行) の両方に書いたソースだけ (読む量は増えない)。空なら見ない。集計条件 |
| `actions` | 節の並び (20 個まで) | 誤り (sources を書いたら必須) | 見る操作の行 (例 [{ use: payout_request, within: 24h, min_count: 1, severity: high }]) |
| `actions[].use` | 文字列、または文字列の並び | **必須** | 書き込みの口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ (回数は名前ごとに数える) |
| `actions[].within` | 期間 | **必須** | 登録からこの時間の中の操作を数える (分の単位で 15m〜24h) |
| `actions[].min_count` | 整数 (1〜10000) | **必須** | 通った要求が確かにこの回数以上なら知らせる |
| `actions[].cluster_min_count` | 整数 (0〜10000) | この操作の線は下げない | 登録の集まり (signup_cluster) の人に使う、min_count より小さい回数。signup_cluster が要る |
| `actions[].severity` | `medium` / `high` | **必須** | 報告の重大度 (medium・high) |
| `max_findings_per_day` | 整数 (1〜200) | 既定 `50` | 1 つのソースで、1 日 (回数に届いた日。UTC) に開く指摘の数の上限。重大度ごとに別に数え、早く届いた順に残す。high が超えた時は、残りの数を 1 件の指摘にまとめて出す。medium の残りの数は coverage.notes に出す |
| `signup_cluster` | 節 | 登録の集まりを見ない | 同じ送り元 (IPv4 は 1 つの番地、IPv6 は /64) からの登録の集まり (ADR 0175)。集まりの人には、actions の行に書いた cluster_min_count を min_count の代わりに使う (行に書かない操作の線は下げない)。中継の出口と allowlist の shared_sources・source_ips では使わない。例 { window: 60m, min_signups: 3 }。集計条件 |
| `signup_cluster.window` | 期間 | **必須** | 登録の数を数える窓 (分の単位で 10m〜24h)。本人の登録を含む、どこかの窓で数える |
| `signup_cluster.min_signups` | 整数 (2〜100) | **必須** | 窓の中で登録した異なる利用者が、本人を入れてこの数以上なら集まりとみなす |

## page_harvest

page_harvest (1 つの送り元が、公開の画面を短い間に大量に読んだ) の条件 (ADR 0183)。窓・線・上限に既定は無い。

`checks.page_harvest:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 見ない (チェックは skip) | 見るソースの id。collect: hourly の wafv2 のソースだけ。空なら見ない。集計条件 |
| `endpoints` | 文字列、または節の並び (20 個まで) | 誤り (sources を書いたら必須) | 見る画面の口 (endpoints: の名前。例 [public_pages])。WAF のログで見えるメソッドに GET がある口だけ。パスは大小文字を問わずに当て、通した (ALLOW) GET だけを数える。集計条件 |
| `endpoints[].use` | 文字列、または文字列の並び | **必須** | 口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ |
| `window` | 期間 | 誤り (sources を書いたら必須) | 要求を数える窓の長さ (5 分の倍数で 15m〜60m)。窓は 5 分ずつずらすので、時の境目をまたぐ動きも数える。集計条件 |
| `min_count` | 整数 (1〜1e+07) | 誤り (sources を書いたら必須) | 窓の中の要求がこの数以上で知らせる (平常の記録の無い送り元の線)。小さくすると、引き直す時間が増える。集計条件 |
| `shared_min_count` | 整数 (0〜1e+07) | min_count × factor | allowlist の shared_sources (人の多い送信元) に使う min_count (min_count 以上) |
| `factor` | 整数 (1〜100) | 誤り (sources を書いたら必須) | その送り元の、過去の日の窓の数の最大のこの倍以上で知らせる (min_count と大きい方が線)。集計条件 |
| `baseline_days` | 整数 (2〜35) | 誤り (sources を書いたら必須) | 平常を見る過去の日数。全部の時を読めた日がこの半分に満たない間は low で知らせる |
| `exclude_waf_labels` | 文字列 (形 `^awswaf:[A-Za-z0-9_:-]{1,200}$`) の並び (20 個まで) | どのラベルも外さない | 外す要求に付くラベルの完全な名前 (awswaf: から。例 ["awswaf:managed:aws:bot-control:bot:verified"]。確かめ済みの検索エンジンなど)。外した数は報告に出す。集計条件 |
| `max_lookups` | 整数 (1〜24) | 誤り (sources を書いたら必須) | 1 日・1 ソースに引き直す時間の数の上限 (1 回に WAF のログ 1 時間分を読む)。時刻の順に引き、超えた時間の数は coverage.notes に出す。集計条件 |

## credential_hygiene

credential_hygiene (認証情報の衛生) の閾値。

`checks.credential_hygiene:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `unused_days` | 整数 (1 以上) | 既定 `90` | アクセスキーを未使用とみなす日数 (最終使用、使われていなければ作成・ローテーションから) |

## posture

posture (アカウントの設定の不備) の閾値。

`checks.posture:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `min_password_length` | 整数 (1〜128) | 既定 `14` | IAM パスワードポリシーの最小文字数の下限 |

## log_hygiene

log_hygiene (アプリのログに残った、載せるべきでない値) の条件 (ADR 0050)。

`checks.log_hygiene:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | 文字列の並び | 何も読まない | 見る cloudwatch-logs のソースの id (例 [app_prod])。空なら何も読まない。weekly の run ごとに 1 本、種類ごとの行数だけを数える。集計条件 |
| `kinds` | `secret_aws_access_key` / `secret_slack_token` / `secret_private_key` / `presigned_url_long_term_key` / `presigned_url` / `unfiltered_param` / `url_param` / `debug_sql` の並び | 何も数えない | 数える種類: secret_aws_access_key / secret_slack_token / secret_private_key / presigned_url_long_term_key / presigned_url / unfiltered_param / url_param / debug_sql。集計条件 |
| `param_fields` | 文字列 (形 `^[0-9A-Za-z_-]{1,64}$`) の並び (32 個まで) | kinds に unfiltered_param があれば誤り (必須) | unfiltered_param が見る送信項目の名前 (例 [name, address, tel]。1〜64 字の英数字・\_・-、32 個まで)。集計条件 |
| `url_param_fields` | 文字列 (形 `^[0-9A-Za-z_-]{1,64}$`) の並び (32 個まで) | kinds に url_param があれば誤り (必須) | url_param が見る URL のクエリの項目の名前 (例 [reset_password_token]。?名前=値 の値が空でない行を数える。値は読まない。形と数は param_fields と同じ)。集計条件 |

## source_volume_drop

source_volume_drop (ログの量の急落) の条件と閾値 (ADR 0109)。

`checks.source_volume_drop:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | `all`、または文字列の並び | 何も見ない (チェックは skip する) | 量を見る cloudwatch-logs のソースの id (例 [prod-nginx-access])。all なら設定の cloudwatch-logs のソースを全部見る。空なら何も見ない。24h 以下の窓のプロファイルが形式を読むソースだけが判定できる (読まないソースは config check と run が warn。ADR 0135)。集計条件。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `all` |
| `baseline_days` | 整数 (7〜60) | 既定 `14` | 平常帯 (中央値) に使う直近の日数 (7〜60)。読み終えた日だけを数える |
| `weekday_weeks` | 整数 (1〜8) | 既定 `4` | 同じ曜日の平常帯 (中央値) に使う週の数 (1〜8)。直近の平常帯と小さいほうで比べる |
| `min_weekday_points` | 整数 (1〜8) | 既定 `2` | 同じ曜日の平常帯を使うのに要る、読み終えた同じ曜日の日の数。足りなければ直近の平常帯だけと比べる |
| `drop_ratio` | 数 (0 より大きく、1 より小さい) | 既定 `0.3` | 行の数が平常帯のこの割合以下で medium (大きく減った) |
| `stop_ratio` | 数 (0 以上、1 より小さい) | 既定 `0.05` | 行の数が平常帯のこの割合以下で high (止まった)。drop_ratio より小さく |
| `min_lines` | 整数 (0 以上) | 既定 `1000` | 平常帯の行の数がこれ未満のソースは判定しない (少ないソースの割合は揺れで大きく動く) |
| `rise_ratio` | 数 (0〜1000) | 増える方を見ない (減る方だけ) | 行の数が平常帯 (直近と同じ曜日の中央値の大きいほう) のこの倍率以上で medium (急増。攻撃・ボット・消し忘れたデバッグのログ)。2〜1000。high にはしない。平常帯が 7 日に満たない間と min_lines 未満のソースは見ない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `5` |

## source_hour_gap

source_hour_gap (ログの一部が欠けた時。読んだ部品ごとの数を、ふだんの同じ時刻と比べる) の条件と閾値 (ADR 0162)。

`checks.source_hour_gap:` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `sources` | `all`、または文字列の並び | 何も見ない (チェックは skip する) | 欠けを見る cloudwatch-logs のソースの id (例 [prod-nginx-access])。all なら、時ごとの数が残りうるソース (collect: hourly か、形式が request_lines) を全部見る。空なら何も見ない。ログを引かず、ほかのチェックや取得の回が読んだ部品の数だけを比べる。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `all` |
| `baseline_days` | 整数 (7〜60) | 既定 `14` | 平常 (同じ時刻の部品の数の中央値) に使う直近の日数 (7〜60)。読み終えた、切れていない部品だけを数える |
| `weekday_weeks` | 整数 (1〜8) | 既定 `4` | 同じ曜日・同じ時刻の平常 (中央値) に使う週の数 (1〜8)。直近の平常と小さいほうで比べる |
| `min_weekday_points` | 整数 (1〜8) | 既定 `2` | 同じ曜日の平常を使うのに要る、同じ曜日・同じ時刻の部品の数。足りなければ直近の平常だけと比べる |
| `min_baseline_days` | 整数 (3〜60) | 既定 `7` | 判定に要る、直近の平常に数えた日の数 (3〜baseline_days)。満たない部品は判定しない (平常の蓄積待ち) |
| `drop_ratio` | 数 (0 より大きく、1 より小さい) | 既定 `0.3` | 部品の数が平常のこの割合以下なら欠けた部品 (報告の coverage.hours_suspect に出る。合わせて 60 分以上で medium) |
| `stop_ratio` | 数 (0 以上、1 より小さい) | 既定 `0.05` | 部品の数が平常のこの割合以下なら止まった部品 (合わせて 60 分以上で high)。drop_ratio より小さく |
| `min_lines` | 整数 (0 以上) | 既定 `200` | 平常の数 (1 時間あたり。15 分の部品には 1/4 を当てる) がこれ未満の部品は判定しない (夜・元から少ないソース) |
| `high_after` | 期間 | 既定 `2h` | 欠けた部品のうち、同じ時刻にほかのソースが欠けていなかったものが、合わせてこの長さ以上で high (15 分の倍数で 1h〜48h)。比べるソースが無い設定では、止まらない減りは medium のまま |

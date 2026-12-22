// Package scaffold は `arata config init` が書き出す設定の雛形と、現在の設定と雛形の差分 (`--diff`) を作る。
//
// 決定 (ADR 0014): arata は実行時に暗黙の既定のプロファイルを持たない。推奨の設定は雛形として書き出し、
// 実行時は設定ファイルに書いたものだけが効く。雛形のチェック一覧とパラメータの既定値は Registry と config.DefaultChecks() から
// 生成し、手書きの一覧とずれないようにする。
package scaffold

import (
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// Descriptions はチェックの 1 行説明 (雛形のコメントに出す)。登録済みのチェックは全部ここに書く (テストで保証する)。
var Descriptions = map[string]string{ // #nosec G101 -- 設定の説明文の表で、秘密の値は含まない
	"root_usage":              "ルートユーザーの利用 (critical)",
	"ecs_exec":                "本番のコンテナでシェルを開く操作 (ECS Exec の ExecuteCommand) を、誰が・どこに・何を、で毎回報告する。知らない主体 (high)、既知の主体 (medium)、失敗した試行は 1 段下げる (low / medium)",
	"unknown_assume_role":     "allowlist に無い呼び出し元の AssumeRole (high。全部が断られた試行は medium)",
	"oidc_assume_role":        "OIDC でのロールの引き受け (GitHub Actions など) を allowlist の oidc_subjects と比べる。既知のロールに知らない入り口から (high)、知らないロール (medium)、既知の入り口の回数が平常帯超え (low / medium)",
	"new_principal":           "allowlist にもベースラインにも無い主体 (medium)",
	"iam_changes":             "IAM の変更。deploy タグの主体なら info。アクセスキーの作成と、外の主体を信頼する信頼ポリシーは deploy タグでも下げない。誰でも (*) を信頼する形は high (medium / high)",
	"access_denied":           "拒否された API 呼び出しの急増。種類が多ければ権限の列挙の兆候 (medium / high)",
	"defense_evasion":         "監査・検知の仕組み (CloudTrail・GuardDuty・ログなど) を止める・弱める操作。deploy タグの主体なら 1 段下げる (critical / high)",
	"public_exposure":         "セキュリティグループ・S3・RDS・スナップショットなどを外部に開く設定変更。deploy タグでも下げない (high / medium / low)",
	"principal_new_source":    "既知の主体が初めての送信元 (/24・/48)・リージョンから使われた (アクセスキーの漏洩の典型)。導入直後は報告しない (low / medium / high)",
	"secret_access":           "秘匿値 (Secrets Manager・SSM SecureString) の初めての読み手・一括読み出し (low / medium / high)",
	"signin_session":          "aws login のログインのセッションの出し直しが、そのセッションでまだ見ていない送信元から来た (平常帯の外なら high、内なら low。near_prefix: true なら、平常帯と同じ /16・/32 の内は medium)。出し直しの失敗・セッションの数の増加 (low)。session_lookback を書くまで skip",
	"login_bruteforce":        "sign-in 失敗の IP 別件数が平常帯超え (medium)",
	"probe_paths":             "機密パス探索の 403/404 が平常帯超え (low)",
	"endpoint_abuse":          "設定した画面への多数の IP からの短時間の集中・「A のあと B」の連鎖がふだん超え。endpoints が空なら何もしない (medium / low)",
	"unused_region_activity":  "ふだん使わないリージョン (有効なリージョン − cloudtrail-lookup の regions) での書き込み。計算資源の作成は critical、試行は medium。deploy タグの主体なら 1 段下げる (critical / high / medium)",
	"cost_anomaly":            "AWS Cost Anomaly Detection の費用の異常を予想に対する増加の割合で (medium / high)。費用の削減の提案はしない",
	"waf_block_trend":         "WAF の新しく鳴り始めたルール・Top IP の入れ替わり (low)",
	"ai_path_usage":           "allowlist で tags: [ai] の主体の利用を主体 × 送信元 IP で毎回 1 行 (info。自己監査)",
	"credential_hygiene":      "未使用のアクセスキー・MFA 無しのコンソールユーザー・ルートのアクセスキー (medium / high)",
	"guardduty_findings":      "GuardDuty の findings。新規と件数の増加 (重大度は GuardDuty 準拠)",
	"user_denied":             "ログインした利用者 1 人への拒否 (401・403) の急増。本人とアプリの平常帯の両方を超えたもの。sources が空なら何もしない (medium)",
	"user_id_enumeration":     "ログインした利用者 1 人が、ID を含むパスの型で開いた異なる ID の多さ。拒否に混ざる成功は high。sources と path_ids が要る (high / medium)",
	"user_path_breadth":       "ログインした利用者 1 人が触ったパスの型の多さ。sources と path_ids が要る (low)",
	"rate_limited_ip":         "アプリの回数の制限 (429) が 1 日に集まった IP。user_sources を書けば、同じ IP からログインできた利用者の数を添える (low)",
	"signup_burst":            "同じ送り元から短い時間 (window) に集まった登録の成功 (high)。同じ /24・/48 の束の集中 (medium。方法の偏り・罠が重なれば high) と、登録の方法の時間帯の偏り (medium。ADR 0106)。path_sources・paths・methods・success_statuses が要る。Logs Insights は時の単位で続きから読む",
	"user_inactive_access":    "有効でない利用者 (アプリが actor の行に state= を付けた身元) の要求。通った要求があれば critical。sources が要る。Logs Insights は時の単位で続きから読む (ADR 0098)",
	"source_volume_drop":      "cloudwatch-logs のソースの日の行の数が、同じ曜日と直近の中央値の小さいほうから大きく減った日 (ログの停止・形の変更・権限の外れ)。止まったは high、大きな減りは medium。sources が要る。ログを引かず、ほかのチェックの収集が残した日の値を読む (ADR 0109)",
	"trap_hit":                "アプリの罠 (ふつうの利用者が触れない入口・隠した項目・存在しない ID) に当たった送り元。lock は high、record は medium。sources が要る。user_inactive_access と同じクエリを使い、クエリを足さない (ADR 0106)",
	"account_suspension":      "アプリの凍結の急増 (by の種類ごとに時間帯の平常帯と比べる。medium) と、API の鍵による凍結 (鍵ごとの平常帯。平常の無い鍵は api_key_min_count。high)。sources が要る。クエリを足さない (ADR 0106)",
	"account_suspension_open": "解除されないまま open_days を過ぎた凍結が、種類ごとの max_open を超えた (state 型。low、罠の凍結 system は medium)。設定は account_suspension を読む (ADR 0106)",
	"waf_label_spike":         "WAF のマネージドのラベル (ATP・ACFP) の時の数が、時間帯の平常帯を超えた (medium)。labels と、waf_managed_labels の collect: hourly のソースが要る。クエリを足さない (ADR 0106)",
	"endpoint_denied_spike":   "入口の束 (ログイン・登録・再設定・API など) への拒否の 60 分の件数が、時間帯の平常帯を超えた (medium)。異なる送り元の数も超えれば high (IP を替える詰め込み・総当たり)。sources・statuses・groups が要る。signup_burst と同じクエリ B に行を足す (ADR 0112)",
	"dest_fanout":             "1 つの送り元 (IP・/24・/64) が 60 分に多くの別の宛先へ、再設定の申し込み・確認メールの再送・ログインを送った (列挙・乗っ取りの下調べ。medium、多ければ・Tor・怪しい IP の一覧なら high)。アプリの dest の行 (arata help ai dest) と sources・ops が要る。クエリ D が 1 本増える (ADR 0117)",
	"signup_waf_risk":         "危険のラベル (ACFP) の付いた作成の要求に、同じ送り元・近い時刻の登録の成功を結んだ (medium)。その利用者に後の動き (罠・広い送り元・無効な利用者の要求) があれば high。signup_waf と signup の行が要る (ADR 0106)",
	"user_multi_source":       "同じ利用者が 1 時間に多数の広い送り元 (IPv4 の /16・IPv6 の /32) から使われた (ログインの使い回し)。sources が要る。user_inactive_access と同じクエリを使い、クエリを足さない (ADR 0099)",
	"client_mismatch":         "TLS の指紋 (JA4) と User-Agent の名乗りの食い違い (アプリ・ブラウザのふりをした道具)。sources と families が要る。WAF のログのクエリが 1 本増える (high / medium。ADR 0100)",
	"log_hygiene":             "アプリのログに残った秘密の値・署名付き URL・隠されていない送信項目・URL のクエリに残った項目・本番の debug の、種類ごとの行数 (値は取り出さない)。sources と kinds が空なら何も読まない (high / medium / low)",
	"posture":                 "CloudTrail 証跡と検証・GuardDuty 有効・ルート MFA・S3 Public Access Block・パスワードポリシー・インターネット向けの ALB の WAF (high / medium)",
	"access_analyzer":         "IAM Access Analyzer の外部アクセス findings (公開は high、他は medium)",
	"waf_review":              "WAF の修正提案の候補を report.json の proposals に (正規の画面での大量 BLOCK は low の finding にも)",
}

// paramComments は checks.<check>.<key> の説明。
var paramComments = map[string]string{ // #nosec G101 -- 設定の説明文の表で、秘密の値は含まない
	"login_bruteforce.paths":                      "sign-in の送信先。前方一致ではなく完全一致 (クエリ文字列は除いて比べる)。Devise のスコープ付きパス (/admin/users/sign_in など) は実際のパスに合わせる。集計条件なので overrides では変えられない",
	"login_bruteforce.methods":                    "sign-in 試行とみなす HTTP メソッド",
	"login_bruteforce.failure_statuses":           "失敗とみなすステータス (Devise の再表示は、生成された initializer の既定なら 422、古い initializer のままなら 200。arata help ai logs の「よく詰まる点」。成功は 302 / 303)",
	"login_bruteforce.baseline_days":              "平常帯 = その IP 自身の直近 baseline_days 日の中央値 × factor",
	"login_bruteforce.factor":                     "平常帯の倍率",
	"login_bruteforce.min_count":                  "平常帯の下限 (中央値 0 の IP もこの件数までは鳴らさない)",
	"login_bruteforce.min_baseline_days":          "「初出」判定に要る、データのある過去日数 (導入直後に全部が初出になるのを防ぐ)",
	"login_bruteforce.top_ip_min_count":           "その日の最多 IP が初出なら、この件数以上で報告",
	"login_bruteforce.shared_min_count":           "allowlist の shared_sources (人の多い送信元) の IP の平常帯の下限 (min_count の代わり。書かなければ min_count の 5 倍)。その IP の初出は報告しない",
	"probe_paths.paths":                           "機密パスの接頭辞。集計条件なので overrides では変えられない",
	"probe_paths.exclude_paths":                   "対象から外す接頭辞 (正規の管理画面など)",
	"probe_paths.statuses":                        "探索とみなすステータス",
	"probe_paths.baseline_days":                   "平常帯の日数",
	"probe_paths.factor":                          "平常帯の倍率",
	"probe_paths.min_count":                       "平常帯の下限",
	"probe_paths.min_baseline_days":               "「初出」判定に要る過去日数",
	"probe_paths.top_ip_min_count":                "その日の最多 IP が初出なら、この件数以上で報告",
	"endpoint_abuse.endpoints":                    "見る画面 (例 [{ name: signup, paths: [/signup], methods: [POST] }])。空なら何もしない。paths は glob (* は 1 区間、** は 0 区間以上、:id は数字か UUID)。sources: [<ソース ID>] で数えるソースを選ぶ (http_access のみ)。集計条件",
	"endpoint_abuse.window":                       "集計の時間幅 (1 日を割り切る 1m〜1h)。集計条件",
	"endpoint_abuse.baseline_days":                "平常帯 = 過去 baseline_days 日の全部の時間幅の p99",
	"endpoint_abuse.min_baseline_days":            "平常帯を使うのに要る、ログを収集した過去日数 (足りない間は min_* の絶対の閾値だけで判定)",
	"endpoint_abuse.factor":                       "閾値 = 平常帯 × factor (と min_* の大きいほう)",
	"endpoint_abuse.min_distinct_ips":             "時間幅ごとの異なり IP 数の下限 (分散した集中。medium)",
	"endpoint_abuse.min_count":                    "時間幅ごとの件数の下限 (量。low)",
	"endpoint_abuse.ua_concentration":             "同じ UA が min_ips 以上の IP にまたがり平常帯も超えたら根拠に添える (単独では報告しない。UA はハッシュだけ保存)",
	"endpoint_abuse.follow_ups":                   "「A のあと B」の連鎖 (例 [{ from: signup, to: message, within: 30m, min_ips: 5 }])。集計条件",
	"endpoint_abuse.exclude_paths":                "endpoints に当たっても数えないパス (glob)。集計条件",
	"waf_block_trend.top_n":                       "BLOCK 件数の Top IP の入れ替わりを見る数",
	"waf_block_trend.min_count":                   "Top IP の新顔として報告する BLOCK 件数の下限",
	"waf_block_trend.new_rule_min_count":          "新しく鳴り始めたルールとして報告する BLOCK 件数の下限",
	"waf_block_trend.baseline_days":               "過去と比べる日数",
	"waf_block_trend.min_baseline_days":           "「初出」判定に要る過去日数",
	"access_denied.error_codes":                   "拒否とみなす CloudTrail の errorCode (完全一致)。events に残す条件なので overrides では変えられない。後から足したコードは過去分が無いので平常帯 0 から始まる",
	"access_denied.min_distinct_apis":             "拒否された API の種類がこれ以上 (かつ平常帯超え) で報告 (medium)",
	"access_denied.high_distinct_apis":            "種類がこれ以上なら high (列挙ツールは数十種類を叩く)",
	"access_denied.baseline_days":                 "平常帯 = その主体自身の直近 baseline_days 日の中央値 × factor (件数・種類それぞれ)",
	"access_denied.factor":                        "平常帯の倍率",
	"access_denied.min_count":                     "件数の条件の下限 (同じ API を叩き続ける設定ミスなど。medium 止まり)",
	"access_denied.min_baseline_days":             "平常帯を使うのに要る、拒否のある過去日数 (それ未満は平常帯 0 として絶対の閾値だけで判定)",
	"defense_evasion.min_log_retention_days":      "ロググループの保持期間の下限。PutRetentionPolicy でこれより短くしたら報告 (arata の監査対象のロググループなら critical)",
	"defense_evasion.trail_buckets":               "CloudTrail の証跡の宛先バケット (例 [example-trail-bucket])。バケットポリシーの削除・ライフサイクルの設定を報告する。保存済みの CreateTrail / UpdateTrail の宛先も自動で加わる",
	"defense_evasion.expected_log_retention":      "想定済みの短い保持期間の一覧 (例 [{ log_group: /example-app/staging/*, principal: \"arn:aws:iam::123456789012:role/example-deploy\", min_days: 30 }])。作り直すたびに短い保持が付く試験環境など。3 つとも必須で、全部合う PutRetentionPolicy だけを low に下げる (消さない)。log_group は glob、principal は ARN か allowlist の arn_pattern と同じ形、min_days は想定する日数の下限 (min_log_retention_days より小さく)。arata の監査対象のロググループとほかの操作は下げない。理由はコメントに書く。100 件まで (ADR 0026 の追記)",
	"public_exposure.sensitive_ports":             "0.0.0.0/0・::/0 に開けたら high にするポート (範囲が重なれば該当。全ポートは常に high、他のポートは low)",
	"principal_new_source.baseline_days":          "「初めて」とみなすために比べる過去の日数 (送信元は /24・/48、リージョンは書き込みのあったもの)",
	"principal_new_source.min_baseline_days":      "判定に要る、CloudTrail を収集し終えた過去日数 (活動の無い日も数える (導入直後は報告しない。既定は baseline_days の半分)",
	"principal_new_source.min_writes":             "新しい送信元からの書き込みがこれ以上なら medium (未満は low。allowlist の dynamic_source: true の主体は low を出さない)",
	"unused_region_activity.compute_apis":         "計算資源の作成とみなす操作 (<サービス>:<操作>。Lambda の版の接尾辞は吸収)。成功は critical、失敗 (試行) は medium",
	"unused_region_activity.ignore_event_sources": "数えない eventSource (グローバルサービス。記録が us-east-1 に入るので、us-east-1 を cloudtrail-lookup の regions に入れていないときの誤報を防ぐ)",
	"cost_anomaly.lookback_days":                  "直近何日に終わった (続いている) 異常を引くか。問い合わせの条件",
	"cost_anomaly.min_impact_usd":                 "影響額 (USD) がこれ未満は割合が大きくても報告しない (1 USD → 5 USD の +400% のような誤報を防ぐ)。問い合わせの絞り込みにも使う",
	"cost_anomaly.medium_impact_ratio":            "予想に対する増加の割合 (影響額 / 予想額) がこれ以上で medium (0.5 = 予想の 1.5 倍)。固定の金額ではなく比で見る",
	"cost_anomaly.high_impact_ratio":              "これ以上で high (1.0 = 予想の 2 倍)",
	"user_denied.sources":                         "数えるソースの id (request_lines で request.user_id のあるもの)。空なら数えない (Logs Insights も流さない)。集計条件",
	"user_denied.statuses":                        "拒否として数えるステータス (4xx・5xx。3xx は書けない)。集計条件",
	"user_denied.store_min":                       "ストアに残す利用者の日の件数の下限。集計条件",
	"user_denied.store_top":                       "日ごとに残す利用者の数 (件数の多い順)。集計条件",
	"user_id_enumeration.sources":                 "数えるソースの id (path_ids も要る)。空なら数えない。集計条件",
	"user_id_enumeration.success_statuses":        "成功として数えるステータス。集計条件",
	"user_id_enumeration.denied_statuses":         "拒否として数えるステータス。拒否を転送で返すアプリは 302 などを足せる (GET と HEAD だけ数える)。集計条件",
	"user_id_enumeration.store_min":               "ストアに残す (利用者, 型) の日の異なる ID の数の下限。集計条件",
	"user_id_enumeration.store_top":               "日ごとに残す (利用者, 型) の数 (異なる ID の多い順)。集計条件",
	"user_path_breadth.sources":                   "数えるソースの id (path_ids も要る)。空なら数えない。集計条件",
	"user_path_breadth.store_min":                 "ストアに残す利用者の日の型の数の下限。集計条件",
	"user_path_breadth.store_top":                 "日ごとに残す利用者の数 (型の多い順)。集計条件",
	"user_denied.min_count":                       "1 日の拒否の件数の下限 (仮の値。実データで見直す)",
	"user_denied.baseline_days":                   "平常帯 = 直近 baseline_days 日の日の値の中央値",
	"user_denied.min_baseline_days":               "アプリの記録のある日がこれに満たない間は判定しない。本人の値の残った日がこれに満たない利用者は、本人の帯を使わない",
	"user_denied.factor":                          "本人の平常帯の倍率",
	"user_denied.app_factor":                      "アプリの平常帯 (ふだんの日の、いちばん多い利用者の値の中央値) の倍率",
	"user_denied.window":                          "ゆっくりした試しを見る窓 (日の値を足し上げる日数)",
	"user_denied.min_count_window":                "窓の和の下限 (仮の値)",
	"user_denied.min_days":                        "窓の中で値のあった日の数の下限",
	"user_id_enumeration.min_distinct":            "(利用者, 型) の 1 日の異なる ID の数の下限 (仮の値)",
	"user_id_enumeration.high_min_denied":         "拒否のあった ID がこれ以上で、成功が 1 つ以上あれば high",
	"user_id_enumeration.exclude_templates":       "数えない型 (glob。* は 1 区間。例 [/courses/*])。だれでも見られる公開の画面",
	"user_id_enumeration.baseline_days":           "平常帯 = 直近 baseline_days 日の日の値の中央値",
	"user_id_enumeration.min_baseline_days":       "アプリの記録のある日がこれに満たない間は判定しない",
	"user_id_enumeration.factor":                  "本人の平常帯の倍率",
	"user_id_enumeration.app_factor":              "アプリの平常帯 (その型の、ふだんの日のいちばん多い利用者の値の中央値) の倍率",
	"user_id_enumeration.window":                  "ゆっくりした試しを見る窓",
	"user_id_enumeration.min_count_window":        "窓の和の下限 (仮の値)",
	"user_id_enumeration.min_days":                "窓の中で値のあった日の数の下限",
	"user_path_breadth.min_templates":             "1 日に触った型の数の下限 (仮の値)",
	"user_path_breadth.baseline_days":             "平常帯 = 直近 baseline_days 日の日の値の中央値",
	"user_path_breadth.min_baseline_days":         "アプリの記録のある日がこれに満たない間は判定しない",
	"user_path_breadth.factor":                    "本人の平常帯の倍率",
	"user_path_breadth.app_factor":                "アプリの平常帯の倍率",
	"rate_limited_ip.statuses":                    "数えるステータス (アプリの回数の制限が返すもの)。集計条件",
	"rate_limited_ip.paths":                       "数えるパスの接頭辞。空なら全パス。集計条件",
	"rate_limited_ip.user_sources":                "同じ IP からログインできた利用者の数 (ip_users) を数えるソースの id (request_lines で request.user_id と ip のあるもの)。空なら数えない。集計条件",
	"rate_limited_ip.ip_users_store_min":          "ストアに残す ip_users の下限 (人)。集計条件",
	"rate_limited_ip.ip_users_store_top":          "日ごとに残す IP の数 (ip_users の多い順)。集計条件",
	"rate_limited_ip.min_count":                   "報告する 1 日の件数の下限 (仮の値。平常帯は持たない)",
	"rate_limited_ip.shared_min_count":            "allowlist の shared_sources (人の多い送信元) の IP の下限 (仮の値。超えたら shared_heavy)",
	"signup_burst.sources":                        "登録の成功を signup の行 (request.signup) で数えるソースの id (作った ID の異なりで数える。path_sources と同じソースは書けない)。集計条件",
	"user_inactive_access.sources":                "有効でない利用者の要求を数えるソースの id (request_lines で request.user_id に user_state を書いたもの)。空なら読まない。集計条件",
	"user_inactive_access.states":                 "有効でない状態 (アプリが state= に出す値)。通った要求は critical、すべて拒まれたら medium。案の値。アプリの値に合わせる。集計条件",
	"user_inactive_access.ignore_states":          "数えるだけの状態 (アプリが通す作りの状態。例 [unconfirmed])。states にもここにも無い値は unknown_state (medium)。集計条件",
	"user_inactive_access.dormant_days":           "休眠 (印 D) の日数。前回の活動の日がこれより前か、記録が無い利用者。D だけでは報告せず、数を coverage に出す。user_last_seen の始まりから、この日数が過ぎるまでは分からない。集計条件",
	"user_inactive_access.reset_window":           "再設定の後の利用 (印 R) と、認証の行なしの復帰 (印 N) の窓 (5m〜24h)。R と強い印 1 つか弱い印 2 つで high・弱い印 1 つで medium、N と D と強い X で high (ADR 0107)。集計条件",
	"user_inactive_access.return_gap":             "印 N の「間を空けて」(日の単位。1d〜dormant_days)。前の活動の日がその日 − 1 日 − この日数より前で、戻った最初の要求の前の reset_window に auth の成功が無い。集計条件",
	"user_inactive_access.suspect_ip_reasons":     "怪しい送り元 (印 X) に使う、怪しい IP の一覧 (ip_list) の理由。ip_list.reasons に書いたものだけ。空なら使わない",
	"user_inactive_access.cloud_ranges":           "怪しい送り元 (印 X) にクラウドの事業者の範囲 (ip_ranges) を使う。ip_ranges が無ければ使わない (coverage に出す)",
	"user_inactive_access.relay_ranges":           "中継の出口 (ip_ranges の icloud_relay) を、怪しい送り元 (印 X) の ip_list・cloud の理由にしない (共有の出口。外した理由は data の relay に残す)。中継の一覧が無ければ何もしない",
	"user_inactive_access.strong_ip_reasons":      "suspect_ip_reasons のうち強い X にする理由 (攻撃の一覧の送り元。中継・共有の送り元なら弱い)。ほかの理由は弱い X。R と強い印 1 つ、または弱い印 2 つで high、弱い印 1 つは medium (ADR 0107)",
	"user_inactive_access.anonymous":              "匿名のネットワークの出口 (ip_ranges の tor_exit) を強い X にする。false なら弱い X。一覧が無ければ使わない (coverage に出す)",
	"user_multi_source.relay_ranges":              "同じ中継の事業者の出口 (ip_ranges の icloud_relay) を、まとめて 1 つの広い送り元として数える (data の relay_sources)。中継の一覧が無ければ何もしない (coverage に出す)",
	"user_inactive_access.flow":                   "再設定の流れの入口 (sources と、request・link・update の段ごとの [{ method, path }]、window、link_window、max_update_attempts)。書けば本人の形 (同じ送り元のまとまりから申し込み → リンク → 更新が窓の中に順に) で弱い X を 1 段下げ、no_link・update_repeat を強い印にする。画面と API の両方の経路を書く。update の行は after_reset と同じく methods と any_extension も書ける。link_window (申し込みとリンクを遡る窓。書かなければ window と同じ) は再設定トークンの有効時間に合わせる。書かなければ見ない。集計条件 (ADR 0107・0113・0124)",
	"user_inactive_access.after_reset":            "再設定の後 reset_window の中に数える書き込みの入口 (outbound・email_change・password_change・link_change・account_update ごとの [{ method, path }])。account_update は名前・メール・パスワードなどを 1 つの入口で更新するアプリ用で、項目を問わない (アカウントの変更として扱う)。通った要求は印 sensitive_after (強い。本人の形の再設定なら弱い、ただし別のまとまりからのアカウントの変更は強いまま。ADR 0115)。件数と種類だけを data に出す。書いた種類だけ数える。PUT と PATCH の両方を受ける入口は methods: [PUT, PATCH]、/account.json も同じ処理に届くアプリ (Rails など) は any_extension: true を行に足す (例 { methods: [PUT, PATCH], path: /account, any_extension: true })。集計条件 (ADR 0107・0124)",
	"user_inactive_access.passed_exempt":          "その状態の利用者にもアプリが通す入口 (サインアウト・版の確認など)。当たって通った要求は passed に数えない (例 [{ states: [suspended], method: GET, path: /api/app/version }])。path は glob (全体一致、問い合わせは見ない)。method は必須。10 まで。空なら除外しない。集計条件 (ADR 0105)",
	"user_inactive_access.relogin":                "自動でロックされた本人が、ロック中に外部の ID の連携で入り直した後の通った要求を、critical から medium に下げる条件 (例 { states: [locked], via: [oauth], window: 1h })。同じ利用者・同じ IP の auth の成功の後 window の中だけ。via は oauth だけ。前の 24h に after_reset.link_change の要求があれば下げないので、link_change も書く。空なら下げない。集計条件 (ADR 0123)",
	"trap_hit.sources":                            "罠の当たりの行 (request.trap) を読むソースの id (request_lines で request.user_id と request.trap を書いたもの)。空なら読まない。集計条件",
	"trap_hit.names":                              "数える罠の名前 (小文字・数字・_・- の 64 文字まで。50 個まで)。空なら形に合う全部",
	"trap_hit.waf_paths":                          "罠の入口のパス (glob の全体一致・大小文字を問わない。メソッドは問わない)。signup_waf で送り元の JA4 を引く。signup_waf.sources が要る",
	"dest_fanout.sources":                         "送り元ごとの宛先の数を数えるソースの id (request_lines で request.dest を書き、ip を取り出すもの)。空なら読まない。宛先の値は部品の行にだけ残す。集計条件 (ADR 0117。arata help ai dest)",
	"dest_fanout.ops":                             "数える入口 (アプリの dest の行の op。例 [reset_request, confirm_resend, login_failure]。小文字と _ の 32 文字まで、16 まで)。sources を書いたら要る。集計条件",
	"dest_fanout.min_dests":                       "IP の 60 分の窓の宛先の数がこれ以上で medium (ふつうの送り元は 2 まで。案の値)",
	"dest_fanout.high_dests":                      "IP の窓の宛先の数がこれ以上で high",
	"dest_fanout.group_min_dests":                 "まとまり (IPv4 の /24・IPv6 の /64。窓の IP が 2 つ以上) の宛先の数がこれ以上で medium (携帯の網は多くの利用者が同じ /24 にいるので高めに)。中継の出口・shared_sources はまとまりに入れない",
	"dest_fanout.shared_min_dests":                "shared_sources (人の多い送信元) の IP の下限 (medium。上げない)",
	"dest_fanout.strong_ip_reasons":               "min_dests 以上の IP を high に上げる、怪しい IP の一覧 (ip_list) の理由。ip_list.reasons に書いたものだけ。空なら使わない",
	"dest_fanout.anonymous":                       "匿名のネットワークの出口 (ip_ranges の tor_exit) の min_dests 以上の IP を high に上げる。中継の出口は上げない。一覧が無ければ使わない (coverage に出す)",
	"account_suspension.sources":                  "凍結を判定するソースの id (request_lines で request.suspension を書いたもの)。空なら判定しない (行の読み取りは request.suspension で決まる)",
	"account_suspension.baseline_days":            "平常帯に使う過去の日数 (凍結の行を読んだ日だけ。同じ時の値の中央値)",
	"account_suspension.factor":                   "平常帯の中央値に掛ける倍率",
	"account_suspension.min_count":                "平常帯の下限 (時の凍結の数がこれ以下なら鳴らさない)",
	"account_suspension.min_baseline_days":        "急増の判定に要る、凍結の行を読んだ過去の日数 (満たない間は coverage.notes に残りの日数)",
	"account_suspension.api_key_min_count":        "直近 baseline_days に凍結の無い API の鍵の、日の凍結の数の下限 (これ以上で high)",
	"account_suspension.open_days":                "account_suspension_open が数える、凍結から解除されないまま過ぎた日数",
	"account_suspension.max_open":                 "account_suspension_open の、by の種類ごとの上限 (超えたら報告する。other は知らない種類)",
	"user_multi_source.sources":                   "同じ利用者の送り元を数えるソースの id (request_lines で request.user_id に user_state を書いたもの)。空なら読まない。集計条件",
	"user_multi_source.high_wide":                 "1 時間の広い送り元 (/16・/32) がこれ以上で high (1 つのアプリの実データで、正規の利用者は 4 日で計 2 人。ほかのアプリでは日の値 multi_source_dist で見直す)",
	"user_multi_source.critical_wide":             "これ以上で、id に印 (state・作ってから new_within 以内・user_inactive_access の R・N・D) があれば critical (3〜high_wide)",
	"user_multi_source.new_within":                "作ったばかりの id (登録の時刻からの長さ。1h〜7d)。集計条件",
	"user_multi_source.high_countries":            "high_wide 以上を high にするのを、クラウド・Tor の出口があるか、国がこれ以上のときに絞る (ほかは medium。組織と国の表 ip_orgs と ip_ranges が要る。材料が欠けたら high のまま)。high_orgs と一緒に書く。消せば絞らない。2〜64",
	"user_multi_source.high_orgs":                 "1 時間の送り元の組織 (会社名) がこれ以上で high (広い送り元が high_wide 未満でも)。high_countries と一緒に書く。3〜64",
	"user_multi_source.high_hosting":              "high_wide 以上で、ホスティング (VPS・レンタルサーバー) の事業者の IP を 1 つでも含めば high に残す (arata に埋め込んだ AS 番号の一覧。high_countries・high_orgs と一緒のときだけ書ける)。消せば見ない",
	"user_multi_source.origin_max_age":            "組織と国の表の月の 1 日 (と Tor の一覧を取った日) からの期限。過ぎたら絞らず、今までの判定 (high) に戻す。31d〜92d",
	"waf_managed_labels.sources":                  "マネージドのルールグループのラベルの件数を数える wafv2 のソースの id。空なら数えない (クエリは今の形のまま)。チェックではない (日の値 waf_label と coverage の waf_labels。ADR 0106)。集計条件",
	"waf_managed_labels.labels":                   "数えるラベルの完全な名前 (awswaf: から。60 個まで)。雛形は ATP と ACFP の推奨 (入れていないグループのラベルは 0 のまま)。CloudFront の WebACL なら応答の検査のラベル (…:failed_login_response:high など) も足せる。集計条件",
	"waf_managed_labels.missing_credential_share": "守りの設定のずれ: 名前空間 (ATP・ACFP) の要求のうち missing_credential の付いた割合がこれ以上の日に、doctor の warn と waf_review の observation (label_config_drift)。割合は coverage に毎回出る",
	"waf_managed_labels.missing_credential_min":   "割合を見る分母 (ATP はどれかの ATP のラベルが付いた要求、ACFP は signal:creation_page の要求) の下限",
	"waf_label_spike.labels":                      "急増を見るラベル (waf_managed_labels.labels の部分集合。例 ACFP の risk_score:high・signal:automated_browser、ATP の aggregate:volumetric:ip:high)。空なら判定しない",
	"waf_label_spike.baseline_days":               "平常帯に使う過去の日数 (ソースを読んだ日のうち、ラベルの名前空間が初めて付いた日以後だけ)",
	"waf_label_spike.factor":                      "平常帯の中央値に掛ける倍率",
	"waf_label_spike.min_count":                   "平常帯の下限 (時の数がこれ以下なら鳴らさない)",
	"waf_label_spike.min_baseline_days":           "急増の判定に要る、平常帯に数える過去の日数",
	"signup_waf.sources":                          "WAF のログとの突き合わせのクエリ signup_waf を流す wafv2 のソースの id (1 日に WAF のログ 1 日分を多く読む。時の単位で続きから読む。ADR 0106)",
	"signup_waf.creation_paths":                   "作成のパス (glob の全体一致・大小文字を問わない。* と ** と :id が使える。問い合わせは見ない)。POST だけを数える",
	"signup_waf_risk.labels":                      "危険のラベルの完全な名前 (awswaf: から。signup_waf の列になる。例 ACFP の risk_score:high・signal:automated_browser)",
	"signup_waf_risk.join_window":                 "危険な作成の要求と登録の成功を結ぶ、時刻の差の上限 (分の単位で 1m〜10m)",
	"signup_waf_risk.follow_days":                 "後の動き (trap_hit・user_multi_source・user_inactive_access) を見る、登録の日からの日数 (1〜14)",
	"client_mismatch.sources":                     "JA4 と UA の名乗りを数える wafv2 のソースの id。空なら読まない。集計条件",
	"client_mismatch.families":                    "名乗りの系統 (8 つまで。例 [{ name: app_ios, kind: app, claim: 'ExampleApp/[^ ]* \\([^)]*ios', shape: '<UA の全体の正規表現>', ja4: [<本物のアプリの JA4>] }, { name: browser, kind: browser, claim: 'Mozilla/5\\.0 ' }])。空なら何もしない。選び方は playbook。集計条件",
	"client_mismatch.max_ip_lookups":              "止める案の IP を知るために WAF のログを 1 時間分引き直す、1 日・1 ソースの回数の上限 (1〜24。high を先に。仮の値)。集計条件",
	"client_mismatch.min_count":                   "1 時間の束 (系統, JA4 の a 部と b 部) の件数の下限。これより少ない束は判定しない (仮の値。日の値 client_mix_hour で見直す)",
	"client_mismatch.baseline_days":               "ブラウザの束が常連か (前の日に 1 時間 min_count 以上の時があったか) を見る日数。常連は low、新顔は medium",
	"client_mismatch.min_baseline_days":           "常連かを決めるのに要る、記録のある前の日の数。足りない間のブラウザの束は low",
	"client_mismatch.exclude_waf_labels":          "ブラウザの束 (B) から外す要求の WAF のラベル (完全な名前。例 [awswaf:managed:aws:bot-control:bot:verified]。Bot Control の検証済みのボット)。外した数は client_mix_excluded に残る。空なら外さない。集計条件",
	"client_mismatch.exclude_waf_rules":           "ブラウザの束 (B) から外す要求を終わらせた WAF の規則の名前 (terminatingRuleId。例 [allow-good-bots])。空なら外さない。集計条件",
	"signup_burst.path_sources":                   "登録の成功をパス・メソッド・ステータスで数えるソースの id (http_access で ip・path・method・status を取り出すもの)。空なら読まない。集計条件",
	"signup_burst.paths":                          "登録のパス (glob。:id は数字の 1 区間)。path_sources を書いたら必須。集計条件",
	"signup_burst.methods":                        "登録のメソッド。path_sources を書いたら必須。集計条件",
	"signup_burst.success_statuses":               "登録の成功のステータス (アプリが登録の成功に返すもの)。path_sources を書いたら必須。集計条件",
	"signup_burst.window":                         "数える窓 (分の単位、1m〜1h。1 分の箱をずらして数える)。集計条件",
	"signup_burst.min_count":                      "窓の中の登録の成功の下限 (仮の値。平常帯は持たない)",
	"signup_burst.shared_min_count":               "allowlist の shared_sources (人の多い送信元) の IP の下限 (仮の値)",
	"signup_burst.prefix_min_count":               "同じ IPv4 の /24・IPv6 の /48 の束の、窓の中の登録の成功の数の下限 (2 つ以上の送り元のときだけ。medium、方法の偏り・罠の当たりが重なれば high。ADR 0106)",
	"signup_burst.via_baseline_days":              "登録の方法 (signup の行の via) ごとの時の数の平常帯に使う過去の日数 (登録を読んだ日の、同じ時の中央値。sources のソースだけ)",
	"signup_burst.via_min_baseline_days":          "方法の偏りの判定に要る、登録を読んだ過去の日数",
	"signup_burst.via_factor":                     "方法の平常帯の中央値に掛ける倍率",
	"signup_burst.via_min_count":                  "方法の平常帯の下限 (時の数がこれ以下なら鳴らさない)",
	"signup_burst.ja4_min_count":                  "同じ TLS の指紋 (JA4) の作成の POST の、窓の中の数の下限 (signup_waf を書いたときだけ。medium。ADR 0106)",
	"signup_burst.ja4_min_ips":                    "JA4 の束ねに要る、その窓の異なる送り元の数",
	"signup_burst.ja4_common_share":               "束ねない JA4 の、平常の作成の POST に占める割合 (これ以上はふつうのブラウザとみなす)",
	"signup_burst.ja4_baseline_days":              "JA4 の平常の割合に使う過去の日数 (signup_waf を読んだ日だけ)",
	"signup_burst.ja4_min_baseline_days":          "JA4 の束ねの判定に要る、signup_waf を読んだ過去の日数",
	"endpoint_denied_spike.sources":               "入口の束ごとの拒否を数えるソースの id (http_access で ip・path・method・status を取り出すもの。束ごとに 1 つのソースを勧める)。空なら読まない。集計条件",
	"endpoint_denied_spike.statuses":              "数える拒否のステータス (400〜499。404 と 429 は書けない。alb_access はターゲットのステータスで数える)。集計条件",
	"endpoint_denied_spike.groups":                "入口の束 (name・paths (glob の全体一致)・methods)。8 つまで、パスは束ごとに 10 個まで。重なるパスは先に書いた束に入れる。空なら読まない。集計条件",
	"endpoint_denied_spike.baseline_days":         "平常帯 (同じ UTC の時の最大) に使う過去の日数。超えた印を作り直すのに 2 倍の日を読む (retention.metrics は 2 × baseline_days + 2 日以上)",
	"endpoint_denied_spike.min_baseline_days":     "判定に要る、クエリ B を読んだ過去の日数",
	"endpoint_denied_spike.min_count":             "60 分の窓の件数の下限 (これと平常帯の band_factor 倍の両方以上で medium)",
	"endpoint_denied_spike.band_factor":           "平常帯の件数 (1 で下支え) に掛ける倍率",
	"endpoint_denied_spike.min_sources":           "窓の異なる送り元の数の下限 (medium に加え、これと平常帯の sources_factor 倍の両方以上で high)",
	"endpoint_denied_spike.sources_factor":        "平常帯の送り元の数 (1 で下支え) に掛ける倍率",
	"endpoint_denied_spike.min_day_count":         "日の件数の下限 (これ以上かつ平常の日の中央値の day_factor 倍を超えたら medium)",
	"endpoint_denied_spike.day_factor":            "平常の日の件数の中央値に掛ける倍率",
	"rate_limited_ip.suggest_min_users":           "ip_users がこれ以上なら suggest_shared (shared_sources の IP には付けない)、未満なら few_users (仮の値)",
	"oidc_assume_role.baseline_days":              "既知の入り口の回数の平常帯 = その組 (プロバイダ・sub・ロール) 自身の直近 baseline_days 日の日次の回数の中央値 × factor",
	"oidc_assume_role.factor":                     "平常帯の倍率",
	"oidc_assume_role.min_count":                  "平常帯の下限 (1 日の回数がこれ以下なら、中央値が小さくても報告しない)",
	"oidc_assume_role.min_baseline_days":          "回数の判定に要る、CloudTrail を収集し終えた過去日数 (導入直後は回数を判定しない。既知リストとの比較は導入直後からする)",
	"oidc_assume_role.medium_ratio":               "回数が平常帯のしきい値のこの倍を超えたら medium (超えただけなら low)",
	"secret_access.baseline_days":                 "「主体 × 秘匿値」の初出と、一括読み出しの平常帯に使う過去の日数",
	"secret_access.min_baseline_days":             "初出の判定に要る、CloudTrail を収集し終えた過去日数 (活動の無い日も数える (導入直後は初出を報告しない。一括読み出しは報告する)",
	"secret_access.factor":                        "一括読み出しの平常帯 = その主体の日ごとの異なる秘匿値の数の中央値 × factor",
	"secret_access.min_distinct":                  "1 日に読んだ異なる秘匿値の数がこれを超えたら一括読み出し (high)。GetParametersByPath はパス単位で 1 と数える",
	"secret_access.bulk_exempt_within":            "allowlist の bulk: exempt で外すのは、ECS が認証情報を発行してからこの時間内の読み取りだけ (上限 15m。ADR 0076)",
	"signin_session.baseline_days":                "主体の平常帯 (送信元の /24・/48 と 1 日のセッションの数) に使う過去の日数",
	"signin_session.min_baseline_days":            "平常帯を使うのに要る、CloudTrail を収集し終えた過去日数 (足りない間は high を medium に下げ、セッションの数は判定しない)",
	"signin_session.session_lookback":             "そのセッションの過去の出し直しを遡って見る長さ。既定は無い (書かなければ skip)。そのアカウントの IAM ユーザーのサインインの長さの上限に合わせる (上限 90d)",
	"signin_session.min_failures":                 "主体 × 日の失敗した出し直しがこれ以上なら low (失敗の記録の形は未確認)",
	"signin_session.min_sessions":                 "主体の 1 日のログインのセッションの数が、平常帯の最大より多く、これ以上なら low",
	"signin_session.near_prefix":                  "true なら、平常帯に無い新しい送信元が、平常帯の送信元と同じ広い帯 (IPv4 は /16、IPv6 は /32) の中のとき high でなく medium にする (携帯の回線のように /24 が日ごとに変わる利用者の誤報を減らす。同じ /16 からの悪用も medium になり、min_severity: high の回には出ない。ADR 0126)。既定は無い (書かなければ下げない)",
	"credential_hygiene.unused_days":              "アクセスキーを未使用とみなす日数 (最終使用、使われていなければ作成・ローテーションから)",
	"posture.min_password_length":                 "IAM パスワードポリシーの最小文字数の下限",
	"log_hygiene.sources":                         "見る cloudwatch-logs のソースの id (例 [app_prod])。空なら何も読まない。weekly の run ごとに 1 本、種類ごとの行数だけを数える。集計条件",
	"log_hygiene.kinds":                           "数える種類: " + strings.Join(config.LogHygieneKinds(), " / ") + "。集計条件",
	"source_volume_drop.sources":                  "量を見る cloudwatch-logs のソースの id (例 [prod-nginx-access])。all なら設定の cloudwatch-logs のソースを全部見る。空なら何も見ない。24h 以下の窓のプロファイルが形式を読むソースだけが判定できる (読まないソースは config check と run が warn。ADR 0135)。集計条件",
	"source_volume_drop.baseline_days":            "平常帯 (中央値) に使う直近の日数 (7〜60)。読み終えた日だけを数える",
	"source_volume_drop.weekday_weeks":            "同じ曜日の平常帯 (中央値) に使う週の数 (1〜8)。直近の平常帯と小さいほうで比べる",
	"source_volume_drop.min_weekday_points":       "同じ曜日の平常帯を使うのに要る、読み終えた同じ曜日の日の数。足りなければ直近の平常帯だけと比べる",
	"source_volume_drop.drop_ratio":               "行の数が平常帯のこの割合以下で medium (大きく減った)",
	"source_volume_drop.stop_ratio":               "行の数が平常帯のこの割合以下で high (止まった)。drop_ratio より小さく",
	"source_volume_drop.min_lines":                "平常帯の行の数がこれ未満のソースは判定しない (少ないソースの割合は揺れで大きく動く)",
	"log_hygiene.param_fields":                    "unfiltered_param が見る送信項目の名前 (例 [name, address, tel]。1〜64 字の英数字・_・-、32 個まで)。集計条件",
	"log_hygiene.url_param_fields":                "url_param が見る URL のクエリの項目の名前 (例 [reset_password_token]。?名前=値 の値が空でない行を数える。値は読まない。形と数は param_fields と同じ)。集計条件",
	"waf_review.top_paths":                        "wafv2 の BLOCK / 許可された探索のパスを日ごとに残す数 (件数の多い順)。集計条件なので overrides では変えられない",
	"waf_review.rate_path_groups":                 "1 IP あたりの件数を分けて測るパスの接頭辞 (どれにも当たらなければ「その他」)。集計条件",
	"waf_review.trusted_cidrs":                    "監視・開発会社などの正規の送信元 (例 [203.0.113.0/24])。wafv2 の新しい集計と候補から外す。集計条件",
	"waf_review.expected_high_rate_paths":         "リクエストが多いのが仕様のパスの接頭辞 (決済など)。レート制限の候補から外す (observation には残る)",
	"waf_review.intended_block_rules":             "多数の IP を止めるのが意図のルール名 (グループの中は <グループ>/<中のルール>)。そのルールが止めるパスすべてを誤検知の候補にしない (observation には残る)。あるパスだけが意図なら下の intended_block_paths に書く",
	"waf_review.intended_block_paths":             "あるルールがあるパスを止めるのは意図、と書く一覧 (例 [{ rule: block-unused-paths, path: /old-admin }])。当たった BLOCK だけを誤検知の候補にしない (observation には残る)。同じルールが止めたほかのパスは候補のまま。path は完全一致で、候補 (通知・report の proposals) に出たパスの形のまま書く (数字・UUID の区間は :id。glob・接頭辞は書けない)。method は任意 (無ければ全メソッド)。理由はコメントに書く。100 件まで (ADR 0084 の追記)",
	"waf_review.days":                             "候補を作るのに見る直近の日数 (daily が貯めた日次集計を読む。weekly は wafv2 を引かない)",
	"waf_review.min_distinct_ips":                 "誤検知の疑いに要る異なり IP 数 (日ごとの最大。下限の見積もり)",
	"waf_review.finding_distinct_ips":             "誤検知の疑いを low の finding にもする異なり IP 数",
	"waf_review.min_count":                        "すり抜けている探索の件数の下限。誤検知の observation (異なり IP が足りない) の件数の下限にも使う",
	"waf_review.rate_factor":                      "レート制限が無いとみなす条件: 1 IP の 5 分あたりの最大が p99 のこの倍を超える",
	"waf_review.rate_margin":                      "提案する limit = max(p99 × rate_margin, rate_floor) (5 分あたり)",
	"waf_review.rate_floor":                       "提案する limit の下限",
	"waf_review.rate_loose_factor":                "既存のレート制限が観測の最大のこの倍より高ければ緩すぎる (p99 より低ければ厳しすぎる)",
	"waf_review.unused_days":                      "使われていないルールとみなす一致 0 の日数 (この日数分のデータが要る)",
	"waf_review.max_proposals":                    "候補の種類ごとに出す上限 (根拠の強い順)",
	"waf_review.challenge_min_distinct_ips":       "正規の画面への Challenge / CAPTCHA の提案に要る、出した異なり IP (日ごとの最大)",
	"waf_review.challenge_solve_ratio":            "同じ提案に要る、解かれた割合 (解いた IP / 出した IP) の下限。高い = 人が解いている",
	"waf_review.challenge_top_rules":              "Challenge / CAPTCHA の状況 (challenge_impact) を毎回載せるルールの数",
}

// noDefaultParams は既定を持たないパラメータ (ADR 0014) の、雛形に書く値。書かなければそのチェックは skip する。
// 決定 (ADR 0092 の 5 節): signin_session.session_lookback は利用者がサインインの長さの上限に合わせて決める。雛形には案の値を書く。
// 決定 (ADR 0098 の 2 節): user_inactive_access.states も既定を持たない (アプリの状態の値はアプリが決める)。雛形には勧める値を書く。
// suspect_ip_reasons と cloud_ranges も既定を持たない (X に何を使うかは、ip_list・ip_ranges を書いたかで変わる)。雛形には勧める値を書く。
// 決定 (ADR 0104 の 3 節・4 節): 中継の出口の扱い (relay_ranges) も既定を持たない。雛形には true を書く。
// 決定 (ADR 0129 の 7 節): 送り元の国と組織で high を絞る判定 (high_countries・high_orgs) も既定を持たない。雛形には 3 と 8 を書く (表を置くまでは high のまま)。
// 決定 (ADR 0130): ホスティングの事業者の IP で high に残す判定 (high_hosting) も既定を持たない。雛形には true を書く。
// 決定 (ADR 0107 の 2 節): X の強さ (strong_ip_reasons・anonymous) も既定を持たない。雛形には [waf_block, probe] と true を書き、
// strong_ip_reasons は suspect_ip_reasons の部分集合なので、suspect_ip_reasons に waf_block・probe も書く (雛形の ip_list.reasons の 3 つ)。
// 決定 (ADR 0117 の 6 節): dest_fanout の上げ方 (strong_ip_reasons・anonymous) も同じ値を雛形に書く (user_inactive_access の強い X と同じ送り元を強いとみなす)。
// 決定 (ADR 0126 の 1 節): signin_session.near_prefix も既定を持たない。守りを弱める側の切り替えなので、雛形には false を書く (見えるようにするだけで、勧めない)。
var noDefaultParams = map[string]any{"signin_session.session_lookback": "3d", "signin_session.near_prefix": false, "user_inactive_access.states": []string{"withdrawn", "suspended", "deleted"},
	"user_inactive_access.suspect_ip_reasons": []string{"waf_block", "probe", "sign_in_failure"}, "user_inactive_access.cloud_ranges": true,
	"user_inactive_access.relay_ranges": true, "user_multi_source.relay_ranges": true, "user_multi_source.high_countries": 3, "user_multi_source.high_orgs": 8, "user_multi_source.high_hosting": true,
	"user_inactive_access.strong_ip_reasons": []string{"waf_block", "probe"}, "user_inactive_access.anonymous": true,
	"waf_managed_labels.labels": RecommendedWAFLabels, "endpoint_denied_spike.statuses": []int{400, 401, 403, 422},
	"dest_fanout.strong_ip_reasons": []string{"waf_block", "probe"}, "dest_fanout.anonymous": true,
	// 決定 (ADR 0135 の 1 節): source_volume_drop は雛形で all を書く (設定の cloudwatch-logs のソースを全部見る。書かなければ何も見ないのは今までどおり)
	"source_volume_drop.sources": config.VolumeSources{config.VolumeSourcesAll}}

// RecommendedWAFLabels は雛形が書く、ATP と ACFP の推奨のラベル (ADR 0106 の 3 節)。応答の検査のラベルは CloudFront の WebACL だけで付くので書かない。
// 決定 (ADR 0106 の 3 節): 既定は空 (ADR 0014)。雛形にだけ書く (sources を書くまで数えない)。
var RecommendedWAFLabels = func() []string {
	var out []string
	for _, l := range []string{"signal:credential_compromised", "signal:missing_credential", "aggregate:volumetric:session:creation:low",
		"aggregate:attribute:compromised_credentials", "aggregate:attribute:username_traversal", "aggregate:attribute:password_traversal",
		"aggregate:volumetric:ip:high", "aggregate:volumetric:session", "aggregate:volumetric:session:token_reuse:ip"} {
		out = append(out, config.WAFManagedNamespacePrefix("atp")+l)
	}
	for _, l := range []string{"signal:registration_page", "signal:creation_page", "signal:missing_credential", "risk_score:high", "risk_score:medium",
		"signal:automated_browser", "signal:browser_inconsistency", "signal:credential_compromised", "aggregate:volumetric:ip:creation:high",
		"aggregate:volumetric:session:creation:high", "aggregate:volumetric:session:creation:token_reuse:ip", "aggregate:attribute:username_traversal:creation:high"} {
		out = append(out, config.WAFManagedNamespacePrefix("acfp")+l)
	}
	return out
}()

// noDefaultOptional は既定を持たないが、書かなくてもチェックが skip しないパラメータ (書くまで、その材料を使わない)。
var noDefaultOptional = map[string]bool{"signin_session.near_prefix": true, "user_inactive_access.suspect_ip_reasons": true, "user_inactive_access.cloud_ranges": true,
	"user_inactive_access.relay_ranges": true, "user_multi_source.relay_ranges": true, "user_multi_source.high_countries": true, "user_multi_source.high_orgs": true, "user_multi_source.high_hosting": true,
	"user_inactive_access.strong_ip_reasons": true, "user_inactive_access.anonymous": true,
	"dest_fanout.strong_ip_reasons": true, "dest_fanout.anonymous": true}

// templateParams は雛形に書くパラメータ (この版の既定値。既定を持たないものは noDefaultParams の値)。
func templateParams() []config.Param {
	params := config.DefaultChecks().Params()
	for i, p := range params {
		if v, ok := noDefaultParams[p.Check+"."+p.Key]; ok {
			params[i].Value = v
		}
	}
	return params
}

// Profile は雛形のプロファイル 1 つ。
type Profile struct {
	Name    string
	Window  string
	Comment string
	// Cadences はこのプロファイルに入れるチェックの周期。
	Cadences []checks.Cadence
	// Silenced は「黙らせているもの」の節を出すか (ADR 0068)。
	Silenced bool
	// MinSeverity は重大度の下限 (ADR 0082)。空なら書かない。
	MinSeverity string
}

// minSeverityComment は min_severity の説明 (雛形と差分で同じ文)。
const minSeverityComment = "この重大度より下の観測は、この run では記録も報告もしない (次の daily が新規として報告する。ADR 0082)。event 型のチェックだけを入れられる"

// silencedComment は silenced の説明 (雛形と差分で同じ文)。
const silencedComment = "報告に「黙らせているもの」(ack・snooze 中の finding、7 日以内に期日の snooze、30 日以内に期限の allowlist の項目) の節を出す。aratam の通知にも件数の 1 行が出る (ADR 0068)"

// Profiles は雛形のプロファイル。決定: daily には hourly のチェックも入れる (hourly を回さず daily だけ運用しても拾えるように。
// 両方回しても hourly で報告済みの事象は daily の already_reported に回り、二重には鳴らない)。
var Profiles = []Profile{
	{Name: "hourly", Window: "1h", Comment: "発生そのものが異常な事象の早期検知。Logs Insights を日の頭から読み直すチェックは入れない (費用。signup_burst・user_inactive_access・user_multi_source・client_mismatch・trap_hit・account_suspension・endpoint_denied_spike・dest_fanout は時の単位で続きから読む)", Cadences: []checks.Cadence{checks.Hourly}, MinSeverity: "high"},
	// 決定 (ADR 0101 の 3 節。15 分の取得の実装で時間を測って決めた): fast は hourly と同じチェック (アプリの 4 つに、CloudTrail の 4 つと trap_hit・account_suspension も)。
	// 15 分の取得の一式は fast だけを判定する (hourly と 2 回の run にすると、1 回のジョブが 1 分を超えて課金が倍になる。設計書の決定)
	{Name: "fast", Window: "1h", Comment: "15 分ごとの判定 (repo init --collect-every 15m --flash。ADR 0101)。アプリのチェックはソースに parts: 15m を書いたときに早まる。high より下は次の daily が報告する",
		// ADR 0106 の 6 節の候補の trap_hit (lock)・account_suspension (api_key) も入る (同じ周期。ADR 0106 の追記)
		Cadences: []checks.Cadence{checks.Hourly}, MinSeverity: "high"},
	{Name: "daily", Window: "24h", Comment: "前兆・試行の発見と平常帯との比較。hourly を回さない運用でも拾えるよう hourly のチェックも入れる", Cadences: []checks.Cadence{checks.Hourly, checks.Daily}},
	{Name: "weekly", Window: "7d", Comment: "設定不備・衛生状態の差分", Cadences: []checks.Cadence{checks.Weekly}, Silenced: true},
}

// ProfileChecks は雛形のプロファイルに入るチェック (周期の順、周期内は登録順)。
func ProfileChecks(reg *checks.Registry, p Profile) []string {
	var out []string
	for _, cad := range p.Cadences {
		for _, n := range reg.Names() {
			if c, _ := reg.Get(n); c.Cadence() == cad {
				out = append(out, n)
			}
		}
	}
	return out
}

// Generate は雛形の YAML を返す。全プロファイル・全チェック・各チェックの既定パラメータを明示し、`default-*` は使わない。
// auditAccount は監査する側のアカウント (12 桁の ID か none。config.ParseAuditAccount を通した値) で、audit_account に書く。
// 決定 (ADR 0045): 既定を持たず、呼び出し側 (config init) が必ず選ばせる。
func Generate(reg *checks.Registry, auditAccount string) []byte {
	return GenerateWith(reg, Options{AuditAccount: auditAccount})
}

// Options は雛形に書く値。AuditAccount のほかは、監査を回すリポジトリの一式 (arata repo init。ADR 0059) が引数から埋める。
// 空なら config init の雛形の例の値 (my-service など) のままにする。
type Options struct {
	AuditAccount string // 監査する側のアカウント (12 桁の ID か none)
	Name         string // name
	Store        string // store (s3://バケット/prefix)。書くと、dir:// の例の行は出さない
	Region       string // aws.region
	Profile      string // aws.profile
	// IPRangesPath と IPRangesNote は、ip_ranges (ADR 0095) のコメントの例のパスと、手順の 1 行。空なら ip-ranges.tsv と config init の手順
	// (監査のリポジトリでは、直下のファイルと、取り直すワークフローの案内。repo init)。ip_ranges は書かない (書かなければ引かない)
	IPRangesPath string
	IPRangesNote string
	// IPOrgsPath と IPOrgsNote は、ip_orgs (ADR 0129) の同じもの。
	IPOrgsPath string
	IPOrgsNote string
}

// GenerateWith は Options の値を埋めた雛形を返す。値は呼び出し側が形を確かめてから渡す (ここでは引用も検査もしない)。
func GenerateWith(reg *checks.Registry, o Options) []byte {
	auditAccount := o.AuditAccount
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	cm := func(text, comment string) { w("%-48s # %s\n", text, comment) }
	ctDelay, logsDelay := dur(config.DefaultIngestDelay[config.KindCloudTrailLookup]), dur(config.DefaultIngestDelay[config.KindCloudWatchLogs])
	w(`# arata の設定 (arata config init が書き出した雛形)。監査対象ごとに 1 ファイル。allowlist.yaml と一緒に git 管理する。
#
# arata は実行時に暗黙の既定を持たない: 実行されるのは profiles に書いたチェックだけ。
# 新しい版で増えたチェックや変わった既定値は arata config init --diff -c <この設定> で、
# 実際に効いているチェックとパラメータは arata profiles -c <この設定> で確かめる。
# 手順: arata config init → (この設定を編集) → arata doctor → arata init → arata run

`)
	region := config.DefaultRegion
	if o.Region != "" {
		region = o.Region
	}
	name := "my-service"
	if o.Name != "" {
		name = o.Name
	}
	cm("name: "+name, "レポートに出す監査対象の名前")
	if o.Store != "" {
		cm("store: "+o.Store, "ストア (JSONL 原本 + SQLite)。ワークフローの ARATA_STORE_URL と同じ値")
		cm("# store_profile: "+name+"-store", "s3:// のバケットの認証。省略時は SDK の標準の連鎖 (実行用ロール。aws.profile は使わない)")
	} else {
		cm("store: dir:///var/lib/arata/my-service", "ストア (JSONL 原本 + SQLite)。書き込める場所にする")
		cm("# store: s3://example-arata-store/my-service", "毎回消える実行環境 (GitHub Actions など) では S3 に置く (README「S3 ストア」)")
		cm("# store_profile: my-service-store", "s3:// のバケットの認証。省略時は SDK の標準の連鎖 (aws.profile は使わない)")
	}
	cm("# store_region: "+region, "s3:// のバケットのリージョン。省略時は aws.region")
	cm("allowlist: allowlist.yaml", "既知リスト。相対パスはこの設定ファイルから。無ければ空として扱う")
	if auditAccount == config.AuditAccountNone {
		cm("audit_account: "+auditAccount, "監査する側のアカウント。none = 外から監査しない (監査対象と同じアカウントの中で動かす・手元の認証で直接動かす)")
		w("# 別のアカウントのロールが読み取り専用ロールを引き受けて監査する構成に変えたら、audit_account: \"<そのアカウントの 12 桁の ID>\" にして\n")
		w("# 既知リストの principals に account: で足す (足さないと unknown_assume_role が監査そのものを high で報告する。arata config check が確かめる)\n")
	} else {
		cm(fmt.Sprintf("audit_account: %q", auditAccount), "監査する側のアカウント (このアカウントのロールが監査対象の読み取り専用ロールを引き受ける)。監査対象と同じアカウントなら none")
		w("# 既知リストの principals に同じ ID が account: で要る (arata config init が書いた。無いと unknown_assume_role が監査そのものを high で報告する)。\n")
		w("# arata config check / arata doctor が食い違いを確かめる\n")
	}
	w("\naws:\n")
	w("  region: %s\n", region)
	if o.Profile != "" {
		cm("  profile: "+o.Profile, "ワークフローが書くプロファイル。監査の読み取りは、このプロファイルのロール (読み取り専用ロール) で行う")
	} else {
		cm("  # profile: my-service-audit", "AWS SDK の標準認証チェーン (profile / 環境変数 / ロール) に従う")
	}
	w("\nsources:\n")
	w("  - id: trail\n")
	cm("    kind: "+config.KindCloudTrailLookup, "CloudTrail を API 経由で取得 (CloudWatch Logs 配信が無くても動く)")
	cm(fmt.Sprintf("    # regions: [%s, %s]", region, config.GlobalRegion),
		fmt.Sprintf("省略時は [aws.region, %s]。IAM・ConsoleLogin・STS の一部は %s にしか記録されない", config.GlobalRegion, config.GlobalRegion))
	cm("    # ingest_delay: "+ctDelay, "記録の遅れの見込み。run は窓の前をこの分だけ引き直す (0 で引き直さない)")
	w("  # 記録の多いアカウント (1 日に数万件以上) では LookupEvents (1 ページ 50 件・毎秒 2 回) が遅い。trail が S3 に配信していれば、\n")
	w("  # 上の trail を消して、代わりに次を使う (同じ設定に cloudtrail-lookup と cloudtrail-s3 は並べられない。ADR 0063)。\n")
	w("  # 読み取り専用ロールに CloudTrailBucketName などを渡す (arata config role-params)。trail の記録の範囲は arata doctor が確かめる\n")
	w("  # - id: trail\n")
	cm("  #   kind: "+config.KindCloudTrailS3, "trail の S3 への配信 (gzip の JSON) を読む。件数にほぼ依らない時間で読める")
	cm("  #   bucket: example-trail-logs", "trail の配信先のバケットの名前")
	cm("  #   # prefix: logs", "trail の S3 キーの接頭辞 (AWSLogs/ の手前まで)。無ければ書かない")
	cm("  #   # organization_id: o-exampleorg1", "組織の trail ならキーに入る組織の ID")
	cm("  #   account_id: \"123456789012\"", "記録を読むアカウント (監査されるアカウントの 12 桁の ID)")
	cm(fmt.Sprintf("  #   regions: [%s, %s]", region, config.GlobalRegion), "必須 (既定は無い)。trail が記録するリージョンだけを書く")
	cm("  #   # bucket_region: "+region, "バケットのリージョン。省略時は aws.region")
	w("  - id: trail_unused_regions\n")
	cm("    kind: "+config.KindCloudTrailUnusedRegions, "ふだん使わないリージョンの書き込み → unused_region_activity。LookupEvents は無料")
	w("    # 対象 = アカウントで有効なリージョン (account:ListRegions) − 上の cloudtrail-lookup (か cloudtrail-s3) の regions。regions は書かない\n")
	w("  # 費用の急増 → cost_anomaly。AWS Cost Anomaly Detection のモニター (無料) を作ってから有効にする (無ければ skip)。\n")
	w("  # Cost Explorer の API は 1 リクエスト 0.01 USD (1 回の run で約 2 回。daily で月 0.6 USD ほど。arata doctor の cost に出る)\n")
	w("  # - id: cost_anomaly\n")
	cm("  #   kind: "+config.KindCostAnomaly, "Cost Explorer の API は us-east-1 だけ (regions は書かない)")
	w(`
  # アカウント単位の状態 (週次チェック用)。取るたびに丸ごと置き換える。プロファイルが必要とする run (weekly) でだけ取る。
  # 一部の権限が無ければ、そのソースのチェックだけ skip される (coverage と doctor に不足 action が出る)。
`)
	w("  - id: iam\n")
	cm("    kind: "+config.KindCredentialReport, "認証情報レポート → credential_hygiene")
	w("    # iam:GenerateCredentialReport は書き込み系 (レポートの生成のみ)。拒否されても 4 時間以内に生成済みのレポートがあれば使う\n")
	w("  - id: guardduty\n")
	cm("    kind: "+config.KindGuardDuty, "→ guardduty_findings。無効なら skip (無効であることは posture が報告)")
	cm(fmt.Sprintf("    # regions: [%s]", region), "省略時は aws.region。使っているリージョンを並べる")
	w("  - id: access_analyzer\n")
	cm("    kind: "+config.KindAccessAnalyzer, "→ access_analyzer。アナライザーが無ければ skip")
	w("  - id: posture\n")
	cm("    kind: "+config.KindPosture, "→ posture (CloudTrail・GuardDuty・ルート MFA・S3・パスワードポリシー・ALB の WAF)")
	w("  # - id: waf_config\n")
	cm("  #   kind: "+config.KindWAFConfig, "WebACL の設定 → waf_review (下の wafv2 のソースも要る)。REGIONAL は regions、CLOUDFRONT は us-east-1")
	w(`
  # アプリ層 (CloudWatch Logs): ロググループ → 形式プロファイル → 正規化レコード。取得は Logs Insights の集計クエリだけ。
  # 足したら arata doctor で解釈率とクエリを確かめる。
  # - id: nginx_prod
`)
	w("  #   kind: %s\n", config.KindCloudWatchLogs)
	w("  #   log_group: /my-app/nginx/access.log\n")
	cm("  #   format: nginx_access", "nginx_access / alb_access → http_access、wafv2 → waf_action")
	cm("  #   # stream_prefix: web/", "混在ストリームはストリーム名で絞る")
	cm(fmt.Sprintf("  #   # expected_match_rate: %.1f", config.DefaultExpectedMatchRate), "解釈率の閾値。混在ストリームは下げる")
	cm("  #   # max_scan_gb: 5", "1 回の収集でスキャンしてよい量 (既定 0 = 無制限)")
	cm("  #   # ingest_delay: "+logsDelay, "取り込みの遅れの見込み")
	w("  # - id: rails_app\n")
	w("  #   kind: %s\n", config.KindCloudWatchLogs)
	w("  #   log_group: /my-app/rails\n")
	cm("  #   format: json", "JSON 行ログ。対応表 (ip と path は必須)")
	w("  #   fields: { ip: remote_ip, method: method, path: path, status: status }\n")
	cm("  #   # sample_lines: false", "FORMAT_MISMATCH のログに行の例を添えない (個人情報を含み得るログ)")
	w("  # - id: rails_lines\n")
	w("  #   kind: %s\n", config.KindCloudWatchLogs)
	w("  #   log_group: /my-app/rails\n")
	cm("  #   format: "+config.FormatRequestLines, "1 リクエストが複数行のログを request_id でまとめる → http_access。書き方は arata help ai request_lines")
	cm("  #   # yields: "+config.YieldsHTTPUser, "入口のアクセスログ (ALB・nginx) を別のソースで読むなら、http_access を出さずユーザー ID と auth の集計だけを出す (同じリクエストを二重に数えない。user_id が要る。daily に records: [http_user] を書く。ADR 0075)")
	w("  #   request:\n")
	cm(`  #     id: '(?:^| -- : )\[(?P<request_id>[A-Za-z0-9_@-]{1,255})\] '`, "まとめる鍵。前の区切りまで含めて書く (最初の角括弧を取らない)")
	cm(fmt.Sprintf("  #     # max_duration: %ds", int(config.DefaultRequestMaxDuration.Seconds())), "問い合わせ範囲の後ろに足す余白")
	w("  #     lines:\n")
	w(`  #       - { name: started, regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"?]*)[^"]*" for (?P<ip>\S+) at ' }` + "\n")
	w(`  #       - { name: completed, regex: 'Completed (?P<status>\d{3}) ' }` + "\n")
	w(`  #       - { name: no_route, regex: 'ActionController::RoutingError', set: { status: 404 } }` + "\n")
	w("  #     # ユーザー ID の要るチェック用。アプリに足す行 (actor / auth / signup / trap) の形と出し方は arata help ai user_id。書かなければ読まない\n")
	cm("  #     # user_id:", "ユーザー ID の取り方 (書いたソースは http_user も出す。ID が 0 件の run では、ユーザー ID の要るチェックは skip)")
	cm("  #     #   from: "+config.UserIDFromAppLine, config.UserIDFromNone+" | "+config.UserIDFromAppLine+" (アプリが出す行) | "+config.UserIDFromDebugSQL+" (消えうる取り方。doctor が warn を出し続ける)")
	w(`  #     #   regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?(?: by=(?P<by_kind>[a-z_]{1,32}):(?P<by_id>[A-Za-z0-9_-]{1,64}))?$'` + "\n")
	cm("  #     # auth:", "ログインの結果の行。正規表現はどちらも $ で終える (行の途中の同じ並びを読まない)")
	w(`  #     #   regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure|impersonate) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?(?: by=(?P<auth_by_kind>[a-z_]{1,32}):(?P<auth_by_id>[A-Za-z0-9_-]{1,64}))?(?: reason=(?P<auth_reason>[a-z_]{1,64}))?$'` + "\n")
	cm("  #     # signup:", "登録の行 (任意。user_id が要る)")
	w(`  #     #   regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]{1,32}) id=(?P<signup_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<signup_via>[a-z_]{1,32}))?(?: by=(?P<signup_by_kind>[a-z_]{1,32}):(?P<signup_by_id>[A-Za-z0-9_-]{1,64}))?$'` + "\n")
	cm("  #     # trap:", "罠の当たりの行 (任意。user_id が要る。checks.trap_hit が読む。ADR 0106)")
	w(`  #     #   regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] trap result=(?P<trap_result>[a-z_]{1,32}) name=(?P<trap_name>[a-z0-9_-]{1,64}) kind=(?P<trap_kind>[a-z_]{1,32}) id=(?P<trap_id>[A-Za-z0-9_-]{1,64})(?: reason=(?P<trap_reason>[a-z_]{1,64}))?$'` + "\n")
	cm("  #     # suspension:", "凍結・解除の行 (任意。user_id が要る。罠と両方を読めば、罠の lock に凍結の行が無い要求を数える。ADR 0106)")
	w(`  #     #   regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] suspension action=(?P<susp_action>[a-z_]{1,32}) id=(?P<susp_id>[A-Za-z0-9_-]{1,64}) by=(?P<susp_by_kind>[a-z_]{1,32}):(?P<susp_by_id>[A-Za-z0-9_-]{1,64})$'` + "\n")
	cm("  #     # rejected_paths: [/unauthenticated]", "アプリが弾いた要求の行に書くパス (Devise など、弾いて 302 で戻すアプリ)。当たった 3xx を「通った」に数えない (2xx は通ったまま。user_state が要る。既定は空。ADR 0122)")
	cm(fmt.Sprintf("  #   # expected_complete_rate: %.1f", config.DefaultExpectedCompleteRate), "まとめられた割合 (最初の行のあるリクエスト / request_id の数) の閾値")
	cm("  #   # path_ids:", "パスの中の ID の位置。利用者の総当たりのチェック (user_id_enumeration・user_path_breadth) が使う。書かなければそのチェックは skip。arata help ai user_id")
	w(`  #   #   segments: ['[0-9]{1,20}', '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}']` + "\n")
	cm("  #   #   templates: []", "区間の形では分からない位置 (/users/:id/profile、/billing/charges/:id/:any)。名前・ログイン名をパスに使う位置は :id で書く")
	cm("  #   #   formats: [json, xml, csv, xlsx, pdf]", "最後の区間の末尾から外す拡張子")
	cm("  #   #   max_segments: 8", "これより深い区間は /… にまとめる (1〜12)")
	w("  # アプリのログの中身 → log_hygiene (下の checks.log_hygiene に sources・kinds を書くまで読まれない)\n")
	w("  # - id: app_prod\n")
	w("  #   kind: %s\n", config.KindCloudWatchLogs)
	w("  #   log_group: /my-app/rails\n")
	cm("  #   format: "+config.FormatText, "行を解釈しない。log_hygiene だけが読む (他の形式のソースも log_hygiene.sources に書ける)")
	cm("  #   max_scan_gb: 5", "weekly の run ごとに窓 (7 日) 分を 1 回読む")
	w("  # - id: waf\n")
	w("  #   kind: %s\n", config.KindCloudWatchLogs)
	w("  #   log_group: aws-waf-logs-my-app\n")
	w("  #   format: wafv2\n")
	cm("  #   max_scan_gb: 50", "WAF のログは大きい。必ず設定する (目安は arata doctor の cost の推奨値)")
	cm("  #   # strip_path_prefix: /prod", "API Gateway の REST API はパスの前にステージ名が付く。探索パス・パスの群の判定の前に外す")
	cm("  #   # resources: [\"app/app-alb/*\"]", "集計する資源 (ログの httpSourceId。glob 可)。WebACL を staging と共有するとき本番だけを見る。費用は減らない\n")

	w("# チェック一覧 (周期 / 型 / 必要なレコード)。event 型は窓内の出来事、state 型は今の状態を報告する。\n")
	width := 0
	for _, n := range reg.Names() {
		width = max(width, len(n))
	}
	for _, n := range reg.Names() {
		c, _ := reg.Get(n)
		w("#   %-*s  %-6s  %-5s  %-14s  %s\n", width, n, c.Cadence(), c.Mode(), kinds(c.Needs()), Descriptions[n])
	}
	w("# 必要なレコードを出すソースが無いチェックは skip される (coverage に理由が出る)。http_access / waf_action は cloudwatch-logs が出す。\n")
	w("profiles:\n")
	for _, p := range Profiles {
		names := ProfileChecks(reg, p)
		if len(names) == 0 {
			w("  # %s: この版には %s のチェックが無い\n", p.Name, cadences(p.Cadences))
			continue
		}
		cm("  "+p.Name+":", p.Comment)
		w("    window: %s\n", p.Window)
		cm("    # max_catchup: "+dur(config.DefaultMaxCatchup), "cron が遅れた時に前回の窓の終わりから追いつく上限")
		if p.Silenced {
			cm("    silenced: true", silencedComment)
		}
		if p.MinSeverity != "" {
			cm("    min_severity: "+p.MinSeverity, minSeverityComment)
		}
		w("    checks:\n")
		for _, n := range names {
			w("      - %-*s  # %s\n", width, n, Descriptions[n])
		}
		if p.Name == "daily" {
			cm("    # records: ["+config.YieldsHTTPUser+"]", "チェックが要らなくてもこの run で引く記録の種類。yields: http_user のソースの日次の集計を貯める (ADR 0075)")
			cm("    # overrides:", "このプロファイルでだけ判定のパラメータを変える (書かなければ checks: の値)")
			cm("    #   login_bruteforce: { min_count: 50 }", "集計条件 (paths / methods / statuses など) は変えられない")
		}
	}

	w("\n# チェックのパラメータ (すべてのプロファイルに効く)。下の値はこの版の既定値。\n")
	w("checks:\n")
	params := templateParams()
	for i, p := range params {
		if i == 0 || params[i-1].Check != p.Check {
			w("  %s:\n", p.Check)
		}
		cm(fmt.Sprintf("    %s: %s", p.Key, flow(p.Value)), paramComments[p.Check+"."+p.Key])
	}

	// クラウドの事業者の範囲 (ADR 0095)。任意の項目なので書かず、コメントで手順を示す (ADR 0014)
	rangesPath, rangesNote := o.IPRangesPath, o.IPRangesNote
	if rangesPath == "" {
		rangesPath = "ip-ranges.tsv"
	}
	if rangesNote == "" {
		rangesNote = "公開の一覧を手元に取り、arata ipranges build --out " + rangesPath + " でまとめてから、次の行のコメントを外す (手順: arata help ai ip_ranges)。"
	}
	w("\n# クラウドの事業者の IP の範囲 (ADR 0095)。書けば rate_limited_ip・login_bruteforce の data に cloud (事業者とリージョン) を添える (重大度は変えない)。\n")
	w("# 一覧は arata に同梱しない。書かなければ引かない。%s\n", rangesNote)
	w("# ip_ranges: %s\n", rangesPath)

	// IP の組織と国の表 (ADR 0129)。同じく、コメントで手順を示す
	orgsPath, orgsNote := o.IPOrgsPath, o.IPOrgsNote
	if orgsPath == "" {
		orgsPath = "ip-orgs.tsv"
	}
	if orgsNote == "" {
		orgsNote = "DB-IP Lite の一覧を手元に取り、arata iporgs build --out " + orgsPath + " でまとめてから、次の行のコメントを外す (手順: arata help ai ip_orgs)。"
	}
	w("\n# IP の組織 (会社名) と国の表 (ADR 0129)。user_multi_source の high_countries・high_orgs が使う。書かない・古い・引けないときは、絞らずに今までの判定 (high) のまま。\n")
	w("# 表は arata に同梱しない。%s\n", orgsNote)
	w("# ip_orgs: %s\n", orgsPath)

	// 怪しい IP の一覧 (ADR 0069)。消せば一覧を作らない
	w("\n# 怪しい IP の一覧 (ADR 0069)。日の値から決まった規則で作り、ストアに持つ (報告・通知には IP を出さない)。消せば作らない。\n")
	w("# 書いた理由だけで載せる。allowlist の source_ips の IP は載せない。下の値はこの版の既定値。\n")
	w("ip_list:\n")
	cm("  active: "+config.DefaultIPListActive, "判定に使う期間 N。最後に見てから N を過ぎた IP は使わない (休止)。retention.ip_list 以下")
	w("  reasons:\n")
	iw, ip, is := config.DefaultIPListWAFBlock, config.DefaultIPListProbe, config.DefaultIPListSignIn
	w("    waf_block:\n")
	cm(fmt.Sprintf("      min_count: %g", iw.MinCount), "wafv2 の BLOCK の日の件数 (レートベース・既定の action・sign-in のパス・trusted_cidrs は除く)")
	w("    probe:\n")
	cm(fmt.Sprintf("      min_count: %g", ip.MinCount), "探索 (http_access の probe_hits と wafv2 の許可された探索) の日の件数")
	w("    sign_in_failure:\n")
	cm(fmt.Sprintf("      min_count: %g", is.MinCount), "日の失敗の件数。かつ、その IP の平常帯 (下の 3 つ) を超えたとき")
	w("      baseline_days: %d\n", is.BaselineDays)
	w("      factor: %g\n", is.Factor)
	cm(fmt.Sprintf("      min_baseline_days: %d", is.MinBaselineDays), "過去の日がこれより少なければ件数だけで判定する")
	cm(fmt.Sprintf("      min_count_window: %g", is.MinCountWindow), "直近 N 日の合計 (ゆっくりした総当たり。仮の値で、実データで見直す)")
	cm(fmt.Sprintf("      min_days: %d", is.MinDays), "直近 N 日のうち失敗のあった日の数")
	cs := config.DefaultIPListCountSuspect
	cm("  count_suspect:", "waf_review の count_rule_status の怪しい通信に、一覧の IP からの一致を足す。消せば足さない")
	cm("    reasons: "+flow(cs.Reasons), "使う理由 (reasons: に書いたものだけ)")
	cm(fmt.Sprintf("    max_ips: %d", cs.MaxIPs), "渡す IP の上限 (並べた上位から)")
	cm(fmt.Sprintf("    max_queries: %d", cs.MaxQueries), "1 日に流す本数の上限。1 本ごとに wafv2 の 1 日分を読む (費用が増える)")
	cm(fmt.Sprintf("    min_block_share: %g", cs.MinBlockShare), "渡した IP が占める BLOCK の割合がこれより低い日は、下限の意味が弱いと報告に書く")

	r := config.DefaultRetention
	w("\n# 保持期間 (raw_jsonl・events・metrics・findings・runs を期限で消す prune は後続の版。ほかは書くときか run のたびに消す)。\nretention:\n")
	cm("  raw_jsonl: "+r.RawJSONLRaw, "原本")
	w("  events: %s\n", r.EventsRaw)
	cm("  metrics: "+r.MetricsRaw, "前年同月比較のため 13 か月")
	cm("  findings: "+r.FindingsRaw, "resolved から")
	w("  runs: %s\n", r.RunsRaw)
	cm("  ip_list: "+r.IPListRaw, "怪しい IP の一覧の保持の期間 M。M より前の日の行は書くときに消す")
	cm("  user_last_seen: "+r.UserLastSeenRaw, "利用者の最後の活動の日 (user_inactive_access の休眠)。最後の活動がこれより古い利用者の行は消す。dormant_days より短くできない")
	cm("  suspension_open: "+r.SuspensionOpenRaw, "凍結の状態 (request.suspension の行から作る。対象の ID・種類・時刻だけ)。最後の動きがこれより古い行は消し、解除されないまま消した数を日の値に残す")
	cm("  ip_user_days: "+r.IPUserDaysRaw, "IP ごとの、通った要求をした利用者の数 (user_multi_source の止める案の根拠。IP と数だけ)。これより前の日の行は消す。15d より短くできない")
	cm(fmt.Sprintf("  user_ip_days: %dd", config.DefaultUserIPDays), "利用者の ID と IP の組 (user_multi_source・user_inactive_access・signup_burst・trap_hit・signup_waf_risk の材料)。これより前の日の行は run のたびに消す。プロファイルの window・max_catchup (signup_waf_risk は follow_days − 1 日を足す) より短くできない")
	return []byte(b.String())
}

// AuditAccountNote は config init が既知リストに書く「監査する側のアカウント」の項目の note。
const AuditAccountNote = "監査する側のアカウント。このアカウントの実行用ロールが、監査対象の読み取り専用ロールを引き受けて arata を動かす (arata config init --audit-account が記入)"

// allowlistHeader は config init が既知リストを新しく作るときの先頭。
const allowlistHeader = `# 既知リスト (arata config init が書き出した雛形)。人が承認したものだけを書く。arata.yaml と一緒に git 管理する。
# 主体の指定は arn (完全一致) / account (そのアカウントの全主体) / arn_pattern (glob) のどれか 1 つ。
# 書き方と承認の手順: arata help ai approve
principals:
`

// AuditAllowlist は既知リスト (src。無い・空なら雛形から) に、監査する側のアカウント id を account: で足した結果と、足した部分を返す。
// 同じアカウントの項目が既にあれば allowlist.ErrAlreadyListed (書き換えない)。
//
// 決定 (ADR 0045):
//   - account: で書く。別のアカウントからの AssumeRole は、ロール側 (監査対象) の CloudTrail に呼び出し元のアカウント ID しか残らない
//   - approved_by は by が空なら書かない (init は承認者を知らない。OS のユーザー名を既定にしない: 雛形を作る人と承認する人は別でよい)
//   - approved_at は today (UTC) の日付。期限 (expires) は付けない (監査が続く限り要る)
//   - dynamic_source は書かない。principal_new_source が見るのは IAM ユーザーとロールで、外部アカウントそのものは対象でない
//   - 既にある既知リストは、approve と同じ差し込み (ADR 0010) で末尾に足す。ほかの行は変えない
func AuditAllowlist(src []byte, id, by string, today time.Time) ([]byte, string, error) {
	if len(strings.TrimSpace(string(src))) == 0 {
		src = []byte(allowlistHeader)
	}
	return allowlist.AppendBytes(src, allowlist.NewEntry{Account: id, Note: AuditAccountNote, ApprovedBy: by, ApprovedAt: today.UTC().Format("2006-01-02")})
}

// flow は値を 1 行の YAML (配列は [a, b]) にする。
func flow(v any) string {
	var n yaml.Node
	if err := n.Encode(v); err != nil {
		panic(err) // 既定値の型は固定なので起きない
	}
	if n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode {
		n.Style = yaml.FlowStyle
	}
	out, err := yaml.Marshal(&n)
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(out))
}

// dur は期間を設定の書式 (7d / 24h / 15m) にする。
func dur(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0 && d >= 24*time.Hour:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

func kinds(ks []record.Kind) string {
	out := make([]string, len(ks))
	for i, k := range ks {
		out[i] = string(k)
	}
	return strings.Join(out, ",")
}

func cadences(cs []checks.Cadence) string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = string(c)
	}
	return strings.Join(out, " / ")
}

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
	"github.com/CircleAround/arata/schemas"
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
	"unused_region_activity":  "ふだん使わないリージョン (有効なリージョン − cloudtrail-lookup の regions) での書き込み。計算資源の作成は critical、試行は medium。deploy タグの主体なら 1 段下げる。service_linked_read_prefixes を書けば、AWS のサービスリンクロールの読み取りは low (critical / high / medium / low)",
	"cost_anomaly":            "AWS Cost Anomaly Detection の費用の異常を予想に対する増加の割合で (medium / high)。費用の削減の提案はしない",
	"waf_block_trend":         "WAF の新しく鳴り始めたルール・Top IP の入れ替わり (low)",
	"ai_path_usage":           "allowlist で tags: [ai] の主体の利用を主体 × 送信元 IP で毎回 1 行 (info。自己監査)",
	"credential_hygiene":      "未使用のアクセスキー・MFA 無しのコンソールユーザー・ルートのアクセスキー (medium / high)",
	"guardduty_findings":      "GuardDuty の findings。新規と件数の増加 (重大度は GuardDuty 準拠)",
	"user_denied":             "ログインした利用者 1 人への拒否 (401・403) の急増。本人とアプリの平常帯の両方を超えたもの。sources が空なら何もしない (medium)",
	"user_id_enumeration":     "ログインした利用者 1 人が、ID を含むパスの型で開いた異なる ID の多さ。拒否に混ざる成功は high。sources と path_ids が要る。hourly を書けば 60 分の窓でも見る (毎時のプロファイルにも入れる)。query_ids を書けば、query の番号を WAF のログから見る (high / medium)",
	"user_path_breadth":       "ログインした利用者 1 人が触ったパスの型の多さ。sources と path_ids が要る (low)",
	"rate_limited_ip":         "アプリの回数の制限 (429) が 1 日に集まった IP。user_sources を書けば、同じ IP からログインできた利用者の数を添える (low)",
	"signup_burst":            "同じ送り元から短い時間 (window) に集まった登録の成功 (high)。同じ /24・/48 の束の集中 (medium。方法の偏り・罠が重なれば high) と、登録の方法の時間帯の偏り (medium。ADR 0106)。total_surge を書けば登録の全体の急な増えも medium (ADR 0176)。path_sources・paths・methods・success_statuses が要る。Logs Insights は時の単位で続きから読む",
	"user_inactive_access":    "有効でない利用者 (アプリが actor の行に state= を付けた身元) の要求。通った要求があれば critical。sources が要る。Logs Insights は時の単位で続きから読む (ADR 0098)",
	"source_volume_drop":      "cloudwatch-logs のソースの日の行の数が、同じ曜日と直近の中央値の小さいほうから大きく減った日 (ログの停止・形の変更・権限の外れ)。止まったは high、大きな減りは medium。rise_ratio を書けば急増も medium (ADR 0138)。sources が要る。ログを引かず、ほかのチェックの収集が残した日の値を読む (ADR 0109)",
	"trap_hit":                "アプリの罠 (ふつうの利用者が触れない入口・隠した項目・存在しない ID) に当たった送り元。lock は high、record は medium。sources が要る。user_inactive_access と同じクエリを使い、クエリを足さない (ADR 0106)",
	"account_suspension":      "アプリの凍結の急増 (by の種類ごとに時間帯の平常帯と比べる。medium) と、API の鍵による凍結 (鍵ごとの平常帯。平常の無い鍵は api_key_min_count。high)。sources が要る。クエリを足さない (ADR 0106)",
	"account_suspension_open": "解除されないまま open_days を過ぎた凍結が、種類ごとの max_open を超えた (state 型。low、罠の凍結 system は medium)。設定は account_suspension を読む (ADR 0106)",
	"waf_label_spike":         "WAF のマネージドのラベル (ATP・ACFP) の時の数が、時間帯の平常帯を超えた (medium)。labels と、waf_managed_labels の collect: hourly のソースが要る。クエリを足さない (ADR 0106)",
	"waf_rule_shift":          "WAF の終了ルールごとの時の数が、同じ時の平常より増えた・減った (重大度は rules に書いた medium / high)。rules と、collect: hourly の wafv2 のソースが要る。クエリを足さない (ADR 0141)",
	"waf_rule_expect":         "WAF のルールが、想定と違う要求を止めた (rules。止めてよい形を書く)・止めるはずの形を通した (must_stop)。重大度は行に書いた medium / high。collect: hourly の wafv2 のソースが要る。クエリの本数と読む量は増えない (ADR 0178)",
	"waf_collateral":          "WAF が止めてはいけない入口・ラベル・ログイン中らしい要求 (セッションの Cookie で推定) を止めた・解けない CAPTCHA や Challenge を出した (重大度は書いた medium / high)。endpoints・labels・session と、collect: hourly の wafv2 のソースが要る。クエリを足さない (session は印の列を 1 つ足す。ADR 0142)",
	"endpoint_denied_spike":   "入口の束 (ログイン・登録・再設定・API など) への拒否の 60 分の件数が、時間帯の平常帯を超えた (medium)。異なる送り元の数も超えれば high (IP を替える詰め込み・総当たり)。sources・statuses・groups が要る。signup_burst と同じクエリ B に行を足す (ADR 0112)",
	"endpoint_error_spike":    "同じ入口の束の 5xx の 60 分の件数が、時間帯の平常帯を超えた・平常に無いステータスが出た (medium)。異なる送り元の数も超えれば high (多くの利用者に及ぶ失敗)。多くの束が同時なら 1 つにまとめる。error_statuses と、endpoint_denied_spike の sources・groups が要る。同じクエリ B に行を足す (ADR 0145)",
	"dest_fanout":             "1 つの送り元 (IP・/24・/64) が 60 分に多くの別の宛先へ、再設定の申し込み・確認メールの再送・ログインを送った (列挙・乗っ取りの下調べ。medium、多ければ・Tor・怪しい IP の一覧なら high)。アプリの dest の行 (arata help ai dest) と sources・ops が要る。クエリ D が 1 本増える (ADR 0117)",
	"signup_waf_risk":         "危険のラベル (ACFP) の付いた作成の要求に、同じ送り元・近い時刻の登録の成功を結んだ (medium)。その利用者に後の動き (罠・広い送り元・無効な利用者の要求) があれば high。signup_waf と signup の行が要る (ADR 0106)",
	"login_waf_risk":          "漏れたパスワードの印 (ATP) の付いたログインの成功 (low)。後にメール・連携・口座の変更や多くの送信が重なれば high、項目の分からないアカウントの変更だけなら account_update_severity。signup_waf と user_inactive_access のソースが要る。クエリを足さない (ADR 0140)",
	"user_watch":              "決めた利用者 (運営の人など) の要求を時ごとに見張る。国外の送り元は 1 件から、要求の数と通った書き込みは利用者ごとの閾値を超えたら (重大度は書いた medium / high)。users・severity・countries・foreign_severity と、user_inactive_access などの sources、国の表 ip_orgs が要る。クエリを足さない (ADR 0144)",
	"write_repeat":            "ログインした利用者が、同じ書き込みの口 (POST・PUT・PATCH・DELETE と形を整えたパス) を 1 時間に大量にくり返した。口を先に書かなくてよく、口ごとの平常帯と比べる (medium、多ければ high、対象が散っていれば low)。同じ口を多くの利用者がそれぞれくり返せば high。user_inactive_access などの sources (user_state を読むもの) が要る。クエリを足さない (ADR 0151)",
	"long_activity":           "1 人の利用者の書き込みが、休みなく何時間も続いた (人には続けられない長さ。機械の操作・乗っ取りの後の自動の操作)。1 時間に active_writes 回以上の通った書き込みが min_hours 以上続いたら high。日をまたいでも 1 つの連続。user_inactive_access の sources で after_reset を書いたソースが要る。クエリを足さず、文も変えない (ADR 0152)",
	"source_hour_gap":         "cloudwatch-logs のソースの、読んだ部品 (1 時間か 15 分) の数が、ふだんの同じ時刻の数より大きく少ない (ログの一部が欠けた。その時間は、ほかのチェックの 0 件が無事を意味しない)。止まった 60 分と、ほかのソースが平常なのに続く減りは high、ほかは medium。欠けた部品は報告の coverage.hours_suspect にも出す。ログを引かず、読まれた部品の数だけを比べる。sources が空なら skip (all は、部品ごとの数の残るソースを全部。ADR 0162)",
	"payment_probe":           "カード・支払いの試し。カードの登録を短い窓 (window) の中でくり返して、支払いの確定へ進まない利用者 (high。確かに超えたと言えなければ medium) と、1 人が同じ支払いの口をくり返す動き (medium)、番号の無い書き込みが来てはいけない口に来た要求 (direct)。write_repeat に書いたソースと、flows・repeats・direct の口の名前が要る。クエリを足さず、文も変えない (ADR 0165)",
	"action_surge":            "同じ重い操作 (退会・口座の変更など) をした異なる利用者の数が、窓 (window) の中で平常より増えた。1 人 1 回ずつでも人数で気づく (重大度は書いた medium / high)。write_repeat に書いたソースと、actions の口の名前・窓・線が要る (既定は無い)。クエリを足さず、文も変えない (ADR 0170)",
	"new_account_activity":    "登録したての利用者が、出金の申し込み・送信・カードの登録などの操作を、早すぎる時期にした (登録から within の中に min_count 回以上。重大度は書いた medium / high)。signup_burst と write_repeat の両方の sources に書いたソースと、actions の口の名前・時間・回数が要る (既定は無い)。クエリを足さず、文も変えない (ADR 0174)",
	"page_harvest":            "1 つの送り元が、公開の画面を短い窓 (window) の中に大量に読んだ (道具で集める動き)。線は min_count と、その送り元自身の過去の日の最大 × factor の大きい方。medium まで (平常の日が足りない間は low)。collect: hourly の wafv2 のソースと、endpoints の口の名前・窓・線・上限が要る (既定は無い)。毎時のクエリは足さず、線に届きうる 1 時間だけを、1 日に max_lookups 回まで WAF のログから引き直す (ADR 0183)",
	"watchlist":               "人が置いた見張りの一覧 (ストアの隣のファイル。設定の watchlist: が指す) の対象の、書いた操作とログインの印を、期限まで知らせる。同じプロファイルに watchlist_unreadable と、利用者ごとの記録を読む検査 (write_repeat など) が要る。クエリを足さず、文も変えない (ADR 0166)",
	"watchlist_unreadable":    "見張りの一覧を読めない・壊れている・誤りの行がある (high)。直るまで 1 つの指摘のまま開いておき、読めた回に閉じる (ADR 0166)",
	"login_followup":          "怪しいログインの後に、重い操作が続いた (乗っ取りの後の、メール・パスワードの変更や、送信・支払い・大量の取り消し)。ログインに付いた印 (国の外・初めての回線の会社・長く動きの無かった利用者・失敗の続き・漏れたパスワードの印・同じ IP からの何人ものログイン・初めての端末の形・クラウドや匿名の出口) と、その後 follow_window の操作の組で重さを決める。印だけ・操作だけでは出さない。中の印 1 つでは high にしない。sources と marks を書いたソースだけ (ADR 0163)",
	"user_multi_source":       "同じ利用者が 1 時間に多数の広い送り元 (IPv4 の /16・IPv6 の /32) から使われた (ログインの使い回し)。sources が要る。user_inactive_access と同じクエリを使い、クエリを足さない (ADR 0099)",
	"client_mismatch":         "TLS の指紋 (JA4) と User-Agent の名乗りの食い違い (アプリ・ブラウザのふりをした道具)。sources と families が要る。WAF のログのクエリが 1 本増える (high / medium。ADR 0100)",
	"log_hygiene":             "アプリのログに残った秘密の値・署名付き URL・隠されていない送信項目・URL のクエリに残った項目・本番の debug の、種類ごとの行数 (値は取り出さない)。sources と kinds が空なら何も読まない (high / medium / low)",
	"posture":                 "CloudTrail 証跡と検証・GuardDuty 有効・ルート MFA・S3 Public Access Block・パスワードポリシー・インターネット向けの ALB の WAF (high / medium)",
	"access_analyzer":         "IAM Access Analyzer の外部アクセス findings (公開は high、他は medium)",
	"waf_review":              "WAF の修正提案の候補を report.json の proposals に (正規の画面での大量 BLOCK は low の finding にも)",
}

// paramComments は checks.<check>.<key> の説明 (本体は設定の型のタグの desc。スキーマと同じ文。ADR 0137)。
var paramComments = config.ParamDescs()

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
// 決定 (ADR 0135 の 1 節): source_volume_drop は雛形で all を書く (設定の cloudwatch-logs のソースを全部見る。書かなければ何も見ないのは今までどおり)。
// 決定 (ADR 0162): source_hour_gap も雛形で all を書く (部品ごとの数の残るソースを全部見る)。
// 決定 (ADR 0138): source_volume_drop.rise_ratio (急増) も既定を持たない。雛形には 5 を書く。
// 決定 (ADR 0149): unused_region_activity.service_linked_read_prefixes も既定を持たない。雛形には [List, Describe, Get] を書く。
// 値の本体は設定の型のタグの template (ADR 0137)。
// 決定 (ADR 0153): login_bruteforce の sign-in の口も既定を持たない。雛形には、よくある sign-in の送信先の口 (TemplateLoginName) を書く。
// 型のタグには書けない (口の定義と行の 2 か所に分かれる) ので、ここで足す。
var noDefaultParams = func() map[string]any {
	m := config.TemplateParams()
	m["login_bruteforce.endpoints"] = []config.UseRow{{Use: config.Names{TemplateLoginName}}}
	m["defense_evasion.waf"] = config.TemplateDefenseEvasionWAF() // 節ごと 1 つのパラメータなので、中の template をまとめて書く (ADR 0180)
	return m
}()

// RecommendedWAFLabels は雛形が書く、ATP と ACFP の推奨のラベル (本体は config。スキーマの x-arata-template にも出る)。
var RecommendedWAFLabels = config.RecommendedWAFLabels

// noDefaultOptional は既定を持たないが、書かなくてもチェックが skip しないパラメータ (書くまで、その材料を使わない)。
var noDefaultOptional = map[string]bool{"signin_session.near_prefix": true, "user_inactive_access.suspect_ip_reasons": true, "user_inactive_access.cloud_ranges": true,
	"user_inactive_access.relay_ranges": true, "user_multi_source.relay_ranges": true, "user_multi_source.high_countries": true, "user_multi_source.high_orgs": true, "user_multi_source.high_hosting": true,
	"user_inactive_access.strong_ip_reasons": true, "user_inactive_access.anonymous": true,
	"dest_fanout.strong_ip_reasons": true, "dest_fanout.anonymous": true, "source_volume_drop.rise_ratio": true, "unused_region_activity.service_linked_read_prefixes": true, "defense_evasion.waf": true}

// 雛形が書く sign-in の口 (ADR 0153)。既定ではない: 設定に書いてあるから数える (ADR 0014)。パスは、よくある sign-in の送信先。
const TemplateLoginName = "login"

// TemplateLoginPaths は雛形が書く sign-in の口のパス。
var TemplateLoginPaths = []string{"/users/sign_in", "/login", "/signin"}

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
	{Name: "hourly", Window: "1h", Comment: "発生そのものが異常な事象の早期検知。Logs Insights を日の頭から読み直すチェックは入れない (費用。signup_burst・user_inactive_access・user_multi_source・client_mismatch・trap_hit・account_suspension・endpoint_denied_spike・endpoint_error_spike・dest_fanout は時の単位で続きから読む)", Cadences: []checks.Cadence{checks.Hourly}, MinSeverity: "high"},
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
	Version      string // 書き出す arata の版。1 行目の、エディタ用のスキーマの URL に入る (リリースの版でなければ main)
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
	b.WriteString(schemas.EditorLine(o.Version, "config"))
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
		}
	}

	// 名前付きの口 (ADR 0153)。sign-in の口だけは書いておく (既定のパスは持たない。書かなければ login_bruteforce は判定しない)
	w("\n# 名前付きの口 (ADR 0153)。アプリの口 (メソッドとパス) は、ここに名前を付けて 1 回だけ書き、checks: の検査は名前で引く。\n")
	w("# 口は、扱いを変えうる一番細かい単位で分ける (Web とアプリの口は分ける)。線・重大度・除外は、検査の行 ({ use: 名前, … }) に書く。\n")
	w("# どの検査からも使われない口は誤りになる。効いている値は arata config show endpoints で見られる。\n")
	w("endpoints:\n")
	cm("  "+TemplateLoginName+": [{ methods: [POST], paths: ["+strings.Join(TemplateLoginPaths, ", ")+"] }]", "sign-in の送信先 (login_bruteforce が数える)。完全一致なので、実際のパスに合わせる")
	cm("  # signup: [{ methods: [POST], paths: [/users] }]", "methods はアプリのログに出るメソッド。書かなければメソッドを問わない")
	cm("  # profile_update: [{ methods: [PUT, PATCH], front_methods: [POST], paths: ['/users/:id'], any_extension: true }]", "Rails のフォームの更新・削除は、手前のログ (nginx・ALB・WAF) では POST に見える。手前で見えるメソッドは front_methods に書く")
	cm("  # password_reset_web: [{ methods: [POST], paths: [/password] }]", "paths は glob の全体一致 (* は 1 区間か区間の一部、** は 0 区間以上、:id は数字か UUID)")
	w("  # password_reset_app: [{ methods: [POST], paths: [/api/app/password] }]\n")
	w("# 束: 口の名前の一覧。検査の行に束の名前を書くと、束の口をまとめて 1 つとして数える。\n")
	w("# endpoint_groups:\n")
	w("#   password_reset: [password_reset_web, password_reset_app]\n")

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
	cm(fmt.Sprintf("  user_ip_days: %dd", config.DefaultUserIPDays), "利用者の ID と IP の組 (user_multi_source・user_inactive_access・signup_burst・trap_hit・signup_waf_risk・login_waf_risk・user_watch の waf_actions の材料)。これより前の日の行は run のたびに消す。プロファイルの window・max_catchup に最大の ingest_delay を足して日に切り上げ、前の日の 1 日を足した日数 (signup_waf_risk は follow_days − 1 日も足す)より短くできない")
	cm("  user_sources: "+r.UserSourcesRaw, "いつもの送り元の表 (login_followup。利用者・回線の会社・端末の形の要約と、最初と最後に見た時刻。IP は持たない)。最後に見てからこれより古い行は消す。min_history_days と known_after の 2 倍より短くできない")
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
//   - 新しく作るときは、1 行目に、version のスキーマの URL を書く (schemas.EditorLine)。既にある既知リストには足さない
func AuditAllowlist(src []byte, id, by string, today time.Time, version string) ([]byte, string, error) {
	if len(strings.TrimSpace(string(src))) == 0 {
		src = []byte(schemas.EditorLine(version, "allowlist") + allowlistHeader)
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

package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"time"
)

// Checks はアプリ層チェックの設定 (設計書 7 章)。パス・閾値・除外パスを顧客ごとに変える。
// collector (cwlogs) はこの設定から集計クエリを組み、チェックは同じ設定で判定する。
type Checks struct {
	LoginBruteforce LoginBruteforce `yaml:"login_bruteforce" desc:"login_bruteforce (sign-in の失敗の急増) の条件と閾値"`
	ProbePaths      ProbePaths      `yaml:"probe_paths" desc:"probe_paths (機密パスの探索) の条件と閾値"`
	WAFBlockTrend   WAFBlockTrend   `yaml:"waf_block_trend" desc:"waf_block_trend (WAF の BLOCK の変化) の閾値"`
	// WAFReview は wafv2 の日次集計の条件と、週次の waf_review (WAF の修正提案の候補) の閾値 (ADR 0023)。
	WAFReview    WAFReview    `yaml:"waf_review" desc:"wafv2 の日次集計の条件と、waf_review (WAF の改善の提案) の閾値 (ADR 0023)"`
	AccessDenied AccessDenied `yaml:"access_denied" desc:"access_denied (拒否された API 呼び出しの急増) の条件と閾値 (ADR 0021)"`
	// DefenseEvasion と PublicExposure は CloudTrail の注目イベントを見る daily のチェック (ADR 0026)。
	DefenseEvasion DefenseEvasion `yaml:"defense_evasion" desc:"defense_evasion (監査・検知の仕組みを止める操作) の条件 (ADR 0026)"`
	PublicExposure PublicExposure `yaml:"public_exposure" desc:"public_exposure (外部に開く設定の変更) の条件 (ADR 0026)"`
	// PrincipalNewSource と SecretAccess は CloudTrail の主体の活動・秘匿値の読み取りを見る daily のチェック (ADR 0027)。
	PrincipalNewSource PrincipalNewSource `yaml:"principal_new_source" desc:"principal_new_source (既知の主体の初めての送信元) の閾値 (ADR 0027)"`
	SecretAccess       SecretAccess       `yaml:"secret_access" desc:"secret_access (秘匿値の読み取りの異常) の閾値 (ADR 0027)"`
	// SigninSession は aws login のログインのセッションの出し直しを見る daily のチェック (ADR 0092)。
	SigninSession SigninSession `yaml:"signin_session" desc:"signin_session (aws login のセッションの出し直し) の条件と閾値 (ADR 0092)"`
	// OIDCAssumeRole は OIDC でのロールの引き受けを見る hourly のチェックの、平常帯の設定 (ADR 0055)。
	OIDCAssumeRole OIDCAssumeRole `yaml:"oidc_assume_role" desc:"oidc_assume_role (OIDC でのロールの引き受け) の、既知の入り口の回数の平常帯 (ADR 0055)"`
	// EndpointAbuse は画面 (会員登録・メッセージ送信など) への多数の IP からの集中と「A のあと B」の連鎖を見る daily のチェック (ADR 0030)。
	EndpointAbuse EndpointAbuse `yaml:"endpoint_abuse" desc:"endpoint_abuse (画面への短時間の集中と連鎖) の条件と閾値 (ADR 0030)"`
	// UnusedRegionActivity と CostAnomaly はふだん使わないリージョンでの書き込みと費用の急増を見る daily のチェック (ADR 0032)。
	UnusedRegionActivity UnusedRegionActivity `yaml:"unused_region_activity" desc:"unused_region_activity (ふだん使わないリージョンでの書き込み) の条件 (ADR 0032)"`
	CostAnomaly          CostAnomaly          `yaml:"cost_anomaly" desc:"cost_anomaly (AWS Cost Anomaly Detection の異常) の条件と閾値 (ADR 0032)"`
	// UserDenied・UserIDEnumeration・UserPathBreadth はログインした利用者の総当たりを見る daily のチェックの、日の値の集計の条件 (ADR 0071・0087。userchecks.go)。
	UserDenied        UserDenied        `yaml:"user_denied" desc:"user_denied (利用者ごとの拒否の多さ) の条件と閾値 (ADR 0071)"`
	UserIDEnumeration UserIDEnumeration `yaml:"user_id_enumeration" desc:"user_id_enumeration (利用者ごとの ID の総当たり) の条件と閾値 (ADR 0071)"`
	UserPathBreadth   UserPathBreadth   `yaml:"user_path_breadth" desc:"user_path_breadth (利用者ごとの触ったパスの型の多さ) の条件と閾値 (ADR 0071)"`
	// RateLimitedIP は 429 の集まった IP を、同じ IP からログインできた利用者の数を添えて見る daily のチェック (ADR 0094 の 2 節。ratelimited.go)。
	RateLimitedIP RateLimitedIP `yaml:"rate_limited_ip" desc:"rate_limited_ip (429 の集まった IP) の条件と閾値 (ADR 0094)"`
	// SignupBurst は同じ送り元からの短い時間の登録の集中を見る hourly のチェック (ADR 0098 の 3 節。signup.go)。
	SignupBurst SignupBurst `yaml:"signup_burst" desc:"signup_burst (短い時間の登録の集中) の条件と閾値 (ADR 0098)"`
	// EndpointDeniedSpike は入口の束ごとの拒否の急増を見る (ADR 0112。denied.go)。集計の条件はクエリ B (signup_paths) の束の拒否の行を決める。
	EndpointDeniedSpike EndpointDeniedSpike `yaml:"endpoint_denied_spike" desc:"endpoint_denied_spike (入口の束ごとの拒否の急増) の条件と閾値 (ADR 0112)"`
	// EndpointErrorSpike は同じ束の 5xx の急増を見る (ADR 0145。errorspike.go)。ソースと束は EndpointDeniedSpike のもの。
	EndpointErrorSpike EndpointErrorSpike `yaml:"endpoint_error_spike" desc:"endpoint_error_spike (入口の束ごとの 5xx の急増) の条件と閾値 (ADR 0145)"`
	// UserInactiveAccess は有効でない利用者の身元で来た要求を見る hourly のチェック (ADR 0098 の 2 節。inactive.go)。
	UserInactiveAccess UserInactiveAccess `yaml:"user_inactive_access" desc:"user_inactive_access (有効でない利用者の身元で来た要求) の条件 (ADR 0098)"`
	// UserMultiSource は同じ利用者が 1 時間に多数の広い送り元から使われたことを見る hourly のチェック (ADR 0099。multisource.go)。
	UserMultiSource UserMultiSource `yaml:"user_multi_source" desc:"user_multi_source (同じ利用者が 1 時間に多数の送り元から使われた) の条件と閾値 (ADR 0099)"`
	// TrapHit はアプリの罠に当たった送り元を見る hourly のチェック (ADR 0106 の 1 節。trap.go)。
	TrapHit TrapHit `yaml:"trap_hit" desc:"trap_hit (アプリの罠に当たった送り元) の条件 (ADR 0106)"`
	// DestFanout は送り元ごとの宛先の数を数える条件 (ADR 0117。dest.go)。D の行と日の値の形を決める。
	DestFanout DestFanout `yaml:"dest_fanout" desc:"dest_fanout (送り元ごとの宛先の数) の条件と閾値 (ADR 0117)"`
	// AccountSuspension はアプリの凍結の行を見る (ADR 0106 の 2 節。suspension.go)。account_suspension (急増・API の鍵) と
	// account_suspension_open (解除されないまま残る凍結。state 型) の 2 つのチェックが読む。
	AccountSuspension AccountSuspension `yaml:"account_suspension" desc:"account_suspension (凍結の急増) と account_suspension_open (解除されないまま残る凍結) の条件と閾値 (ADR 0106)"`
	// ClientMismatch は TLS の指紋 (JA4) と User-Agent の名乗りの食い違いを見る hourly のチェック (ADR 0100。clientmismatch.go)。
	ClientMismatch ClientMismatch `yaml:"client_mismatch" desc:"client_mismatch (TLS の指紋と User-Agent の名乗りの食い違い) の条件と閾値 (ADR 0100)"`
	// WAFManagedLabels は WAF のマネージドのルールグループのラベルの件数を記録する条件 (ADR 0106 の 3 節。waflabels.go)。チェックではない。
	WAFManagedLabels WAFManagedLabels `yaml:"waf_managed_labels" desc:"WAF のマネージドのルールグループのラベルの件数を記録する条件 (ADR 0106)。チェックではない"`
	// WAFLabelSpike は WAF のラベルの時の数の急増を見る hourly のチェック (ADR 0106 の 3 節の 2 段目。waflabels.go)。
	WAFLabelSpike WAFLabelSpike `yaml:"waf_label_spike" desc:"waf_label_spike (WAF のラベルの時の数の急増) の条件と閾値 (ADR 0106)"`
	// WAFRuleShift は WAF の終了ルールごとの時の数の増え・減りを見る hourly のチェック (ADR 0141。wafruleshift.go)。
	WAFRuleShift WAFRuleShift `yaml:"waf_rule_shift" desc:"waf_rule_shift (WAF の終了ルールごとの時の数の増え・減り) の条件と閾値 (ADR 0141)"`
	// WAFRuleExpect は WAF のルールが想定と違う物を止めた・止めるはずの物を通したのを見る hourly のチェック (ADR 0178。wafruleexpect.go)。
	WAFRuleExpect WAFRuleExpect `yaml:"waf_rule_expect" desc:"waf_rule_expect (WAF のルールが、想定と違う物を止めた・止めるはずの物を通した) の条件 (ADR 0178)"`
	// WAFCollateral は WAF の巻き添え (止めてはいけない入口・ラベル・ログイン中らしい要求が止まった) を数える hourly のチェック (ADR 0142。wafcollateral.go)。
	WAFCollateral WAFCollateral `yaml:"waf_collateral" desc:"waf_collateral (WAF が止めてはいけない要求を止めた・CAPTCHA や Challenge を出して解けなかった) の条件 (ADR 0142)"`
	// SignupWAF は WAF のログとの突き合わせのクエリ signup_waf を流す条件 (ADR 0106 の 3 節の 3 段目。signupwaf.go)。チェックではない。
	SignupWAF SignupWAF `yaml:"signup_waf" desc:"WAF のログとの突き合わせのクエリを流す条件 (ADR 0106)。チェックではない"`
	// SignupWAFRisk は危険のラベルの付いた登録の要求と登録の成功を結ぶ (ADR 0106 の 3 節の 3 段目。signupwaf.go)。
	SignupWAFRisk SignupWAFRisk `yaml:"signup_waf_risk" desc:"signup_waf_risk (危険のラベルの付いた登録の要求と、登録の成功を結ぶ) の条件 (ADR 0106)"`
	// LoginWAFRisk は漏れたパスワードの印の付いたログインの成功と、その後の書き込みを結ぶ (ADR 0140。loginwaf.go)。
	LoginWAFRisk LoginWAFRisk `yaml:"login_waf_risk" desc:"login_waf_risk (漏れたパスワードの印の付いたログインの成功と、その後の書き込み) の条件 (ADR 0140)"`
	// LoginSignupStop は部品ごとのログイン・登録の成功の数を残す (ADR 0148 の段 1。loginstop.go)。まだチェックではない。
	LoginSignupStop LoginSignupStop `yaml:"login_signup_stop" desc:"ログイン・登録の成功の数を、部品 (1 時間か 15 分) ごとに残す条件 (ADR 0148)。今は値を残すだけで、知らせない。チェックではない (プロファイルの checks には書かない)"`
	// UserWatch は決めた利用者 (運営の人など) の要求を時ごとに見張る hourly のチェック (ADR 0144。userwatch.go)。
	UserWatch UserWatch `yaml:"user_watch" desc:"user_watch (決めた利用者の、国外の送り元・要求の数・通った書き込みを時ごとに見張る) の条件 (ADR 0144)"`
	// WriteRepeat は、ログインした利用者が同じ書き込みの口をくり返す動きを時ごとに見る hourly のチェック (ADR 0151。writerepeat.go)。
	WriteRepeat WriteRepeat `yaml:"write_repeat" desc:"write_repeat (1 人が同じ書き込みの口を短い時間にくり返す・同じ口で多くの利用者がそれぞれくり返す) の条件 (ADR 0151)"`
	// LongActivity は、1 人の利用者の書き込みが人には続けられない長さで続く動きを見る hourly のチェック (ADR 0152。longactivity.go)。
	LongActivity LongActivity `yaml:"long_activity" desc:"long_activity (1 人の利用者の書き込みが、休みなく何時間も続く動き。ADR 0152)"`
	// LoginFollowup は、怪しいログインの後に重い操作が続いたことを見る hourly のチェック (ADR 0163。loginfollowup.go)。
	LoginFollowup LoginFollowup `yaml:"login_followup" desc:"login_followup (ふだんと違うログインの成功の後に、アカウントの変更や送信・支払いなどの操作が続いた) の条件 (ADR 0163)"`
	// PaymentProbe は、カード・支払いの試し (登録をくり返して確定へ進まない動き) を見る hourly のチェック (ADR 0165。paymentprobe.go)。
	PaymentProbe PaymentProbe `yaml:"payment_probe" desc:"payment_probe (カードの登録をくり返して支払いの確定へ進まない・1 人が同じ支払いの口をくり返す動き) の条件 (ADR 0165)"`
	// ActionSurge は、同じ重い操作をした利用者の数が増えた事を見る hourly のチェック (ADR 0170。actionsurge.go)。
	ActionSurge ActionSurge `yaml:"action_surge" desc:"action_surge (同じ重い操作をした異なる利用者の数が、窓の中で平常より増えた) の条件 (ADR 0170)。窓・線・重大度に既定は無い"`
	// NewAccountActivity は、登録したての利用者の早すぎる動きを見る hourly のチェック (ADR 0174。newaccount.go)。
	NewAccountActivity NewAccountActivity `yaml:"new_account_activity" desc:"new_account_activity (登録したての利用者が、出金・送信・カードの登録などの操作を早すぎる時期にした) の条件 (ADR 0174)。時間・回数・重大度に既定は無い"`
	// PageHarvest は、公開の画面の大量の読み取りを見るチェック (ADR 0183。pageharvest.go)。
	PageHarvest PageHarvest `yaml:"page_harvest" desc:"page_harvest (1 つの送り元が、公開の画面を短い間に大量に読んだ) の条件 (ADR 0183)。窓・線・上限に既定は無い"`
	// WatchlistSet は設定に watchlist: を書いたか (ADR 0166)。検査 watchlist・watchlist_unreadable が、書いていない設定で動かないために見る。
	WatchlistSet bool `yaml:"-"`
	// 以下は週次チェック (Step 3)。
	CredentialHygiene CredentialHygiene `yaml:"credential_hygiene" desc:"credential_hygiene (認証情報の衛生) の閾値"`
	Posture           Posture           `yaml:"posture" desc:"posture (アカウントの設定の不備) の閾値"`
	// LogHygiene はアプリのログに残った「載せるべきでない値」を種類ごとの行数で見る weekly のチェック (ADR 0050。loghygiene.go)。
	LogHygiene LogHygiene `yaml:"log_hygiene" desc:"log_hygiene (アプリのログに残った、載せるべきでない値) の条件 (ADR 0050)"`
	// SourceVolumeDrop は cloudwatch-logs のソースの日の行の数の急落を見る daily のチェック (ADR 0109。volume.go)。
	SourceVolumeDrop SourceVolumeDrop `yaml:"source_volume_drop" desc:"source_volume_drop (ログの量の急落) の条件と閾値 (ADR 0109)"`
	// SourceHourGap は、読んだ部品ごとの数をふだんの同じ時刻と比べ、欠けた時を見る hourly のチェック (ADR 0162。hourgap.go)。
	SourceHourGap SourceHourGap `yaml:"source_hour_gap" desc:"source_hour_gap (ログの一部が欠けた時。読んだ部品ごとの数を、ふだんの同じ時刻と比べる) の条件と閾値 (ADR 0162)"`
}

// CredentialHygiene は credential_hygiene の設定。
type CredentialHygiene struct {
	// UnusedDays はアクセスキーを「未使用」とみなす日数 (最終使用、使われていなければ作成・ローテーションからの日数)。
	UnusedDays int `yaml:"unused_days" default:"90" minimum:"1" desc:"アクセスキーを未使用とみなす日数 (最終使用、使われていなければ作成・ローテーションから)"`
}

// Posture は posture の設定。
type Posture struct {
	// MinPasswordLength は IAM パスワードポリシーの最小文字数の下限。
	MinPasswordLength int `yaml:"min_password_length" default:"14" minimum:"1" maximum:"@maxPasswordLength" desc:"IAM パスワードポリシーの最小文字数の下限"`
}

// Baseline は平常帯 (直近 baseline_days 日の日次値の中央値 × factor、ただし min_count 以上) の指定。
type Baseline struct {
	BaselineDays int     `yaml:"baseline_days" default:"14" minimum:"1" desc:"平常帯に使う過去の日数"` // 既定 14
	Factor       float64 `yaml:"factor" default:"3" exclusiveMinimum:"0" desc:"平常帯の倍率"`     // 既定 3
	MinCount     float64 `yaml:"min_count" minimum:"0" desc:"平常帯の下限"`                       // 平常帯の下限 (中央値 0 の IP でもこの件数までは鳴らさない)
	// MinBaselineDays は「初出」判定に必要な、データのある過去日数 (導入直後に全部が初出になるのを防ぐ)。既定 7。
	// 中央値は baseline_days のうち、ソースを収集した日だけで取る (収集した日で値の無い日は 0。ADR 0090)。
	MinBaselineDays int `yaml:"min_baseline_days" default:"7" minimum:"0" desc:"判定に要る過去の日数"`
}

// OIDCAssumeRole は oidc_assume_role (OIDC でのロールの引き受け) の設定 (ADR 0055)。
// 既知リスト (oidc_subjects) との比較に設定は無い。ここにあるのは、既知の組の回数を比べる平常帯だけ:
// その組自身の直近 baseline_days 日のうち CloudTrail を収集した日の日次の回数 (成功した引き受け。収集した日で無い日は 0。ADR 0090) の中央値 × factor。ただし min_count を下限にする。
// min_baseline_days は判定に要る、CloudTrail を収集し終えた過去日数 (それ未満の間は回数を判定しない)。
type OIDCAssumeRole struct {
	Baseline Baseline `yaml:",inline" desc.baseline_days:"既知の入り口の回数の平常帯 = その組 (プロバイダ・sub・ロール) 自身の直近 baseline_days 日の日次の回数の中央値 × factor" desc.factor:"平常帯の倍率" default.min_count:"20" desc.min_count:"平常帯の下限 (1 日の回数がこれ以下なら、中央値が小さくても報告しない)" desc.min_baseline_days:"回数の判定に要る、CloudTrail を収集し終えた過去日数 (導入直後は回数を判定しない。既知リストとの比較は導入直後からする)"`
	// MediumRatio は、回数が平常帯のしきい値のこの倍を超えたら medium (超えただけなら low)。
	MediumRatio float64 `yaml:"medium_ratio" default:"3" exclusiveMinimum:"1" desc:"回数が平常帯のしきい値のこの倍を超えたら medium (超えただけなら low)"`
}

// LoginBruteforce は login_bruteforce の設定。
type LoginBruteforce struct {
	// Paths は sign-in の送信先パス (完全一致。クエリ文字列は除いて比較する)。
	Paths []string `yaml:"-"`
	// Use は sign-in の口 (ADR 0153)。読み込みが Paths と Methods に開く。
	Use []UseRow `yaml:"endpoints" unset:"http_access を出すソースがあれば誤り (必須。既定のパスは持たない)" maxItems:"@MaxSimpleRows" desc:"sign-in の送信先の口 (endpoints: の名前。例 [login])。パスは glob でなく決まった文字で書いた口だけ (完全一致。クエリ文字列は除いて比べる)。メソッドの組は 1 つ。Devise のスコープ付きパス (/admin/users/sign_in など) は実際のパスに合わせる。集計条件"`
	// Methods は sign-in 試行とみなす HTTP メソッド。
	Methods []string `yaml:"-"`
	// FailureStatuses は失敗とみなすステータス (Devise の再表示は、生成された initializer の既定なら 422、古い initializer のままなら 200。arata help ai logs の「よく詰まる点」。成功は 302 / 303)。
	FailureStatuses []int    `yaml:"failure_statuses" default:"@DefaultSignInFailures" desc:"失敗とみなすステータス (Devise の再表示は、生成された initializer の既定なら 422、古い initializer のままなら 200。arata help ai logs の「よく詰まる点」。成功は 302 / 303)"`
	Baseline        Baseline `yaml:",inline" desc.baseline_days:"平常帯 = その IP 自身の直近 baseline_days 日の中央値 × factor" desc.factor:"平常帯の倍率" default.min_count:"20" desc.min_count:"平常帯の下限 (中央値 0 の IP もこの件数までは鳴らさない)" desc.min_baseline_days:"「初出」判定に要る、データのある過去日数 (導入直後に全部が初出になるのを防ぐ)"`
	// TopIPMinCount は「その日の Top IP が過去に無い」を報告する件数の下限。
	TopIPMinCount float64 `yaml:"top_ip_min_count" default:"5" desc:"その日の最多 IP が初出なら、この件数以上で報告"`
	// SharedMinCount は、allowlist の shared_sources (人の多い送信元) の IP の平常帯の下限 (min_count の代わり。ADR 0094 の 1 節)。
	// 決定: 書かなければ min_count の 5 倍 (checks: の値で決める。arata profiles と config init --diff に出る)。
	SharedMinCount float64 `yaml:"shared_min_count" unset:"checks: の min_count の 5 倍" minimum:"0" desc:"allowlist の shared_sources (人の多い送信元) の IP の平常帯の下限 (min_count の代わり。書かなければ min_count の 5 倍)。その IP の初出は報告しない"`
}

// ProbePaths は probe_paths の設定。
type ProbePaths struct {
	// Paths は機密パスの接頭辞 (/.env, /.git/ など)。
	Paths []string `yaml:"paths" default:"@DefaultProbePathPrefix" pattern:"^/" desc:"機密パスの接頭辞。集計条件なので 周期ごとには変えられない"`
	// ExcludePaths は対象から外す接頭辞 (正規の管理画面など)。
	ExcludePaths  []string `yaml:"exclude_paths" unset:"何も外さない" pattern:"^/" desc:"対象から外す接頭辞 (正規の管理画面など)"`
	Statuses      []int    `yaml:"statuses" default:"@DefaultProbeStatuses" desc:"探索とみなすステータス"`
	Baseline      Baseline `yaml:",inline" desc.baseline_days:"平常帯の日数" desc.factor:"平常帯の倍率" default.min_count:"10" desc.min_count:"平常帯の下限" desc.min_baseline_days:"「初出」判定に要る過去日数"`
	TopIPMinCount float64  `yaml:"top_ip_min_count" default:"5" desc:"その日の最多 IP が初出なら、この件数以上で報告"`
	// Hits は成功の応答を返した探索 (ADR 0181)。
	Hits *ProbeHits `yaml:"hits" unset:"当たり (成功の応答) を見ない" desc:"探索のパスに、アプリが成功の応答を返した事を知らせる (ADR 0181)。1 件でも知らせる。クエリも読む量も増えない。ふだん 200 を返すパスが無いかを確かめてから書く。早く知るには、collect: hourly のソースにして、min_severity: high のある hourly のプロファイルの checks にも probe_paths を足す (書かなければ日次だけ)"`
}

// WAFBlockTrend は waf_block_trend の設定。
type WAFBlockTrend struct {
	// TopN は Top IP の入れ替わりを見る件数。
	TopN int `yaml:"top_n" default:"5" minimum:"1" desc:"BLOCK 件数の Top IP の入れ替わりを見る数"`
	// MinCount は Top IP の新顔として報告する BLOCK 件数の下限。
	MinCount float64 `yaml:"min_count" default:"10" desc:"Top IP の新顔として報告する BLOCK 件数の下限"`
	// NewRuleMinCount は「新規に鳴り始めたルール」として報告する BLOCK 件数の下限。
	NewRuleMinCount float64 `yaml:"new_rule_min_count" default:"1" desc:"新しく鳴り始めたルールとして報告する BLOCK 件数の下限"`
	BaselineDays    int     `yaml:"baseline_days" default:"14" minimum:"1" desc:"過去と比べる日数"`
	MinBaselineDays int     `yaml:"min_baseline_days" default:"7" desc:"「初出」判定に要る過去日数"`
}

// WAFReview は waf_review の設定 (ADR 0023)。前半は wafv2 の日次集計の条件 (集計条件なので 周期ごとには変えられない)、後半は判定の閾値。
//
// 決定: 候補は「人が本番の WAF を変える」判断材料になるので、閾値は「迷ったら提案しない」側に置く。
type WAFReview struct {
	// TopPaths は waf_block_path / waf_allow_probe を日ごとに残す正規化パスの数 (件数の多い順)。集計条件。
	TopPaths int `yaml:"top_paths" default:"50" minimum:"1" desc:"wafv2 の BLOCK / 許可された探索のパスを日ごとに残す数 (件数の多い順)。集計条件なので 周期ごとには変えられない"`
	// RatePathGroups は 1 IP あたりの件数 (waf_ip_rate) を分けて測るパスの接頭辞。どれにも当たらなければ「その他」(*)。集計条件。
	RatePathGroups []string `yaml:"rate_path_groups" default:"@DefaultRatePathGroups" pattern:"^/" desc:"1 IP あたりの件数を分けて測るパスの接頭辞 (どれにも当たらなければ「その他」)。集計条件"`
	// TrustedCIDRs は監視・開発会社などの正規の送信元。wafv2 の新しい集計 (パス・カウント・レート) と候補から外す。集計条件。
	TrustedCIDRs []string `yaml:"trusted_cidrs" unset:"何も外さない" desc:"監視・開発会社などの正規の送信元 (例 [203.0.113.0/24])。wafv2 の新しい集計と候補から外す。集計条件"`
	// ExpectedHighRatePaths はリクエストが多いのが仕様のパスの接頭辞 (決済など)。レート制限の候補から外す。
	ExpectedHighRatePaths []string `yaml:"expected_high_rate_paths" unset:"何も外さない" pattern:"^/" desc:"リクエストが多いのが仕様のパスの接頭辞 (決済など)。レート制限の候補から外す (observation には残る)"`
	// IntendedBlockRules は、多数の IP を止めるのが意図のルールの名前 (ADR 0084)。WebACL のルール名 (グループなら中のルール全部) か、
	// `<グループのルール名>/<グループの中のルール名>`。誤検知の候補と finding にせず、observation (excluded_by_config) に残す。既定は空。
	IntendedBlockRules []string `yaml:"intended_block_rules" unset:"どのルールも候補から外さない" pattern:"@wafRuleRef" desc:"多数の IP を止めるのが意図のルール名 (グループの中は <グループ>/<中のルール>)。そのルールが止めるパスすべてを誤検知の候補にしない (observation には残る)。あるパスだけが意図なら下の intended_block_paths に書く"`
	// IntendedBlockPaths は、あるルールがあるパスを止めるのは意図、と書く一覧 (ADR 0084 の追記)。ルール全体でなく、ルール × パス (× メソッド) だけを
	// 誤検知の候補と finding から外し、observation (excluded_by_config) に残す。同じルールが止めたほかのパスは候補のまま。既定は空。判定のパラメータ。
	IntendedBlockPaths []IntendedBlockPath `yaml:"intended_block_paths" unset:"どのパスも候補から外さない" maxItems:"@MaxIntendedBlockPaths" desc:"あるルールがあるパスを止めるのは意図、と書く一覧 (例 [{ rule: block-unused-paths, path: /old-admin }])。当たった BLOCK だけを誤検知の候補にしない (observation には残る)。同じルールが止めたほかのパスは候補のまま。path は完全一致で、候補 (通知・report の proposals) に出たパスの形のまま書く (数字・UUID の区間は :id。glob・接頭辞は書けない)。method は任意 (無ければ全メソッド)。理由はコメントに書く。100 件まで (ADR 0084 の追記)"`
	// Days は候補を作るのに見る直近の日数 (保存済みの metrics を読む)。
	Days int `yaml:"days" default:"7" minimum:"1" desc:"候補を作るのに見る直近の日数 (daily が貯めた日次集計を読む。weekly は wafv2 を引かない)"`
	// MinDistinctIPs は「誤検知の疑い」に要る異なり IP 数 (日ごとの値の最大。下限の見積もり)。
	MinDistinctIPs float64 `yaml:"min_distinct_ips" default:"10" minimum:"1" desc:"誤検知の疑いに要る異なり IP 数 (日ごとの最大。下限の見積もり)"`
	// FindingDistinctIPs は「誤検知の疑い」を low の finding にもする異なり IP 数。
	FindingDistinctIPs float64 `yaml:"finding_distinct_ips" default:"50" minimum:"1" desc:"誤検知の疑いを low の finding にもする異なり IP 数"`
	// MinCount は「すり抜けている探索」に要る、許可された探索の件数 (Days の合計)。
	MinCount float64 `yaml:"min_count" default:"10" minimum:"1" desc:"すり抜けている探索の件数の下限。誤検知の observation (異なり IP が足りない) の件数の下限にも使う"`
	// RateFactor は「レート制限が無い」とみなす条件: 5 分あたりの最大が p99 のこの倍を超える。
	RateFactor float64 `yaml:"rate_factor" default:"10" exclusiveMinimum:"1" desc:"レート制限が無いとみなす条件: 1 IP の 5 分あたりの最大が p99 のこの倍を超える"`
	// RateMargin と RateFloor は提案する上限 limit = max(p99 × rate_margin, rate_floor) (5 分あたり)。
	RateMargin float64 `yaml:"rate_margin" default:"3" exclusiveMinimum:"0" desc:"提案する limit = max(p99 × rate_margin, rate_floor) (5 分あたり)"`
	RateFloor  float64 `yaml:"rate_floor" default:"100" minimum:"1" desc:"提案する limit の下限"`
	// RateLooseFactor は既存のレート制限が観測の最大のこの倍より高ければ「緩すぎる」とする。観測の p99 より低ければ「厳しすぎる」。
	RateLooseFactor float64 `yaml:"rate_loose_factor" default:"10" exclusiveMinimum:"1" desc:"既存のレート制限が観測の最大のこの倍より高ければ緩すぎる (p99 より低ければ厳しすぎる)"`
	// UnusedDays は「使われていないルール」とみなす一致 0 の日数 (データのある日で数える)。
	UnusedDays int `yaml:"unused_days" default:"30" minimum:"1" desc:"使われていないルールとみなす一致 0 の日数 (この日数分のデータが要る)"`
	// MaxProposals は候補の種類ごとに出す上限 (根拠の強い順)。
	MaxProposals int `yaml:"max_proposals" default:"20" minimum:"1" desc:"候補の種類ごとに出す上限 (根拠の強い順)"`
	// ChallengeMinDistinctIPs は「正規の画面に Challenge / CAPTCHA」の提案に要る、出した異なり IP 数 (日ごとの値の最大) (ADR 0028)。
	ChallengeMinDistinctIPs float64 `yaml:"challenge_min_distinct_ips" default:"10" minimum:"1" desc:"正規の画面への Challenge / CAPTCHA の提案に要る、出した異なり IP (日ごとの最大)"`
	// ChallengeSolveRatio は同じ提案に要る、解かれた割合 (解いた IP / 出した IP) の下限。高い = 人が解いている = 正規の利用者が巻き込まれている疑い。
	ChallengeSolveRatio float64 `yaml:"challenge_solve_ratio" default:"0.5" exclusiveMinimum:"0" maximum:"1" desc:"同じ提案に要る、解かれた割合 (解いた IP / 出した IP) の下限。高い = 人が解いている"`
	// ChallengeTopRules は Challenge / CAPTCHA の状況 (challenge_impact の observation) を毎回載せるルールの数 (出した数の多い順)。
	ChallengeTopRules int `yaml:"challenge_top_rules" default:"10" minimum:"1" desc:"Challenge / CAPTCHA の状況 (challenge_impact) を毎回載せるルールの数"`
}

// DefaultRatePathGroups は rate_path_groups の既定。
var DefaultRatePathGroups = []string{"/login", "/api/"}

// AccessDenied は access_denied の設定 (ADR 0021)。
// 平常帯は Baseline と同じ形 (主体自身の直近 baseline_days 日の日次値の中央値 × factor)。min_count は量の条件の下限。
// min_baseline_days は平常帯を使うのに要る、データのある過去日数 (それ未満なら平常帯を 0 とみなし絶対の閾値だけで判定する)。
type AccessDenied struct {
	// ErrorCodes は拒否とみなす CloudTrail の errorCode (完全一致)。events に残す条件なので 周期ごとには変えられない。
	ErrorCodes []string `yaml:"error_codes" default:"@DefaultDeniedErrorCodes" desc:"拒否とみなす CloudTrail の errorCode (完全一致)。events に残す条件なので 周期ごとには変えられない。後から足したコードは過去分が無いので平常帯 0 から始まる"`
	// MinDistinctAPIs は拒否された API (eventSource:eventName) の種類がこれ以上で報告する (medium)。
	MinDistinctAPIs int `yaml:"min_distinct_apis" default:"5" minimum:"1" desc:"拒否された API の種類がこれ以上 (かつ平常帯超え) で報告 (medium)"`
	// HighDistinctAPIs は種類がこれ以上で high。
	HighDistinctAPIs int      `yaml:"high_distinct_apis" default:"20" minimum:"1" desc:"種類がこれ以上なら high (列挙ツールは数十種類を叩く)"`
	Baseline         Baseline `yaml:",inline" desc.baseline_days:"平常帯 = その主体自身の直近 baseline_days 日の中央値 × factor (件数・種類それぞれ)" desc.factor:"平常帯の倍率" default.min_count:"50" desc.min_count:"件数の条件の下限 (同じ API を叩き続ける設定ミスなど。medium 止まり)" desc.min_baseline_days:"平常帯を使うのに要る、拒否のある過去日数 (それ未満は平常帯 0 として絶対の閾値だけで判定)"`
}

// DefenseEvasion は defense_evasion (監査・検知の仕組みを止める・弱める操作) の設定 (ADR 0026)。
// 監査対象のロググループ (cloudwatch-logs のソースの log_group) は設定から自動で作るのでここには書かない (Config.AuditLogGroups)。
type DefenseEvasion struct {
	// MinLogRetentionDays はロググループの保持期間の下限。PutRetentionPolicy でこれより短くしたものを報告する
	// (CloudTrail には新しい値しか残らないので「短くした」かは分からず、下限との比較で判定する)。
	MinLogRetentionDays int `yaml:"min_log_retention_days" default:"90" minimum:"1" desc:"ロググループの保持期間の下限。PutRetentionPolicy でこれより短くしたら報告 (arata の監査対象のロググループなら critical)"`
	// TrailBuckets は CloudTrail の証跡の宛先の S3 バケット名。バケットポリシーの削除・ライフサイクルの設定を報告する。
	// 保存済みの CreateTrail / UpdateTrail の宛先 (s3BucketName) も自動で加える。
	TrailBuckets []string `yaml:"trail_buckets" unset:"保存済みの CreateTrail / UpdateTrail の宛先だけを見る" desc:"CloudTrail の証跡の宛先バケット (例 [example-trail-bucket])。バケットポリシーの削除・ライフサイクルの設定を報告する。保存済みの CreateTrail / UpdateTrail の宛先も自動で加わる"`
	// ExpectedLogRetention は想定済みの短い保持期間の一覧 (ADR 0026 の追記)。ロググループ・主体・日数の下限が全部合う PutRetentionPolicy だけを
	// low に下げる (消さない)。arata の監査対象のロググループは下げない。既定は空。判定のパラメータ。
	ExpectedLogRetention []ExpectedLogRetention `yaml:"expected_log_retention" unset:"どれも下げない" maxItems:"@MaxExpectedLogRetention" desc:"想定済みの短い保持期間の一覧 (例 [{ log_group: /example-app/staging/*, principal: \"arn:aws:iam::123456789012:role/example-deploy\", min_days: 30 }])。作り直すたびに短い保持が付く試験環境など。3 つとも必須で、全部合う PutRetentionPolicy だけを low に下げる (消さない)。log_group は glob、principal は ARN か allowlist の arn_pattern と同じ形、min_days は想定する日数の下限 (min_log_retention_days より小さく)。arata の監査対象のロググループとほかの操作は下げない。理由はコメントに書く。100 件まで (ADR 0026 の追記)"`
	// WAF は WAF の中身の変更 (ADR 0180)。書いた項目だけを見る。
	WAF DefenseEvasionWAF `yaml:"waf" unset:"WAF の中身の変更を見ない" desc:"WAF の中身の変更を知らせる重大度 (ADR 0180)。書いた項目だけを見る。tags: [deploy] の主体は 1 段下がる"`
}

// PublicExposure は public_exposure (外部に開く設定変更) の設定 (ADR 0026)。
type PublicExposure struct {
	// SensitivePorts はセキュリティグループを 0.0.0.0/0・::/0 に開けたときに high とするポート (範囲が重なれば該当)。全ポート (protocol -1) は常に high。
	SensitivePorts []int `yaml:"sensitive_ports" default:"@DefaultSensitivePorts" minimum:"0" maximum:"@maxPort" desc:"0.0.0.0/0・::/0 に開けたら high にするポート (範囲が重なれば該当。全ポートは常に high、他のポートは low)"`
}

// PrincipalNewSource は principal_new_source (既知の主体の初めての送信元・リージョン) の設定 (ADR 0027)。
type PrincipalNewSource struct {
	// BaselineDays は「初めて」とみなすために比べる過去の日数 (窓の始まりの日の前日から)。
	BaselineDays int `yaml:"baseline_days" default:"30" minimum:"1" desc:"「初めて」とみなすために比べる過去の日数 (送信元は /24・/48、リージョンは書き込みのあったもの)"`
	// MinBaselineDays は判定に要る、CloudTrail を収集し終えた過去日数 (活動の有無ではない) (導入直後に全部が初めてになるのを防ぐ)。既定は baseline_days の半分。
	MinBaselineDays int `yaml:"min_baseline_days" unset:"baseline_days の半分 (切り上げ)" minimum:"1" desc:"判定に要る、CloudTrail を収集し終えた過去日数 (活動の無い日も数える (導入直後は報告しない。既定は baseline_days の半分)"`
	// MinWrites は新しい送信元からの書き込みがこれ以上なら medium (それ未満は low)。
	MinWrites int `yaml:"min_writes" default:"5" minimum:"1" desc:"新しい送信元からの書き込みがこれ以上なら medium (未満は low。allowlist の dynamic_source: true の主体は low を出さない)"`
}

// SigninSession は signin_session (aws login のログインのセッションの出し直し) の設定 (ADR 0092 の 5 節)。
type SigninSession struct {
	// BaselineDays は主体の平常帯 (送信元の /24・/48 と、1 日のセッションの数) に使う過去の日数 (窓の始まりの日の前日から)。
	BaselineDays int `yaml:"baseline_days" default:"14" minimum:"1" desc:"主体の平常帯 (送信元の /24・/48 と 1 日のセッションの数) に使う過去の日数"`
	// MinBaselineDays は平常帯を使うのに要る、CloudTrail を収集し終えた過去日数 (ADR 0090)。足りない間は high を medium に下げ、セッションの数は判定しない。
	MinBaselineDays int `yaml:"min_baseline_days" unset:"7 と baseline_days の小さいほう" minimum:"1" desc:"平常帯を使うのに要る、CloudTrail を収集し終えた過去日数 (足りない間は high を medium に下げ、セッションの数は判定しない)"`
	// SessionLookback は、そのセッションの過去の出し直しの送信元を見る長さ (窓の始まりから遡る)。サインインの長さの上限に合わせる。
	// 決定 (ADR 0092 の 2 節): 既定を持たない (ADR 0014)。書かなければチェックは skip する (雛形には書く)。上限 MaxSessionLookback
	SessionLookback string `yaml:"session_lookback" unset:"signin_session を skip する" template:"3d" pattern:"@duration" desc:"そのセッションの過去の出し直しを遡って見る長さ。既定は無い (書かなければ skip)。そのアカウントの IAM ユーザーのサインインの長さの上限に合わせる (上限 90d)"`
	// MinFailures は、主体 × 日の失敗した出し直しがこれ以上なら low。
	MinFailures int `yaml:"min_failures" default:"3" minimum:"1" desc:"主体 × 日の失敗した出し直しがこれ以上なら low (失敗の記録の形は未確認)"`
	// MinSessions は、主体の 1 日のセッションの数が平常帯の最大より多く、これ以上なら low。
	MinSessions int `yaml:"min_sessions" default:"3" minimum:"1" desc:"主体の 1 日のログインのセッションの数が、平常帯の最大より多く、これ以上なら low"`
	// NearPrefix は、新しい /24・/48 が主体の平常帯に無くても、平常帯の送り元と同じ広い帯 (IPv4 は /16、IPv6 は /32) の中なら、
	// high でなく medium にするか (ADR 0126)。判定だけ。
	// 決定 (ADR 0126 の 1 節): 既定を持たない (ADR 0014)。書かなければ下げない (雛形は false を書く)。幅は設定にしない
	NearPrefix bool `yaml:"near_prefix" unset:"下げない (high のまま)" template:"false" desc:"true なら、平常帯に無い新しい送信元が、平常帯の送信元と同じ広い帯 (IPv4 は /16、IPv6 は /32) の中のとき high でなく medium にする (携帯の回線のように /24 が日ごとに変わる利用者の誤報を減らす。同じ /16 からの悪用も medium になり、min_severity: high の回には出ない。ADR 0126)。既定は無い (書かなければ下げない)"`
}

// MaxSessionLookback は session_lookback の上限 (events の既定の保持と同じ 90 日。それより前の出し直しの記録は残っていない)。
const MaxSessionLookback = 90 * 24 * time.Hour

// Lookback は session_lookback の長さ。書いていなければ false。
func (s SigninSession) Lookback() (time.Duration, bool) {
	if s.SessionLookback == "" {
		return 0, false
	}
	d, err := ParseDuration(s.SessionLookback)
	return d, err == nil && d > 0
}

func (s SigninSession) validate() error {
	if s.BaselineDays < 1 || s.MinBaselineDays < 1 || s.MinBaselineDays > s.BaselineDays || s.MinFailures < 1 || s.MinSessions < 1 {
		return fmt.Errorf("baseline_days >= 1, 1 <= min_baseline_days <= baseline_days, min_failures >= 1, min_sessions >= 1")
	}
	if s.SessionLookback != "" {
		if d, err := ParseDuration(s.SessionLookback); err != nil || d <= 0 || d > MaxSessionLookback {
			return fmt.Errorf("session_lookback %q must be longer than 0 and at most 90d (e.g. 3d; match the longest sign-in session duration)", s.SessionLookback)
		}
	}
	return nil
}

// SecretAccess は secret_access (秘匿値の読み取りの異常) の設定 (ADR 0027)。
type SecretAccess struct {
	// BaselineDays は「主体 × 秘匿値」の初出と、一括読み出しの平常帯に使う過去の日数。
	BaselineDays int `yaml:"baseline_days" default:"14" minimum:"1" desc:"「主体 × 秘匿値」の初出と、一括読み出しの平常帯に使う過去の日数"`
	// MinBaselineDays は初出の判定に要る、CloudTrail を収集し終えた過去日数 (活動の有無ではない) (導入直後は初出を報告しない)。
	MinBaselineDays int `yaml:"min_baseline_days" unset:"baseline_days の半分 (切り上げ)" minimum:"1" desc:"初出の判定に要る、CloudTrail を収集し終えた過去日数 (活動の無い日も数える (導入直後は初出を報告しない。一括読み出しは報告する)"`
	// Factor は一括読み出しの平常帯の倍率 (その主体の日ごとの異なる秘匿値の数の中央値 × factor)。
	Factor float64 `yaml:"factor" default:"3" exclusiveMinimum:"0" desc:"一括読み出しの平常帯 = その主体の日ごとの異なる秘匿値の数の中央値 × factor"`
	// MinDistinct は一括読み出しとみなす異なる秘匿値の数の下限 (これを超えたら)。
	MinDistinct int `yaml:"min_distinct" default:"10" minimum:"1" desc:"1 日に読んだ異なる秘匿値の数がこれを超えたら一括読み出し (high)。GetParametersByPath はパス単位で 1 と数える"`
	// BulkExemptWithin は allowlist の bulk: exempt で外す読み取りの窓。ECS が AssumeRole で認証情報を発行してから、この時間内の読み取りだけを外す (ADR 0076)。
	// 決定: 既定 2m (実際の記録の最大 11 秒の約 10 倍)。0 より長く 15m 以下 (認証情報の有効期間に近い窓では外す範囲が広がりすぎる)。
	BulkExemptWithin string `yaml:"bulk_exempt_within" default:"2m" pattern:"@duration" desc:"allowlist の bulk: exempt で外すのは、ECS が認証情報を発行してからこの時間内の読み取りだけ (上限 15m。ADR 0076)"`
}

// MaxBulkExemptWithin は bulk_exempt_within の上限 (ADR 0076)。
const MaxBulkExemptWithin = 15 * time.Minute

// BulkExemptWithinDuration は BulkExemptWithin の期間 (検証済みの前提。解釈できなければ 0)。
func (s SecretAccess) BulkExemptWithinDuration() time.Duration {
	d, _ := ParseDuration(s.BulkExemptWithin)
	return d
}

// UnusedRegionActivity は unused_region_activity (ふだん使わないリージョンでの書き込み) の設定 (ADR 0032)。
// 対象のリージョンは cloudtrail-unused-regions のソースが実行時に決める (有効なリージョン − cloudtrail-lookup の regions)。
type UnusedRegionActivity struct {
	// ComputeAPIs は計算資源の作成とみなす操作 (IAM の action の形 `<サービス>:<操作>`)。成功すれば critical、失敗 (試行) でも medium。
	// Lambda の eventName に付く API の版 (CreateFunction20150331) は吸収する。
	ComputeAPIs []string `yaml:"compute_apis" default:"@DefaultComputeAPIs" pattern:"@computeAPI" desc:"計算資源の作成とみなす操作 (<サービス>:<操作>。Lambda の版の接尾辞は吸収)。成功は critical、失敗 (試行) は medium"`
	// IgnoreEventSources は数えない eventSource。グローバルサービス (記録は us-east-1) の書き込みを、us-east-1 を
	// cloudtrail-lookup の regions に入れていない環境で未使用リージョンの書き込みと誤らないため。
	IgnoreEventSources []string `yaml:"ignore_event_sources" default:"@DefaultIgnoreEventSources" desc:"数えない eventSource (グローバルサービス。記録が us-east-1 に入るので、us-east-1 を cloudtrail-lookup の regions に入れていないときの誤報を防ぐ)"`
	// ServiceLinkedReadPrefixes は、サービスリンクロールの成功した操作を読み取りとみなす、API の名前の先頭の語。そろえば high でなく low にする (ADR 0149)。
	// 決定 (ADR 0149): 既定を持たない (ADR 0014)。書かない・空なら下げない (雛形には List・Describe・Get を書く)。空の文字列は全部の名前に当たるので誤り
	ServiceLinkedReadPrefixes []string `yaml:"service_linked_read_prefixes" unset:"下げない (high のまま)" template:"List|Describe|Get" pattern:"@apiNamePrefix" desc:"AWS のサービスリンクロール (role/aws-service-role/…) の成功した操作のうち、API の名前がこの語で始まるものを読み取りとみなし、high でなく low にする (CloudTrail が一覧の API を書き込みと記録する誤報を減らす。人と普通のロール、ほかの名前、計算資源の作成は下げない。ADR 0149)。既定は無い (書かない・空なら下げない)"`
}

// CostAnomaly は cost_anomaly (AWS Cost Anomaly Detection の異常) の設定 (ADR 0032)。
// lookback_days と min_impact_usd は GetAnomalies の問い合わせの条件 (周期ごとには変えられない)。
// 決定: 重大度は固定の金額ではなく予想に対する増加の割合で決める (同じ 100 USD でも月 50 USD の環境と月 5 万 USD の環境では意味が違う)。
// 金額は小さすぎる異常 (1 USD → 5 USD で +400%) を除く下限にだけ使う。
type CostAnomaly struct {
	// LookbackDays は直近何日に終わった (続いている) 異常を引くか (GetAnomalies の DateInterval)。
	LookbackDays int `yaml:"lookback_days" default:"7" minimum:"1" maximum:"@maxCostLookbackDays" desc:"直近何日に終わった (続いている) 異常を引くか。問い合わせの条件"`
	// MinImpactUSD は報告する総影響額 (TotalImpact、USD) の下限。これ未満は割合が大きくても報告しない。問い合わせの絞り込みにも使う (ページ数 = 費用を減らす)。
	MinImpactUSD float64 `yaml:"min_impact_usd" default:"10" exclusiveMinimum:"0" desc:"影響額 (USD) がこれ未満は割合が大きくても報告しない (1 USD → 5 USD の +400% のような誤報を防ぐ)。問い合わせの絞り込みにも使う"`
	// MediumImpactRatio は medium にする予想に対する増加の割合 (影響額 / 予想額。0.5 = 予想の 1.5 倍以上)。
	MediumImpactRatio float64 `yaml:"medium_impact_ratio" default:"0.5" exclusiveMinimum:"0" desc:"予想に対する増加の割合 (影響額 / 予想額) がこれ以上で medium (0.5 = 予想の 1.5 倍)。固定の金額ではなく比で見る"`
	// HighImpactRatio は high にする増加の割合 (1.0 = 予想の 2 倍以上)。
	HighImpactRatio float64 `yaml:"high_impact_ratio" default:"1" exclusiveMinimum:"0" desc:"これ以上で high (1.0 = 予想の 2 倍)"`
}

// DefaultComputeAPIs は compute_apis の既定 (仮想通貨の採掘などに使われる計算資源の作成)。
var DefaultComputeAPIs = []string{
	"ec2:RunInstances", "ec2:RequestSpotInstances", "ec2:RequestSpotFleet", "ec2:CreateFleet",
	"lambda:CreateFunction",
	"ecs:CreateCluster", "ecs:RunTask", "ecs:CreateService",
	"eks:CreateCluster", "eks:CreateNodegroup",
	"batch:CreateComputeEnvironment",
	"sagemaker:CreateNotebookInstance", "sagemaker:CreateTrainingJob",
	"lightsail:CreateInstances",
	"autoscaling:CreateAutoScalingGroup",
}

// DefaultIgnoreEventSources は ignore_event_sources の既定 (グローバルサービスで、記録が us-east-1 に入るもの)。
var DefaultIgnoreEventSources = []string{
	"iam.amazonaws.com", "sts.amazonaws.com", "signin.amazonaws.com", "organizations.amazonaws.com",
	"support.amazonaws.com", "health.amazonaws.com", "ce.amazonaws.com",
}

var computeAPI = regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9]+$`)

// apiNamePrefix は service_linked_read_prefixes の 1 つの形 (API の名前の先頭の語)。
var apiNamePrefix = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)

func (u UnusedRegionActivity) validate() error {
	for _, a := range u.ComputeAPIs {
		if !computeAPI.MatchString(a) {
			return fmt.Errorf("compute_apis: %q must be <service>:<Operation> (e.g. ec2:RunInstances)", a)
		}
	}
	for _, e := range u.IgnoreEventSources {
		if e == "" {
			return fmt.Errorf("ignore_event_sources must not contain an empty string")
		}
	}
	for _, p := range u.ServiceLinkedReadPrefixes {
		if !apiNamePrefix.MatchString(p) {
			return fmt.Errorf("service_linked_read_prefixes: %q must be the first word of an API name (e.g. List)", p)
		}
	}
	return nil
}

func (c CostAnomaly) validate() error {
	if c.LookbackDays < 1 || c.LookbackDays > maxCostLookbackDays || c.MinImpactUSD <= 0 || c.MediumImpactRatio <= 0 || c.HighImpactRatio < c.MediumImpactRatio {
		return fmt.Errorf("1 <= lookback_days <= %d, min_impact_usd > 0, 0 < medium_impact_ratio <= high_impact_ratio", maxCostLookbackDays)
	}
	return nil
}

// EndpointAbuse は endpoint_abuse の設定 (ADR 0030)。endpoints / window / follow_ups / exclude_paths は日次集計の条件
// (周期ごとには変えられない)。既定は endpoints が空 = 何もしない (Logs Insights も流さない)。
type EndpointAbuse struct {
	// Endpoints は見る画面。名前ごとに集計する。
	Endpoints []AbuseEndpoint `yaml:"-" unset:"何もしない (Logs Insights も流さない)" desc:"見る画面 (例 [{ name: signup, paths: [/signup], methods: [POST] }])。空なら何もしない。paths は glob (* は 1 区間、** は 0 区間以上、:id は数字か UUID)。sources: [<ソース ID>] で数えるソースを選ぶ (http_access のみ)。集計条件"`
	// Use は見る口の行 (ADR 0153)。読み込みが Endpoints に開く。
	Use []AbuseRow `yaml:"endpoints" unset:"何もしない (Logs Insights も流さない)" maxItems:"@MaxAbuseRows" desc:"見る口の行。口 (endpoints:) か束 (endpoint_groups:) の名前だけか、{ use: 名前, min_count, min_distinct_ips, statuses } (例 [login, { use: card_register, min_count: 40 }])。名前ごとに集計し、報告に出し、follow_ups から指す。束は 1 つにまとめて数える。1 つの要求は、上から最初に当たった 1 行だけに数える (広い口は下に書く)。1 行に、メソッドの違う口や any_extension の口も入れられる。行に出した名前の平常帯は 0 から貯まる。集計条件"`
	// Sources は数える cloudwatch-logs のソース (検査に 1 つ。ADR 0153)。
	Sources []string `yaml:"sources" unset:"http_access を出すソース全部" desc:"数えるソースの id。複数のソースが同じ口を数えると件数が重なる。集計条件"`
	// Window は集計の時間幅 (1m 以上 1h 以下、1 日を割り切る分単位。例 10m)。
	Window string `yaml:"window" default:"10m" pattern:"@duration" desc:"集計の時間幅 (1 日を割り切る 1m〜1h)。集計条件"`
	// BaselineDays は平常帯 (過去の時間幅ごとの値の p99) に使う過去の日数。
	BaselineDays int `yaml:"baseline_days" default:"14" minimum:"1" desc:"平常帯 = 過去 baseline_days 日の全部の時間幅の p99"`
	// MinBaselineDays は平常帯を使うのに要る、ログを収集した過去日数。足りない間は絶対の閾値 (min_*) だけで判定する。
	MinBaselineDays int `yaml:"min_baseline_days" unset:"baseline_days の半分 (切り上げ)" minimum:"0" desc:"平常帯を使うのに要る、ログを収集した過去日数 (足りない間は min_* の絶対の閾値だけで判定)"`
	// Factor は平常帯の倍率 (閾値 = max(min_*, p99 × factor))。
	Factor float64 `yaml:"factor" default:"3" exclusiveMinimum:"0" desc:"閾値 = 平常帯 × factor (と min_* の大きいほう)"`
	// MinDistinctIPs は時間幅ごとの異なり IP 数の下限 (分散した集中。medium)。
	MinDistinctIPs float64 `yaml:"min_distinct_ips" default:"10" minimum:"1" desc:"時間幅ごとの異なり IP 数の下限 (分散した集中。medium)"`
	// MinCount は時間幅ごとの件数の下限 (量。low)。
	MinCount float64 `yaml:"min_count" default:"20" minimum:"1" desc:"時間幅ごとの件数の下限 (量。low)"`
	// UAConcentration は同じ User-Agent の広がり (根拠に添えるだけ。単独では報告しない)。
	UAConcentration UAConcentration `yaml:"ua_concentration" desc:"同じ UA が min_ips 以上の IP にまたがり平常帯も超えたら根拠に添える (単独では報告しない。UA はハッシュだけ保存)"`
	// FollowUps は「A の画面に来た IP が within 以内に B の画面に来た」連鎖。
	FollowUps []FollowUp `yaml:"follow_ups" unset:"連鎖を見ない" desc:"「A のあと B」の連鎖 (例 [{ from: signup, to: message, within: 30m, min_ips: 5 }])。集計条件"`
	// ExcludePaths は endpoints のパスに当たっても数えないパス (glob)。
	ExcludePaths []string `yaml:"exclude_paths" unset:"何も外さない" pattern:"^/" desc:"endpoints に当たっても数えないパス (glob)。集計条件"`
}

// AbuseEndpoint は endpoint_abuse の画面 1 つ。
type AbuseEndpoint struct {
	// Name は表示名 (英数字・_・-)。
	Name string `yaml:"name" jsonschema:"required" pattern:"@endpointName" desc:"画面の名前 (英数字・_・-)。報告に出し、follow_ups から指す"`
	// Paths は対象のパス。クエリを落とし、数字・UUID の区間を :id とみなして照合する。
	// glob: `*` は 1 区間、`**` は 0 区間以上、`:id` は数字だけか UUID の区間。
	Paths []string `yaml:"paths" jsonschema:"required" pattern:"^/" desc:"対象のパスの glob (* は 1 区間、** は 0 区間以上、:id は数字か UUID の区間)。クエリは落として比べる"`
	// Methods は HTTP メソッド (空なら全部)。
	Methods []string `yaml:"methods" unset:"すべてのメソッド" desc:"数える HTTP メソッド"`
	// Statuses はステータス (空なら全部)。
	Statuses []int `yaml:"statuses" unset:"すべてのステータス" desc:"数えるステータス"`
	// Sources は数える cloudwatch-logs のソース ID (空なら http_access を出す全部)。複数のソースが同じ画面を数えると件数が重なる。
	Sources []string `yaml:"sources" unset:"http_access を出すソース全部" desc:"数えるソースの id。複数のソースが同じ画面を数えると件数が重なる"`
	// MinCount・MinDistinctIPs は、この画面の線 (書かなければ検査の値。ADR 0153)。
	MinCount       *float64 `yaml:"min_count" unset:"endpoint_abuse.min_count" desc:"この画面の件数の下限"`
	MinDistinctIPs *float64 `yaml:"min_distinct_ips" unset:"endpoint_abuse.min_distinct_ips" desc:"この画面の異なり IP 数の下限"`
	// Parts は、メソッドの組の違う口や any_extension の口を入れた行の、部分の並び (ADR 0153 の 5 節)。あるときは Paths・Methods を使わない。
	Parts []PathPart `yaml:"-"`
}

// PathParts は画面の部分の並び (メソッドの組・拡張子の扱いごとのパスの一覧)。
func (ep AbuseEndpoint) PathParts() []PathPart { return pathParts(ep.Paths, ep.Methods, ep.Parts) }

// UAConcentration は同じ User-Agent の広がりの条件。
type UAConcentration struct {
	// MinIPs は同じ UA が時間幅の中でこれ以上の異なる IP から来たら根拠に添える (平常帯も超えるとき)。
	MinIPs float64 `yaml:"min_ips" default:"5" minimum:"2" desc:"同じ User-Agent が時間幅の中でこれ以上の異なる IP から来て、平常帯も超えたら根拠に添える"`
}

// FollowUp は「From のあと To」の連鎖 1 つ。
type FollowUp struct {
	From string `yaml:"from" jsonschema:"required" desc:"先に来た画面の名前 (endpoints の name)"`
	To   string `yaml:"to" jsonschema:"required" desc:"後に来た画面の名前 (endpoints の name)。from と違うもの"`
	// Within は From の後 To に来るまでの上限 (既定 30m、24h 以下)。
	Within string `yaml:"within" default:"30m" pattern:"@duration" desc:"from の後 to に来るまでの長さの上限 (1m〜24h)"`
	// MinIPs は連鎖した異なり IP 数の下限 (既定 5)。
	MinIPs float64 `yaml:"min_ips" default:"5" minimum:"1" desc:"連鎖した異なり IP 数の下限"`
}

// LinesOf は、画面 name の行に書いた線 (min_count・min_distinct_ips) を重ねた設定 (ADR 0153)。書いていない線は検査の値のまま。
func (e EndpointAbuse) LinesOf(name string) EndpointAbuse {
	for _, ep := range e.Endpoints {
		if ep.Name != name {
			continue
		}
		if ep.MinCount != nil {
			e.MinCount = *ep.MinCount
		}
		if ep.MinDistinctIPs != nil {
			e.MinDistinctIPs = *ep.MinDistinctIPs
		}
		break
	}
	return e
}

// WindowDuration は Window の期間 (検証済みの前提。解釈できなければ 0)。
func (e EndpointAbuse) WindowDuration() time.Duration {
	d, _ := ParseDuration(e.Window)
	return d
}

// WithinDuration は Within の期間 (検証済みの前提。解釈できなければ 0)。
func (f FollowUp) WithinDuration() time.Duration {
	d, _ := ParseDuration(f.Within)
	return d
}

var endpointName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func (e *EndpointAbuse) applyDefaults() {
	if e.Window == "" {
		e.Window = "10m"
	}
	setInt(&e.BaselineDays, 14)
	setInt(&e.MinBaselineDays, (e.BaselineDays+1)/2)
	setFloat(&e.Factor, 3)
	setFloat(&e.MinDistinctIPs, 10)
	setFloat(&e.MinCount, 20)
	setFloat(&e.UAConcentration.MinIPs, 5)
	if len(e.FollowUps) > 0 {
		fs := make([]FollowUp, len(e.FollowUps))
		for i, f := range e.FollowUps {
			if f.Within == "" {
				f.Within = "30m"
			}
			setFloat(&f.MinIPs, 5)
			fs[i] = f
		}
		e.FollowUps = fs
	}
}

func (e EndpointAbuse) validate() error {
	w, err := ParseDuration(e.Window)
	if err != nil || w < time.Minute || w > time.Hour || w%time.Minute != 0 || (24*time.Hour)%w != 0 {
		return fmt.Errorf("window %q must be whole minutes between 1m and 1h that divide a day (e.g. 10m)", e.Window)
	}
	if e.BaselineDays < 1 || e.MinBaselineDays < 0 || e.MinBaselineDays > e.BaselineDays || e.Factor <= 0 ||
		e.MinDistinctIPs < 1 || e.MinCount < 1 || e.UAConcentration.MinIPs < 2 {
		return fmt.Errorf("baseline_days >= 1, 0 <= min_baseline_days <= baseline_days, factor > 0, min_distinct_ips >= 1, min_count >= 1, ua_concentration.min_ips >= 2")
	}
	names := map[string]bool{}
	for _, ep := range e.Endpoints {
		if !endpointName.MatchString(ep.Name) {
			return fmt.Errorf("endpoints: name %q must be letters, digits, _ or -", ep.Name)
		}
		if names[ep.Name] {
			return fmt.Errorf("endpoints: duplicate name %q", ep.Name)
		}
		names[ep.Name] = true
		for _, part := range ep.PathParts() {
			if len(part.Paths) == 0 {
				return fmt.Errorf("endpoints: %s: paths is required", ep.Name)
			}
			for _, p := range part.Paths {
				if len(p) == 0 || p[0] != '/' {
					return fmt.Errorf("endpoints: %s: path %q must start with /", ep.Name, p)
				}
			}
			for _, m := range part.Methods {
				if m == "" {
					return fmt.Errorf("endpoints: %s: methods must not contain an empty string", ep.Name)
				}
			}
		}
	}
	for _, p := range e.ExcludePaths {
		if len(p) == 0 || p[0] != '/' {
			return fmt.Errorf("exclude_paths: path %q must start with /", p)
		}
	}
	for _, f := range e.FollowUps {
		if !names[f.From] || !names[f.To] || f.From == f.To {
			return fmt.Errorf("follow_ups: from %q and to %q must be different endpoint names", f.From, f.To)
		}
		d, err := ParseDuration(f.Within)
		if err != nil || d < time.Minute || d > 24*time.Hour {
			return fmt.Errorf("follow_ups: within %q must be between 1m and 24h", f.Within)
		}
		if f.MinIPs < 1 {
			return fmt.Errorf("follow_ups: min_ips >= 1")
		}
	}
	return nil
}

// DefaultSensitivePorts は sensitive_ports の既定 (SSH・RDP・DB・キャッシュ・検索・Docker の API)。
var DefaultSensitivePorts = []int{22, 3389, 3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200, 5601, 2375}

// DefaultDeniedErrorCodes は拒否とみなす errorCode の既定 (IAM・S3 などは AccessDenied / AccessDeniedException、EC2 は UnauthorizedOperation)。
var DefaultDeniedErrorCodes = []string{"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation"}

// 既定値。
var (
	DefaultSignInFailures  = []int{401, 403, 422}
	DefaultProbePathPrefix = []string{"/.env", "/.git/", "/.aws/", "/.ssh/", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin", "/pma", "/server-status", "/actuator", "/config.json", "/backup", "/.DS_Store"}
	DefaultProbeStatuses   = []int{403, 404}
)

// DefaultChecks は既定値だけのアプリ層チェック設定。
func DefaultChecks() Checks {
	var c Checks
	c.applyDefaults()
	return c
}

func (b *Baseline) applyDefaults(minCount float64) {
	if b.BaselineDays == 0 {
		b.BaselineDays = 14
	}
	if b.Factor == 0 {
		b.Factor = 3
	}
	if b.MinCount == 0 {
		b.MinCount = minCount
	}
	if b.MinBaselineDays == 0 {
		b.MinBaselineDays = 7
	}
}

func (b Baseline) validate() error {
	if b.BaselineDays < 1 || b.Factor <= 0 || b.MinCount < 0 || b.MinBaselineDays < 0 || b.MinBaselineDays > b.BaselineDays {
		return fmt.Errorf("baseline_days >= 1, factor > 0, min_count >= 0, 0 <= min_baseline_days <= baseline_days")
	}
	return nil
}

func (c *Checks) applyDefaults() {
	c.WAFManagedLabels.applyDefaults()
	c.WAFLabelSpike.Baseline.applyDefaults(20)
	c.WAFRuleShift.applyDefaults()
	c.WAFCollateral.applyDefaults()
	c.AccountSuspension.applyDefaults()
	lb := &c.LoginBruteforce
	// 決定 (ADR 0153): sign-in のパスとメソッドに既定は無い (ADR 0014)。書かなければ sign-in を数えず、login_bruteforce は判定しない
	if len(lb.FailureStatuses) == 0 {
		lb.FailureStatuses = DefaultSignInFailures
	}
	lb.Baseline.applyDefaults(20)
	if lb.TopIPMinCount == 0 {
		lb.TopIPMinCount = 5
	}
	setFloat(&lb.SharedMinCount, 5*lb.Baseline.MinCount)
	pp := &c.ProbePaths
	if len(pp.Paths) == 0 {
		pp.Paths = DefaultProbePathPrefix
	}
	if len(pp.Statuses) == 0 {
		pp.Statuses = DefaultProbeStatuses
	}
	pp.Baseline.applyDefaults(10)
	if pp.TopIPMinCount == 0 {
		pp.TopIPMinCount = 5
	}
	ad := &c.AccessDenied
	if len(ad.ErrorCodes) == 0 {
		ad.ErrorCodes = DefaultDeniedErrorCodes
	}
	if ad.MinDistinctAPIs == 0 {
		ad.MinDistinctAPIs = 5
	}
	if ad.HighDistinctAPIs == 0 {
		ad.HighDistinctAPIs = 20
	}
	ad.Baseline.applyDefaults(50)
	setInt(&c.DefenseEvasion.MinLogRetentionDays, 90)
	if len(c.PublicExposure.SensitivePorts) == 0 {
		c.PublicExposure.SensitivePorts = DefaultSensitivePorts
	}
	ns := &c.PrincipalNewSource
	setInt(&ns.BaselineDays, 30)
	setInt(&ns.MinBaselineDays, (ns.BaselineDays+1)/2)
	setInt(&ns.MinWrites, 5)
	si := &c.SigninSession
	setInt(&si.BaselineDays, 14)
	setInt(&si.MinBaselineDays, min(7, si.BaselineDays))
	setInt(&si.MinFailures, 3)
	setInt(&si.MinSessions, 3)
	c.OIDCAssumeRole.Baseline.applyDefaults(20)
	setFloat(&c.OIDCAssumeRole.MediumRatio, 3)
	c.EndpointAbuse.applyDefaults()
	c.applyUserDefaults()
	c.RateLimitedIP.applyDefaults()
	c.SignupBurst.applyDefaults()
	c.EndpointDeniedSpike.applyDefaults()
	c.WriteRepeat.applyDefaults()
	c.LongActivity.applyDefaults()
	c.LoginFollowup.applyDefaults()
	c.NewAccountActivity.applyDefaults()
	c.PaymentProbe.applyDefaults()
	c.EndpointErrorSpike.applyDefaults()
	c.DestFanout.applyDefaults()
	c.SignupWAFRisk.applyDefaults()
	c.LoginWAFRisk.applyDefaults()
	ua := &c.UserInactiveAccess
	setInt(&ua.DormantDays, 90)
	if ua.ResetWindow == "" {
		ua.ResetWindow = "1h"
	}
	if ua.ReturnGap == "" {
		ua.ReturnGap = "24h"
	}
	c.UserMultiSource.applyDefaults()
	c.SourceVolumeDrop.applyDefaults()
	c.SourceHourGap.applyDefaults()
	c.ClientMismatch.applyDefaults()
	if len(c.UnusedRegionActivity.ComputeAPIs) == 0 {
		c.UnusedRegionActivity.ComputeAPIs = DefaultComputeAPIs
	}
	if len(c.UnusedRegionActivity.IgnoreEventSources) == 0 {
		c.UnusedRegionActivity.IgnoreEventSources = DefaultIgnoreEventSources
	}
	ca := &c.CostAnomaly
	setInt(&ca.LookbackDays, 7)
	setFloat(&ca.MinImpactUSD, 10)
	setFloat(&ca.MediumImpactRatio, 0.5)
	setFloat(&ca.HighImpactRatio, 1.0)
	sa := &c.SecretAccess
	setInt(&sa.BaselineDays, 14)
	setInt(&sa.MinBaselineDays, (sa.BaselineDays+1)/2)
	setFloat(&sa.Factor, 3)
	setInt(&sa.MinDistinct, 10)
	if sa.BulkExemptWithin == "" {
		sa.BulkExemptWithin = "2m"
	}
	if c.CredentialHygiene.UnusedDays == 0 {
		c.CredentialHygiene.UnusedDays = 90
	}
	if c.Posture.MinPasswordLength == 0 {
		c.Posture.MinPasswordLength = 14
	}
	wr := &c.WAFReview
	if wr.TopPaths == 0 {
		wr.TopPaths = 50
	}
	if len(wr.RatePathGroups) == 0 {
		wr.RatePathGroups = DefaultRatePathGroups
	}
	setInt(&wr.Days, 7)
	setFloat(&wr.MinDistinctIPs, 10)
	setFloat(&wr.FindingDistinctIPs, 50)
	setFloat(&wr.MinCount, 10)
	setFloat(&wr.RateFactor, 10)
	setFloat(&wr.RateMargin, 3)
	setFloat(&wr.RateFloor, 100)
	setFloat(&wr.RateLooseFactor, 10)
	setInt(&wr.UnusedDays, 30)
	setInt(&wr.MaxProposals, 20)
	setFloat(&wr.ChallengeMinDistinctIPs, 10)
	setFloat(&wr.ChallengeSolveRatio, 0.5)
	setInt(&wr.ChallengeTopRules, 10)
	wb := &c.WAFBlockTrend
	if wb.TopN == 0 {
		wb.TopN = 5
	}
	if wb.MinCount == 0 {
		wb.MinCount = 10
	}
	if wb.NewRuleMinCount == 0 {
		wb.NewRuleMinCount = 1
	}
	if wb.BaselineDays == 0 {
		wb.BaselineDays = 14
	}
	if wb.MinBaselineDays == 0 {
		wb.MinBaselineDays = 7
	}
}

func (c *Checks) validate() error {
	if err := c.LoginBruteforce.Baseline.validate(); err != nil {
		return fmt.Errorf("login_bruteforce: %w", err)
	}
	if c.LoginBruteforce.SharedMinCount < 0 {
		return fmt.Errorf("login_bruteforce: shared_min_count >= 0")
	}
	if err := c.ProbePaths.Baseline.validate(); err != nil {
		return fmt.Errorf("probe_paths: %w", err)
	}
	if err := c.ProbePaths.Hits.validate(c.ProbePaths.Paths); err != nil {
		return fmt.Errorf("probe_paths: %w", err)
	}
	wb := c.WAFBlockTrend
	if wb.TopN < 1 || wb.BaselineDays < 1 || wb.MinBaselineDays > wb.BaselineDays {
		return fmt.Errorf("waf_block_trend: top_n >= 1, baseline_days >= 1, min_baseline_days <= baseline_days")
	}
	if err := c.WAFReview.validate(); err != nil {
		return fmt.Errorf("waf_review: %w", err)
	}
	ad := c.AccessDenied
	if err := ad.Baseline.validate(); err != nil {
		return fmt.Errorf("access_denied: %w", err)
	}
	if ad.MinDistinctAPIs < 1 || ad.HighDistinctAPIs < ad.MinDistinctAPIs {
		return fmt.Errorf("access_denied: 1 <= min_distinct_apis <= high_distinct_apis")
	}
	for _, code := range ad.ErrorCodes {
		if code == "" {
			return fmt.Errorf("access_denied: error_codes must not contain an empty string")
		}
	}
	if c.DefenseEvasion.MinLogRetentionDays < 1 {
		return fmt.Errorf("defense_evasion: min_log_retention_days >= 1")
	}
	if err := c.DefenseEvasion.WAF.validate(); err != nil {
		return fmt.Errorf("defense_evasion: waf: %w", err)
	}
	if err := validateExpectedLogRetention(c.DefenseEvasion.ExpectedLogRetention, c.DefenseEvasion.MinLogRetentionDays); err != nil {
		return fmt.Errorf("defense_evasion: %w", err)
	}
	for _, b := range c.DefenseEvasion.TrailBuckets {
		if b == "" {
			return fmt.Errorf("defense_evasion: trail_buckets must not contain an empty string")
		}
	}
	for _, p := range c.PublicExposure.SensitivePorts {
		if p < 0 || p > maxPort {
			return fmt.Errorf("public_exposure: sensitive_ports must be 0-65535 (got %d)", p)
		}
	}
	if ns := c.PrincipalNewSource; ns.BaselineDays < 1 || ns.MinBaselineDays < 1 || ns.MinBaselineDays > ns.BaselineDays || ns.MinWrites < 1 {
		return fmt.Errorf("principal_new_source: baseline_days >= 1, 1 <= min_baseline_days <= baseline_days, min_writes >= 1")
	}
	if err := c.SigninSession.validate(); err != nil {
		return fmt.Errorf("signin_session: %w", err)
	}
	if err := c.OIDCAssumeRole.Baseline.validate(); err != nil {
		return fmt.Errorf("oidc_assume_role: %w", err)
	}
	if c.OIDCAssumeRole.MediumRatio <= 1 {
		return fmt.Errorf("oidc_assume_role: medium_ratio > 1")
	}
	if sa := c.SecretAccess; sa.BaselineDays < 1 || sa.MinBaselineDays < 1 || sa.MinBaselineDays > sa.BaselineDays || sa.Factor <= 0 || sa.MinDistinct < 1 {
		return fmt.Errorf("secret_access: baseline_days >= 1, 1 <= min_baseline_days <= baseline_days, factor > 0, min_distinct >= 1")
	}
	if d, err := ParseDuration(c.SecretAccess.BulkExemptWithin); err != nil || d <= 0 || d > MaxBulkExemptWithin {
		return fmt.Errorf("secret_access: bulk_exempt_within %q must be longer than 0 and at most %s (e.g. 2m)", c.SecretAccess.BulkExemptWithin, MaxBulkExemptWithin)
	}
	if err := c.EndpointAbuse.validate(); err != nil {
		return fmt.Errorf("endpoint_abuse: %w", err)
	}
	if err := c.validateUser(); err != nil {
		return err
	}
	if err := c.RateLimitedIP.validate(); err != nil {
		return fmt.Errorf("rate_limited_ip: %w", err)
	}
	if err := c.SignupBurst.validate(); err != nil {
		return fmt.Errorf("signup_burst: %w", err)
	}
	if err := c.EndpointDeniedSpike.validate(); err != nil {
		return fmt.Errorf("endpoint_denied_spike: %w", err)
	}
	if err := c.EndpointErrorSpike.validate(c.EndpointDeniedSpike); err != nil {
		return fmt.Errorf("endpoint_error_spike: %w", err)
	}
	if err := c.UserInactiveAccess.validate(); err != nil {
		return fmt.Errorf("user_inactive_access: %w", err)
	}
	if err := c.SourceVolumeDrop.validate(); err != nil {
		return fmt.Errorf("source_volume_drop: %w", err)
	}
	if err := c.SourceHourGap.validate(); err != nil {
		return fmt.Errorf("source_hour_gap: %w", err)
	}
	if err := c.UserMultiSource.validate(); err != nil {
		return fmt.Errorf("user_multi_source: %w", err)
	}
	if err := c.TrapHit.validate(); err != nil {
		return fmt.Errorf("trap_hit: %w", err)
	}
	if err := c.DestFanout.validate(); err != nil {
		return fmt.Errorf("dest_fanout: %w", err)
	}
	if err := c.AccountSuspension.validate(); err != nil {
		return fmt.Errorf("account_suspension: %w", err)
	}
	if err := c.WAFManagedLabels.validate(); err != nil {
		return fmt.Errorf("waf_managed_labels: %w", err)
	}
	if err := c.WAFLabelSpike.Baseline.validate(); err != nil {
		return fmt.Errorf("waf_label_spike: %w", err)
	}
	if err := c.WAFRuleShift.validate(); err != nil {
		return fmt.Errorf("waf_rule_shift: %w", err)
	}
	if err := c.WAFRuleExpect.validate(c.ClientMismatch.Families); err != nil {
		return fmt.Errorf("waf_rule_expect: %w", err)
	}
	if err := c.UserWatch.validate(); err != nil {
		return fmt.Errorf("user_watch: %w", err)
	}
	if err := c.LoginSignupStop.validate(); err != nil {
		return fmt.Errorf("login_signup_stop: %w", err)
	}
	if err := c.WriteRepeat.validate(); err != nil {
		return fmt.Errorf("write_repeat: %w", err)
	}
	if err := c.LongActivity.validate(); err != nil {
		return fmt.Errorf("long_activity: %w", err)
	}
	if err := c.NewAccountActivity.validate(); err != nil {
		return fmt.Errorf("new_account_activity: %w", err)
	}
	if err := c.PageHarvest.validate(); err != nil {
		return fmt.Errorf("page_harvest: %w", err)
	}
	if err := c.ActionSurge.validate(); err != nil {
		return fmt.Errorf("action_surge: %w", err)
	}
	if err := c.PaymentProbe.validate(); err != nil {
		return fmt.Errorf("payment_probe: %w", err)
	}
	if err := c.ClientMismatch.validate(); err != nil {
		return fmt.Errorf("client_mismatch: %w", err)
	}
	if err := c.UnusedRegionActivity.validate(); err != nil {
		return fmt.Errorf("unused_region_activity: %w", err)
	}
	if err := c.CostAnomaly.validate(); err != nil {
		return fmt.Errorf("cost_anomaly: %w", err)
	}
	if c.CredentialHygiene.UnusedDays < 1 {
		return fmt.Errorf("credential_hygiene: unused_days >= 1")
	}
	if c.Posture.MinPasswordLength < 1 || c.Posture.MinPasswordLength > maxPasswordLength {
		return fmt.Errorf("posture: 1 <= min_password_length <= %d", maxPasswordLength)
	}
	if err := c.LogHygiene.validate(); err != nil {
		return fmt.Errorf("log_hygiene: %w", err)
	}
	for _, p := range append(append([]string{}, c.LoginBruteforce.Paths...), append(c.ProbePaths.Paths, c.ProbePaths.ExcludePaths...)...) {
		if len(p) == 0 || p[0] != '/' {
			return fmt.Errorf("path %q must start with /", p)
		}
	}
	return nil
}

func setInt(p *int, v int) {
	if *p == 0 {
		*p = v
	}
}

func setFloat(p *float64, v float64) {
	if *p == 0 {
		*p = v
	}
}

func (w WAFReview) validate() error {
	if w.TopPaths < 1 || w.Days < 1 || w.UnusedDays < 1 || w.MaxProposals < 1 {
		return fmt.Errorf("top_paths, days, unused_days, max_proposals >= 1")
	}
	if w.MinDistinctIPs < 1 || w.FindingDistinctIPs < w.MinDistinctIPs || w.MinCount < 1 {
		return fmt.Errorf("min_distinct_ips >= 1, finding_distinct_ips >= min_distinct_ips, min_count >= 1")
	}
	if w.RateFactor <= 1 || w.RateMargin <= 0 || w.RateFloor < 1 || w.RateLooseFactor <= 1 {
		return fmt.Errorf("rate_factor > 1, rate_margin > 0, rate_floor >= 1, rate_loose_factor > 1")
	}
	if w.ChallengeMinDistinctIPs < 1 || w.ChallengeSolveRatio <= 0 || w.ChallengeSolveRatio > 1 || w.ChallengeTopRules < 1 {
		return fmt.Errorf("challenge_min_distinct_ips >= 1, 0 < challenge_solve_ratio <= 1, challenge_top_rules >= 1")
	}
	for _, p := range append(append([]string{}, w.RatePathGroups...), w.ExpectedHighRatePaths...) {
		if len(p) == 0 || p[0] != '/' {
			return fmt.Errorf("path %q must start with /", p)
		}
	}
	seen := map[string]bool{}
	for _, r := range w.IntendedBlockRules {
		if !validWAFRuleRef(r) {
			return fmt.Errorf("intended_block_rules: %q must be a rule name or <rule group>/<rule in the group> (letters, digits, _ and -)", r)
		}
		if seen[r] {
			return fmt.Errorf("intended_block_rules: %q is listed twice", r)
		}
		seen[r] = true
	}
	if err := validateIntendedBlockPaths(w.IntendedBlockPaths, w.IntendedBlockRules); err != nil {
		return err
	}
	for _, c := range w.TrustedCIDRs {
		if _, err := netip.ParsePrefix(c); err != nil {
			return fmt.Errorf("trusted_cidrs: %q is not a CIDR (e.g. 203.0.113.0/24)", c)
		}
	}
	return nil
}

// validWAFRuleRef は intended_block_rules の 1 件の形。WAF のルール名は 1〜128 文字の英数字・_・- (公式の API の Rule.Name の pattern `^[\w\-]+$`)。
// グループの中のルールは `/` で 1 つだけ区切る (ログの key と同じ書き方)。
func validWAFRuleRef(r string) bool { return wafRuleRef.MatchString(r) }

var wafRuleRef = regexp.MustCompile(`^[0-9A-Za-z_-]{1,128}(/[0-9A-Za-z_-]{1,128})?$`)

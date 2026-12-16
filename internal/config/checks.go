package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Checks はアプリ層チェックの設定 (設計書 7 章)。パス・閾値・除外パスを顧客ごとに変える。
// collector (cwlogs) はこの設定から集計クエリを組み、チェックは同じ設定で判定する。
type Checks struct {
	LoginBruteforce LoginBruteforce `yaml:"login_bruteforce"`
	ProbePaths      ProbePaths      `yaml:"probe_paths"`
	WAFBlockTrend   WAFBlockTrend   `yaml:"waf_block_trend"`
	// WAFReview は wafv2 の日次集計の条件と、週次の waf_review (WAF の修正提案の候補) の閾値 (ADR 0023)。
	WAFReview    WAFReview    `yaml:"waf_review"`
	AccessDenied AccessDenied `yaml:"access_denied"`
	// DefenseEvasion と PublicExposure は CloudTrail の注目イベントを見る daily のチェック (ADR 0026)。
	DefenseEvasion DefenseEvasion `yaml:"defense_evasion"`
	PublicExposure PublicExposure `yaml:"public_exposure"`
	// PrincipalNewSource と SecretAccess は CloudTrail の主体の活動・秘匿値の読み取りを見る daily のチェック (ADR 0027)。
	PrincipalNewSource PrincipalNewSource `yaml:"principal_new_source"`
	SecretAccess       SecretAccess       `yaml:"secret_access"`
	// SigninSession は aws login のログインのセッションの出し直しを見る daily のチェック (ADR 0092)。
	SigninSession SigninSession `yaml:"signin_session"`
	// OIDCAssumeRole は OIDC でのロールの引き受けを見る hourly のチェックの、平常帯の設定 (ADR 0055)。
	OIDCAssumeRole OIDCAssumeRole `yaml:"oidc_assume_role"`
	// EndpointAbuse は画面 (会員登録・メッセージ送信など) への多数の IP からの集中と「A のあと B」の連鎖を見る daily のチェック (ADR 0030)。
	EndpointAbuse EndpointAbuse `yaml:"endpoint_abuse"`
	// UnusedRegionActivity と CostAnomaly はふだん使わないリージョンでの書き込みと費用の急増を見る daily のチェック (ADR 0032)。
	UnusedRegionActivity UnusedRegionActivity `yaml:"unused_region_activity"`
	CostAnomaly          CostAnomaly          `yaml:"cost_anomaly"`
	// UserDenied・UserIDEnumeration・UserPathBreadth はログインした利用者の総当たりを見る daily のチェックの、日の値の集計の条件 (ADR 0071・0087。userchecks.go)。
	UserDenied        UserDenied        `yaml:"user_denied"`
	UserIDEnumeration UserIDEnumeration `yaml:"user_id_enumeration"`
	UserPathBreadth   UserPathBreadth   `yaml:"user_path_breadth"`
	// RateLimitedIP は 429 の集まった IP を、同じ IP からログインできた利用者の数を添えて見る daily のチェック (ADR 0094 の 2 節。ratelimited.go)。
	RateLimitedIP RateLimitedIP `yaml:"rate_limited_ip"`
	// SignupBurst は同じ送り元からの短い時間の登録の集中を見る hourly のチェック (ADR 0098 の 3 節。signup.go)。
	SignupBurst SignupBurst `yaml:"signup_burst"`
	// EndpointDeniedSpike は入口の束ごとの拒否の急増を見る (ADR 0112。denied.go)。集計の条件はクエリ B (signup_paths) の束の拒否の行を決める。
	EndpointDeniedSpike EndpointDeniedSpike `yaml:"endpoint_denied_spike"`
	// UserInactiveAccess は有効でない利用者の身元で来た要求を見る hourly のチェック (ADR 0098 の 2 節。inactive.go)。
	UserInactiveAccess UserInactiveAccess `yaml:"user_inactive_access"`
	// UserMultiSource は同じ利用者が 1 時間に多数の広い送り元から使われたことを見る hourly のチェック (ADR 0099。multisource.go)。
	UserMultiSource UserMultiSource `yaml:"user_multi_source"`
	// TrapHit はアプリの罠に当たった送り元を見る hourly のチェック (ADR 0106 の 1 節。trap.go)。
	TrapHit TrapHit `yaml:"trap_hit"`
	// DestFanout は送り元ごとの宛先の数を数える条件 (ADR 0117。dest.go)。D の行と日の値の形を決める。
	DestFanout DestFanout `yaml:"dest_fanout"`
	// AccountSuspension はアプリの凍結の行を見る (ADR 0106 の 2 節。suspension.go)。account_suspension (急増・API の鍵) と
	// account_suspension_open (解除されないまま残る凍結。state 型) の 2 つのチェックが読む。
	AccountSuspension AccountSuspension `yaml:"account_suspension"`
	// ClientMismatch は TLS の指紋 (JA4) と User-Agent の名乗りの食い違いを見る hourly のチェック (ADR 0100。clientmismatch.go)。
	ClientMismatch ClientMismatch `yaml:"client_mismatch"`
	// WAFManagedLabels は WAF のマネージドのルールグループのラベルの件数を記録する条件 (ADR 0106 の 3 節。waflabels.go)。チェックではない。
	WAFManagedLabels WAFManagedLabels `yaml:"waf_managed_labels"`
	// WAFLabelSpike は WAF のラベルの時の数の急増を見る hourly のチェック (ADR 0106 の 3 節の 2 段目。waflabels.go)。
	WAFLabelSpike WAFLabelSpike `yaml:"waf_label_spike"`
	// SignupWAF は WAF のログとの突き合わせのクエリ signup_waf を流す条件 (ADR 0106 の 3 節の 3 段目。signupwaf.go)。チェックではない。
	SignupWAF SignupWAF `yaml:"signup_waf"`
	// SignupWAFRisk は危険のラベルの付いた登録の要求と登録の成功を結ぶ (ADR 0106 の 3 節の 3 段目。signupwaf.go)。
	SignupWAFRisk SignupWAFRisk `yaml:"signup_waf_risk"`
	// 以下は週次チェック (Step 3)。
	CredentialHygiene CredentialHygiene `yaml:"credential_hygiene"`
	Posture           Posture           `yaml:"posture"`
	// LogHygiene はアプリのログに残った「載せるべきでない値」を種類ごとの行数で見る weekly のチェック (ADR 0050。loghygiene.go)。
	LogHygiene LogHygiene `yaml:"log_hygiene"`
	// SourceVolumeDrop は cloudwatch-logs のソースの日の行の数の急落を見る daily のチェック (ADR 0109。volume.go)。
	SourceVolumeDrop SourceVolumeDrop `yaml:"source_volume_drop"`
}

// CredentialHygiene は credential_hygiene の設定。
type CredentialHygiene struct {
	// UnusedDays はアクセスキーを「未使用」とみなす日数 (最終使用、使われていなければ作成・ローテーションからの日数)。
	UnusedDays int `yaml:"unused_days"`
}

// Posture は posture の設定。
type Posture struct {
	// MinPasswordLength は IAM パスワードポリシーの最小文字数の下限。
	MinPasswordLength int `yaml:"min_password_length"`
}

// Baseline は平常帯 (直近 baseline_days 日の日次値の中央値 × factor、ただし min_count 以上) の指定。
type Baseline struct {
	BaselineDays int     `yaml:"baseline_days"` // 既定 14
	Factor       float64 `yaml:"factor"`        // 既定 3
	MinCount     float64 `yaml:"min_count"`     // 平常帯の下限 (中央値 0 の IP でもこの件数までは鳴らさない)
	// MinBaselineDays は「初出」判定に必要な、データのある過去日数 (導入直後に全部が初出になるのを防ぐ)。既定 7。
	// 中央値は baseline_days のうち、ソースを収集した日だけで取る (収集した日で値の無い日は 0。ADR 0090)。
	MinBaselineDays int `yaml:"min_baseline_days"`
}

// OIDCAssumeRole は oidc_assume_role (OIDC でのロールの引き受け) の設定 (ADR 0055)。
// 既知リスト (oidc_subjects) との比較に設定は無い。ここにあるのは、既知の組の回数を比べる平常帯だけ:
// その組自身の直近 baseline_days 日のうち CloudTrail を収集した日の日次の回数 (成功した引き受け。収集した日で無い日は 0。ADR 0090) の中央値 × factor。ただし min_count を下限にする。
// min_baseline_days は判定に要る、CloudTrail を収集し終えた過去日数 (それ未満の間は回数を判定しない)。
type OIDCAssumeRole struct {
	Baseline Baseline `yaml:",inline"`
	// MediumRatio は、回数が平常帯のしきい値のこの倍を超えたら medium (超えただけなら low)。
	MediumRatio float64 `yaml:"medium_ratio"`
}

// LoginBruteforce は login_bruteforce の設定。
type LoginBruteforce struct {
	// Paths は sign-in の送信先パス (完全一致。クエリ文字列は除いて比較する)。
	Paths []string `yaml:"paths"`
	// Methods は sign-in 試行とみなす HTTP メソッド。
	Methods []string `yaml:"methods"`
	// FailureStatuses は失敗とみなすステータス (Devise の再表示は、生成された initializer の既定なら 422、古い initializer のままなら 200。arata help ai logs の「よく詰まる点」。成功は 302 / 303)。
	FailureStatuses []int    `yaml:"failure_statuses"`
	Baseline        Baseline `yaml:",inline"`
	// TopIPMinCount は「その日の Top IP が過去に無い」を報告する件数の下限。
	TopIPMinCount float64 `yaml:"top_ip_min_count"`
	// SharedMinCount は、allowlist の shared_sources (人の多い送信元) の IP の平常帯の下限 (min_count の代わり。ADR 0094 の 1 節)。
	// 決定: 書かなければ min_count の 5 倍 (全体の checks: の値で決める。overrides の min_count には追従しない。arata profiles と config init --diff に出る)。
	SharedMinCount float64 `yaml:"shared_min_count"`
}

// ProbePaths は probe_paths の設定。
type ProbePaths struct {
	// Paths は機密パスの接頭辞 (/.env, /.git/ など)。
	Paths []string `yaml:"paths"`
	// ExcludePaths は対象から外す接頭辞 (正規の管理画面など)。
	ExcludePaths  []string `yaml:"exclude_paths"`
	Statuses      []int    `yaml:"statuses"`
	Baseline      Baseline `yaml:",inline"`
	TopIPMinCount float64  `yaml:"top_ip_min_count"`
}

// WAFBlockTrend は waf_block_trend の設定。
type WAFBlockTrend struct {
	// TopN は Top IP の入れ替わりを見る件数。
	TopN int `yaml:"top_n"`
	// MinCount は Top IP の新顔として報告する BLOCK 件数の下限。
	MinCount float64 `yaml:"min_count"`
	// NewRuleMinCount は「新規に鳴り始めたルール」として報告する BLOCK 件数の下限。
	NewRuleMinCount float64 `yaml:"new_rule_min_count"`
	BaselineDays    int     `yaml:"baseline_days"`
	MinBaselineDays int     `yaml:"min_baseline_days"`
}

// WAFReview は waf_review の設定 (ADR 0023)。前半は wafv2 の日次集計の条件 (集計条件なので overrides では変えられない)、後半は判定の閾値。
//
// 決定: 候補は「人が本番の WAF を変える」判断材料になるので、閾値は「迷ったら提案しない」側に置く。
type WAFReview struct {
	// TopPaths は waf_block_path / waf_allow_probe を日ごとに残す正規化パスの数 (件数の多い順)。集計条件。
	TopPaths int `yaml:"top_paths"`
	// RatePathGroups は 1 IP あたりの件数 (waf_ip_rate) を分けて測るパスの接頭辞。どれにも当たらなければ「その他」(*)。集計条件。
	RatePathGroups []string `yaml:"rate_path_groups"`
	// TrustedCIDRs は監視・開発会社などの正規の送信元。wafv2 の新しい集計 (パス・カウント・レート) と候補から外す。集計条件。
	TrustedCIDRs []string `yaml:"trusted_cidrs"`
	// ExpectedHighRatePaths はリクエストが多いのが仕様のパスの接頭辞 (決済など)。レート制限の候補から外す。
	ExpectedHighRatePaths []string `yaml:"expected_high_rate_paths"`
	// IntendedBlockRules は、多数の IP を止めるのが意図のルールの名前 (ADR 0084)。WebACL のルール名 (グループなら中のルール全部) か、
	// `<グループのルール名>/<グループの中のルール名>`。誤検知の候補と finding にせず、observation (excluded_by_config) に残す。既定は空。
	IntendedBlockRules []string `yaml:"intended_block_rules"`
	// IntendedBlockPaths は、あるルールがあるパスを止めるのは意図、と書く一覧 (ADR 0084 の追記)。ルール全体でなく、ルール × パス (× メソッド) だけを
	// 誤検知の候補と finding から外し、observation (excluded_by_config) に残す。同じルールが止めたほかのパスは候補のまま。既定は空。判定のパラメータ。
	IntendedBlockPaths []IntendedBlockPath `yaml:"intended_block_paths"`
	// Days は候補を作るのに見る直近の日数 (保存済みの metrics を読む)。
	Days int `yaml:"days"`
	// MinDistinctIPs は「誤検知の疑い」に要る異なり IP 数 (日ごとの値の最大。下限の見積もり)。
	MinDistinctIPs float64 `yaml:"min_distinct_ips"`
	// FindingDistinctIPs は「誤検知の疑い」を low の finding にもする異なり IP 数。
	FindingDistinctIPs float64 `yaml:"finding_distinct_ips"`
	// MinCount は「すり抜けている探索」に要る、許可された探索の件数 (Days の合計)。
	MinCount float64 `yaml:"min_count"`
	// RateFactor は「レート制限が無い」とみなす条件: 5 分あたりの最大が p99 のこの倍を超える。
	RateFactor float64 `yaml:"rate_factor"`
	// RateMargin と RateFloor は提案する上限 limit = max(p99 × rate_margin, rate_floor) (5 分あたり)。
	RateMargin float64 `yaml:"rate_margin"`
	RateFloor  float64 `yaml:"rate_floor"`
	// RateLooseFactor は既存のレート制限が観測の最大のこの倍より高ければ「緩すぎる」とする。観測の p99 より低ければ「厳しすぎる」。
	RateLooseFactor float64 `yaml:"rate_loose_factor"`
	// UnusedDays は「使われていないルール」とみなす一致 0 の日数 (データのある日で数える)。
	UnusedDays int `yaml:"unused_days"`
	// MaxProposals は候補の種類ごとに出す上限 (根拠の強い順)。
	MaxProposals int `yaml:"max_proposals"`
	// ChallengeMinDistinctIPs は「正規の画面に Challenge / CAPTCHA」の提案に要る、出した異なり IP 数 (日ごとの値の最大) (ADR 0028)。
	ChallengeMinDistinctIPs float64 `yaml:"challenge_min_distinct_ips"`
	// ChallengeSolveRatio は同じ提案に要る、解かれた割合 (解いた IP / 出した IP) の下限。高い = 人が解いている = 正規の利用者が巻き込まれている疑い。
	ChallengeSolveRatio float64 `yaml:"challenge_solve_ratio"`
	// ChallengeTopRules は Challenge / CAPTCHA の状況 (challenge_impact の observation) を毎回載せるルールの数 (出した数の多い順)。
	ChallengeTopRules int `yaml:"challenge_top_rules"`
}

// DefaultRatePathGroups は rate_path_groups の既定。
var DefaultRatePathGroups = []string{"/login", "/api/"}

// AccessDenied は access_denied の設定 (ADR 0021)。
// 平常帯は Baseline と同じ形 (主体自身の直近 baseline_days 日の日次値の中央値 × factor)。min_count は量の条件の下限。
// min_baseline_days は平常帯を使うのに要る、データのある過去日数 (それ未満なら平常帯を 0 とみなし絶対の閾値だけで判定する)。
type AccessDenied struct {
	// ErrorCodes は拒否とみなす CloudTrail の errorCode (完全一致)。events に残す条件なので overrides では変えられない。
	ErrorCodes []string `yaml:"error_codes"`
	// MinDistinctAPIs は拒否された API (eventSource:eventName) の種類がこれ以上で報告する (medium)。
	MinDistinctAPIs int `yaml:"min_distinct_apis"`
	// HighDistinctAPIs は種類がこれ以上で high。
	HighDistinctAPIs int      `yaml:"high_distinct_apis"`
	Baseline         Baseline `yaml:",inline"`
}

// DefenseEvasion は defense_evasion (監査・検知の仕組みを止める・弱める操作) の設定 (ADR 0026)。
// 監査対象のロググループ (cloudwatch-logs のソースの log_group) は設定から自動で作るのでここには書かない (Config.AuditLogGroups)。
type DefenseEvasion struct {
	// MinLogRetentionDays はロググループの保持期間の下限。PutRetentionPolicy でこれより短くしたものを報告する
	// (CloudTrail には新しい値しか残らないので「短くした」かは分からず、下限との比較で判定する)。
	MinLogRetentionDays int `yaml:"min_log_retention_days"`
	// TrailBuckets は CloudTrail の証跡の宛先の S3 バケット名。バケットポリシーの削除・ライフサイクルの設定を報告する。
	// 保存済みの CreateTrail / UpdateTrail の宛先 (s3BucketName) も自動で加える。
	TrailBuckets []string `yaml:"trail_buckets"`
	// ExpectedLogRetention は想定済みの短い保持期間の一覧 (ADR 0026 の追記)。ロググループ・主体・日数の下限が全部合う PutRetentionPolicy だけを
	// low に下げる (消さない)。arata の監査対象のロググループは下げない。既定は空。判定のパラメータ。
	ExpectedLogRetention []ExpectedLogRetention `yaml:"expected_log_retention"`
}

// PublicExposure は public_exposure (外部に開く設定変更) の設定 (ADR 0026)。
type PublicExposure struct {
	// SensitivePorts はセキュリティグループを 0.0.0.0/0・::/0 に開けたときに high とするポート (範囲が重なれば該当)。全ポート (protocol -1) は常に high。
	SensitivePorts []int `yaml:"sensitive_ports"`
}

// PrincipalNewSource は principal_new_source (既知の主体の初めての送信元・リージョン) の設定 (ADR 0027)。
type PrincipalNewSource struct {
	// BaselineDays は「初めて」とみなすために比べる過去の日数 (窓の始まりの日の前日から)。
	BaselineDays int `yaml:"baseline_days"`
	// MinBaselineDays は判定に要る、CloudTrail を収集し終えた過去日数 (活動の有無ではない) (導入直後に全部が初めてになるのを防ぐ)。既定は baseline_days の半分。
	MinBaselineDays int `yaml:"min_baseline_days"`
	// MinWrites は新しい送信元からの書き込みがこれ以上なら medium (それ未満は low)。
	MinWrites int `yaml:"min_writes"`
}

// SigninSession は signin_session (aws login のログインのセッションの出し直し) の設定 (ADR 0092 の 5 節)。
type SigninSession struct {
	// BaselineDays は主体の平常帯 (送信元の /24・/48 と、1 日のセッションの数) に使う過去の日数 (窓の始まりの日の前日から)。
	BaselineDays int `yaml:"baseline_days"`
	// MinBaselineDays は平常帯を使うのに要る、CloudTrail を収集し終えた過去日数 (ADR 0090)。足りない間は high を medium に下げ、セッションの数は判定しない。
	MinBaselineDays int `yaml:"min_baseline_days"`
	// SessionLookback は、そのセッションの過去の出し直しの送信元を見る長さ (窓の始まりから遡る)。サインインの長さの上限に合わせる。
	// 決定 (ADR 0092 の 2 節): 既定を持たない (ADR 0014)。書かなければチェックは skip する (雛形には書く)。上限 MaxSessionLookback
	SessionLookback string `yaml:"session_lookback"`
	// MinFailures は、主体 × 日の失敗した出し直しがこれ以上なら low。
	MinFailures int `yaml:"min_failures"`
	// MinSessions は、主体の 1 日のセッションの数が平常帯の最大より多く、これ以上なら low。
	MinSessions int `yaml:"min_sessions"`
	// NearPrefix は、新しい /24・/48 が主体の平常帯に無くても、平常帯の送り元と同じ広い帯 (IPv4 は /16、IPv6 は /32) の中なら、
	// high でなく medium にするか (ADR 0126)。判定だけ。
	// 決定 (ADR 0126 の 1 節): 既定を持たない (ADR 0014)。書かなければ下げない (雛形は false を書く)。幅は設定にしない
	NearPrefix bool `yaml:"near_prefix"`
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
	BaselineDays int `yaml:"baseline_days"`
	// MinBaselineDays は初出の判定に要る、CloudTrail を収集し終えた過去日数 (活動の有無ではない) (導入直後は初出を報告しない)。
	MinBaselineDays int `yaml:"min_baseline_days"`
	// Factor は一括読み出しの平常帯の倍率 (その主体の日ごとの異なる秘匿値の数の中央値 × factor)。
	Factor float64 `yaml:"factor"`
	// MinDistinct は一括読み出しとみなす異なる秘匿値の数の下限 (これを超えたら)。
	MinDistinct int `yaml:"min_distinct"`
	// BulkExemptWithin は allowlist の bulk: exempt で外す読み取りの窓。ECS が AssumeRole で認証情報を発行してから、この時間内の読み取りだけを外す (ADR 0076)。
	// 決定: 既定 2m (実際の記録の最大 11 秒の約 10 倍)。0 より長く 15m 以下 (認証情報の有効期間に近い窓では外す範囲が広がりすぎる)。
	BulkExemptWithin string `yaml:"bulk_exempt_within"`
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
	ComputeAPIs []string `yaml:"compute_apis"`
	// IgnoreEventSources は数えない eventSource。グローバルサービス (記録は us-east-1) の書き込みを、us-east-1 を
	// cloudtrail-lookup の regions に入れていない環境で未使用リージョンの書き込みと誤らないため。
	IgnoreEventSources []string `yaml:"ignore_event_sources"`
}

// CostAnomaly は cost_anomaly (AWS Cost Anomaly Detection の異常) の設定 (ADR 0032)。
// lookback_days と min_impact_usd は GetAnomalies の問い合わせの条件 (overrides では変えられない)。
// 決定: 重大度は固定の金額ではなく予想に対する増加の割合で決める (同じ 100 USD でも月 50 USD の環境と月 5 万 USD の環境では意味が違う)。
// 金額は小さすぎる異常 (1 USD → 5 USD で +400%) を除く下限にだけ使う。
type CostAnomaly struct {
	// LookbackDays は直近何日に終わった (続いている) 異常を引くか (GetAnomalies の DateInterval)。
	LookbackDays int `yaml:"lookback_days"`
	// MinImpactUSD は報告する総影響額 (TotalImpact、USD) の下限。これ未満は割合が大きくても報告しない。問い合わせの絞り込みにも使う (ページ数 = 費用を減らす)。
	MinImpactUSD float64 `yaml:"min_impact_usd"`
	// MediumImpactRatio は medium にする予想に対する増加の割合 (影響額 / 予想額。0.5 = 予想の 1.5 倍以上)。
	MediumImpactRatio float64 `yaml:"medium_impact_ratio"`
	// HighImpactRatio は high にする増加の割合 (1.0 = 予想の 2 倍以上)。
	HighImpactRatio float64 `yaml:"high_impact_ratio"`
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
	return nil
}

func (c CostAnomaly) validate() error {
	if c.LookbackDays < 1 || c.LookbackDays > 90 || c.MinImpactUSD <= 0 || c.MediumImpactRatio <= 0 || c.HighImpactRatio < c.MediumImpactRatio {
		return fmt.Errorf("1 <= lookback_days <= 90, min_impact_usd > 0, 0 < medium_impact_ratio <= high_impact_ratio")
	}
	return nil
}

// EndpointAbuse は endpoint_abuse の設定 (ADR 0030)。endpoints / window / follow_ups / exclude_paths は日次集計の条件
// (overrides では変えられない)。既定は endpoints が空 = 何もしない (Logs Insights も流さない)。
type EndpointAbuse struct {
	// Endpoints は見る画面。名前ごとに集計する。
	Endpoints []AbuseEndpoint `yaml:"endpoints"`
	// Window は集計の時間幅 (1m 以上 1h 以下、1 日を割り切る分単位。例 10m)。
	Window string `yaml:"window"`
	// BaselineDays は平常帯 (過去の時間幅ごとの値の p99) に使う過去の日数。
	BaselineDays int `yaml:"baseline_days"`
	// MinBaselineDays は平常帯を使うのに要る、ログを収集した過去日数。足りない間は絶対の閾値 (min_*) だけで判定する。
	MinBaselineDays int `yaml:"min_baseline_days"`
	// Factor は平常帯の倍率 (閾値 = max(min_*, p99 × factor))。
	Factor float64 `yaml:"factor"`
	// MinDistinctIPs は時間幅ごとの異なり IP 数の下限 (分散した集中。medium)。
	MinDistinctIPs float64 `yaml:"min_distinct_ips"`
	// MinCount は時間幅ごとの件数の下限 (量。low)。
	MinCount float64 `yaml:"min_count"`
	// UAConcentration は同じ User-Agent の広がり (根拠に添えるだけ。単独では報告しない)。
	UAConcentration UAConcentration `yaml:"ua_concentration"`
	// FollowUps は「A の画面に来た IP が within 以内に B の画面に来た」連鎖。
	FollowUps []FollowUp `yaml:"follow_ups"`
	// ExcludePaths は endpoints のパスに当たっても数えないパス (glob)。
	ExcludePaths []string `yaml:"exclude_paths"`
}

// AbuseEndpoint は endpoint_abuse の画面 1 つ。
type AbuseEndpoint struct {
	// Name は表示名 (英数字・_・-)。
	Name string `yaml:"name"`
	// Paths は対象のパス。クエリを落とし、数字・UUID の区間を :id とみなして照合する。
	// glob: `*` は 1 区間、`**` は 0 区間以上、`:id` は数字だけか UUID の区間。
	Paths []string `yaml:"paths"`
	// Methods は HTTP メソッド (空なら全部)。
	Methods []string `yaml:"methods"`
	// Statuses はステータス (空なら全部)。
	Statuses []int `yaml:"statuses"`
	// Sources は数える cloudwatch-logs のソース ID (空なら http_access を出す全部)。複数のソースが同じ画面を数えると件数が重なる。
	Sources []string `yaml:"sources"`
}

// UAConcentration は同じ User-Agent の広がりの条件。
type UAConcentration struct {
	// MinIPs は同じ UA が時間幅の中でこれ以上の異なる IP から来たら根拠に添える (平常帯も超えるとき)。
	MinIPs float64 `yaml:"min_ips"`
}

// FollowUp は「From のあと To」の連鎖 1 つ。
type FollowUp struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
	// Within は From の後 To に来るまでの上限 (既定 30m、24h 以下)。
	Within string `yaml:"within"`
	// MinIPs は連鎖した異なり IP 数の下限 (既定 5)。
	MinIPs float64 `yaml:"min_ips"`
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
		if len(ep.Paths) == 0 {
			return fmt.Errorf("endpoints: %s: paths is required", ep.Name)
		}
		for _, p := range ep.Paths {
			if len(p) == 0 || p[0] != '/' {
				return fmt.Errorf("endpoints: %s: path %q must start with /", ep.Name, p)
			}
		}
		for _, m := range ep.Methods {
			if m == "" {
				return fmt.Errorf("endpoints: %s: methods must not contain an empty string", ep.Name)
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
	DefaultSignInPaths     = []string{"/users/sign_in", "/login", "/signin"}
	DefaultSignInMethods   = []string{"POST"}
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
	c.AccountSuspension.applyDefaults()
	lb := &c.LoginBruteforce
	if len(lb.Paths) == 0 {
		lb.Paths = DefaultSignInPaths
	}
	if len(lb.Methods) == 0 {
		lb.Methods = DefaultSignInMethods
	}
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
	c.DestFanout.applyDefaults()
	c.SignupWAFRisk.applyDefaults()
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
	if err := validateExpectedLogRetention(c.DefenseEvasion.ExpectedLogRetention, c.DefenseEvasion.MinLogRetentionDays); err != nil {
		return fmt.Errorf("defense_evasion: %w", err)
	}
	for _, b := range c.DefenseEvasion.TrailBuckets {
		if b == "" {
			return fmt.Errorf("defense_evasion: trail_buckets must not contain an empty string")
		}
	}
	for _, p := range c.PublicExposure.SensitivePorts {
		if p < 0 || p > 65535 {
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
	if err := c.UserInactiveAccess.validate(); err != nil {
		return fmt.Errorf("user_inactive_access: %w", err)
	}
	if err := c.SourceVolumeDrop.validate(); err != nil {
		return fmt.Errorf("source_volume_drop: %w", err)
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
	if c.Posture.MinPasswordLength < 1 || c.Posture.MinPasswordLength > 128 {
		return fmt.Errorf("posture: 1 <= min_password_length <= 128")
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
func validWAFRuleRef(r string) bool {
	parts := strings.Split(r, "/")
	if len(parts) > 2 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 128 {
			return false
		}
		for _, c := range p {
			if !(c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				return false
			}
		}
	}
	return true
}

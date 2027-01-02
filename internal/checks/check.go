// Package checks は Check インターフェース、差分判定の共通部、各チェックを持つ (設計書 4-2, 7 章)。
package checks

import (
	"context"
	"sort"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// Cadence はチェックの周期。
type Cadence string

const (
	Hourly Cadence = "hourly"
	Daily  Cadence = "daily"
	Weekly Cadence = "weekly"
)

// Mode はチェックの性質。差分判定の扱いが変わる (設計書 4-2 の決定)。
//   - ModeEvent: 窓内の事象を報告する。未観測でも resolved にしない。再観測は recurred。
//   - ModeState: 現在の状態を報告する。未観測なら resolved。
type Mode string

const (
	ModeEvent Mode = "event"
	ModeState Mode = "state"
)

// Severity は重大度。
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

var severityRank = map[Severity]int{Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1}

// Rank は比較用の順位 (大きいほど重い)。未知は 0。
func (s Severity) Rank() int { return severityRank[s] }

// MaxSeverity は最大の重大度を返す。空なら "" 。
func MaxSeverity(ss []Severity) Severity {
	var max Severity
	for _, s := range ss {
		if s.Rank() > max.Rank() {
			max = s
		}
	}
	return max
}

// Observation はチェックが返す「今の観測」。履歴は意識しない。
type Observation struct {
	Check    string
	Key      string
	Severity Severity
	Summary  string
	// Fingerprint は changed 判定に使う安定した要素 (重大度・IP 集合など)。空なら Data 全体を比較する。
	// count / first_time / last_time のように毎回変わる値は Data に残し Fingerprint には入れない。
	Fingerprint string
	Data        map[string]any // 根拠。個人特定値は入れない

	// grow は、時ごとの数を持つチェックの、未対応の finding の data に無い時だけを今回の観測から足したものか、同じ日の新しい数に置き換えたものを作る (ADR 0159・0161・0164・0185。無ければ変えない)。
	// 返す bool は、足す物があったか。o は見出し・data を足し終えた後のこの観測。
	grow func(f store.Finding, o Observation) (Observation, bool)
	// keep は、finding の data を書き直すときに、今の観測から無くなった値を earlier_values に残す data の項目 (ADR 0185)。
	keep []string
}

// Check は 1 チェック。
type Check interface {
	Name() string
	Cadence() Cadence
	Mode() Mode
	Needs() []record.Kind
	Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error)
}

// OptionalNeeder は、収集はさせるが、取れなくても skip しないレコード種類を宣言するチェックが満たす (rate_limited_ip の http_user。ADR 0094)。
// engine と doctor は、この種類を Needs と同じく引かせる (neededKinds)。取れない・出すソースが無いときは、チェックがその材料を添えずに判定する。
type OptionalNeeder interface {
	OptionalNeeds() []record.Kind
}

// CollectKinds は c が収集させるレコード種類 (Needs と OptionalNeeds)。
func CollectKinds(c Check) []record.Kind {
	out := append([]record.Kind(nil), c.Needs()...)
	if o, ok := c.(OptionalNeeder); ok {
		out = append(out, o.OptionalNeeds()...)
	}
	return out
}

// Registry は利用可能なチェックの一覧。
type Registry struct {
	byName map[string]Check
	order  []string
}

// NewRegistry は初期セットのチェックを既定の設定で登録した Registry を返す。
func NewRegistry() *Registry {
	return NewRegistryFor(config.DefaultChecks())
}

// NewRegistryFor はアプリ層チェックを設定 (パス・閾値) 付きで登録した Registry を返す。
func NewRegistryFor(c config.Checks) *Registry {
	r := &Registry{byName: map[string]Check{}}
	for _, ch := range []Check{RootUsage{}, ECSExec{}, UnknownAssumeRole{}, OIDCAssumeRole{Config: c.OIDCAssumeRole}, NewPrincipal{}, IAMChanges{}, AccessDenied{Config: c.AccessDenied},
		DefenseEvasion{Config: c.DefenseEvasion, LogBaselineDays: max(c.LoginBruteforce.Baseline.BaselineDays, c.ProbePaths.Baseline.BaselineDays)},
		PublicExposure{Config: c.PublicExposure},
		PrincipalNewSource{Config: c.PrincipalNewSource, AccessDenied: c.AccessDenied}, SecretAccess{Config: c.SecretAccess}, SigninSession{Config: c.SigninSession},
		LoginBruteforce{Config: c.LoginBruteforce}, ProbePaths{Config: c.ProbePaths}, EndpointAbuse{Config: c.EndpointAbuse},
		UnusedRegionActivity{Config: c.UnusedRegionActivity}, CostAnomaly{Config: c.CostAnomaly}, WAFBlockTrend{Config: c.WAFBlockTrend}, AIPathUsage{},
		CredentialHygiene{Config: c.CredentialHygiene}, GuardDutyFindings{}, Posture{Config: c.Posture}, AccessAnalyzer{},
		WAFReview{Config: c.WAFReview, SignInPaths: c.LoginBruteforce.Paths, ProbePaths: c.ProbePaths.Paths, Labels: c.WAFManagedLabels},
		LogHygiene{Config: c.LogHygiene},
		UserDenied{userProbeBase{All: c}}, UserIDEnumeration{userProbeBase{All: c}}, UserPathBreadth{userProbeBase{All: c}},
		RateLimitedIP{Config: c.RateLimitedIP}, SignupBurst{Config: c.SignupBurst, Inactive: c.UserInactiveAccess, Trap: c.TrapHit, WAF: c.SignupWAF, Dest: c.DestFanout},
		EndpointDeniedSpike{Config: c.EndpointDeniedSpike}, EndpointErrorSpike{Config: c.EndpointErrorSpike, Denied: c.EndpointDeniedSpike}, DestFanout{Config: c.DestFanout, Signup: c.SignupBurst},
		UserInactiveAccess{Config: c.UserInactiveAccess, Signup: c.SignupBurst, Multi: c.UserMultiSource}, UserMultiSource{Config: c.UserMultiSource}, ClientMismatch{Config: c.ClientMismatch},
		TrapHit{Config: c.TrapHit, WAF: c.SignupWAF}, AccountSuspension{Config: c.AccountSuspension}, AccountSuspensionOpen{Config: c.AccountSuspension}, SourceVolumeDrop{Config: c.SourceVolumeDrop},
		WAFLabelSpike{Config: c.WAFLabelSpike, Managed: c.WAFManagedLabels, Signup: c.SignupBurst},
		WAFRuleShift{Config: c.WAFRuleShift}, WAFRuleExpect{Config: c.WAFRuleExpect, Families: c.ClientMismatch.Families}, WAFCollateral{Config: c.WAFCollateral},
		SignupWAFRisk{Config: c.SignupWAFRisk, WAF: c.SignupWAF, Signup: c.SignupBurst, Inactive: legacyInactive(c)},
		LoginWAFRisk{Config: c.LoginWAFRisk, WAF: c.SignupWAF, After: c.UserInactiveAccess.AfterReset, Activity: c.ActivitySource, Inactive: c.UserInactiveAccess.Covers},
		UserWatch{Config: c.UserWatch, Activity: c.ActivitySource, WAF: c.SignupWAF.Enabled}, WriteRepeat{Config: c.WriteRepeat}, LongActivity{Config: c.LongActivity},
		SourceHourGap{Config: c.SourceHourGap}, LoginFollowup{Config: c.LoginFollowup, Risk: c.LoginWAFRisk, WAF: c.SignupWAF}, PaymentProbe{Config: c.PaymentProbe}, ActionSurge{Config: c.ActionSurge},
		NewAccountActivity{Config: c.NewAccountActivity, WAFRisk: c.SignupWAFRisk.Enabled() && len(c.SignupWAF.Sources) > 0},
		PageHarvest{Config: c.PageHarvest, Trusted: c.WAFReview.TrustedCIDRs},
		Watchlist{On: c.WatchlistSet}, WatchlistUnreadable{On: c.WatchlistSet}} {
		r.Register(ch)
	}
	return r
}

// SetAuditLogGroups は defense_evasion に監査対象のロググループ (config.Config.AuditLogGroups) を渡す。
// 決定: ソースの設定から作る値なので checks: (利用者が書くパラメータ) には置かず、Registry を作った側が渡す。
func (r *Registry) SetAuditLogGroups(groups []string) {
	if c, ok := r.byName["defense_evasion"].(DefenseEvasion); ok {
		c.AuditLogGroups = append([]string(nil), groups...)
		r.byName[c.Name()] = c
	}
}

// SetWAFGlobalUnread は defense_evasion に、WAF の変更を見る設定なのに us-east-1 を読まないこと (config.Config.WAFGlobalUnread) を渡す。
func (r *Registry) SetWAFGlobalUnread(unread bool) {
	if c, ok := r.byName["defense_evasion"].(DefenseEvasion); ok {
		c.WAFGlobalUnread = unread
		r.byName[c.Name()] = c
	}
}

// SetUnusedRegionSources は unused_region_activity に cloudtrail-unused-regions のソースの ID (config.Config.UnusedRegionSources) を渡す。
func (r *Registry) SetUnusedRegionSources(ids []string) {
	if c, ok := r.byName["unused_region_activity"].(UnusedRegionActivity); ok {
		c.Sources = append([]string(nil), ids...)
		r.byName[c.Name()] = c
	}
}

// SetHourlyWAFSources は waf_rule_shift・waf_rule_expect・waf_collateral に、時の単位で読む wafv2 のソースの ID (config.Config.HourlyWAFSources) を渡す。
func (r *Registry) SetHourlyWAFSources(ids []string) {
	if c, ok := r.byName[wafRuleShiftName].(WAFRuleShift); ok {
		c.Sources = append([]string(nil), ids...)
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[wafRuleExpectName].(WAFRuleExpect); ok {
		c.Sources = append([]string(nil), ids...)
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[wafCollateralName].(WAFCollateral); ok {
		c.Sources = append([]string(nil), ids...)
		r.byName[c.Name()] = c
	}
}

// SetVolumeSameGroup は source_volume_drop に、量を比べないソース (同じロググループを別のソースが見る。ADR 0154) を渡す。
func (r *Registry) SetVolumeSameGroup(same map[string]string) {
	if c, ok := r.byName["source_volume_drop"].(SourceVolumeDrop); ok {
		c.SameGroup = same
		r.byName[c.Name()] = c
	}
}

// SetPathIDSources は利用者ごとのチェックに path_ids のあるソースの ID (config.Config.PathIDSources) を渡す。
func (r *Registry) SetPathIDSources(ids []string) {
	for _, name := range []string{userDeniedName, userIDEnumerationName, userPathBreadthName} {
		switch c := r.byName[name].(type) {
		case UserDenied:
			c.PathSources = append([]string(nil), ids...)
			r.byName[name] = c
		case UserIDEnumeration:
			c.PathSources = append([]string(nil), ids...)
			r.byName[name] = c
		case UserPathBreadth:
			c.PathSources = append([]string(nil), ids...)
			r.byName[name] = c
		}
	}
}

// Register はチェックを追加する。
func (r *Registry) Register(c Check) {
	if _, ok := r.byName[c.Name()]; !ok {
		r.order = append(r.order, c.Name())
	}
	r.byName[c.Name()] = c
}

// Get は名前で引く。
func (r *Registry) Get(name string) (Check, bool) {
	c, ok := r.byName[name]
	return c, ok
}

// Names は登録順の名前一覧。
func (r *Registry) Names() []string { return append([]string(nil), r.order...) }

// Defaults は cadence 名 → その周期のチェック名 (ソート済み)。profile の `default-daily` 展開に使う。
func (r *Registry) Defaults() map[string][]string {
	out := map[string][]string{}
	for _, n := range r.order {
		c := r.byName[n]
		out[string(c.Cadence())] = append(out[string(c.Cadence())], n)
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

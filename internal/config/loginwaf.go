package config

import (
	"fmt"
	"strings"
	"time"
)

// LoginWAFRisk は login_waf_risk (漏れたパスワードの印の付いたログインの成功と、その後の書き込み。ADR 0140) の設定。
//
// 決定 (ADR 0140 の 2 節・3 節):
//   - WAF の側はクエリ signup_waf に列を足して読み、アプリの側はクエリ A の部品の行から作る。どちらもクエリの本数を増やさないので、
//     signup_waf.sources と、A を流すソース (user_inactive_access・user_multi_source・trap_hit のどれか) が無い設定は誤りにする
//   - 送信とアカウントの変更の入口は user_inactive_access.after_reset をそのまま使う (同じ入口を 2 か所に書かない)
//   - account_update_severity は暗黙の既定を持たない (アプリの作りで決まる。雛形は medium)
type LoginWAFRisk struct {
	LoginPaths []string `yaml:"-" unset:"判定しない" pattern:"@wafPathPattern" maxItems:"@MaxWAFPaths" desc:"ログインのパス (glob の全体一致・大小文字を問わない。例 [/login, /api/v1/sessions])。POST だけを数える"`
	// Use はログインの口 (ADR 0153)。読み込みが LoginPaths に開く。
	Use    []UseRow `yaml:"endpoints" unset:"判定しない" maxItems:"@MaxSimpleRows" desc:"ログインの口 (endpoints: の名前。例 [login])。WAF のログで見えるメソッドに POST がある口だけ。パスは大小文字を問わずに当て、POST だけを数える"`
	Labels []string `yaml:"labels" unset:"判定しない" pattern:"@wafManagedLabelPattern" maxItems:"@MaxLoginWAFRiskLabels" desc:"漏れたパスワードなどの印のラベルの完全な名前 (awswaf: から。例 ATP の signal:credential_compromised)。signup_waf の列になる"`
	// JoinWindow は印の付いたログインの POST とログインの成功を結ぶ、時刻の差の上限。
	JoinWindow     string `yaml:"join_window" default:"1m" pattern:"@duration" desc:"印の付いたログインの要求とログインの成功を結ぶ、時刻の差の上限 (分の単位で 1m〜10m)"`
	FollowWindow   string `yaml:"follow_window" default:"60m" pattern:"@duration" desc:"ログインの後の動き (アカウント・口座の変更、退会) を見る窓 (分の単位で 1m〜24h)。確かめのリンク (email_confirm) は、ログインの後 follow_window の中で、アカウントの変更より後のものを数える"`
	OutboundWindow string `yaml:"outbound_window" default:"30m" pattern:"@duration" desc:"ログインの後の送信 (after_reset の outbound) を数える窓 (分の単位で 1m〜follow_window)"`
	OutboundMin    int    `yaml:"outbound_min" default:"5" minimum:"1" desc:"outbound_window の中の送信がこの数以上なら high"`
	// WAFPaths はクエリ A に入らない入口 (WAF のログで送り元ごとに数える)。
	WAFPaths LoginWAFPaths `yaml:"-" unset:"数えない" desc:"WAF のログで送り元ごとに数える入口 (種類ごとに [{ method か methods, path, any_extension, user_in_path }])。メソッドは WAF で見えるものを書く (画面のフォームを POST で送り _method で読み替えるアプリの更新は、アプリの行では PATCH でも WAF では POST)"`
	// WAFUse は WAF のログで数える口の行 (ADR 0153)。読み込みが WAFPaths に開く。
	WAFUse                LoginWAFUse `yaml:"waf_paths" unset:"数えない" desc:"WAF のログで送り元ごとに数える口 (種類ごとに、口の名前か { use: 名前, user_in_path })。WAF のログで見えるメソッド (methods と front_methods) で当てる"`
	WithdrawMin           int         `yaml:"withdraw_min" default:"4" minimum:"1" desc:"同じ送り元の退会の要求がこの数以上なら high (人の数でなく要求の数。1 人の退会でも確認と実行の 2 件になりうる)"`
	AccountUpdateSeverity string      `yaml:"account_update_severity" jsonschema:"enum=@LoginAccountUpdateSeverities" unset:"labels と endpoints を書いたら誤り (必須)" template:"medium" desc:"アカウントの更新 (after_reset か waf_paths の account_update。メールとパスワードなどを同じ入口で変えるアプリ用) だけが重なったときの重大度 (low・medium・high)"`
	MaxLoginsPerDay       int         `yaml:"max_logins_per_day" default:"5000" minimum:"1" maximum:"@MaxLoginsPerDayLimit" desc:"1 日に残すログインの成功 (利用者と送り元と分) の数の上限。超えた数は login_ids_dropped に残す"`
}

// LoginWAFPaths は waf_paths の種類 (ADR 0140 の 1.2 節)。
type LoginWAFPaths struct {
	AccountUpdate []LoginWAFEntry `yaml:"account_update,omitempty" unset:"数えない" maxItems:"@MaxResetEndpoints" desc:"メール・パスワード・名前などを同じ入口で変えるアカウントの更新の入口"`
	AccountChange []LoginWAFEntry `yaml:"account_change,omitempty" unset:"数えない" maxItems:"@MaxResetEndpoints" desc:"振込の口座などの変更の入口 (high)"`
	Withdraw      []LoginWAFEntry `yaml:"withdraw,omitempty" unset:"数えない" maxItems:"@MaxResetEndpoints" desc:"退会の入口"`
	EmailConfirm  []LoginWAFEntry `yaml:"email_confirm,omitempty" unset:"数えない" maxItems:"@MaxResetEndpoints" desc:"メールの確かめのリンクの入口。アカウントの変更の後に来たときだけ印にする"`
}

// LoginWAFEntry は WAF のログで数える入口 1 つ (after_reset と同じ書き方に user_in_path を足したもの)。
type LoginWAFEntry struct {
	Endpoint `yaml:",inline"`
	// UserInPath は、パスの :id が利用者の ID か (data の path_user_match に、ログインした利用者と同じかを出す。重大度は変えない)。
	UserInPath bool `yaml:"user_in_path,omitempty" unset:"比べない" desc:"パスの :id (1 つだけ書く) が利用者の ID か。ログインした利用者と同じかを data の path_user_match に出す (重大度は変えない)"`
}

// LoginWAFKinds は waf_paths の種類の名前 (日の値の key。この順)。
var LoginWAFKinds = []string{"account_update", "account_change", "withdraw", "email_confirm"}

// Entries は種類 kind の入口 (知らない種類は nil)。
func (p LoginWAFPaths) Entries(kind string) []LoginWAFEntry {
	switch kind {
	case "account_update":
		return p.AccountUpdate
	case "account_change":
		return p.AccountChange
	case "withdraw":
		return p.Withdraw
	case "email_confirm":
		return p.EmailConfirm
	}
	return nil
}

func (p LoginWAFPaths) validate() error {
	var seen []endpointIn
	for _, kind := range LoginWAFKinds {
		var eps []Endpoint
		for i, e := range p.Entries(kind) {
			if n := strings.Count(e.Path+"/", "/:id/"); e.UserInPath && n != 1 {
				return fmt.Errorf("waf_paths.%s[%d]: user_in_path needs exactly one :id in path %q", kind, i, e.Path)
			}
			eps = append(eps, e.Endpoint)
		}
		var err error
		if seen, err = validateEndpoints("waf_paths."+kind, eps, seen, kind, true); err != nil {
			return err
		}
	}
	return nil
}

// MaxLoginWAFRiskLabels は印のラベルの数の上限 (クエリの長さ)。MaxLoginsPerDayLimit は max_logins_per_day の上限 (ストアの行の数)。
const (
	MaxLoginWAFRiskLabels = 20
	MaxLoginsPerDayLimit  = 100000
)

// MaxLoginFollowWindow は follow_window の上限。
// 決定 (ADR 0140 の 1 節): 評価は前の日のログインから見直し、窓の日の次の日までの値を読む。24h までなら 1 日の見直しで足りる。
const MaxLoginFollowWindow = 24 * time.Hour

// LoginAccountUpdateSeverities は account_update_severity に書ける値。
var LoginAccountUpdateSeverities = []string{"low", "medium", "high"}

// Enabled は login_waf_risk を判定するか (ログインのパスと印のラベルを書いたとき)。
func (l LoginWAFRisk) Enabled() bool { return len(l.LoginPaths) > 0 && len(l.Labels) > 0 }

// JoinWindowDuration・FollowWindowDuration・OutboundWindowDuration は窓の期間 (検証済みの前提。解釈できなければ 0)。
func (l LoginWAFRisk) JoinWindowDuration() time.Duration {
	d, _ := ParseDuration(l.JoinWindow)
	return d
}
func (l LoginWAFRisk) FollowWindowDuration() time.Duration {
	d, _ := ParseDuration(l.FollowWindow)
	return d
}
func (l LoginWAFRisk) OutboundWindowDuration() time.Duration {
	d, _ := ParseDuration(l.OutboundWindow)
	return d
}

func (l *LoginWAFRisk) applyDefaults() {
	for _, x := range []struct {
		v *string
		d string
	}{{&l.JoinWindow, "1m"}, {&l.FollowWindow, "60m"}, {&l.OutboundWindow, "30m"}} {
		if *x.v == "" {
			*x.v = x.d
		}
	}
	setInt(&l.OutboundMin, 5)
	setInt(&l.WithdrawMin, 4)
	setInt(&l.MaxLoginsPerDay, 5000)
}

func (l LoginWAFRisk) validate() error {
	if err := validateWAFPaths("endpoints", l.LoginPaths); err != nil {
		return err
	}
	if err := l.WAFPaths.validate(); err != nil {
		return err
	}
	if len(l.Labels) > MaxLoginWAFRiskLabels {
		return fmt.Errorf("labels: up to %d (got %d)", MaxLoginWAFRiskLabels, len(l.Labels))
	}
	seen := map[string]bool{}
	for _, v := range l.Labels {
		if !ValidWAFManagedLabel(v) {
			return fmt.Errorf("labels: %q must be a full label name matching awswaf:[A-Za-z0-9_:-]{1,200}", v)
		}
		if seen[v] {
			return fmt.Errorf("labels: %q is listed twice", v)
		}
		seen[v] = true
	}
	for _, x := range []struct {
		name, v string
		max     time.Duration
	}{{"join_window", l.JoinWindow, 10 * time.Minute}, {"follow_window", l.FollowWindow, MaxLoginFollowWindow}, {"outbound_window", l.OutboundWindow, l.FollowWindowDuration()}} {
		if d, err := ParseDuration(x.v); err != nil || d < time.Minute || d > x.max || d%time.Minute != 0 {
			return fmt.Errorf("%s %q must be whole minutes between 1m and %dm", x.name, x.v, int(x.max/time.Minute))
		}
	}
	if l.OutboundMin < 1 {
		return fmt.Errorf("outbound_min must be 1 or more (got %d)", l.OutboundMin)
	}
	if l.WithdrawMin < 1 {
		return fmt.Errorf("withdraw_min must be 1 or more (got %d)", l.WithdrawMin)
	}
	if l.MaxLoginsPerDay < 1 || l.MaxLoginsPerDay > MaxLoginsPerDayLimit {
		return fmt.Errorf("max_logins_per_day must be 1 to %d (got %d)", MaxLoginsPerDayLimit, l.MaxLoginsPerDay)
	}
	if s := l.AccountUpdateSeverity; s != "" && !containsString(LoginAccountUpdateSeverities, s) {
		return fmt.Errorf("account_update_severity %q must be low, medium or high", s)
	}
	switch {
	case len(l.Labels) > 0 && len(l.LoginPaths) == 0:
		return fmt.Errorf("endpoints is empty (list the sign-in endpoints, the same paths as the ATP rule group's)")
	case len(l.LoginPaths) > 0 && len(l.Labels) == 0:
		return fmt.Errorf("labels is empty (e.g. awswaf:managed:aws:atp:signal:credential_compromised)")
	case l.Enabled() && l.AccountUpdateSeverity == "":
		return fmt.Errorf("account_update_severity is required (low, medium or high): the severity of a write to an account_update entry alone, where the log does not show which field changed")
	}
	return nil
}

// validateLoginWAFRisk は login_waf_risk の値と、材料のクエリを流す設定があるかを確かめる (クエリを増やさない。ADR 0140 の 2 節)。
func (c *Config) validateLoginWAFRisk() error {
	l := c.Checks.LoginWAFRisk
	if err := l.validate(); err != nil {
		return fmt.Errorf("login_waf_risk: %w", err)
	}
	if !l.Enabled() {
		return nil
	}
	if len(c.Checks.SignupWAF.Sources) == 0 {
		return fmt.Errorf("login_waf_risk: needs signup_waf.sources (the sign-in requests are read by the signup_waf query; no query is added)")
	}
	var covered []string
	for _, s := range c.Sources {
		if !c.Checks.ActivitySource(s.ID) {
			continue
		}
		covered = append(covered, s.ID)
		if s.Request == nil {
			continue
		}
		users, uerr := s.Request.UserGroups()
		auth, aerr := s.Request.AuthGroups()
		if uerr == nil && aerr == nil && containsString(users, "user_state") && containsString(auth, "auth_kind") && containsString(auth, "auth_id") {
			return nil
		}
	}
	if len(covered) == 0 {
		return fmt.Errorf("login_waf_risk: needs a source in user_inactive_access.sources (or user_multi_source.sources, trap_hit.sources): the sign-ins are read by the user_activity query; no query is added")
	}
	return fmt.Errorf("login_waf_risk: none of the sources [%s] captures user_state in request.user_id and auth_kind and auth_id in request.auth (the successful sign-ins)", strings.Join(covered, ", "))
}

// ActivitySource はソース id で、利用者の要求の日の値をクエリ A (user_activity) から作るか (signup の行だけの設定を除く)。
func (c Checks) ActivitySource(id string) bool {
	return c.UserInactiveAccess.Covers(id) || c.UserMultiSource.Covers(id) || c.TrapHit.Covers(id)
}

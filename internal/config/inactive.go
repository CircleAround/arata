package config

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// UserInactiveAccess は user_inactive_access (有効でない利用者の身元で来た要求。ADR 0098 の 2 節) の設定。
//
// 決定 (ADR 0098 の実装の 2 段目):
//   - 2 段目で見るのは印 S (state が states にある actor の付いた要求) だけ。3 段目の前半で D (休眠。dormant_days と user_last_seen) を足す。
//     3 段目の後半で R・N・X の設定 (reset_window・return_gap・suspect_ip_reasons・cloud_ranges) を足した
//   - 暗黙の既定を持たない (ADR 0014)。sources も states も既定は空で、雛形 (config init) が states: [withdrawn, suspended, deleted] を書き出す。
//     sources を書いたら states は必須 (空だと、どの状態も unknown_state になる)
//   - sources・states・ignore_states は収集の条件 (日の値の形を決める。CollectionParams)。overrides では変えられない
type UserInactiveAccess struct {
	// Sources はクエリ A (user_activity) を流す request_lines のソース (request.user_id に user_state を書いたもの)。空なら流さない。
	Sources []string `yaml:"sources"`
	// States は有効でない状態 (通った要求は critical、すべて拒まれたら medium)。
	States []string `yaml:"states"`
	// IgnoreStates は数えるだけの状態 (アプリが通す作りの状態。例 unconfirmed)。
	IgnoreStates []string `yaml:"ignore_states"`
	// DormantDays は印 D (休眠) の日数。前回の活動の日がこれより前か、記録が無い利用者 (ADR 0098 の 2 節・4 節)。
	// 決定: D の判定は収集の側で行い、日の値 (inactive_signals) の形を決めるので、収集の条件 (overrides では変えられない)。
	DormantDays int `yaml:"dormant_days"`
	// ResetWindow は印 R (再設定の後の利用) と N (認証の行なしの復帰) の窓 (分の単位で 5m〜24h)。収集の条件。
	ResetWindow string `yaml:"reset_window"`
	// ReturnGap は印 N の「間を空けて」(日の単位で 1d〜dormant_days)。収集の条件。
	// 決定 (3 段目の後半): 前の活動は user_last_seen の日でしか分からないので、日の単位にする。前の活動の日 ≦ その日 − 1 日 − return_gap のとき (間が return_gap 以上と言える)。
	ReturnGap string `yaml:"return_gap"`
	// SuspectIPReasons は印 X に使う怪しい IP の一覧 (ADR 0069) の理由 (ip_list.reasons に書いたもの)。空なら使わない。判定だけ。
	// 決定 (3 段目の後半): ADR 0098 の 7 節の案の suspect_ip_list.reasons を 1 段の項目にした (パラメータの表と overrides が葉の項目を 1 つずつ扱うため)。
	SuspectIPReasons []string `yaml:"suspect_ip_reasons"`
	// CloudRanges は印 X にクラウドの事業者の範囲 (ADR 0095。ip_ranges) を使うか。ip_ranges が無ければ使わない。判定だけ。
	CloudRanges bool `yaml:"cloud_ranges"`
	// RelayRanges は、中継の出口 (ADR 0104。ip_ranges の icloud_relay) を、印 X の ip_list・cloud の理由にしないか。判定だけ。
	// 決定 (ADR 0104 の 4 節): 中継の出口は多数の正規の利用者が共有するので、一覧に当たっても「怪しい送り元」の根拠にならない。
	// 外した理由は data の relay に残す (X を強い印・弱い印に分ける ADR が使えるように)。既定を持たない (雛形が true を書く)
	RelayRanges bool `yaml:"relay_ranges"`
	// StrongIPReasons は、怪しい IP の一覧の理由のうち強い X にするもの (ADR 0107 の 2 節。suspect_ip_reasons の部分集合)。判定だけ。
	// 決定: 中継・共有の送り元は、この理由でも弱い X にする。ここに無い理由 (雛形では sign_in_failure) は弱い X。既定を持たない (雛形が [waf_block, probe] を書く)
	StrongIPReasons []string `yaml:"strong_ip_reasons"`
	// Anonymous は、匿名のネットワークの出口 (ip_ranges の tor_exit) を強い X にするか (ADR 0107 の 2 節)。false なら弱い X。判定だけ。既定を持たない (雛形が true を書く)
	Anonymous bool `yaml:"anonymous"`
	// PassedExempt は、その状態の利用者がその入口に来て通っても passed に数えない規則 (ADR 0105)。既定は空 (ADR 0014)。収集の条件。
	// 凍結 (suspended など) の利用者にも、アプリが壊れないよう少数の入口 (サインアウト、版の確認など) を通す作りのため。
	PassedExempt []PassedExempt `yaml:"passed_exempt"`
}

// PassedExempt は passed_exempt の規則 1 つ (ADR 0105)。
//
// 決定 (ADR 0105):
//   - path は正規表現でなく glob (endpoint_abuse.paths と同じ書き方。`*` は 1 区間、`**` は 0 区間以上、`:id` は数字か UUID の区間)。
//     照合は Logs Insights の中で行うので、Insights と Go で同じ意味になる正規表現に arata が変える。全体一致で、問い合わせ (?…) と # の後は見ない
//   - method は必須で 1 つ (省略で全メソッドにしない。GET の版の確認を除いたつもりで、同じパスへの POST まで除かないため)
//   - states は必須で、states の部分集合 (ignore_states とどちらにも無い状態は、もともと passed を数えない)
type PassedExempt struct {
	States []string `yaml:"states"`
	Method string   `yaml:"method"`
	Path   string   `yaml:"path"`
}

// MaxPassedExempt は passed_exempt の規則の数の上限 (クエリ A の長さと、Insights の concat の引数の上限 10 個のため)。
const MaxPassedExempt = 10

var (
	exemptMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)
	// exemptPath は path に書ける文字 (glob の * と :id を含む)。空白・引用符・? と # (問い合わせとフラグメントは照合で見ない)・正規表現の記号は書けない。
	exemptPath = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
)

func (e PassedExempt) validate(u UserInactiveAccess) error {
	if len(e.States) == 0 {
		return fmt.Errorf("states is required (the states whose users the app still serves at this entry)")
	}
	for _, s := range e.States {
		if !containsString(u.States, s) {
			return fmt.Errorf("states: %q is not in states (%v)", s, u.States)
		}
	}
	if e.Method == "" {
		return fmt.Errorf("method is required (write one rule per method)")
	}
	if !exemptMethod.MatchString(e.Method) {
		return fmt.Errorf("method %q must be an upper-case HTTP method (e.g. GET)", e.Method)
	}
	switch {
	case strings.HasPrefix(e.Path, "^") || strings.HasSuffix(e.Path, "$"):
		return fmt.Errorf("path %q must be a glob like endpoint_abuse.paths, not a regular expression (it always matches the whole path; drop ^ and $)", e.Path)
	case e.Path == "" || e.Path[0] != '/':
		return fmt.Errorf("path %q must start with /", e.Path)
	case strings.ContainsAny(e.Path, "?#"):
		return fmt.Errorf("path %q must not contain a query (?…) or #: they are ignored when matching", e.Path)
	case !exemptPath.MatchString(e.Path):
		return fmt.Errorf("path %q must be a glob like endpoint_abuse.paths (* is one segment, ** is zero or more, :id is digits or a UUID), not a regular expression", e.Path)
	}
	return nil
}

// StrongIPReason は怪しい IP の一覧の理由 r が強い X の理由か (ADR 0107)。
func (u UserInactiveAccess) StrongIPReason(r string) bool {
	return containsString(u.StrongIPReasons, r)
}

// ResetWindowDuration は reset_window の期間 (検証済みの前提。解釈できなければ 0)。
func (u UserInactiveAccess) ResetWindowDuration() time.Duration {
	d, _ := ParseDuration(u.ResetWindow)
	return d
}

// ReturnGapDays は return_gap の日数 (検証済みの前提。解釈できなければ 0)。
func (u UserInactiveAccess) ReturnGapDays() int {
	d, _ := ParseDuration(u.ReturnGap)
	return int(d / (24 * time.Hour))
}

// MaxResetWindow は reset_window の上限。
const MaxResetWindow = 24 * time.Hour

// MaxDormantDays は dormant_days の上限 (日)。
const MaxDormantDays = 365

// StateClass は state の値の扱い。
type StateClass int

const (
	// StateUnknown は states にも ignore_states にも無い値 (値ごと・日ごとに 1 つの medium)。
	StateUnknown StateClass = iota
	// StateWatched は states にある値。
	StateWatched
	// StateIgnored は ignore_states にある値。
	StateIgnored
)

// Covers はソース id で A を流すか。
func (u UserInactiveAccess) Covers(id string) bool { return containsString(u.Sources, id) }

// StateClass は state の値の扱いを返す。
func (u UserInactiveAccess) StateClass(state string) StateClass {
	switch {
	case containsString(u.States, state):
		return StateWatched
	case containsString(u.IgnoreStates, state):
		return StateIgnored
	}
	return StateUnknown
}

// stateValue は states・ignore_states に書ける値 (arata が state として数える値と同じ形。active は state なし)。
var stateValue = regexp.MustCompile(`^[a-z_]{1,32}$`)

func (u UserInactiveAccess) validate() error {
	seen := map[string]string{}
	for _, l := range []struct {
		name   string
		values []string
	}{{"states", u.States}, {"ignore_states", u.IgnoreStates}} {
		for _, v := range l.values {
			if !stateValue.MatchString(v) || v == "active" {
				return fmt.Errorf("%s: %q must be lowercase letters and _ (at most 32), and not \"active\" (state=active is read as no state)", l.name, v)
			}
			if prev, ok := seen[v]; ok {
				if prev == l.name {
					return fmt.Errorf("%s: %q is listed twice", l.name, v)
				}
				return fmt.Errorf("%q is in both states and ignore_states", v)
			}
			seen[v] = l.name
		}
	}
	if u.DormantDays < 1 || u.DormantDays > MaxDormantDays {
		return fmt.Errorf("dormant_days must be 1 to %d (got %d)", MaxDormantDays, u.DormantDays)
	}
	if w, err := ParseDuration(u.ResetWindow); err != nil || w < 5*time.Minute || w > MaxResetWindow || w%time.Minute != 0 {
		return fmt.Errorf("reset_window %q must be whole minutes between 5m and 24h (e.g. 1h)", u.ResetWindow)
	}
	if g, err := ParseDuration(u.ReturnGap); err != nil || g < 24*time.Hour || g%(24*time.Hour) != 0 || int(g/(24*time.Hour)) > u.DormantDays {
		return fmt.Errorf("return_gap %q must be whole days between 1d and dormant_days (%d) (the last activity is known by the day)", u.ReturnGap, u.DormantDays)
	}
	if len(u.PassedExempt) > MaxPassedExempt {
		return fmt.Errorf("passed_exempt: at most %d rules (got %d)", MaxPassedExempt, len(u.PassedExempt))
	}
	rules := map[string]bool{}
	for i, e := range u.PassedExempt {
		if err := e.validate(u); err != nil {
			return fmt.Errorf("passed_exempt[%d]: %w", i, err)
		}
		k := strings.Join(e.States, ",") + " " + e.Method + " " + e.Path
		if rules[k] {
			return fmt.Errorf("passed_exempt[%d]: the same rule is listed twice", i)
		}
		rules[k] = true
	}
	if len(u.Sources) > 0 && len(u.States) == 0 {
		return fmt.Errorf("states is required with sources: the states your app writes for users who must not be served (e.g. [withdrawn, suspended, deleted])")
	}
	return nil
}

// validateSuspectIPReasons は user_inactive_access.suspect_ip_reasons が ip_list.reasons に書いた理由かを確かめる (書いていない理由では一覧に載らない)。
func (c *Config) validateSuspectIPReasons() error {
	var written []string
	if c.IPList != nil {
		written = c.IPList.written()
	}
	for _, r := range c.Checks.UserInactiveAccess.SuspectIPReasons {
		if !containsString(written, r) {
			return fmt.Errorf("config: checks.user_inactive_access.suspect_ip_reasons: %q is not a reason written in ip_list.reasons (%v)", r, written)
		}
	}
	// strong_ip_reasons は suspect_ip_reasons の部分集合 (ADR 0107。X に使わない理由を強くしても何も起きない)
	for _, r := range c.Checks.UserInactiveAccess.StrongIPReasons {
		if !containsString(c.Checks.UserInactiveAccess.SuspectIPReasons, r) {
			return fmt.Errorf("config: checks.user_inactive_access.strong_ip_reasons: %q is not in suspect_ip_reasons (%v)", r, c.Checks.UserInactiveAccess.SuspectIPReasons)
		}
	}
	return nil
}

// validateUserLastSeen は retention.user_last_seen が日の単位で、dormant_days より短くないかを確かめる (ADR 0098 の 4 節)。
// 短いと、休眠の利用者の行が判定の前に消え、ふつうの利用者まで「記録なし」(休眠) になる。
func (c *Config) validateUserLastSeen() error {
	r := c.Retention
	if r.UserLastSeen%(24*time.Hour) != 0 {
		return fmt.Errorf("config: retention.user_last_seen must be whole days (got %q)", r.UserLastSeenRaw)
	}
	if d := c.Checks.UserInactiveAccess.DormantDays; r.UserLastSeen < time.Duration(d)*24*time.Hour {
		return fmt.Errorf("config: retention.user_last_seen (%s) must not be shorter than checks.user_inactive_access.dormant_days (%d) (the last-seen days are needed to tell dormant users; ADR 0098)", r.UserLastSeenRaw, d)
	}
	return nil
}

// validateIPUserDays は retention.ip_user_days を確かめる (ADR 0099 の 7 節)。止める案の根拠は評価する日の前の BlockHintDays 日なので、
// その日を足した長さより短くできない。
func (c *Config) validateIPUserDays() error {
	r := c.Retention
	if r.IPUserDays%(24*time.Hour) != 0 {
		return fmt.Errorf("config: retention.ip_user_days must be whole days (got %q)", r.IPUserDaysRaw)
	}
	if r.IPUserDays < time.Duration(BlockHintDays+1)*24*time.Hour {
		return fmt.Errorf("config: retention.ip_user_days (%s) must be at least %dd (block_hint reads the %d days before the evaluated day; ADR 0099)", r.IPUserDaysRaw, BlockHintDays+1, BlockHintDays)
	}
	return nil
}

// validateInactiveSources は user_inactive_access.sources・user_multi_source.sources・trap_hit.sources・signup_burst.sources が、A を流せる request_lines のソースかを確かめる。
func (c *Config) validateInactiveSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	check := func(name string, ids []string, ok func(Source) error) error {
		seen := map[string]bool{}
		for _, id := range ids {
			if seen[id] {
				return fmt.Errorf("%s: sources: %q is listed twice", name, id)
			}
			seen[id] = true
			s, found := byID[id]
			if !found {
				return fmt.Errorf("%s: sources: source %q is not defined", name, id)
			}
			if s.Kind != KindCloudWatchLogs || s.Format != FormatRequestLines || s.UserIDFrom() == UserIDFromNone {
				return fmt.Errorf("%s: sources: source %q must be a cloudwatch-logs request_lines source with request.user_id", name, id)
			}
			if err := ok(s); err != nil {
				return fmt.Errorf("%s: sources: source %q %w", name, id, err)
			}
		}
		return nil
	}
	err := check("user_inactive_access", c.Checks.UserInactiveAccess.Sources, func(s Source) error {
		if g, _ := s.Request.UserGroups(); !containsString(g, "user_state") {
			return fmt.Errorf("does not capture user_state in request.user_id.regex (add (?: state=(?P<user_state>[a-z_]{1,32}))?)")
		}
		// 通った要求 (2xx、GET・HEAD 以外の 3xx) を見分けるのに、メソッドとステータスが要る
		for _, f := range []string{"method", "status"} {
			if !s.extractsField(f) {
				return fmt.Errorf("does not extract %s (a request passed when it got 2xx, or 3xx for a method other than GET and HEAD)", f)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// user_multi_source は A の利用者の行 (state を読む設定でだけ、ふつうの利用者も行になる) と送り元を使う (ADR 0099 の 1 節)
	err = check("user_multi_source", c.Checks.UserMultiSource.Sources, func(s Source) error {
		if g, _ := s.Request.UserGroups(); !containsString(g, "user_state") {
			return fmt.Errorf("does not capture user_state in request.user_id.regex (query A has user rows only then; add (?: state=(?P<user_state>[a-z_]{1,32}))?)")
		}
		for _, f := range []string{"ip", "method", "status"} {
			if !s.extractsField(f) {
				return fmt.Errorf("does not extract %s", f)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// trap_hit は罠の行と、同じ要求の送り元を A で読む (ADR 0106 の 1 節)
	err = check("trap_hit", c.Checks.TrapHit.Sources, func(s Source) error {
		if s.Request.Trap == nil {
			return fmt.Errorf("has no request.trap (trap_hit.sources reads the trap lines)")
		}
		if !s.extractsField("ip") {
			return fmt.Errorf("does not extract ip")
		}
		return nil
	})
	if err != nil {
		return err
	}
	sb := c.Checks.SignupBurst
	return check("signup_burst", sb.Sources, func(s Source) error {
		if s.Request.Signup == nil {
			return fmt.Errorf("has no request.signup (signup_burst.sources counts the signup lines; use path_sources to count by path and status)")
		}
		if sb.CountsPaths(s.ID) {
			return fmt.Errorf("is in both sources and path_sources (the same sign-ups would be counted twice)")
		}
		if !s.extractsField("ip") {
			return fmt.Errorf("does not extract ip")
		}
		return nil
	})
}

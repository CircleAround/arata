package config

import (
	"fmt"
	"regexp"
	"time"
)

// UserInactiveAccess は user_inactive_access (有効でない利用者の身元で来た要求。ADR 0098 の 2 節) の設定。
//
// 決定 (ADR 0098 の実装の 2 段目):
//   - 2 段目で見るのは印 S (state が states にある actor の付いた要求) だけ。3 段目の前半で D (休眠。dormant_days と user_last_seen) を足す。
//     R・N・X と、その設定 (reset_window・return_gap・suspect_ip_list・cloud_ranges) は 3 段目の後半で足す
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
}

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
	if len(u.Sources) > 0 && len(u.States) == 0 {
		return fmt.Errorf("states is required with sources: the states your app writes for users who must not be served (e.g. [withdrawn, suspended, deleted])")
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

// validateInactiveSources は user_inactive_access.sources と signup_burst.sources が、A を流せる request_lines のソースかを確かめる。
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

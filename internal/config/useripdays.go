package config

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// DefaultUserIPDays は retention.user_ip_days を書かないときの日数 (設定が要る日数のほうが長ければ、そちら)。
const DefaultUserIPDays = 15

// partsSlackDays は、収集が読み始める日より前の時の部品を使う日数 (日の値を前の日から作り直し、さらに前の日の行を見る。PutPart の消し方と同じ幅)。
const partsSlackDays = 3

// UserIPNeed は、利用者の ID と IP の組 (ADR 0131) が要る日数と、それを決めた設定。
type UserIPNeed struct {
	Days int
	// Reason は決めた設定 (どのプロファイルのどの値か)。組を読むチェックが無ければ空。
	Reason string
}

// userIPReaders は組を読むチェックと、その設定で組を読むか (読むソースが無いチェックのために延ばさない)。
var userIPReaders = map[string]func(Checks) bool{
	"user_multi_source":    func(c Checks) bool { return len(c.UserMultiSource.Sources) > 0 },
	"user_inactive_access": func(c Checks) bool { return len(c.UserInactiveAccess.Sources) > 0 },
	"signup_burst":         func(c Checks) bool { return len(c.SignupBurst.Sources) > 0 },
	"trap_hit":             func(c Checks) bool { return len(c.TrapHit.Sources) > 0 },
	"client_mismatch":      func(c Checks) bool { return len(c.ClientMismatch.Sources) > 0 && len(c.UserMultiSource.Sources) > 0 },
	"signup_waf_risk":      func(c Checks) bool { return c.SignupWAFRisk.Enabled() && len(c.SignupWAF.Sources) > 0 },
	"login_waf_risk":       func(c Checks) bool { return c.LoginWAFRisk.Enabled() && len(c.SignupWAF.Sources) > 0 },
	"login_followup":       func(c Checks) bool { return c.LoginFollowup.Enabled() },
	"user_watch":           func(c Checks) bool { return c.UserWatch.CountsWAF() && len(c.SignupWAF.Sources) > 0 },
	"new_account_activity": func(c Checks) bool { return c.NewAccountActivity.Enabled() },
	"action_surge":         func(c Checks) bool { return c.ActionSurge.Enabled() },
	"user_id_enumeration": func(c Checks) bool {
		return c.UserIDEnumeration.Hourly.ReadsSignups() || c.UserIDEnumeration.CountsQueryIDs()
	},
}

// lookbackDays は、窓が d の run の評価がさかのぼる日数 (d を日に切り上げたもの)。
func lookbackDays(d time.Duration) int { return int((d + 24*time.Hour - 1) / (24 * time.Hour)) }

// UserIPNeed は、組を読むチェックの入ったプロファイルが要る日数の最大 (ADR 0131)。
//
// 日数は、max(window, max_catchup) に最大の ingest_delay (run の再走査の幅) を足して日に切り上げ、前の日の 1 日を足したもの。signup_waf_risk はさらに、
// 登録の後の動きを見る follow_days − 1 日を、user_id_enumeration の新しい利用者の線 (ADR 0164) は new_user_within の日数を、user_inactive_access の取り合いの見方 (ADR 0150) は急増を比べる過去の日数 − 1 日を足す (窓の日から数えるので、前の日の 1 日と重なる)。
// 決定 (ADR 0147): 組を読むチェックはどれも hourly で、プロファイルの周期に依らず、再走査の始まりの日の前の日から読む (checks の hourlyDates)。
// login_waf_risk の日をまたぐ結び (ADR 0140) が読む前の日はこの 1 日で、重ねない。
// default-<周期> の書き方は、組を読むチェックを含むものとして数える (短く見積もらない)。
func (c *Config) UserIPNeed() UserIPNeed {
	var out UserIPNeed
	delay := c.MaxIngestDelay()
	for _, name := range c.ProfileNames() {
		p, cs := c.Profiles[name], c.ChecksFor(name)
		checks := make([]string, 0, len(userIPReaders))
		for k, reads := range userIPReaders {
			if reads(cs) && (containsString(p.Checks, k) || hasDefaultSet(p.Checks)) {
				checks = append(checks, k)
			}
		}
		sort.Strings(checks)
		for _, k := range checks {
			span, from := p.MaxCatchup, "max_catchup"
			if p.Window > span {
				span, from = p.Window, "window"
			}
			reason := fmt.Sprintf("profile %s: %s %dd", name, from, lookbackDays(span))
			if delay > 0 {
				reason += fmt.Sprintf(" + ingest_delay %s (%dd)", shortDuration(delay), lookbackDays(span+delay))
			}
			n := UserIPNeed{Days: lookbackDays(span+delay) + 1, Reason: reason + " + previous day 1d"}
			if follow := cs.SignupWAFRisk.FollowDays; k == "signup_waf_risk" && follow > 1 {
				n.Days += follow - 1
				n.Reason += fmt.Sprintf(" + signup_waf_risk.follow_days %d - 1", follow)
			}
			// 新しい利用者の線は、評価する日の new_user_within 前までの登録を読む (ADR 0164)
			if k == "user_id_enumeration" && cs.UserIDEnumeration.Hourly.ReadsSignups() {
				within := lookbackDays(cs.UserIDEnumeration.Hourly.NewUserWithinDuration())
				n.Days += within
				n.Reason += fmt.Sprintf(" + user_id_enumeration.hourly.new_user_within %dd", within)
			}
			// no_link・update_repeat の急増は、過去の日の再設定の送り元から数え直す (ADR 0150)
			if ct := cs.UserInactiveAccess.Contention; k == "user_inactive_access" && ct.Enabled() && cs.UserInactiveAccess.Flow.Enabled() {
				n.Days += ct.SurgeBaselineDays - 1
				n.Reason += fmt.Sprintf(" + user_inactive_access.contention.surge_baseline_days %d - 1", ct.SurgeBaselineDays)
			}
			// 続きの始まりを、評価する日の 7 日前まで探す (ADR 0170)
			if k == "action_surge" {
				n.Days += ActionSurgeLookDays
				n.Reason += fmt.Sprintf(" + action_surge %d days back", ActionSurgeLookDays)
			}
			// 前の日に届いた件の順は、そのさらに前の日の登録まで読まないと決まらない (ADR 0174)
			if k == "new_account_activity" {
				n.Days++
				n.Reason += " + new_account_activity 1 day back"
			}
			if n.Days > out.Days {
				out = n
			}
		}
	}
	return out
}

// shortDuration は d の末尾の 0 の単位を省いた形 (5m0s → 5m、2h0m0s → 2h)。
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func hasDefaultSet(checks []string) bool {
	for _, k := range checks {
		if strings.HasPrefix(k, "default-") {
			return true
		}
	}
	return false
}

// resolveUserIPDays は retention.user_ip_days を決める。書かなければ 15 日か要る日数の長いほう、書いた値が要る日数より短ければ誤り。
func (c *Config) resolveUserIPDays() error {
	need := c.UserIPNeed()
	r := &c.Retention
	if r.UserIPDaysRaw == "" {
		n := max(DefaultUserIPDays, need.Days)
		r.UserIPDays = time.Duration(n) * 24 * time.Hour
		r.UserIPDaysRaw = fmt.Sprintf("%dd", n)
		if n > DefaultUserIPDays {
			r.UserIPExtended = need.Reason
		}
		return nil
	}
	d, err := ParseDuration(r.UserIPDaysRaw)
	if err != nil {
		return fmt.Errorf("config: retention.user_ip_days %q: %w", r.UserIPDaysRaw, err)
	}
	if d <= 0 || d%(24*time.Hour) != 0 {
		return fmt.Errorf("config: retention.user_ip_days must be whole days (got %q)", r.UserIPDaysRaw)
	}
	if d < time.Duration(need.Days)*24*time.Hour {
		return fmt.Errorf("config: retention.user_ip_days (%s) must be at least %dd (%s): the checks that read user ID x IP pairs look back that far; ADR 0131", r.UserIPDaysRaw, need.Days, need.Reason)
	}
	r.UserIPDays = d
	return nil
}

// UserIPKeepDays は組を残す日数 (retention.user_ip_days)。
func (r Retention) UserIPKeepDays() int { return int(r.UserIPDays / (24 * time.Hour)) }

// UserIPPartsDays は、生の行に組の入る時の部品を残す日数の上限。
// 決定 (ADR 0131): 組の期限と同じにするが、どのプロファイルの追いつきもまだ読む部品 (と、その前の日) は消さない。
// ふだんは収集がもっと早く (3 日で) 消す。これは、設定から外したソースの部品が残り続けないための上限。
func (c *Config) UserIPPartsDays() int {
	n := c.Retention.UserIPKeepDays()
	for _, p := range c.Profiles {
		n = max(n, lookbackDays(max(p.Window, p.MaxCatchup))+partsSlackDays)
	}
	return n
}

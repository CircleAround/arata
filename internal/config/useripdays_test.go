package config

import (
	"strings"
	"testing"
	"time"
)

// retention.user_ip_days (利用者の ID と IP の組。ADR 0131)。値はすべて架空。

func userIPConfig() *Config {
	c := &Config{Checks: DefaultChecks(), Profiles: map[string]Profile{
		"hourly": {Window: time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit", "signup_waf_risk"}},
		"weekly": {Window: 60 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"root_usage"}}, // 組を読まない
	}}
	c.Checks.TrapHit.Sources = []string{"web"}
	c.Checks.SignupWAF.Sources = []string{"waf"}
	return c
}

func TestUserIPNeed(t *testing.T) {
	enable := func(c *Config, follow int) {
		c.Checks.SignupWAFRisk.Labels = []string{"awswaf:managed:aws:acfp:example"}
		c.Checks.SignupWAFRisk.FollowDays = follow
	}
	surge := func(c *Config, days int, flow bool) {
		u := &c.Checks.UserInactiveAccess
		u.Sources, u.Contention = []string{"web"}, ResetContention{IPv4Prefix: 16, IPv6Prefix: 48, SurgeBaselineDays: days, SurgeMinBaselineDays: 1, SurgeFactor: 3, SurgeMin: 5}
		if flow {
			u.Flow = ResetFlow{Sources: []string{"web"}}
		}
		c.Profiles["hourly"] = Profile{Window: time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"user_inactive_access"}}
	}
	watch := func(c *Config, waf bool) {
		c.Checks.UserWatch.Users = []UserWatchUser{{User: "admin:1001", MaxRequests: 100}}
		if waf {
			c.Checks.UserWatch.WAFActions = []UserWatchWAFAction{{Name: "deletes"}}
		}
		c.Profiles["monthly"] = Profile{Window: 30 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"user_watch"}}
	}
	for _, tc := range []struct {
		name   string
		edit   func(*Config)
		need   int
		keep   int
		reason string // 延ばした理由に含む言葉 (空なら延ばさない)
	}{
		{"既定", func(*Config) {}, 8, 15, ""},
		{"follow_days 3", func(c *Config) { enable(c, 3) }, 10, 15, ""},
		{"follow_days 8 (ちょうど 15 日)", func(c *Config) { enable(c, 8) }, 15, 15, ""},
		{"follow_days 9 (15 日を超える)", func(c *Config) { enable(c, 9) }, 16, 16, "follow_days 9 - 1"},
		{"follow_days 14", func(c *Config) { enable(c, 14) }, 21, 21, "profile hourly: max_catchup 7d + previous day 1d + signup_waf_risk.follow_days 14 - 1"},
		// 取り合いの見方 (ADR 0150) は、窓の日から急増の過去の日数だけ遡る (前の日の 1 日と重なる)
		{"contention の急増 (ちょうど 15 日)", func(c *Config) { surge(c, 8, true) }, 15, 15, ""},
		{"contention の急増 (15 日を超える)", func(c *Config) { surge(c, 14, true) }, 21, 21, "previous day 1d + user_inactive_access.contention.surge_baseline_days 14 - 1"},
		{"contention だけで flow が無ければ数え直さない", func(c *Config) { surge(c, 14, false) }, 8, 15, ""},
		{"長い窓", func(c *Config) {
			c.Profiles["monthly"] = Profile{Window: 30 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 31, 31, "profile monthly: window 30d + previous day 1d"},
		{"default-* は読むものとして数える", func(c *Config) {
			c.Profiles["monthly"] = Profile{Window: 30 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"default-hourly"}}
		}, 31, 31, "profile monthly"},
		{"日に足りない端数は切り上げる", func(c *Config) {
			c.Profiles["hourly"] = Profile{Window: 16*24*time.Hour + time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 18, 18, "window 17d"},
		{"読むソースが無い", func(c *Config) {
			c.Checks.TrapHit.Sources = nil
			c.Profiles["monthly"] = Profile{Window: 30 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 0, 15, ""},

		// 周期が 1 日のプロファイルでも、組を読むチェックは前の日を読む (ADR 0147)
		{"周期が 1 日のプロファイルも前の日を足す", func(c *Config) {
			c.Profiles["daily"] = Profile{Window: 24 * time.Hour, MaxCatchup: 20 * 24 * time.Hour, Checks: []string{"trap_hit"}}
		}, 21, 21, "profile daily: max_catchup 20d + previous day 1d"},
		{"login_waf_risk の前の日は重ねない", func(c *Config) {
			c.Checks.LoginWAFRisk.LoginPaths, c.Checks.LoginWAFRisk.Labels = []string{"/login"}, []string{"awswaf:managed:aws:atp:example"}
			c.Profiles["hourly"] = Profile{Window: time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"login_waf_risk"}}
		}, 8, 15, ""},

		// ingest_delay (再走査の始まりが前の日に入りうる)。最大は全部のソースから (run の再走査と同じ)
		{"ingest_delay で日をまたぐ", func(c *Config) {
			c.Sources = []Source{{ID: "web", IngestDelay: 5 * time.Minute}, {ID: "waf"}}
		}, 9, 15, ""},
		{"ingest_delay を足しても日をまたがない", func(c *Config) {
			c.Sources = []Source{{ID: "web", IngestDelay: 5 * time.Minute}}
			c.Profiles["monthly"] = Profile{Window: 30*24*time.Hour - time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 31, 31, "window 30d + ingest_delay 5m (30d) + previous day 1d"},
		{"ingest_delay でちょうど日の境目", func(c *Config) {
			c.Sources = []Source{{ID: "web", IngestDelay: time.Hour}}
			c.Profiles["monthly"] = Profile{Window: 30*24*time.Hour - time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 31, 31, "ingest_delay 1h (30d)"},
		{"ingest_delay の最大で数える", func(c *Config) {
			c.Sources = []Source{{ID: "web", IngestDelay: 5 * time.Minute}, {ID: "trail", IngestDelay: 2 * time.Hour}}
			c.Profiles["monthly"] = Profile{Window: 30*24*time.Hour - time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 32, 32, "ingest_delay 2h (31d)"},

		// user_watch は waf_actions を書いたときだけ組を読む (ADR 0146)
		{"user_watch の waf_actions", func(c *Config) { watch(c, true) }, 31, 31, "profile monthly: window 30d + previous day 1d"},
		{"user_watch の waf_actions が無い", func(c *Config) { watch(c, false) }, 8, 15, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := userIPConfig()
			tc.edit(c)
			if n := c.UserIPNeed(); n.Days != tc.need {
				t.Fatalf("要る日数 %d (%s)、want %d", n.Days, n.Reason, tc.need)
			}
			if err := c.resolveUserIPDays(); err != nil {
				t.Fatal(err)
			}
			if c.Retention.UserIPKeepDays() != tc.keep || (tc.reason == "") != (c.Retention.UserIPExtended == "") || !strings.Contains(c.Retention.UserIPExtended, tc.reason) {
				t.Fatalf("%d 日 (%q)、want %d 日 (%q)", c.Retention.UserIPKeepDays(), c.Retention.UserIPExtended, tc.keep, tc.reason)
			}
			// 書いた値は、要る日数ちょうどは通り、1 日短いと誤り
			if tc.need > 0 {
				for d, ok := range map[int]bool{tc.need: true, tc.need - 1: false} {
					c.Retention = Retention{UserIPDaysRaw: (time.Duration(d) * 24 * time.Hour).String()}
					if err := c.resolveUserIPDays(); (err == nil) != ok {
						t.Fatalf("user_ip_days %d 日: %v", d, err)
					}
				}
			}
		})
	}
}

func TestUserIPDaysConfig(t *testing.T) {
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Retention.UserIPDaysRaw != "15d" || cfg.Retention.UserIPKeepDays() != 15 || cfg.Retention.UserIPExtended != "" {
		t.Fatalf("%+v", cfg.Retention)
	}
	if cfg, err = Load(write(t, logsSource(railsRequest+actorStateBlock)+"retention:\n  user_ip_days: 20d\n")); err != nil || cfg.Retention.UserIPKeepDays() != 20 {
		t.Fatalf("%v %v", cfg, err)
	}
	for _, v := range []string{"400h", "0d", "-3d", "abc"} {
		if _, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"retention:\n  user_ip_days: "+v+"\n")); err == nil || !strings.Contains(err.Error(), "user_ip_days") {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// 時の部品の上限は、どのプロファイルの追いつきが読む範囲 (とその前の 3 日) より短くならない。
func TestUserIPPartsDays(t *testing.T) {
	c := userIPConfig()
	if err := c.resolveUserIPDays(); err != nil {
		t.Fatal(err)
	}
	if n := c.UserIPPartsDays(); n != 63 { // weekly の窓 60 日 + 3 日
		t.Fatalf("%d", n)
	}
	delete(c.Profiles, "weekly")
	if n := c.UserIPPartsDays(); n != 15 {
		t.Fatalf("%d", n)
	}
}

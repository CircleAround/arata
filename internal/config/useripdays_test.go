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
	for _, tc := range []struct {
		name   string
		edit   func(*Config)
		need   int
		keep   int
		reason string // 延ばした理由に含む言葉 (空なら延ばさない)
	}{
		{"既定", func(*Config) {}, 7, 15, ""},
		{"follow_days 3", func(c *Config) { enable(c, 3) }, 9, 15, ""},
		{"follow_days 9 (ちょうど 15 日)", func(c *Config) { enable(c, 9) }, 15, 15, ""},
		{"follow_days 14", func(c *Config) { enable(c, 14) }, 20, 20, "profile hourly: max_catchup 7d + signup_waf_risk.follow_days 14 - 1"},
		{"長い窓", func(c *Config) {
			c.Profiles["monthly"] = Profile{Window: 30 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 30, 30, "profile monthly: window 30d"},
		{"default-* は読むものとして数える", func(c *Config) {
			c.Profiles["monthly"] = Profile{Window: 30 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"default-hourly"}}
		}, 30, 30, "profile monthly"},
		{"日に足りない端数は切り上げる", func(c *Config) {
			c.Profiles["hourly"] = Profile{Window: 16*24*time.Hour + time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 17, 17, "window 17d"},
		{"読むソースが無い", func(c *Config) {
			c.Checks.TrapHit.Sources = nil
			c.Profiles["monthly"] = Profile{Window: 30 * 24 * time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"trap_hit"}}
		}, 0, 15, ""},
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

package config

import (
	"strings"
	"testing"
	"time"
)

// user_id_enumeration.hourly (ADR 0164 の 1 節)。値はすべて架空。暗黙の既定を持たない (ADR 0014)。

func TestUserIDHourlyUnset(t *testing.T) {
	cfg, err := Load(write(t, userChecksConfig("  user_id_enumeration:\n    sources: [web]\n")))
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Checks.UserIDEnumeration.Hourly
	if !h.IsZero() || h.Enabled() || h.ReadsSignups() || cfg.Checks.CountsSignupIDs("web") {
		t.Fatalf("書いていないのに毎時の判定をする: %+v", h)
	}
}

func hourlyConfig(signup bool, sources, hourly string) string {
	app := railsRequest + userBlock("app_line", actorRegex)
	checks := "  user_id_enumeration:\n    sources: [web]\n    hourly: " + hourly + "\n"
	if signup {
		app += signupLineBlock
	}
	if sources != "" {
		checks += "  signup_burst:\n    sources: " + sources + "\n"
	}
	return logsSource(app+pathIDsBlock) + "checks:\n" + checks
}

func TestUserIDHourlyLoad(t *testing.T) {
	cfg, err := Load(write(t, hourlyConfig(false, "", "{ min_distinct: 40 }")))
	if err != nil {
		t.Fatal(err)
	}
	if h := cfg.Checks.UserIDEnumeration.Hourly; !h.Enabled() || h.ReadsSignups() || h.MinDistinct != 40 {
		t.Fatalf("%+v", h)
	}
	cfg, err = Load(write(t, hourlyConfig(true, "[web]", "{ min_distinct: 40, new_user_min_distinct: 15, new_user_within: 7d }")))
	if err != nil {
		t.Fatal(err)
	}
	if h := cfg.Checks.UserIDEnumeration.Hourly; !h.ReadsSignups() || h.NewUserWithinDuration() != 7*24*time.Hour || !cfg.Checks.CountsSignupIDs("web") || cfg.Checks.CountsSignupIDs("trail") {
		t.Fatalf("%+v", h)
	}
}

func TestUserIDHourlyInvalid(t *testing.T) {
	const both = "{ min_distinct: 40, new_user_min_distinct: 15, new_user_within: 7d }"
	for _, x := range []struct {
		name   string
		signup bool
		burst  string
		hourly string
		want   string
	}{
		{"min_distinct が無い", true, "[web]", "{ new_user_min_distinct: 15, new_user_within: 7d }", "min_distinct is required"},
		{"min_distinct が負", false, "", "{ min_distinct: -1 }", "min_distinct is required"},
		{"片方だけ (within が無い)", true, "[web]", "{ min_distinct: 40, new_user_min_distinct: 15 }", "together"},
		{"片方だけ (線が無い)", true, "[web]", "{ min_distinct: 40, new_user_within: 7d }", "together"},
		{"新しい利用者の線がふつうの線以上", true, "[web]", "{ min_distinct: 40, new_user_min_distinct: 40, new_user_within: 7d }", "less than min_distinct"},
		{"within が日の単位でない", true, "[web]", "{ min_distinct: 40, new_user_min_distinct: 15, new_user_within: 36h }", "whole days"},
		{"within が長い", true, "[web]", "{ min_distinct: 40, new_user_min_distinct: 15, new_user_within: 15d }", "whole days"},
		{"登録の行が無いソース", false, "", both, "request.signup"},
		{"登録を数えないソース", true, "", both, "signup_burst.sources"},
		{"2 段目の項目はまだ無い", false, "", "{ min_distinct: 40, query_ids: [] }", "query_ids"},
		{"型ごとの線は無い", false, "", "{ min_distinct: 40, endpoints: [] }", "endpoints"},
	} {
		if _, err := Load(write(t, hourlyConfig(x.signup, x.burst, x.hourly))); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: err = %v, want containing %q", x.name, err, x.want)
		}
	}
	body := logsSource("    format: nginx_access\n") + "checks:\n  user_id_enumeration:\n    hourly: { min_distinct: 40 }\n"
	if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "sources is empty") {
		t.Errorf("sources が空: %v", err)
	}
}

// 新しい利用者の線は登録の ID と時刻を読むので、その日数だけ組の保持が要る (ADR 0131)。
func TestUserIDHourlyUserIPNeed(t *testing.T) {
	c := userIPConfig()
	c.Profiles["hourly"] = Profile{Window: time.Hour, MaxCatchup: DefaultMaxCatchup, Checks: []string{"user_id_enumeration"}}
	c.Checks.UserIDEnumeration.Sources = []string{"web"}
	c.Checks.UserIDEnumeration.Hourly = UserIDHourly{MinDistinct: 40}
	if n := c.UserIPNeed(); n.Days != 0 {
		t.Fatalf("登録を読まないのに組が要る: %+v", n)
	}
	c.Checks.UserIDEnumeration.Hourly.NewUserMinDistinct, c.Checks.UserIDEnumeration.Hourly.NewUserWithin = 15, "9d"
	if n := c.UserIPNeed(); n.Days != 17 || !strings.Contains(n.Reason, "new_user_within 9d") {
		t.Fatalf("%+v", n)
	}
}

package config

import (
	"strings"
	"testing"
	"time"
)

// signup_burst.total_surge (登録の全体の急な増え。ADR 0176) の設定。値はすべて架空。
func TestSignupSurgeConfig(t *testing.T) {
	load := func(retention, burst, stop string) (*Config, error) {
		t.Helper()
		return Load(write(t, eps("")+retention+loginSources(loginUserRegex+newAccSignup)+"  signup_burst: { sources: [app]"+burst+" }\n"+stop))
	}
	const (
		good = ", total_surge: { window: 2h, factor: 2.5, min_count: 30 }"
		stop = "  login_signup_stop: { signup_sources: [app] }\n"
	)
	cfg, err := load("", good, stop)
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Checks.SignupBurst; s.TotalSurge.WindowDuration() != 2*time.Hour || s.TotalSurge.Factor != 2.5 || strings.Join(s.TotalSources, ",") != "app" {
		t.Errorf("%+v", s)
	}
	if cfg, err = load("", "", stop); err != nil || cfg.Checks.SignupBurst.TotalSurge != nil || len(cfg.Checks.SignupBurst.TotalSources) != 0 {
		t.Errorf("書かない時: %v %v", cfg, err)
	}
	if _, err = load("retention: { metrics: 30d }\n", good, stop); err != nil {
		t.Errorf("30 日で足りる: %v", err)
	}
	swap := func(a, b string) string { return strings.Replace(good, a, b, 1) }
	for _, x := range []struct{ name, retention, burst, stop, want string }{
		{"数を残していない", "", good, "", "login_signup_stop.signup_sources"},
		{"4 週を読めない保持期間", "retention: { metrics: 29d }\n", good, stop, "retention.metrics must be at least 30d"},
		{"窓が無い", "", swap("window: 2h, ", ""), stop, "window is required"},
		{"窓が時の単位でない", "", swap("2h", "90m"), stop, "window is required"},
		{"窓が短い", "", swap("2h", "30m"), stop, "window is required"},
		{"窓が長い", "", swap("2h", "25h"), stop, "window is required"},
		{"倍率が無い", "", swap("factor: 2.5, ", ""), stop, "factor is required"},
		{"倍率が 1", "", swap("2.5", "1"), stop, "factor is required"},
		{"下限が無い", "", swap(", min_count: 30", ""), stop, "min_count is required"},
		{"下限が 1", "", swap("min_count: 30", "min_count: 1"), stop, "min_count is required"},
		{"下限が端数", "", swap("min_count: 30", "min_count: 2.5"), stop, "min_count"},
	} {
		if _, err := load(x.retention, x.burst, x.stop); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want %q", x.name, err, x.want)
		}
	}
}

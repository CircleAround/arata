package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// signup_burst (ADR 0098 の 3 節。パスで数える形)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。
// 日の値は nginx と alb の 2 つのソース (同じ登録を両方が数えうる) から来る。

func signupConfig(sources ...string) config.SignupBurst {
	c := config.DefaultChecks().SignupBurst
	c.PathSources = sources
	c.Paths, c.Methods, c.SuccessStatuses = []string{"/users"}, []string{"POST"}, []int{201}
	return c
}

func putSignup(m metricSeed, date, source, ip string, max, count float64, at time.Time) {
	m.put(date, source, cwlogs.MetricSignupWindowMax, ip, max)
	m.put(date, source, cwlogs.MetricSignupCount, ip, count)
	m.put(date, source, cwlogs.MetricSignupWindowAt, ip, float64(at.Unix()))
}

func TestSignupBurst(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := func(d, h, min int) time.Time { return time.Date(2026, 10, d, h, min, 0, 0, time.UTC) }
	// 30 秒に 4 件 (窓 10 分の最大 4)。alb も同じ登録を数えた: 足さずに大きい方を取る
	putSignup(m, "2026-10-21", "nginx", "198.51.100.7", 4, 5, at(21, 2, 10))
	putSignup(m, "2026-10-21", "alb", "198.51.100.7", 4, 5, at(21, 2, 10))
	putSignup(m, "2026-10-20", "nginx", "198.51.100.7", 3, 3, at(20, 5, 0))  // 別の日の集中は別の finding
	putSignup(m, "2026-10-21", "nginx", "198.51.100.8", 2, 9, at(21, 3, 0))  // 下限 (3) 未満
	putSignup(m, "2026-10-21", "nginx", "203.0.113.5", 50, 50, at(21, 4, 0)) // source_ips は対象外
	putSignup(m, "2026-10-18", "nginx", "198.51.100.9", 9, 9, at(18, 4, 0))  // 窓の外 (hourly は窓の前の日 10-19 まで見る。ADR 0147)
	putSignup(m, "2026-10-21", "other", "198.51.100.10", 9, 9, at(21, 4, 0)) // path_sources に無いソース

	obs := evaluate(t, SignupBurst{Config: signupConfig("nginx", "alb")}, st, appAllowlist(t))
	if keysOf(obs) != "198.51.100.7|2026-10-20,198.51.100.7|2026-10-21" {
		t.Fatalf("obs: %v", obs)
	}
	o := obs["198.51.100.7|2026-10-21"]
	if o.Severity != High || o.Data["ip"] != "198.51.100.7" || o.Data["date"] != "2026-10-21" || o.Data["max_count"] != 4.0 || o.Data["count"] != 5.0 ||
		o.Data["window"] != "10m" || o.Data["min_count"] != 3.0 || o.Data["window_start"] != "2026-10-21T02:10:00Z" {
		t.Fatalf("%+v", o)
	}
	if !strings.Contains(o.Summary, "198.51.100.7") || !strings.Contains(o.Summary, "10m") || !strings.Contains(o.Summary, "4 件") {
		t.Fatalf("summary: %s", o.Summary)
	}
	if strings.Contains(o.Fingerprint, "4") {
		t.Fatalf("件数を fingerprint に入れない (増えるたびに changed にしない): %q", o.Fingerprint)
	}
}

func TestSignupBurstSharedSources(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	putSignup(m, "2026-10-21", "nginx", "198.51.100.20", 10, 40, at) // 試験の会場: 下限 15 未満
	putSignup(m, "2026-10-21", "nginx", "198.51.100.21", 16, 40, at) // 試験の会場でも 15 以上は出す
	obs := evaluate(t, SignupBurst{Config: signupConfig("nginx")}, st, sharedAllowlist(t))
	if keysOf(obs) != "198.51.100.21|2026-10-21" {
		t.Fatalf("obs: %v", obs)
	}
	o := obs["198.51.100.21|2026-10-21"]
	if o.Data["shared"] != true || o.Data["min_count"] != 15.0 || !strings.Contains(o.Summary, "shared_sources") {
		t.Fatalf("%+v", o)
	}
}

func TestSignupBurstDisabled(t *testing.T) {
	if r := (SignupBurst{Config: signupConfig()}).Disabled(); !strings.Contains(r, "path_sources") {
		t.Fatalf("path_sources が空なら読まない: %q", r)
	}
	if r := (SignupBurst{Config: signupConfig("nginx")}).Disabled(); r != "" {
		t.Fatalf("%q", r)
	}
}

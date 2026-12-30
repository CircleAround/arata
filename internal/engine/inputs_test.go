package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
)

// 材料の数 (ADR 0118 の 2 節): 走ったチェックのうち材料を数えられるものは coverage.inputs に出す。窓の終わりの日から遡って、
// 収集した日の材料が 7 日続けて 0 なら CHECK_NO_INPUT の WARN を 1 行 (profile・checks)。値はすべて架空。
func TestEvaluateInputs(t *testing.T) {
	h := newHarnessWith(t, "  - { id: alb, kind: cloudwatch-logs, log_group: prod-alb-access, format: alb_access }\n", loginEndpoint)
	e := h.open(t)
	ctx := context.Background()
	put := func(date, metric, key string, v float64) {
		t.Helper()
		if err := e.Store().UpsertMetric(ctx, record.Metric{Date: date, Source: "alb", From: record.KindHTTPAccess, Metric: metric, Key: key, Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	// h.now は 2026-10-21 09:00 UTC。窓 (24h) に重なる日は 10-20 と 10-21。10-15〜10-21 の 7 日を収集し、
	// sign-in の失敗は毎日ある。429 は 7 日とも 0。probe は 10-15 にだけある (続けて 0 は 6 日)
	for d := 15; d <= 21; d++ {
		day := time.Date(2026, 10, d, 0, 0, 0, 0, time.UTC).Format(record.DateLayout)
		put(day, cwlogs.MetricLinesTotal, "", 1000)
		put(day, cwlogs.MetricSignInFailures, "198.51.100.7", 2)
	}
	put("2026-10-15", cwlogs.MetricProbeHits, "198.51.100.9", 3)
	ev, err := e.Evaluate(ctx, "daily", collect.Window{From: h.now.Add(-24 * time.Hour), To: h.now}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, in := range ev.Inputs {
		b, _ := json.Marshal(in)
		got[in.Check] = string(b)
	}
	for check, want := range map[string]string{
		"login_bruteforce": `{"check":"login_bruteforce","metric":"sign_in_failures","count":4,"collected_days":2,"zero_days":0}`,
		"rate_limited_ip":  `{"check":"rate_limited_ip","metric":"rate_limited","count":0,"collected_days":2,"zero_days":7}`,
		"probe_paths":      `{"check":"probe_paths","metric":"probe_hits","count":0,"collected_days":2,"zero_days":6}`,
	} {
		if got[check] != want {
			t.Fatalf("%s: %s", check, got[check])
		}
	}
	if _, ok := got["endpoint_abuse"]; ok { // endpoints が空なので走らない (idle)。走らなかったチェックは数えない
		t.Fatalf("endpoint_abuse: %s", got["endpoint_abuse"])
	}
	var warns []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(h.stderr.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["code"] == CodeCheckNoInput {
			warns = append(warns, m)
		}
	}
	if len(warns) != 1 || warns[0]["level"] != "WARN" || warns[0]["profile"] != "daily" || len(warns[0]["checks"].([]any)) != 1 || warns[0]["checks"].([]any)[0] != "rate_limited_ip" {
		t.Fatalf("CHECK_NO_INPUT: %v", warns)
	}
}

// 収集した日が 7 日に満たない間 (導入の直後) と、収集していない日を挟んだときは、続けて 0 を数え切らないので WARN にしない。
func TestInputZeroDays(t *testing.T) {
	days := map[string]float64{"2026-10-21": 0, "2026-10-20": 0, "2026-10-19": 0, "2026-10-17": 0, "2026-10-16": 0, "2026-10-15": 0}
	if n := zeroDays(days, "2026-10-21"); n != 3 { // 10-18 は収集していない
		t.Fatalf("zero days: %d", n)
	}
	days["2026-10-18"] = 0
	if n := zeroDays(days, "2026-10-21"); n != 7 {
		t.Fatalf("zero days: %d", n)
	}
	days["2026-10-21"] = 1
	if n := zeroDays(days, "2026-10-21"); n != 0 {
		t.Fatalf("zero days: %d", n)
	}
}

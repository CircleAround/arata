package checks

import (
	"context"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// 材料の数 (ADR 0118 の 2 節)。アクセスログを収集した日 (lines_total のある日) ごとに、そのチェックの材料の日次集計の和を返す。
// 収集した日で材料が無ければ 0、収集していない日は入れない。値はすべて架空。
func TestInputs(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	for _, d := range []string{"2026-10-19", "2026-10-20", "2026-10-21"} {
		m.put(d, "alb", cwlogs.MetricLinesTotal, "", 1000)
	}
	m.put("2026-10-20", "alb", cwlogs.MetricRateLimited, "198.51.100.7", 30)
	m.put("2026-10-20", "alb", cwlogs.MetricRateLimited, "198.51.100.8", 5)
	m.put("2026-10-22", "alb", cwlogs.MetricRateLimited, "198.51.100.7", 9) // 収集していない日 (lines_total が無い) は入れない
	m.put("2026-10-21", "alb", cwlogs.MetricSignInFailures, "198.51.100.7", 4)
	m.put("2026-10-21", "alb", cwlogs.MetricProbeHits, "198.51.100.9", 2)
	m.put("2026-10-19", "alb", cwlogs.MetricEndpointCount, "signup|10:00", 7)
	m.put("2026-10-19", "alb", cwlogs.MetricEndpointCount, "signup|10:10", 3)
	ea := config.DefaultChecks().EndpointAbuse
	ea.Endpoints = []config.AbuseEndpoint{{Name: "signup", Paths: []string{"/signup"}}}
	for _, tc := range []struct {
		c      InputCounter
		metric string
		want   map[string]float64
	}{
		{RateLimitedIP{Config: rateConfig()}, cwlogs.MetricRateLimited, map[string]float64{"2026-10-19": 0, "2026-10-20": 35, "2026-10-21": 0}},
		{LoginBruteforce{Config: config.DefaultChecks().LoginBruteforce}, cwlogs.MetricSignInFailures, map[string]float64{"2026-10-19": 0, "2026-10-20": 0, "2026-10-21": 4}},
		{ProbePaths{Config: config.DefaultChecks().ProbePaths}, cwlogs.MetricProbeHits, map[string]float64{"2026-10-19": 0, "2026-10-20": 0, "2026-10-21": 2}},
		{EndpointAbuse{Config: ea}, cwlogs.MetricEndpointCount, map[string]float64{"2026-10-19": 10, "2026-10-20": 0, "2026-10-21": 0}},
	} {
		if tc.c.InputMetric() != tc.metric {
			t.Fatalf("%T: metric %q", tc.c, tc.c.InputMetric())
		}
		got, err := tc.c.Inputs(context.Background(), st, "2026-10-18", "2026-10-22")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%T: %v", tc.c, got)
		}
		for d, v := range tc.want {
			if n, ok := got[d]; !ok || n != v {
				t.Fatalf("%T %s: %v (all %v)", tc.c, d, n, got)
			}
		}
	}
}

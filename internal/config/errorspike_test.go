package config

import (
	"strings"
	"testing"
)

// endpoint_error_spike の設定 (ADR 0145 の 1 節)。値はすべて架空。

const errorSpike = `  endpoint_error_spike:
    error_statuses: [500, 502, 503, 504]
    alb_own_errors: true
    endpoints:
      - {use: login, min_count: 1, severity: high}
      - {use: app_api, severity: medium}
`

func TestEndpointErrorSpikeDefaults(t *testing.T) {
	c := DefaultChecks()
	d := c.EndpointErrorSpike
	if len(d.ErrorStatuses) != 0 || d.ALBOwnErrors || len(d.GroupOverrides) != 0 || c.CountsErrors("web") {
		t.Fatalf("書かなければ数えない: %+v", d)
	}
	if d.BaselineDays != 14 || d.MinBaselineDays != 7 || d.MinCount != 30 || d.BandFactor != 3 || d.MinSources != 20 || d.SourcesFactor != 3 ||
		d.MinDayCount != 100 || d.DayFactor != 2 || d.NewStatusMinCount != 5 || d.MergeMinGroups != 3 {
		t.Fatalf("既定: %+v", d)
	}
}

func TestEndpointErrorSpikeLoad(t *testing.T) {
	cfg, err := Load(write(t, logsSource("    format: alb_access\n")+"endpoints:\n"+deniedEP+"checks:\n"+deniedSpike+errorSpike))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Checks.CountsErrors("web") || cfg.Checks.CountsErrors("other") {
		t.Fatal("ソースは endpoint_denied_spike のもの")
	}
	o, ok := cfg.Checks.EndpointErrorSpike.Override("login")
	if !ok || o.MinCount != 1 || o.Severity != "high" {
		t.Fatalf("%+v %v", o, ok)
	}
	if _, ok := cfg.Checks.EndpointErrorSpike.Override("nope"); ok {
		t.Fatal("無い束")
	}
}

func TestEndpointErrorSpikeInvalid(t *testing.T) {
	const signupSection = "#signup\n"
	rep := func(old, new string) string { return deniedSpike + strings.Replace(errorSpike, old, new, 1) }
	for _, c := range []struct{ name, body, want string }{
		{"ソースと束が無い", errorSpike, "endpoint_denied_spike"},
		{"4xx", rep("[500, 502", "[499, 502"), "500-599"},
		{"600", rep("[500, 502", "[600, 502"), "500-599"},
		{"2 回", rep("[500, 502", "[502, 502"), "twice"},
		{"error_statuses の無い alb_own_errors", rep("    error_statuses: [500, 502, 503, 504]\n", ""), "alb_own_errors"},
		{"無い束の上書き", rep("use: login", "use: nope"), "nope"},
		{"同じ束を 2 回", rep("use: app_api", "use: login"), "twice"},
		{"何も上書きしない", rep(", min_count: 1, severity: high", ""), "min_count or severity"},
		{"上書きの重大度", rep("severity: high", "severity: critical"), "medium or high"},
		{"上書きの下限", rep("min_count: 1,", "min_count: -1,"), "min_count"},
		{"min_count", deniedSpike + errorSpike + "    min_count: -1\n", "min_count"},
		{"band_factor", deniedSpike + errorSpike + "    band_factor: -1\n", "band_factor"},
		{"min_baseline_days", deniedSpike + errorSpike + "    min_baseline_days: 20\n", "min_baseline_days"},
		{"new_status_min_count", deniedSpike + errorSpike + "    new_status_min_count: -1\n", "new_status_min_count"},
		{"merge_min_groups", deniedSpike + errorSpike + "    merge_min_groups: 1\n", "merge_min_groups"},
		{"保持が短い", deniedSpike + errorSpike + "    baseline_days: 20\nretention:\n  metrics: 35d\n", "endpoint_error_spike: retention.metrics"},
		{"登録の成功と重なる", signupSection + strings.Replace(signupPaths, "success_statuses: [201, 302]", "success_statuses: [201, 503]", 1) + deniedSpike + errorSpike, "503"},
	} {
		// 口の定義は、使う分だけを書く (どの検査からも使われない口は誤り)
		ep := ""
		if strings.Contains(c.body, deniedSpike) {
			ep = deniedEP
		}
		if body, ok := strings.CutPrefix(c.body, signupSection); ok {
			ep, c.body = signupEP+ep, body
		}
		_, err := Load(write(t, eps(ep)+logsSource("    format: nginx_access\n")+"checks:\n"+c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.name, c.want, err)
		}
	}
}

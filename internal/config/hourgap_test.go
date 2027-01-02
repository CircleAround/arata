package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// source_hour_gap (読んだ部品ごとの数の欠け。ADR 0162)。値はすべて架空。sources が空なら判定しない (ADR 0014)。

const hourGapHead = "name: a\nstore: dir:///tmp/x\naudit_account: none\nsources:\n" +
	"  - { id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, collect: hourly }\n" +
	"  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-prod, format: wafv2, collect: hourly }\n" +
	"  - { id: daily-web, kind: cloudwatch-logs, log_group: prod-nginx-access-2, format: nginx_access }\n" +
	"  - { id: trail, kind: cloudtrail-lookup }\n" +
	"profiles: { hourly: { window: 1h, min_severity: high, checks: [source_hour_gap] } }\n"

func TestSourceHourGapDefaults(t *testing.T) {
	d := DefaultChecks().SourceHourGap
	if len(d.Sources) != 0 || d.BaselineDays != 14 || d.WeekdayWeeks != 4 || d.MinWeekdayPoints != 2 || d.MinBaselineDays != 7 ||
		d.DropRatio != 0.3 || d.StopRatio != 0.05 || d.MinLines != 200 || d.HighAfter != "2h" || d.HighAfterDuration() != 2*time.Hour || d.Covers("web") {
		t.Fatalf("既定: %+v", d)
	}
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSourceHourGapLoad(t *testing.T) {
	// all は、材料のありうる cloudwatch-logs のソース (collect: hourly か request_lines) だけに広げる
	cfg, err := Load(write(t, hourGapHead+"checks: { source_hour_gap: { sources: all, high_after: 3h, min_lines: 50 } }\n"))
	if err != nil {
		t.Fatal(err)
	}
	g := cfg.Checks.SourceHourGap
	if fmt.Sprint([]string(g.Sources)) != "[web waf]" || g.HighAfterDuration() != 3*time.Hour || g.MinLines != 50 || !g.Covers("waf") || g.Covers("daily-web") {
		t.Fatalf("%+v", g)
	}
	if got := fmt.Sprint(cfg.HourGapNoMaterial()); got != "[daily-web]" {
		t.Fatalf("材料の無いソース: %s", got)
	}
	// 書かなければ何も見ない
	cfg, err = Load(write(t, hourGapHead))
	if err != nil || len(cfg.Checks.SourceHourGap.Sources) != 0 || len(cfg.HourGapNoMaterial()) != 0 {
		t.Fatalf("%v %+v", err, cfg.Checks.SourceHourGap)
	}
	for _, x := range []struct{ name, body, want string }{
		{"定義の無いソース", "sources: [nope]", "not defined"},
		{"同じソースが 2 つ", "sources: [web, web]", "twice"},
		{"cloudwatch-logs でない", "sources: [trail]", "cloudwatch-logs"},
		{"時ごとの数が無いソース", "sources: [daily-web]", "collect: hourly"},
		{"all をほかと混ぜる", "sources: [all, web]", "alone"},
		{"all でない語", "sources: every", "all"},
		{"drop_ratio", "sources: [web], drop_ratio: 1", "drop_ratio"},
		{"stop_ratio が drop_ratio 以上", "sources: [web], stop_ratio: 0.3", "stop_ratio"},
		{"baseline_days", "sources: [web], baseline_days: 6", "baseline_days"},
		{"min_baseline_days が baseline_days より大きい", "sources: [web], min_baseline_days: 15", "min_baseline_days"},
		{"min_weekday_points", "sources: [web], min_weekday_points: 5", "min_weekday_points"},
		{"min_lines", "sources: [web], min_lines: -1", "min_lines"},
		{"high_after の形", "sources: [web], high_after: soon", "high_after"},
		{"high_after が短い", "sources: [web], high_after: 30m", "high_after"},
		{"high_after が 15 分の倍数でない", "sources: [web], high_after: 100m", "high_after"},
		{"high_after が長い", "sources: [web], high_after: 49h", "high_after"},
		{"sources が空でも値は確かめる", "drop_ratio: 2", "drop_ratio"},
	} {
		if _, err := Load(write(t, hourGapHead+"checks: { source_hour_gap: { "+x.body+" } }\n")); err == nil || !strings.Contains(err.Error(), x.want) || !strings.Contains(err.Error(), "source_hour_gap") {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}

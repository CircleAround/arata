package config

import (
	"strings"
	"testing"
)

// source_volume_drop (ソースの日の量の急落。ADR 0109) の設定。値はすべて架空。
func TestSourceVolumeDrop(t *testing.T) {
	d := DefaultChecks().SourceVolumeDrop
	if len(d.Sources) != 0 || d.BaselineDays != 14 || d.WeekdayWeeks != 4 || d.MinWeekdayPoints != 2 || d.DropRatio != 0.3 || d.StopRatio != 0.05 || d.MinLines != 1000 {
		t.Fatalf("既定 (sources は空。ADR 0014): %+v", d)
	}
	vol := "  source_volume_drop:\n    sources: [web]\n"
	cfg, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+vol))
	if err != nil {
		t.Fatal(err)
	}
	if v := cfg.Checks.SourceVolumeDrop; !v.Covers("web") || v.Covers("trail") {
		t.Fatalf("sources: %+v", v)
	}
	for _, c := range []struct{ name, checks, want string }{
		{"知らないソース", "  source_volume_drop:\n    sources: [nope]\n", `source "nope" is not defined`},
		{"cloudwatch-logs でないソース", "  source_volume_drop:\n    sources: [trail]\n", "must be a cloudwatch-logs source"},
		{"同じソースを 2 度", "  source_volume_drop:\n    sources: [web, web]\n", "listed twice"},
		{"stop_ratio が drop_ratio 以上", vol + "    drop_ratio: 0.3\n    stop_ratio: 0.3\n", "stop_ratio"},
		{"drop_ratio が 1 以上", vol + "    drop_ratio: 1\n", "drop_ratio"},
		{"stop_ratio が負", vol + "    stop_ratio: -0.1\n", "stop_ratio"},
		{"baseline_days が 7 未満", vol + "    baseline_days: 6\n", "baseline_days"},
		{"weekday_weeks が 0 以下", vol + "    weekday_weeks: -1\n", "weekday_weeks"},
		{"min_weekday_points が weekday_weeks より多い", vol + "    min_weekday_points: 5\n", "min_weekday_points"},
		{"min_lines が負", vol + "    min_lines: -1\n", "min_lines"},
	} {
		_, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// 判定のパラメータは overrides で変えられる (sources は全部のチェックで共通の収集の条件の名前なので、変えられない)
	for _, k := range []string{"drop_ratio", "stop_ratio", "min_lines", "weekday_weeks", "min_weekday_points"} {
		if CollectionParams[k] {
			t.Errorf("%s は収集の条件ではない", k)
		}
	}
}

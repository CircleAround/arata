package config

import (
	"fmt"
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
		{"rise_ratio が 2 未満", vol + "    rise_ratio: 1.5\n", "rise_ratio"},
		{"rise_ratio が負", vol + "    rise_ratio: -5\n", "rise_ratio"},
		{"rise_ratio が上限より大きい", vol + "    rise_ratio: 1001\n", "rise_ratio"},
	} {
		_, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// 判定のパラメータは overrides で変えられる (sources は全部のチェックで共通の収集の条件の名前なので、変えられない)
	// 急増 (rise_ratio) は書かなければ見ない (0)。2〜1000 の倍率
	if d.RiseRatio != 0 {
		t.Fatalf("rise_ratio の既定は 0 (見ない): %v", d.RiseRatio)
	}
	if cfg, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+vol+"    rise_ratio: 5\n")); err != nil || cfg.Checks.SourceVolumeDrop.RiseRatio != 5 {
		t.Fatalf("rise_ratio: 5: %v", err)
	}
	for _, k := range []string{"drop_ratio", "stop_ratio", "min_lines", "weekday_weeks", "min_weekday_points", "rise_ratio"} {
		if CollectionParams[k] {
			t.Errorf("%s は収集の条件ではない", k)
		}
	}
}

// sources: all は、設定の cloudwatch-logs のソースを全部見る (ADR 0135 の 1 節)。書いた物だけが動く (ADR 0014) はそのままで、
// 書かなければ今までどおり何も見ない。all をほかの名前と混ぜる・overrides に書く・all 以外の文字列は誤り。
func TestSourceVolumeDropAll(t *testing.T) {
	two := strings.Replace(logsSource("    format: nginx_access\n"), "profiles:", "  - id: app\n    kind: cloudwatch-logs\n    log_group: /app/rails\n    format: text\nprofiles:", 1)
	cfg, err := Load(write(t, two+"checks:\n  source_volume_drop:\n    sources: all\n"))
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.Checks.SourceVolumeDrop
	if !v.Covers("web") || !v.Covers("app") || v.Covers("trail") {
		t.Fatalf("all は cloudwatch-logs のソースを全部見る: %+v", v)
	}
	if got := strings.Join(v.Sources, ","); got != "web,app" {
		t.Fatalf("設定の順: %s", got)
	}
	// プロファイルの値 (overrides を重ねた物) も同じ
	if p := cfg.ChecksFor("daily").SourceVolumeDrop; !p.Covers("app") {
		t.Fatalf("ChecksFor: %+v", p)
	}
	// パラメータの表示 (arata profiles) は広げた一覧で、由来は checks (書いた値)
	for _, p := range cfg.ParamsFor("daily") {
		if p.Check == "source_volume_drop" && p.Key == "sources" {
			if s := fmt.Sprint(p.Value); s != "[web app]" || p.Origin != OriginConfig {
				t.Fatalf("params: %q %s", s, p.Origin)
			}
		}
	}
	// cloudwatch-logs のソースが無ければ、all でも何も見ない
	cfg, err = Load(write(t, minimal+"checks:\n  source_volume_drop:\n    sources: all\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ids := cfg.Checks.SourceVolumeDrop.Sources; len(ids) != 0 {
		t.Fatalf("no cloudwatch-logs source: %v", ids)
	}
	for _, c := range []struct{ name, body, want string }{
		{"all とほかの名前", "checks:\n  source_volume_drop:\n    sources: [all, web]\n", "all"},
		{"all 以外の文字列", "checks:\n  source_volume_drop:\n    sources: web\n", "all"},
		{"overrides に all", "", "overrides cannot change collection conditions"},
	} {
		body := logsSource("    format: nginx_access\n") + c.body
		if c.body == "" {
			body = strings.Replace(logsSource("    format: nginx_access\n"), "    window: 24h\n", "    window: 24h\n    overrides:\n      source_volume_drop: { sources: all }\n", 1)
		}
		_, err := Load(write(t, body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

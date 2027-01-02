package config

import (
	"strings"
	"testing"
	"time"
)

// page_harvest (公開の画面の大量の読み取り。ADR 0183) の設定。値はすべて架空。

const (
	harvestDefs = "  public_pages: [{ methods: [GET], paths: [\"/items/:id\", \"/items\"] }]\n"
	harvestGood = `  page_harvest:
    sources: [web]
    endpoints: [public_pages]
    window: 60m
    min_count: 2000
    factor: 5
    baseline_days: 14
    exclude_waf_labels: ["awswaf:managed:aws:bot-control:bot:verified"]
    max_lookups: 6
`
)

func TestPageHarvestLoad(t *testing.T) {
	if d := DefaultChecks().PageHarvest; d.Enabled() || d.Window != "" || d.MinCount != 0 || d.Factor != 0 || d.BaselineDays != 0 || d.MaxLookups != 0 || d.validate() != nil {
		t.Fatalf("既定は持たない: %+v", d)
	}
	waf := logsSource("    format: wafv2\n    collect: hourly\n")
	load := func(src, defs, checks string) (*Config, error) {
		return Load(write(t, eps(defs)+src+"checks:\n"+checks))
	}
	cfg, err := load(waf, harvestDefs, harvestGood)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Checks.PageHarvest
	if !p.Covers("web") || p.Covers("trail") || p.Buckets() != 12 || p.Floor() != 400 || p.SharedLine() != 10000 || strings.Join(p.Paths, ",") != "/items/:id,/items" {
		t.Fatalf("%+v", p)
	}
	if MaxHarvestWindow != time.Hour {
		t.Error("窓が 3 つの時間にまたがると、ふるいの前提が崩れる")
	}
	// 数え方が変われば要約も変わる。線だけなら変わらない
	sig := p.Sig(nil)
	for _, x := range []struct {
		old, now string
		same     bool
	}{{"window: 60m", "window: 30m", false}, {"bot:verified", "bot:other", false}, {"min_count: 2000", "min_count: 3000", true}, {"factor: 5", "factor: 4", true}, {"max_lookups: 6", "max_lookups: 3", true}} {
		c, err := load(waf, harvestDefs, strings.Replace(harvestGood, x.old, x.now, 1))
		if err != nil {
			t.Fatal(err)
		}
		if (c.Checks.PageHarvest.Sig(nil) == sig) != x.same {
			t.Errorf("%s → %s", x.old, x.now)
		}
	}
	if p.Sig([]string{"192.0.2.0/24"}) == sig {
		t.Error("除く送信元の範囲が変わっても要約が同じ")
	}
	r := func(old, now string) string { return strings.Replace(harvestGood, old, now, 1) }
	for _, x := range []struct{ name, src, defs, checks, want string }{
		{"時の単位で読まないソース", logsSource("    format: wafv2\n"), harvestDefs, harvestGood, "collect: hourly"},
		{"wafv2 でないソース", logsSource("    format: nginx_access\n    collect: hourly\n"), harvestDefs, harvestGood, "collect: hourly"},
		{"無いソース", waf, harvestDefs, r("[web]", "[nope]"), "not defined"},
		{"重なったソース", waf, harvestDefs, r("[web]", "[web, web]"), "twice"},
		{"sources が無い", waf, harvestDefs, r("    sources: [web]\n", ""), "sources is required"},
		{"口が無い", waf, "", r("    endpoints: [public_pages]\n", ""), "endpoints is required"},
		{"GET の無い口", waf, strings.Replace(harvestDefs, "GET", "POST", 1), harvestGood, "counts GET in the WAF log"},
		{"窓が無い", waf, harvestDefs, r("    window: 60m\n", ""), "window is required"},
		{"長い窓", waf, harvestDefs, r("60m", "65m"), "window is required"},
		{"短い窓", waf, harvestDefs, r("60m", "10m"), "window is required"},
		{"5 分の倍数でない窓", waf, harvestDefs, r("60m", "32m"), "window is required"},
		{"min_count が無い", waf, harvestDefs, r("    min_count: 2000\n", ""), "min_count is required"},
		{"factor が無い", waf, harvestDefs, r("    factor: 5\n", ""), "factor is required"},
		{"baseline_days が無い", waf, harvestDefs, r("    baseline_days: 14\n", ""), "baseline_days is required"},
		{"max_lookups が無い", waf, harvestDefs, r("    max_lookups: 6\n", ""), "max_lookups is required"},
		{"max_lookups が多い", waf, harvestDefs, r("max_lookups: 6", "max_lookups: 25"), "max_lookups is required"},
		{"shared_min_count が線より小さい", waf, harvestDefs, r("    factor: 5\n", "    factor: 5\n    shared_min_count: 1999\n"), "shared_min_count"},
		{"ラベルの形", waf, harvestDefs, r("awswaf:managed:aws:bot-control:bot:verified", "bot'"), "exclude_waf_labels"},
	} {
		if _, err := load(x.src, x.defs, x.checks); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v (want %q)", x.name, err, x.want)
		}
	}
	shared, err := load(waf, harvestDefs, r("    factor: 5\n", "    factor: 5\n    shared_min_count: 4000\n"))
	if err != nil || shared.Checks.PageHarvest.SharedLine() != 4000 {
		t.Fatalf("%v", err)
	}
}

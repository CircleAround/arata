package config

import (
	"strings"
	"testing"
)

// 組織と国の判定 (high_countries・high_orgs・origin_max_age と ip_orgs。ADR 0129 の 7 節)。値はすべて架空。

func TestUserMultiSourceOrigin(t *testing.T) {
	base := logsSource(railsRequest + actorStateBlock)
	load := func(body string) (*Config, error) { return Load(write(t, base+body)) }
	// 書かなければ使わない (既定を持たない)。期限だけは既定がある
	cfg, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	if u := cfg.Checks.UserMultiSource; u.OriginEnabled() || u.HighHosting || u.HighCountries != 0 || u.HighOrgs != 0 || u.OriginMaxAgeDays() != 62 || cfg.MultiWindowsWanted() {
		t.Fatalf("%+v", u)
	}
	cfg, err = load("ip_orgs: ip-orgs.tsv\nchecks:\n  user_multi_source: {sources: [web], high_countries: 3, high_orgs: 8, high_hosting: true, origin_max_age: 40d}\n")
	if err != nil {
		t.Fatal(err)
	}
	if u := cfg.Checks.UserMultiSource; !u.OriginEnabled() || !u.HighHosting || u.OriginMaxAgeDays() != 40 || !cfg.MultiWindowsWanted() || !strings.HasSuffix(cfg.IPOrgs, "/ip-orgs.tsv") {
		t.Fatalf("%+v %q", u, cfg.IPOrgs)
	}
	for _, c := range []struct{ name, set, want string }{
		{"国だけ", "high_countries: 3", "together"},
		{"組織だけ", "high_orgs: 8", "together"},
		{"国が小さい", "high_countries: 1, high_orgs: 8", "high_countries"},
		{"組織が小さい", "high_countries: 3, high_orgs: 2", "high_orgs"},
		{"組織が大きい", "high_countries: 3, high_orgs: 65", "high_orgs"},
		{"負", "high_countries: -1, high_orgs: 8", "high_countries"},
		{"ホスティングだけ", "high_hosting: true", "high_hosting"},
		{"期限が短い", "high_countries: 3, high_orgs: 8, origin_max_age: 30d", "origin_max_age"},
		{"期限が長い", "high_countries: 3, high_orgs: 8, origin_max_age: 93d", "origin_max_age"},
		{"期限が日でない", "origin_max_age: 1000h", "origin_max_age"},
	} {
		if _, err := load("checks:\n  user_multi_source: {" + c.set + "}\n"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// 判定だけの設定なので overrides で書ける。収集は、どれかのプロファイルが使えば窓を残す
	cfg, err = load("  narrowed:\n    window: 24h\n    checks: [user_multi_source]\n    overrides:\n      user_multi_source: {high_countries: 3, high_orgs: 8}\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Checks.UserMultiSource.OriginEnabled() || !cfg.ChecksFor("narrowed").UserMultiSource.OriginEnabled() || !cfg.MultiWindowsWanted() {
		t.Fatal("overrides")
	}
}

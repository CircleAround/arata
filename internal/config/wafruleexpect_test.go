package config

import (
	"fmt"
	"strings"
	"testing"
)

// waf_rule_expect (ADR 0178)。値はすべて架空。

func ruleExpectConfig(collect, body string) string {
	return "name: a\nstore: dir:///tmp/x\naudit_account: none\nsources:\n  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-example, regions: [ap-northeast-1], format: wafv2" + collect + " }\n" +
		"profiles: { hourly: { window: 1h, checks: [waf_rule_expect] } }\n" +
		"endpoints: { login: [{ methods: [POST], paths: [/login] }], profile: [{ methods: [PATCH], front_methods: [POST], paths: [/profile] }], open: [{ paths: [/open] }] }\n" +
		"checks:\n  write_repeat: { endpoints: [login, profile, open] }\n" +
		"  client_mismatch: { families: [{ name: chrome, kind: browser, claim: Mozilla/5 }] }\n  waf_rule_expect:\n" + body
}

func TestWAFRuleExpect(t *testing.T) {
	if d := DefaultChecks().WAFRuleExpect; d.Enabled() || d.Window != "" {
		t.Fatalf("既定を持つ: %+v", d)
	}
	cfg, err := Load(write(t, ruleExpectConfig(hourlyCollect, `    window: 2h
    rules:
      - { rule: block-example, may_stop: { methods: [GET, POST], countries_not: [JP], endpoints: [login, profile], clients: [chrome] }, min_count: 5, severity: high, expires: '2027-06-30' }
    must_stop:
      - { name: tool-a, match: { endpoints: login }, min_count: 3, severity: medium }
`)))
	if err != nil {
		t.Fatal(err)
	}
	w := cfg.Checks.WAFRuleExpect
	if w.WindowHours() != 2 || len(w.Rules) != 1 || w.Rules[0].Expires != "2027-06-30" {
		t.Fatalf("%+v", w)
	}
	// WAF のログで見えるメソッド (front_methods を足す)。同じ口を 2 つの行に書ける
	if got := fmt.Sprint(w.Rules[0].MayStop.Entries); !strings.Contains(got, "/login") || !strings.Contains(got, "/profile") || !strings.Contains(got, "POST") || strings.Contains(got, "PATCH") {
		t.Fatal(got)
	}
	if got := w.MustStop[0].Match.Entries; len(got) != 1 || got[0].Path != "/login" {
		t.Fatalf("%+v", got)
	}
	v := cfg.EndpointsView()
	n := 0
	for _, c := range v.Checks {
		if c.Check == "waf_rule_expect" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("口の一覧に出ない: %+v", v.Checks)
	}
}

func TestWAFRuleExpectInvalid(t *testing.T) {
	rule := func(cond, rest string) string {
		return "    window: 1h\n    rules:\n      - { rule: block-example, may_stop: { " + cond + " }, " + rest + " }\n"
	}
	const ok = "min_count: 5, severity: high"
	must := func(name, rest string) string {
		return "      - { name: " + name + ", match: { methods: [POST] }, " + rest + " }\n"
	}
	for _, x := range []struct{ name, collect, body, want string }{
		{"窓が無い", hourlyCollect, strings.Replace(rule("methods: [GET]", ok), "    window: 1h\n", "", 1), "window"},
		{"窓が 1 時間未満", hourlyCollect, strings.Replace(rule("methods: [GET]", ok), "1h", "30m", 1), "window"},
		{"窓が時の単位でない", hourlyCollect, strings.Replace(rule("methods: [GET]", ok), "1h", "90m", 1), "window"},
		{"窓が長い", hourlyCollect, strings.Replace(rule("methods: [GET]", ok), "1h", "25h", 1), "window"},
		{"条件が無い", hourlyCollect, rule("", ok), "at least one condition"},
		{"条件を書かない", hourlyCollect, "    window: 1h\n    rules:\n      - { rule: block-example, min_count: 5, severity: high }\n", "at least one condition"},
		{"条件の値が無い", hourlyCollect, rule("methods: [GET], countries_not: ", ok), "countries_not"},
		{"条件の値が空", hourlyCollect, rule("methods: [GET], labels: []", ok), "labels"},
		{"口の値が無い", hourlyCollect, rule("methods: [GET], endpoints: ", ok), "endpoints"},
		{"知らない条件", hourlyCollect, rule("statuses: ['403']", ok), "statuses"},
		{"条件を 2 度", hourlyCollect, rule("methods: [GET], methods: [POST]", ok), "methods"},
		{"小文字のメソッド", hourlyCollect, rule("methods: [get]", ok), "methods"},
		{"国の形", hourlyCollect, rule("countries: [jp]", ok), "countries"},
		{"国を両方", hourlyCollect, rule("countries: [JP], countries_not: [US]", ok), "countries_not"},
		{"無い口", hourlyCollect, rule("endpoints: [nowhere]", ok), "nowhere"},
		{"メソッドの無い口", hourlyCollect, rule("endpoints: [open]", ok), "methods is required"},
		{"メソッドと口が重ならない", hourlyCollect, rule("methods: [GET], endpoints: [login]", ok), "never match"},
		{"JA4 の形", hourlyCollect, rule("ja4: [t13d]", ok), "ja4"},
		{"無い系統", hourlyCollect, rule("clients: [safari]", ok), "clients"},
		{"ラベルの形", hourlyCollect, rule("labels: [example]", ok), "labels"},
		{"重なった値", hourlyCollect, rule("methods: [GET, GET]", ok), "twice"},
		{"線が無い", hourlyCollect, rule("methods: [GET]", "severity: high"), "min_count"},
		{"重大度が無い", hourlyCollect, rule("methods: [GET]", "min_count: 5"), "severity"},
		{"low は書けない", hourlyCollect, rule("methods: [GET]", "min_count: 5, severity: low"), "severity"},
		{"無い日付", hourlyCollect, rule("methods: [GET]", ok+", expires: '2027-02-30'"), "expires"},
		{"ルールの名前", hourlyCollect, strings.Replace(rule("methods: [GET]", ok), "block-example", "'a|b'", 1), "rule"},
		{"ルールを 2 行", hourlyCollect, rule("methods: [GET]", ok) + "      - { rule: block-example, may_stop: { methods: [HEAD] }, " + ok + " }\n", "rules[1]"},
		{"形の名前を 2 行", hourlyCollect, "    window: 1h\n    must_stop:\n" + must("tool-a", ok) + must("tool-a", ok), "must_stop[1]"},
		{"形の名前の文字", hourlyCollect, "    window: 1h\n    must_stop:\n" + must("'tool a'", ok), "name"},
		{"時の単位で読むソースが無い", "", rule("methods: [GET]", ok), "collect: hourly"},
	} {
		_, err := Load(write(t, ruleExpectConfig(x.collect, x.body)))
		if err == nil || !strings.Contains(err.Error(), "waf_rule_expect") && !strings.Contains(err.Error(), "line ") || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}

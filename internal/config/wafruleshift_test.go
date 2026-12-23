package config

import (
	"fmt"
	"strings"
	"testing"
)

// WAF の終了ルールごとの時の数 (waf_rule_shift。ADR 0141)。値はすべて架空。rules が空なら判定しない (ADR 0014)。

// ruleShiftConfig は wafv2 のソース waf (collect は時の単位で読むか) と checks.waf_rule_shift の設定。
func ruleShiftConfig(collect, body string) string {
	return strings.Replace(minimal, "profiles:", "  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-example, format: wafv2"+collect+" }\nprofiles:", 1) +
		"checks:\n  waf_rule_shift:\n" + body
}

const hourlyCollect = ", collect: hourly"

func TestWAFRuleShift(t *testing.T) {
	d := DefaultChecks().WAFRuleShift
	if len(d.Rules) != 0 || d.Baseline.BaselineDays != 14 || d.Baseline.MinBaselineDays != 7 || d.Baseline.Factor != 3 || d.Baseline.MinCount != 20 ||
		d.DropRatio != 0.2 || d.DropMinMedian != 20 {
		t.Fatalf("既定: %+v", d)
	}
	// 同じルールを、向きを変えて 2 行書ける。since は YAML の日付でも引用した文字列でもよい
	cfg, err := Load(write(t, ruleShiftConfig(hourlyCollect, `    rules:
      - { rule: block-example, direction: drop, severity: high }
      - { rule: allow-example, direction: rise, severity: medium }
      - { rule: allow-example, direction: drop, severity: high, since: 2026-01-15 }
      - { rule: Default_Action, direction: both, severity: medium, since: "2026-01-15" }
`)))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Checks.WAFRuleShift.Rules
	if len(r) != 4 || r[0] != (WAFRuleShiftRule{Rule: "block-example", Direction: "drop", Severity: "high"}) || r[2].Since != "2026-01-15" || r[3].Since != "2026-01-15" {
		t.Fatalf("%+v", r)
	}
	if fmt.Sprint(r[0].Directions(), r[1].Directions(), r[3].Directions()) != "[drop] [rise] [rise drop]" {
		t.Fatalf("%v %v %v", r[0].Directions(), r[1].Directions(), r[3].Directions())
	}
	if got := cfg.HourlyWAFSources(); fmt.Sprint(got) != "[waf]" {
		t.Fatalf("%v", got)
	}

	var many strings.Builder
	many.WriteString("    rules:\n")
	for i := 0; i <= MaxWAFRuleShiftRules; i++ {
		fmt.Fprintf(&many, "      - { rule: rule-%d, direction: drop, severity: high }\n", i)
	}
	one := func(s string) string { return "    rules:\n      - { " + s + " }\n" }
	good := one("rule: block-example, direction: drop, severity: high")
	for _, x := range []struct{ name, collect, body, want string }{
		{"重大度は暗黙の既定を持たない", hourlyCollect, one("rule: block-example, direction: drop"), "severity"},
		{"重大度の値", hourlyCollect, one("rule: block-example, direction: drop, severity: critical"), "severity"},
		{"向きが無い", hourlyCollect, one("rule: block-example, severity: high"), "direction"},
		{"向きの値", hourlyCollect, one("rule: block-example, direction: down, severity: high"), "direction"},
		{"名前が無い", hourlyCollect, one("direction: drop, severity: high"), "rule"},
		{"名前に key の区切り", hourlyCollect, one("rule: 'a|b', direction: drop, severity: high"), "rule"},
		{"名前の文字", hourlyCollect, one("rule: 'group/inner', direction: drop, severity: high"), "rule"},
		{"名前の長さ", hourlyCollect, one("rule: " + strings.Repeat("a", 129) + ", direction: drop, severity: high"), "rule"},
		{"since の形", hourlyCollect, one("rule: block-example, direction: drop, severity: high, since: 2026-1-15"), "since"},
		{"since の日付", hourlyCollect, one("rule: block-example, direction: drop, severity: high, since: '2026-02-30'"), "since"},
		{"同じ向きを 2 行", hourlyCollect, good + "      - { rule: block-example, direction: drop, severity: medium }\n", "rules[1]"},
		{"both と rise", hourlyCollect, one("rule: block-example, direction: both, severity: high") + "      - { rule: block-example, direction: rise, severity: medium }\n", "rules[1]"},
		{"rise と both", hourlyCollect, one("rule: block-example, direction: rise, severity: high") + "      - { rule: block-example, direction: both, severity: medium }\n", "rules[1]"},
		{"数の上限", hourlyCollect, many.String(), "rules"},
		{"減りの割合", hourlyCollect, good + "    drop_ratio: 1\n", "drop_ratio"},
		{"減りの割合が負", hourlyCollect, good + "    drop_ratio: -0.1\n", "drop_ratio"},
		{"減りの割合が数でない", hourlyCollect, good + "    drop_ratio: .nan\n", "drop_ratio"},
		{"減りの中央値の下限", hourlyCollect, good + "    drop_min_median: 0.5\n", "drop_min_median"},
		{"平常の日数", hourlyCollect, good + "    min_baseline_days: 15\n", "min_baseline_days"},
		{"時の単位で読むソースが無い", "", good, "collect: hourly"},
	} {
		_, err := Load(write(t, ruleShiftConfig(x.collect, x.body)))
		if err == nil || !strings.Contains(err.Error(), "waf_rule_shift") || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
	// rules を書かなければ、時の単位で読むソースは要らない
	if _, err := Load(write(t, ruleShiftConfig("", "    drop_ratio: 0.1\n"))); err != nil {
		t.Fatal(err)
	}
	// プロファイルの overrides に書いた rules も同じ検査を通す
	over := "    overrides: { waf_rule_shift: { rules: [{ rule: block-example, direction: drop, severity: high }] } }\n"
	base := strings.Replace(minimal, "profiles:", "  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-example, format: wafv2 }\nprofiles:", 1)
	if _, err := Load(write(t, base+over)); err == nil || !strings.Contains(err.Error(), "collect: hourly") {
		t.Fatalf("overrides: %v", err)
	}
	cfg, err = Load(write(t, strings.Replace(base, "format: wafv2", "format: wafv2, collect: hourly", 1)+over))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Checks.WAFRuleShift.Rules); n != 0 {
		t.Fatalf("checks: に漏れた: %d", n)
	}
}

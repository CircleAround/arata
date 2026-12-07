package config

import (
	"strings"
	"testing"
)

// client_mismatch (JA4 と User-Agent の名乗りの食い違い。ADR 0100) の設定。値はすべて架空。

const mismatchChecks = `  client_mismatch:
    sources: [web]
    families:
      - name: app_ios
        kind: app
        claim: 'ExampleApp/[^ ]* \([^)]*ios'
        shape: 'ExampleApp/[0-9]+\.[0-9]+\.[0-9]+ \(ios; [a-z]{2}_[A-Z]{2}\)'
        ja4: [t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb]
      - name: browser
        kind: browser
        claim: 'Mozilla/5\.0 '
`

func TestClientMismatchDefaults(t *testing.T) {
	c := DefaultChecks().ClientMismatch
	// sources と families は既定で空 (読まない。ADR 0014)。min_count は 3 節の仮の値
	if len(c.Sources) != 0 || len(c.Families) != 0 || len(c.ExcludeWAFLabels) != 0 || len(c.ExcludeWAFRules) != 0 || c.MinCount != 20 || c.MaxIPLookups != 6 || c.BaselineDays != 14 || c.MinBaselineDays != 7 {
		t.Fatalf("%+v", c)
	}
}

func TestClientMismatchConfig(t *testing.T) {
	cfg, err := Load(write(t, logsSource("    format: wafv2\n")+"checks:\n"+mismatchChecks+"    min_count: 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Checks.ClientMismatch
	if !c.Covers("web") || c.Covers("trail") || c.MinCount != 5 || len(c.Families) != 2 || c.Families[0].Kind != FamilyApp || !c.Families[0].HasJA4("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb") {
		t.Fatalf("%+v", c)
	}
	if f, ok := c.Family("browser"); !ok || f.Kind != FamilyBrowser {
		t.Fatalf("%+v", f)
	}
}

func TestClientMismatchInvalid(t *testing.T) {
	waf := "    format: wafv2\n"
	app := func(old, new string) string { return strings.Replace(mismatchChecks, old, new, 1) }
	for _, c := range []struct{ name, src, checks, want string }{
		{"知らないソース", waf, app("[web]", "[nope]"), `source "nope" is not defined`},
		{"wafv2 でないソース", "    format: nginx_access\n", mismatchChecks, "wafv2"},
		{"同じソースを 2 回", waf, app("[web]", "[web, web]"), "twice"},
		{"知らない kind", waf, app("kind: browser", "kind: bot"), "kind"},
		{"名前の形", waf, app("name: browser", "name: Browser!"), "name"},
		{"同じ名前", waf, app("name: browser", "name: app_ios"), "twice"},
		{"app に shape が無い", waf, app("        shape: 'ExampleApp/[0-9]+\\.[0-9]+\\.[0-9]+ \\(ios; [a-z]{2}_[A-Z]{2}\\)'\n", ""), "shape"},
		{"app に ja4 が無い", waf, app("        ja4: [t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb]\n", ""), "ja4"},
		{"browser に shape", waf, mismatchChecks + "        shape: 'Mozilla'\n", "browser"},
		{"JA4 の形", waf, app("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_AAAA"), "ja4"},
		{"b 部の形", waf, app("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "'*_AAAAAAAAAAAA'"), "ja4"},
		{"a 部だけ", waf, app("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "'t13d1516h2_*'"), "ja4"},
		{"RE2 で読めない", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: 'Mozilla/(5'`), "claim"},
		{"\" を含む (クエリの文を壊す)", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: 'Mozilla"5'`), `"`},
		{"\\/ を含む (クエリでは / を \\/ に直す)", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: 'Mozilla\/5'`), `\/`},
		{"名前付きの捕捉 (クエリの項目と重なる)", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: 'Mozilla(?<x>/5)'`), "named"},
		{"名前付きの捕捉 (P)", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: 'Mozilla(?P<x>/5)'`), "named"},
		{"\\Q (包みを文字にする)", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: 'Mozilla\Qx'`), `\Q`},
		{"包みを閉じる括弧", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: 'a)|(b'`), "claim"},
		{"改行 (クエリの行を分ける)", waf, app(`claim: 'Mozilla/5\.0 '`, `claim: "Mozilla\n5"`), "control"},
		{"長すぎる", waf, app(`claim: 'Mozilla/5\.0 '`, "claim: '"+strings.Repeat("a", 257)+"'"), "256"},
		{"min_count が負", waf, mismatchChecks + "    min_count: -1\n", "min_count"},
		{"max_ip_lookups が負", waf, mismatchChecks + "    max_ip_lookups: -1\n", "max_ip_lookups"},
		{"max_ip_lookups が多すぎる", waf, mismatchChecks + "    max_ip_lookups: 25\n", "max_ip_lookups"},
		{"baseline_days が長すぎる", waf, mismatchChecks + "    baseline_days: 91\n", "baseline_days"},
		{"min_baseline_days が baseline_days より長い", waf, mismatchChecks + "    baseline_days: 7\n    min_baseline_days: 8\n", "min_baseline_days"},
		{"ラベルに使えない文字", waf, mismatchChecks + "    exclude_waf_labels: ['awswaf:managed:aws:bot-control:bot:verified\\\"']\n", "exclude_waf_labels"},
		{"ラベルが空", waf, mismatchChecks + "    exclude_waf_labels: ['']\n", "exclude_waf_labels"},
		{"ラベルの / (クエリの /.../ を閉じる)", waf, mismatchChecks + "    exclude_waf_labels: ['a/b']\n", "exclude_waf_labels"},
		{"ラベルが長すぎる", waf, mismatchChecks + "    exclude_waf_labels: ['" + strings.Repeat("a", 1025) + "']\n", "1024"},
		{"同じラベルを 2 回", waf, mismatchChecks + "    exclude_waf_labels: [x:y, x:y]\n", "twice"},
		{"規則に使えない文字 (:)", waf, mismatchChecks + "    exclude_waf_rules: ['allow:good']\n", "exclude_waf_rules"},
		{"規則に使えない文字 (|)", waf, mismatchChecks + "    exclude_waf_rules: ['a|b']\n", "exclude_waf_rules"},
		{"規則が長すぎる", waf, mismatchChecks + "    exclude_waf_rules: ['" + strings.Repeat("a", 129) + "']\n", "128"},
		{"同じ規則を 2 回", waf, mismatchChecks + "    exclude_waf_rules: [allow-good-bots, allow-good-bots]\n", "twice"},
		{"ラベルが多すぎる", waf, mismatchChecks + "    exclude_waf_labels: [" + strings.TrimSuffix(strings.Repeat("a:b, ", 21), ", ") + "]\n", "exclude_waf_labels"},
	} {
		_, err := Load(write(t, logsSource(c.src)+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// 系統は 8 つまで
	var b strings.Builder
	b.WriteString("  client_mismatch:\n    sources: [web]\n    families:\n")
	for i := 0; i < 9; i++ {
		b.WriteString("      - { name: b" + string(rune('a'+i)) + ", kind: browser, claim: 'Mozilla' }\n")
	}
	if _, err := Load(write(t, logsSource(waf)+"checks:\n"+b.String())); err == nil || !strings.Contains(err.Error(), "8") {
		t.Errorf("9 families: %v", err)
	}
}

// sources・families は集計条件 (クエリの形を決める)、min_count は判定だけ (overrides で変えられる)。
func TestClientMismatchParams(t *testing.T) {
	if !CollectionParams["sources"] || !CollectionParams["families"] || !CollectionParams["max_ip_lookups"] ||
		!CollectionParams["exclude_waf_labels"] || !CollectionParams["exclude_waf_rules"] || CollectionParams["min_count"] || CollectionParams["baseline_days"] || CollectionParams["min_baseline_days"] {
		t.Fatal("params")
	}
}

// 本物のアプリの一覧は、JA4 の全体のほかに、a 部と b 部 (`<a>_<b>`)、b 部だけ (`*_<b>`) で書ける (ADR 0100 の追記)。
func TestClientMismatchJA4Patterns(t *testing.T) {
	checks := strings.Replace(mismatchChecks, "ja4: [t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb]", "ja4: ['*_aaaaaaaaaaaa', t13d1717h2_cccccccccccc, t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb]", 1)
	cfg, err := Load(write(t, logsSource("    format: wafv2\n")+"checks:\n"+checks))
	if err != nil {
		t.Fatal(err)
	}
	f := cfg.Checks.ClientMismatch.Families[0]
	for fp, want := range map[string]bool{
		"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb": true,  // 全体
		"t13d1999h2_aaaaaaaaaaaa_dddddddddddd": true,  // b 部
		"t13d1717h2_cccccccccccc_eeeeeeeeeeee": true,  // a 部と b 部
		"t13d1718h2_cccccccccccc_eeeeeeeeeeee": false, // a 部が違う
		"t13d1516h2_bbbbbbbbbbbb_aaaaaaaaaaaa": false,
	} {
		if f.HasJA4(fp) != want {
			t.Errorf("%s: %v", fp, !want)
		}
	}
}

// WAF が検証済みのボットとして通した要求を B から外す (ADR 0100 の追記)。ラベルは完全な名前、規則は terminatingRuleId。値はすべて架空。
func TestClientMismatchExcludeWAF(t *testing.T) {
	checks := mismatchChecks + "    exclude_waf_labels: ['awswaf:managed:aws:bot-control:bot:verified']\n    exclude_waf_rules: [allow-good-bots, Allow_Partner-2]\n"
	cfg, err := Load(write(t, logsSource("    format: wafv2\n")+"checks:\n"+checks))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Checks.ClientMismatch
	if len(c.ExcludeWAFLabels) != 1 || c.ExcludeWAFLabels[0] != "awswaf:managed:aws:bot-control:bot:verified" || len(c.ExcludeWAFRules) != 2 || !c.ExcludesWAF() {
		t.Fatalf("%+v", c)
	}
	if DefaultChecks().ClientMismatch.ExcludesWAF() {
		t.Fatal("default excludes nothing")
	}
}

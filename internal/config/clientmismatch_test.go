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
	if len(c.Sources) != 0 || len(c.Families) != 0 || c.MinCount != 20 || c.MaxIPLookups != 6 {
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
	if !CollectionParams["sources"] || !CollectionParams["families"] || !CollectionParams["max_ip_lookups"] || CollectionParams["min_count"] {
		t.Fatal("params")
	}
}

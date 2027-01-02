package config

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// WAF の巻き添え (waf_collateral。ADR 0142)。値はすべて架空。どれも書かなければ判定しない (ADR 0014)。

const collateralLabel = "awswaf:managed:aws:bot-control:bot:verified"

// collateralConfig は wafv2 のソース waf (collect は時の単位で読むか) と、そのラベルを数える waf_managed_labels と checks.waf_collateral の設定。
func collateralConfig(collect, body string) string {
	return strings.Replace(minimal, "profiles:", "  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-example, format: wafv2"+collect+" }\nprofiles:", 1) +
		"checks:\n  waf_managed_labels: { sources: [waf], labels: [\"" + collateralLabel + "\"] }\n  waf_collateral:\n" + body
}

func TestWAFCollateral(t *testing.T) {
	d := DefaultChecks().WAFCollateral
	if d.Enabled() || len(d.Endpoints)+len(d.Labels) != 0 || d.Session.Enabled() || d.MinCount != 1 {
		t.Fatalf("既定: %+v", d)
	}
	okDefs := "  payment-notify: [{ methods: [POST], paths: [/webhooks/payment] }]\n  qr: [{ methods: [GET, HEAD], paths: ['/qr/*'] }]\n  item: [{ methods: [GET], paths: ['/items/:id'] }]\n"
	cfg, err := Load(write(t, eps(okDefs)+collateralConfig(hourlyCollect, `    endpoints:
      - { use: payment-notify, severity: high }
      - { use: qr, severity: medium }
      - { use: item, severity: medium }
    labels:
      - { label: "`+collateralLabel+`", severity: medium, exclude_rules: [crawler-limit-example, Default_Action] }
    min_count: 2
    session:
      match: cookie_name
      cookie: _example_session
      countries: [JP, US]
      lines:
        - { name: rate, rules: [rate-example], min_ips: 3, severity: medium }
        - { name: other, min_count: 1, severity: high }
`)))
	if err != nil {
		t.Fatal(err)
	}
	w := cfg.Checks.WAFCollateral
	if !w.Enabled() || len(w.Endpoints) != 3 || w.MinCount != 2 || w.Session.Cookie != "_example_session" || len(w.Session.Lines) != 2 {
		t.Fatalf("%+v", w)
	}
	if fmt.Sprint(w.Labels[0].ExcludeRules) != "[crawler-limit-example Default_Action]" || !w.Labels[0].Excludes("crawler-limit-example") ||
		w.Labels[0].Excludes("crawler-limit-example/inner") || w.Labels[0].Excludes("crawler-limit") || w.Labels[0].Excludes("other") {
		t.Fatalf("exclude_rules: %+v", w.Labels[0])
	}
	// exclude_rules を書かなければ、どのルールも除かない
	if (WAFCollateralLabel{Label: collateralLabel, Severity: "medium"}).Excludes("crawler-limit-example") {
		t.Fatal("書かない exclude_rules")
	}
	if got := w.Endpoints[1].Endpoint().MethodList(); fmt.Sprint(got) != "[GET HEAD]" {
		t.Fatalf("%v", got)
	}
	l := w.Session.Lines[0]
	if !l.Watches("rate-example") || !l.Watches("rate-example/inner") || l.Watches("rate-example2") || l.Watches("other") || !w.Session.Lines[1].Watches("any") {
		t.Fatal("rules の当て方")
	}
	// cookie_header は Cookie の名前を書かない
	if _, err := Load(write(t, collateralConfig(hourlyCollect, "    session: { match: cookie_header, lines: [{ name: all, min_count: 5, severity: medium }] }\n"))); err != nil {
		t.Fatal(err)
	}

	// def は口 a の定義、ep は waf_collateral.endpoints の行
	def := func(s string) string { return "  a: [{ " + s + " }]\n" }
	a := def("methods: [POST], paths: [/a]")
	ep := func(s string) string { return "    endpoints:\n      - " + s + "\n" }
	goodDef, goodEP := def("methods: [POST], paths: [/webhooks/payment]"), ep("{ use: a, severity: high }")
	sess := func(s string) string { return "    session: { " + s + " }\n" }
	line := "lines: [{ name: rate, min_ips: 3, severity: medium }]"
	var paths []string
	for i := 0; i <= MaxWAFCollateralExcludePaths; i++ {
		paths = append(paths, fmt.Sprintf("/p%d", i))
	}
	manyPaths := strings.Join(paths, ", ")
	// exclude_paths: 書かなければ既定、[] なら何も除かない、書けばそれだけ (ADR 0157)
	for body, want := range map[string]string{"": fmt.Sprint(DefaultCollateralExcludePaths), "exclude_paths: [], ": "[]", "exclude_paths: [/icons/**], ": "[/icons/**]"} {
		c, err := Load(write(t, collateralConfig(hourlyCollect, sess("match: cookie_header, "+body+line))))
		if err != nil || fmt.Sprint(c.Checks.WAFCollateral.Session.ExcludePaths) != want {
			t.Errorf("exclude_paths (%s): %v, want %s", body, err, want)
		}
	}
	// signed_in: sources だけなら前の 1 日・重大度は変えない (ADR 0158)。書かなければ見ない
	signed := func(s string) string { return sess("match: cookie_header, signed_in: " + s + ", " + line) }
	if s := w.Session.SignedIn; s.Enabled() || s.Lowers() || s.LookbackDays != 0 {
		t.Errorf("signed_in を書かない設定: %+v", s)
	}
	app, err := os.ReadFile("testdata/schema/app.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]string{"{ sources: [app] }": "{[app] 1 keep}", "{ sources: [app], lookback_days: 3, absent: lower }": "{[app] 3 lower}"} {
		c, err := Load(write(t, strings.Replace(string(app), "signed_in: { sources: [app], lookback_days: 1, absent: lower }", "signed_in: "+body, 1)))
		if err != nil || fmt.Sprint(c.Checks.WAFCollateral.Session.SignedIn) != want {
			t.Errorf("signed_in %s: %v, want %s", body, err, want)
		}
	}
	var many, manyDefs strings.Builder
	many.WriteString("    endpoints:\n")
	for i := 0; i <= MaxWAFCollateralEndpoints; i++ {
		fmt.Fprintf(&manyDefs, "  e%d: [{ methods: [GET], paths: [/p%d] }]\n", i, i)
		fmt.Fprintf(&many, "      - { use: e%d, severity: high }\n", i)
	}
	// in は誤りの文に出る場所 (空なら waf_collateral)。口の定義の誤りは endpoints:、行の書き方の誤りは行の番号だけが出る
	for _, x := range []struct{ name, collect, defs, body, want, in string }{
		{"入口の重大度は暗黙の既定を持たない", hourlyCollect, a, ep("{ use: a }"), "severity", ""},
		{"入口の重大度の値", hourlyCollect, a, ep("{ use: a, severity: low }"), "severity", ""},
		{"入口の名前が無い", hourlyCollect, a, ep("{ severity: high }"), "use is required", "line "},
		{"入口の名前に key の区切り", hourlyCollect, "  'a|b': [{ methods: [POST], paths: [/a] }]\n", ep("{ use: 'a|b', severity: high }"), "name", "endpoints:"},
		{"入口のメソッドが無い", hourlyCollect, def("paths: [/a]"), ep("{ use: a, severity: high }"), "methods is required", ""},
		{"入口のパスが正規表現", hourlyCollect, def("methods: [POST], paths: ['^/a$']"), ep("{ use: a, severity: high }"), "path", "endpoints:"},
		{"入口の名前が重なる", hourlyCollect, goodDef, goodEP + "      - { use: a, severity: high }\n", "endpoints[1]", ""},
		{"同じ入口を 2 行", hourlyCollect, goodDef + "  b: [{ methods: [GET, POST], paths: [/webhooks/payment] }]\n", goodEP + "      - { use: b, severity: high }\n", "both define POST /webhooks/payment", "endpoints:"},
		{"パスが 2 つの口", hourlyCollect, def("methods: [POST], paths: [/a, /b]"), ep("{ use: a, severity: high }"), "one path and one set of methods", ""},
		{"入口の数の上限", hourlyCollect, manyDefs.String(), many.String(), "endpoints", ""},
		{"ラベルが waf_managed_labels に無い", hourlyCollect, "", "    labels: [{ label: 'awswaf:managed:aws:bot-control:bot:other', severity: medium }]\n", "waf_managed_labels", ""},
		{"ラベルの重大度", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "' }]\n", "severity", ""},
		{"ラベルを 2 行", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "', severity: medium }, { label: '" + collateralLabel + "', severity: high }]\n", "labels[1]", ""},
		{"数えないルールの形", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: ['a b'] }]\n", "exclude_rules", ""},
		{"数えないルールに key の区切り", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: ['a|b'] }]\n", "exclude_rules", ""},
		{"数えないルールにグループの中のルール", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: ['group/inner'] }]\n", "exclude_rules", ""},
		{"数えないルールの長さ", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: [" + strings.Repeat("a", 129) + "] }]\n", "exclude_rules", ""},
		{"数えないルールを 2 度", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: [r, r] }]\n", "exclude_rules", ""},
		{"数えないルールの数の上限", hourlyCollect, "", "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: [r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10] }]\n", "exclude_rules", ""},
		{"min_count の下限", hourlyCollect, goodDef, goodEP + "    min_count: -1\n", "min_count", ""},
		{"session の match が無い", hourlyCollect, "", sess("cookie: _example_session, " + line), "match", ""},
		{"session の match の値", hourlyCollect, "", sess("match: cookie, cookie: _example_session, " + line), "match", ""},
		{"cookie_name の Cookie が無い", hourlyCollect, "", sess("match: cookie_name, " + line), "cookie", ""},
		{"Cookie の名前に正規表現の文字", hourlyCollect, "", sess("match: cookie_name, cookie: 'a|b', " + line), "cookie", ""},
		{"Cookie の名前に /", hourlyCollect, "", sess("match: cookie_name, cookie: 'a/b', " + line), "cookie", ""},
		{"Cookie の名前の長さ", hourlyCollect, "", sess("match: cookie_name, cookie: " + strings.Repeat("a", 65) + ", " + line), "cookie", ""},
		{"cookie_header に Cookie の名前", hourlyCollect, "", sess("match: cookie_header, cookie: _example_session, " + line), "cookie", ""},
		{"国の形", hourlyCollect, "", sess("match: cookie_header, countries: [jp], " + line), "countries", ""},
		{"国の長さ", hourlyCollect, "", sess("match: cookie_header, countries: [JPN], " + line), "countries", ""},
		{"国を 2 度", hourlyCollect, "", sess("match: cookie_header, countries: [JP, JP], " + line), "countries", ""},
		{"除くパスの形", hourlyCollect, "", sess("match: cookie_header, exclude_paths: ['^/a$'], " + line), "exclude_paths", ""},
		{"除くパスが全部", hourlyCollect, "", sess("match: cookie_header, exclude_paths: ['/**'], " + line), "first segment", ""},
		{"除くパスの頭の区間がワイルドカード", hourlyCollect, "", sess("match: cookie_header, exclude_paths: ['/*/a'], " + line), "first segment", ""},
		{"除くパスの頭の区間が :id", hourlyCollect, "", sess("match: cookie_header, exclude_paths: ['/:id'], " + line), "first segment", ""},
		{"除くパスが /", hourlyCollect, "", sess("match: cookie_header, exclude_paths: [/], " + line), "first segment", ""},
		{"除くパスを 2 度", hourlyCollect, "", sess("match: cookie_header, exclude_paths: [/a, /a], " + line), "exclude_paths", ""},
		{"除くパスの数の上限", hourlyCollect, "", sess("match: cookie_header, exclude_paths: [" + manyPaths + "], " + line), "exclude_paths", ""},
		{"signed_in のソースが user_multi_source に無い", hourlyCollect, "", signed("{ sources: [app] }"), "user_multi_source.sources", ""},
		{"signed_in のソースが無い", hourlyCollect, "", signed("{ absent: lower }"), "sources is required", ""},
		{"signed_in のソースを 2 度", hourlyCollect, "", signed("{ sources: [app, app] }"), "listed twice", ""},
		{"signed_in の日数", hourlyCollect, "", signed("{ sources: [app], lookback_days: 15 }"), "lookback_days", ""},
		{"signed_in の absent", hourlyCollect, "", signed("{ sources: [app], absent: drop }"), "absent", ""},
		{"match が無い signed_in", hourlyCollect, "", sess("signed_in: { sources: [app] }"), "match is required", ""},
		{"行が無い", hourlyCollect, "", sess("match: cookie_header"), "lines", ""},
		{"行の名前が重なる", hourlyCollect, "", sess("match: cookie_header, lines: [{ name: a, min_ips: 3, severity: medium }, { name: a, min_count: 1, severity: high }]"), "lines[1]", ""},
		{"行に数の下限が無い", hourlyCollect, "", sess("match: cookie_header, lines: [{ name: a, severity: medium }]"), "min_count", ""},
		{"行の重大度", hourlyCollect, "", sess("match: cookie_header, lines: [{ name: a, min_ips: 1 }]"), "severity", ""},
		{"行のルールの形", hourlyCollect, "", sess("match: cookie_header, lines: [{ name: a, rules: ['a b'], min_ips: 1, severity: high }]"), "rules", ""},
		{"行のルールを 2 度", hourlyCollect, "", sess("match: cookie_header, lines: [{ name: a, rules: [r, r], min_ips: 1, severity: high }]"), "rules", ""},
		{"時の単位で読むソースが無い", "", goodDef, goodEP, "collect: hourly", ""},
		{"session も時の単位で読むソースが要る", "", "", sess("match: cookie_header, " + line), "collect: hourly", ""},
	} {
		in := x.in
		if in == "" {
			in = "waf_collateral"
		}
		_, err := Load(write(t, eps(x.defs)+collateralConfig(x.collect, x.body)))
		if err == nil || !strings.Contains(err.Error(), in) || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
	// 判定する物を書かなければ、時の単位で読むソースは要らない
	if _, err := Load(write(t, collateralConfig("", "    min_count: 3\n"))); err != nil {
		t.Fatal(err)
	}
	// ラベルは、時の単位で読み、かつ waf_managed_labels の数えるソースが要る
	other := strings.Replace(collateralConfig(hourlyCollect, "    labels: [{ label: '"+collateralLabel+"', severity: medium }]\n"), "sources: [waf]", "sources: [waf2]", 1)
	other = strings.Replace(other, "profiles:", "  - { id: waf2, kind: cloudwatch-logs, log_group: aws-waf-logs-example2, format: wafv2 }\nprofiles:", 1)
	if _, err := Load(write(t, other)); err == nil || !strings.Contains(err.Error(), "waf_managed_labels.sources") {
		t.Fatalf("labels のソース: %v", err)
	}
}

package config

import (
	"fmt"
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
	cfg, err := Load(write(t, collateralConfig(hourlyCollect, `    endpoints:
      - { name: payment-notify, method: POST, path: /webhooks/payment, severity: high }
      - { name: qr, methods: [GET, HEAD], path: "/qr/*", severity: medium }
      - { name: item, method: GET, path: "/items/:id", severity: medium }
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

	ep := func(s string) string { return "    endpoints:\n      - { " + s + " }\n" }
	goodEP := ep("name: a, method: POST, path: /webhooks/payment, severity: high")
	sess := func(s string) string { return "    session: { " + s + " }\n" }
	line := "lines: [{ name: rate, min_ips: 3, severity: medium }]"
	var many strings.Builder
	many.WriteString("    endpoints:\n")
	for i := 0; i <= MaxWAFCollateralEndpoints; i++ {
		fmt.Fprintf(&many, "      - { name: e%d, method: GET, path: /p%d, severity: high }\n", i, i)
	}
	for _, x := range []struct{ name, collect, body, want string }{
		{"入口の重大度は暗黙の既定を持たない", hourlyCollect, ep("name: a, method: POST, path: /a"), "severity"},
		{"入口の重大度の値", hourlyCollect, ep("name: a, method: POST, path: /a, severity: low"), "severity"},
		{"入口の名前が無い", hourlyCollect, ep("method: POST, path: /a, severity: high"), "name"},
		{"入口の名前に key の区切り", hourlyCollect, ep("name: 'a|b', method: POST, path: /a, severity: high"), "name"},
		{"入口のメソッドが無い", hourlyCollect, ep("name: a, path: /a, severity: high"), "method"},
		{"method と methods", hourlyCollect, ep("name: a, method: POST, methods: [GET], path: /a, severity: high"), "method"},
		{"入口のパスが正規表現", hourlyCollect, ep("name: a, method: POST, path: '^/a$', severity: high"), "path"},
		{"入口の名前が重なる", hourlyCollect, goodEP + "      - { name: a, method: GET, path: /b, severity: high }\n", "endpoints[1]"},
		{"同じ入口を 2 行", hourlyCollect, goodEP + "      - { name: b, methods: [GET, POST], path: /webhooks/payment, severity: high }\n", "endpoints[1]"},
		{"入口の数の上限", hourlyCollect, many.String(), "endpoints"},
		{"ラベルが waf_managed_labels に無い", hourlyCollect, "    labels: [{ label: 'awswaf:managed:aws:bot-control:bot:other', severity: medium }]\n", "waf_managed_labels"},
		{"ラベルの重大度", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "' }]\n", "severity"},
		{"ラベルを 2 行", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "', severity: medium }, { label: '" + collateralLabel + "', severity: high }]\n", "labels[1]"},
		{"数えないルールの形", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: ['a b'] }]\n", "exclude_rules"},
		{"数えないルールに key の区切り", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: ['a|b'] }]\n", "exclude_rules"},
		{"数えないルールにグループの中のルール", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: ['group/inner'] }]\n", "exclude_rules"},
		{"数えないルールの長さ", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: [" + strings.Repeat("a", 129) + "] }]\n", "exclude_rules"},
		{"数えないルールを 2 度", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: [r, r] }]\n", "exclude_rules"},
		{"数えないルールの数の上限", hourlyCollect, "    labels: [{ label: '" + collateralLabel + "', severity: medium, exclude_rules: [r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10] }]\n", "exclude_rules"},
		{"min_count の下限", hourlyCollect, goodEP + "    min_count: -1\n", "min_count"},
		{"session の match が無い", hourlyCollect, sess("cookie: _example_session, " + line), "match"},
		{"session の match の値", hourlyCollect, sess("match: cookie, cookie: _example_session, " + line), "match"},
		{"cookie_name の Cookie が無い", hourlyCollect, sess("match: cookie_name, " + line), "cookie"},
		{"Cookie の名前に正規表現の文字", hourlyCollect, sess("match: cookie_name, cookie: 'a|b', " + line), "cookie"},
		{"Cookie の名前に /", hourlyCollect, sess("match: cookie_name, cookie: 'a/b', " + line), "cookie"},
		{"Cookie の名前の長さ", hourlyCollect, sess("match: cookie_name, cookie: " + strings.Repeat("a", 65) + ", " + line), "cookie"},
		{"cookie_header に Cookie の名前", hourlyCollect, sess("match: cookie_header, cookie: _example_session, " + line), "cookie"},
		{"国の形", hourlyCollect, sess("match: cookie_header, countries: [jp], " + line), "countries"},
		{"国の長さ", hourlyCollect, sess("match: cookie_header, countries: [JPN], " + line), "countries"},
		{"国を 2 度", hourlyCollect, sess("match: cookie_header, countries: [JP, JP], " + line), "countries"},
		{"行が無い", hourlyCollect, sess("match: cookie_header"), "lines"},
		{"行の名前が重なる", hourlyCollect, sess("match: cookie_header, lines: [{ name: a, min_ips: 3, severity: medium }, { name: a, min_count: 1, severity: high }]"), "lines[1]"},
		{"行に数の下限が無い", hourlyCollect, sess("match: cookie_header, lines: [{ name: a, severity: medium }]"), "min_count"},
		{"行の重大度", hourlyCollect, sess("match: cookie_header, lines: [{ name: a, min_ips: 1 }]"), "severity"},
		{"行のルールの形", hourlyCollect, sess("match: cookie_header, lines: [{ name: a, rules: ['a b'], min_ips: 1, severity: high }]"), "rules"},
		{"行のルールを 2 度", hourlyCollect, sess("match: cookie_header, lines: [{ name: a, rules: [r, r], min_ips: 1, severity: high }]"), "rules"},
		{"時の単位で読むソースが無い", "", goodEP, "collect: hourly"},
		{"session も時の単位で読むソースが要る", "", sess("match: cookie_header, " + line), "collect: hourly"},
	} {
		_, err := Load(write(t, collateralConfig(x.collect, x.body)))
		if err == nil || !strings.Contains(err.Error(), "waf_collateral") || !strings.Contains(err.Error(), x.want) {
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

// endpoints と session は収集の条件なので overrides では変えられない。labels と min_count は判定だけなので変えられる。
func TestWAFCollateralOverrides(t *testing.T) {
	base := collateralConfig(hourlyCollect, "    min_count: 1\n")
	with := func(over string) string {
		return strings.Replace(base, "root_usage]\n", "root_usage]\n    overrides: { waf_collateral: "+over+" }\n", 1)
	}
	for _, x := range []struct{ name, over, want string }{
		{"入口", "{ endpoints: [{ name: a, method: POST, path: /a, severity: high }] }", "waf_collateral.endpoints"},
		{"session", "{ session: { match: cookie_header, lines: [{ name: a, min_ips: 1, severity: high }] } }", "waf_collateral.session"},
		{"ラベルの検査", "{ labels: [{ label: 'awswaf:managed:aws:bot-control:bot:other', severity: high }] }", "waf_managed_labels"},
		{"数えないルールの検査", "{ labels: [{ label: '" + collateralLabel + "', severity: high, exclude_rules: ['a b'] }] }", "exclude_rules"},
	} {
		_, err := Load(write(t, with(x.over)))
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want %q", x.name, err, x.want)
		}
	}
	// exclude_rules も判定だけ (時の値は終了ルールを軸に持つ) なので変えられる
	cfg, err := Load(write(t, with("{ min_count: 5, labels: [{ label: '"+collateralLabel+"', severity: high, exclude_rules: [crawler-limit-example] }] }")))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Checks.WAFCollateral.Labels); n != 0 {
		t.Fatalf("checks: に漏れた: %d", n)
	}
}

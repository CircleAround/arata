package cwlogs

import (
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// client_mix (ADR 0100 の 1 節)。JA4・UA の値はすべて架空。

const (
	ja4App     = "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb" // 本物のアプリ (設定の一覧)
	ja4Tool    = "t13d311100_eeeeeeeeeeee_ffffffffffff" // 道具 (ALPN を送らない)
	ja4ToolC2  = "t13d311100_eeeeeeeeeeee_cccccccccccc" // 同じ a 部・b 部で c 部だけ違う
	ja4Browser = "t13d1717h2_dddddddddddd_eeeeeeeeeeee" // ブラウザ (h2)
)

func clientChecks() config.Checks {
	c := config.DefaultChecks()
	c.ClientMismatch = config.ClientMismatch{Sources: []string{"waf"}, MinCount: 20, Families: []config.ClientFamily{
		{Name: "app_ios", Kind: config.FamilyApp, Claim: `ExampleApp/[^ ]* \([^)]*ios`, Shape: `ExampleApp/[0-9]+\.[0-9]+\.[0-9]+ \(ios; [a-z]{2}_[A-Z]{2}\)`, JA4: []string{ja4App}},
		{Name: "browser", Kind: config.FamilyBrowser, Claim: `Mozilla/5\.0 `},
	}}
	c.WAFReview.TrustedCIDRs = []string{"192.0.2.0/24"}
	return c
}

func TestClientMixQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	q, err := ClientMixQuery(p, clientChecks())
	if err != nil {
		t.Fatal(err)
	}
	if q.Name != ClientPartsQuery {
		t.Fatal(q.Name)
	}
	for _, want := range []string{
		`filter action = "ALLOW" and ispresent(ja4Fingerprint)`,
		`not isIpInSubnet(ip, "192.0.2.0/24")`,
		`| parse @message /"name":"[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]","value":"(?<ua>[^"]{0,512})/`,
		`| parse ua /^(?<cm_app_ios>(?:ExampleApp\/[^ ]* \([^)]*ios))/`,
		`| parse ua /^(?<sm_app_ios>(?:ExampleApp\/[0-9]+\.[0-9]+\.[0-9]+ \(ios; [a-z]{2}_[A-Z]{2}\)))$/`,
		`| parse ua /^(?<cm_browser>(?:Mozilla\/5\.0 ))/`,
		`| fields ispresent(ua) as has_ua, ispresent(cm_app_ios) as c_app_ios, ispresent(sm_app_ios) as s_app_ios, ispresent(cm_browser) as c_browser`,
		`| stats count(*) as n, count_distinct(ip) as ips by bin(1h) as t, ja4Fingerprint as ja4, has_ua, c_app_ios, s_app_ios, c_browser`,
		`| limit 10000`,
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("missing %q in\n%s", want, q.Query)
		}
	}
	// 形を持たない系統 (browser) は shape の parse をしない。UA の原文を結果に出さない (stats の by に ua が無い)
	if strings.Contains(q.Query, "sm_browser") || strings.Contains(q.Query, ", ua") {
		t.Fatal(q.Query)
	}
	// 系統が無ければ流さない
	c := clientChecks()
	c.ClientMismatch.Families = nil
	if _, err := ClientMixQuery(p, c); err == nil {
		t.Fatal("no families")
	}
}

// 8 つの系統に上限の長さの正規表現を書いても、文は 10,000 文字に収まる (ADR 0100 の 2 節)。
func TestClientMixQueryLength(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	c := clientChecks()
	c.ClientMismatch.Families = nil
	re := strings.Repeat("a", 256)
	for i := 0; i < config.MaxClientFamilies; i++ {
		name := "family_name_long_" + string(rune('a'+i)) + "_xxxxxxxxxxxxx"
		c.ClientMismatch.Families = append(c.ClientMismatch.Families, config.ClientFamily{Name: name, Kind: config.FamilyApp, Claim: re, Shape: re, JA4: []string{ja4App}})
	}
	// B から外すラベルと規則も上限まで (数は 20 ずつ、長さは合わせて 1,000 文字まで。ADR 0100 の追記)
	for i := 0; i < config.MaxClientExcludes; i++ {
		c.ClientMismatch.ExcludeWAFLabels = append(c.ClientMismatch.ExcludeWAFLabels, strings.Repeat(string(rune('a'+i)), 23)+":x")
		c.ClientMismatch.ExcludeWAFRules = append(c.ClientMismatch.ExcludeWAFRules, strings.Repeat(string(rune('a'+i)), 25))
	}
	if err := config.ValidateClientExcludes(c.ClientMismatch); err != nil {
		t.Fatal(err)
	}
	q, err := ClientMixQuery(p, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Query) > ListedQueryLen {
		t.Fatalf("%d", len(q.Query))
	}
}

// 守る規則: config が受け付けた正規表現は、クエリの /.../ から抜け出さない (区切りの / は、こちらが置いた閉じの / だけ)。
func FuzzClientRegexLiteral(f *testing.F) {
	for _, s := range []string{`ExampleApp/[^ ]*`, `a\\`, `a\`, `\/`, `a/b/c`, `[/]`, `\Qa/`, `a)|(b`, `(?:x)/`, "a\nb", `\x2f`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, re string) {
		if config.ValidateClientRegex("claim", re) != nil {
			return
		}
		line := clientParse("cm_x", re, false)
		const head = "| parse ua /"
		if !strings.HasPrefix(line, head) {
			t.Fatal(line)
		}
		end := regexEnd(line[len(head):])
		if end < 0 || len(head)+end+1 != len(line) {
			t.Fatalf("the regex closes at %d of %q (from %q)", end, line, re)
		}
		if strings.ContainsAny(line, "\n\r") {
			t.Fatalf("newline in %q", line)
		}
	})
}

// regexEnd は /.../ の中身 s の、閉じの / の位置 (\ の次の文字は飛ばす)。無ければ -1。
func regexEnd(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '/':
			return i
		}
	}
	return -1
}

var clientNow = time.Date(2026, 10, 21, 4, 20, 0, 0, time.UTC)

// clientRows は時ごとの結果の行。
func clientRows(in *cwl.StartQueryInput) []map[string]string {
	h := time.Unix(*in.StartTime, 0).UTC()
	t := h.Format("2006-01-02 15:04:05.000")
	row := func(ja4, hasUA, cApp, sApp, cBrowser, n, ips string) map[string]string {
		return cwlogstest.Rows("t", t, "ja4", ja4, "has_ua", hasUA, "c_app_ios", cApp, "s_app_ios", sApp, "c_browser", cBrowser, "n", n, "ips", ips)
	}
	switch h.Hour() {
	case 2:
		return []map[string]string{
			row(ja4App, "1", "1", "1", "0", "500", "300"), // 本物のアプリ
			row(ja4App, "1", "1", "0", "0", "3", "2"),     // 形の崩れ (A の候補)
			row(ja4Tool, "1", "1", "1", "0", "40", "4"),   // 形を真似た道具 (A の候補)
			row(ja4Tool, "1", "0", "0", "1", "120", "9"),  // ブラウザを名乗る道具 (B の候補)
			row(ja4ToolC2, "1", "0", "0", "1", "30", "3"), // 同じ群の c 部違い
			row(ja4Browser, "1", "0", "0", "1", "900", "400"),
			row(ja4Tool, "1", "0", "0", "0", "7", "1"),            // どの系統も名乗らない
			row(ja4Tool, "0", "0", "0", "0", "5", "1"),            // UA が無い
			row("t13d1516h2_AAAA", "1", "0", "0", "1", "11", "1"), // JA4 の形でない
		}
	case 3:
		return []map[string]string{
			row(ja4Tool, "1", "0", "0", "1", "80", "12"),
			row(ja4App, "1", "1", "1", "1", "200", "150"), // 2 つの系統を名乗れば先に書いた系統
		}
	}
	return nil
}

func clientCollector(t *testing.T, parts *memParts) (*Collector, *sinkRecorder, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("ja4Fingerprint as ja4", cwlogstest.Response{RowsFor: clientRows})
	col, err := New(wafSource(), clientChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return clientNow }
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindWAFClient: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: clientNow.Add(-3 * time.Hour), To: clientNow}, sink); err != nil {
		t.Fatal(err)
	}
	return col, sink, f
}

func TestCollectClientMix(t *testing.T) {
	col, sink, f := clientCollector(t, &memParts{})
	if !hasKind(col.Yields(), record.KindWAFClient) {
		t.Fatal(col.Yields())
	}
	// client_mix だけを流す (形式の集計は流さない)
	for _, q := range f.Queries() {
		if !strings.Contains(q, "ja4Fingerprint as ja4") {
			t.Fatalf("unexpected query %s", q)
		}
	}
	day := "2026-10-21"
	got := sink.metrics()
	want := map[string]float64{
		day + "|" + MetricClientMix + "|app_ios|" + ja4App + "|ok":    700,
		day + "|" + MetricClientMix + "|app_ios|" + ja4App + "|ng":    3,
		day + "|" + MetricClientMix + "|app_ios|" + ja4Tool + "|ok":   40,
		day + "|" + MetricClientMix + "|browser|" + ja4Tool + "|-":    200,
		day + "|" + MetricClientMix + "|browser|" + ja4ToolC2 + "|-":  30,
		day + "|" + MetricClientMix + "|browser|" + ja4Browser + "|-": 900,
		day + "|" + MetricClientMixIPs + "|app_ios|" + ja4App + "|ok": 300, // 時の最大
		day + "|" + MetricClientMixIPs + "|browser|" + ja4Tool + "|-": 12,
		day + "|" + MetricClientMixUnclaimed + "|" + ja4Tool:          7,
		day + "|" + MetricClientMixNoUA + "|":                         5,
		day + "|" + MetricClientMixInvalid + "|":                      11,
		day + "|" + MetricClientMixHours + "|":                        4, // 0〜3 時
		// 印の候補 (A: 形の崩れ・一覧に無い JA4、B: ブラウザの名乗りで ALPN が 00・h1) だけ、時ごとの件数を残す
		day + "|" + MetricClientMixHour + "|app_ios|" + ja4App + "|ng|02":   3,
		day + "|" + MetricClientMixHour + "|app_ios|" + ja4Tool + "|ok|02":  40,
		day + "|" + MetricClientMixHour + "|browser|" + ja4Tool + "|-|02":   120,
		day + "|" + MetricClientMixHour + "|browser|" + ja4Tool + "|-|03":   80,
		day + "|" + MetricClientMixHour + "|browser|" + ja4ToolC2 + "|-|02": 30,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %v want %v", k, got[k], v)
		}
	}
	for k := range got {
		if strings.Contains(k, MetricClientMixHour+"|") && want[k] == 0 {
			t.Errorf("unexpected %s", k)
		}
		if strings.Contains(k, "AAAA") {
			t.Errorf("invalid JA4 in a key: %s", k)
		}
	}
	for _, r := range sink.recs {
		if m := r.(record.Metric); m.From != record.KindWAFClient {
			t.Fatalf("%+v", m)
		}
	}
}

// 時の単位で続きから読む: 読んだ時を読み直さない。
func TestCollectClientMixIncremental(t *testing.T) {
	parts := &memParts{}
	clientCollector(t, parts)
	_, sink, f := clientCollector(t, parts)
	if n := len(f.Queries()); n != 0 {
		t.Fatalf("re-read %d hours", n)
	}
	if sink.metrics()["2026-10-21|"+MetricClientMix+"|browser|"+ja4Tool+"|-"] != 0 {
		// 読んだ時が無ければ日の値を出し直さない
		t.Fatal("re-emitted")
	}
}

// 守る規則: パニックしない。読めた行の JA4 は形のとおり、系統は設定の名前、件数は 1 以上の整数。
// 外す印 (excluded) は、ブラウザの系統を名乗り、x_label か x_rule が立った行だけ (アプリの名乗りは外さない。ADR 0100 の追記)。
func FuzzReadClientRow(f *testing.F) {
	f.Add(ja4App, "1", "1", "0", "0", "12", "3", "1", "0")
	f.Add("x", "true", "true", "true", "", "1e400", "-1", "", "true")
	f.Add(ja4Tool, "0", "", "", "1", "NaN", "", "0", "0")
	f.Add(ja4Tool, "1", "0", "0", "1", "40", "3", "1", "")
	fams := clientChecks().ClientMismatch.Families
	f.Fuzz(func(t *testing.T, ja4s, hasUA, cApp, sApp, cBrowser, n, ips, xl, xr string) {
		r := map[string]string{"t": "2026-10-21 02:00:00.000", "ja4": ja4s, "has_ua": hasUA, "c_app_ios": cApp, "s_app_ios": sApp, "c_browser": cBrowser, "n": n, "ips": ips,
			"x_label": xl, "x_rule": xr}
		row, ok := readClientRow(r, fams)
		if !ok {
			return
		}
		if row.excluded != (row.family == "browser" && (flagOn(xl) || flagOn(xr))) {
			t.Fatalf("excluded %v: %+v", row.excluded, row)
		}
		if row.n < 1 || row.n != float64(int64(row.n)) || row.ips < 0 || row.ips > row.n {
			t.Fatalf("%+v", row)
		}
		if row.invalid {
			return
		}
		if len(row.ja4) != 36 || row.family != "" && row.family != "app_ios" && row.family != "browser" ||
			row.shape != "" && row.shape != "ok" && row.shape != "ng" && row.shape != "-" {
			t.Fatalf("%+v", row)
		}
	})
}

func hasKind(ks []record.Kind, k record.Kind) bool {
	for _, x := range ks {
		if x == k {
			return true
		}
	}
	return false
}

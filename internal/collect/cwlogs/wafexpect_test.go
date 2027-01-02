package cwlogs

import (
	"context"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
)

// waf_rule_expect の材料 (ADR 0178)。値はすべて架空。

const (
	expectTool = "block-tool-example"
	expectJA4  = "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb"
	expectBot  = "awswaf:managed:aws:bot-control:signal:automated_browser"
)

var expectFamilies = []config.ClientFamily{{Name: "tool", Kind: config.FamilyBrowser, Claim: "curl/"}, {Name: "browser", Kind: config.FamilyBrowser, Claim: `Mozilla/5\.0 `}}

func expectChecks() config.Checks {
	c := wafEquivChecks()
	c.ClientMismatch.Families = expectFamilies
	c.WAFRuleExpect = config.WAFRuleExpect{Window: "1h",
		Rules: []config.WAFRuleExpectRule{{Rule: expectTool, MayStop: config.WAFExpectIf{Methods: []string{"GET", "HEAD"}, CountriesNot: []string{"JP"}, Clients: []string{"tool"}}, MinCount: 5, Severity: "high"}},
		MustStop: []config.WAFRuleExpectMustRow{
			{Name: "tool-a", Match: config.WAFExpectIf{JA4: []string{"*_aaaaaaaaaaaa"}, Entries: []config.Endpoint{{Method: "POST", Path: "/orders/:id"}}}, MinCount: 3, Severity: "high"},
			{Name: "bot", Match: config.WAFExpectIf{Labels: []string{expectBot}, Countries: []string{"JP", "US"}}, MinCount: 3, Severity: "high"},
		}}
	return c
}

func expectEv(hour int, action, rule, method, uri, country, ja4, ua string, n int, labels ...string) cwlogstest.Event {
	var l []string
	for _, x := range labels {
		l = append(l, `{"name":"`+x+`"}`)
	}
	kv := []string{"@message", `{"httpRequest":{"headers":[{"name":"User-Agent","value":"` + ua + `"}]},"labels":[` + strings.Join(l, ",") + `]}`}
	if country != "" {
		kv = append(kv, "httpRequest.country", country)
	}
	if ja4 != "" {
		kv = append(kv, "ja4Fingerprint", ja4)
	}
	return wafEv(21, hour, "prod-waf", action, rule, "REGULAR", method, uri, "203.0.113.9", n, kv...)
}

func expectMark12(c config.Checks) (rule, toolA, bot string) {
	w := c.WAFRuleExpect
	return WAFExpectMark(w.Rules[0].MayStop, expectFamilies), WAFExpectMark(w.MustStop[0].Match, expectFamilies), WAFExpectMark(w.MustStop[1].Match, expectFamilies)
}

func expectMetrics(m map[string]float64) map[string]float64 {
	out := map[string]float64{}
	for k, v := range m {
		if p := strings.SplitN(k, "|", 3); p[1] == MetricWAFExpectRuleHour || p[1] == MetricWAFExpectPassHour {
			out[p[2]] = v
		}
	}
	return out
}

func expectRead(m map[string]float64, mark string) []string {
	var out []string
	for k := range m {
		if p := strings.Split(k, "|"); p[1] == MetricWAFExpectHoursRead && p[2] == mark {
			out = append(out, p[3])
		}
	}
	slices.Sort(out)
	return out
}

func TestWAFExpectHours(t *testing.T) {
	c := expectChecks()
	rule, toolA, bot := expectMark12(c)
	evs := []cwlogstest.Event{
		// 想定の内: 国外の GET・HEAD で、道具の名乗り
		expectEv(1, "BLOCK", expectTool, "GET", "/x", "US", "", "curl/8.0", 4),
		expectEv(1, "CAPTCHA", expectTool, "HEAD", "/x", "FR", "", "curl/8.0", 2),
		// 想定の外: 条件の 1 つだけが外れる。国が分からない要求も外
		expectEv(1, "BLOCK", expectTool, "GET", "/x", "JP", "", "curl/8.0", 1),
		expectEv(1, "BLOCK", expectTool, "POST", "/x", "US", "", "curl/8.0", 10),
		expectEv(1, "BLOCK", expectTool, "GET", "/x", "US", "", "Mozilla/5.0 curl/8.0", 100),
		expectEv(1, "BLOCK", expectTool, "GET", "/x", "", "", "curl/8.0", 1000),
		expectEv(1, "BLOCK", expectTool, "GET", "/x", "-", "", "curl/8.0", 10000),
		expectEv(1, "CHALLENGE", expectTool, "GET", "/x", "JP", "", "curl/8.0", 7),
		// ほかのルール・通した行は rules に数えない
		expectEv(1, "BLOCK", "other-example", "GET", "/x", "JP", "", "curl/8.0", 3),
		expectEv(1, "ALLOW", expectTool, "GET", "/x", "JP", "", "curl/8.0", 3),
		// must_stop: 口と JA4 の b 部
		expectEv(2, "ALLOW", "Default_Action", "POST", "/orders/42?a=1", "JP", expectJA4, "x", 5),
		expectEv(2, "ALLOW", "allow-example", "POST", "/orders/43/", "JP", "t12d0809h1_aaaaaaaaaaaa_cccccccccccc", "x", 6),
		expectEv(2, "BLOCK", "other-example", "POST", "/orders/44", "JP", expectJA4, "x", 8),
		expectEv(2, "CAPTCHA", "other-example", "POST", "/orders/44", "JP", expectJA4, "x", 1),
		expectEv(2, "ALLOW", "Default_Action", "GET", "/orders/42", "JP", expectJA4, "x", 50),
		expectEv(2, "ALLOW", "Default_Action", "POST", "/orders/42/items", "JP", expectJA4, "x", 50),
		expectEv(2, "ALLOW", "Default_Action", "POST", "/orders/42", "JP", "t13d1516h2_cccccccccccc_aaaaaaaaaaaa", "x", 50),
		expectEv(2, "ALLOW", "Default_Action", "POST", "/orders/42", "JP", "", "x", 50),
		// ラベルと国
		expectEv(3, "ALLOW", "Default_Action", "GET", "/", "US", "", "x", 9, "awswaf:example:other", expectBot),
		expectEv(3, "ALLOW", "Default_Action", "GET", "/", "FR", "", "x", 90, expectBot),
		expectEv(3, "ALLOW", "Default_Action", "GET", "/", "JP", "", "x", 90, expectBot+"_x"),
		// 要求の側の値に書いた偽りのラベルには当たらない
		expectEv(3, "ALLOW", "Default_Action", "GET", "/", "JP", "", `\"name\":\"`+expectBot+`\"`, 90),
	}
	got, _ := runCollateralEvents(t, c, evs)
	want := map[string]float64{
		expectTool + "|" + rule + "|BLOCK|in|01":      4,
		expectTool + "|" + rule + "|CAPTCHA|in|01":    2,
		expectTool + "|" + rule + "|BLOCK|out|01":     11111,
		expectTool + "|" + rule + "|CHALLENGE|out|01": 7,
		toolA + "|pass|02":                            11,
		toolA + "|stop|02":                            9,
		bot + "|pass|03":                              9,
	}
	if m := expectMetrics(got); !reflect.DeepEqual(m, want) {
		t.Fatalf("got  %v\nwant %v", m, want)
	}
	for _, m := range []string{rule, toolA, bot} {
		if r := expectRead(got, m); strings.Join(r, ",") != "00,01,02,03,04,05,06,07,08" {
			t.Fatalf("読み終えた時 %s: %v", m, r)
		}
	}
	// 行の順が入れ替わっても同じ
	slices.Reverse(evs)
	again, _ := runCollateralEvents(t, c, evs)
	if !reflect.DeepEqual(expectMetrics(again), want) {
		t.Fatalf("行の順で変わった: %v", expectMetrics(again))
	}
}

// 条件を書かなければ、文も部品の印も 1 バイトも変わらない。書いても、本数・範囲・行の軸は変わらない。
func TestWAFExpectKeepsQueries(t *testing.T) {
	queries := func(c config.Checks, collect string) []MergedQuery {
		src := wafSource()
		src.Collect = collect
		col, err := New(src, c, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		return col.formatQueries()
	}
	base, with := wafEquivChecks(), expectChecks()
	base.ClientMismatch = with.ClientMismatch
	if a, b := queries(base, ""), queries(with, ""); !reflect.DeepEqual(a, b) {
		t.Fatal("日の頭から読むソースの文が変わった")
	}
	a, b := queries(base, config.CollectHourlyMode), queries(with, config.CollectHourlyMode)
	if len(a) != len(b) || !reflect.DeepEqual(a[1:], b[1:]) || a[0].Stamp != nil {
		t.Fatal("waf_lines のほかが変わった")
	}
	if b[0].Stamp[expectMarksRow] == "" || strings.Count(b[0].Query, " as xe_") != 3 {
		t.Fatalf("印の列が無い: %s", b[0].Query)
	}
	axes := func(q string) string { return q[strings.LastIndex(q, " by "):] }
	head := a[0].Query[:strings.Index(a[0].Query, "\n| stats ")]
	if axes(a[0].Query) != axes(b[0].Query) || !strings.HasPrefix(b[0].Query, head) {
		t.Fatalf("軸か前処理が変わった:\n%s", b[0].Query)
	}
	// 長すぎる文は config check が止める
	for i := 0; i < 20; i++ {
		var l []string
		for j := 0; j < 5; j++ {
			l = append(l, "awswaf:example:"+strings.Repeat("a", 100)+strconv.Itoa(i*10+j))
		}
		with.WAFRuleExpect.MustStop = append(with.WAFRuleExpect.MustStop, config.WAFRuleExpectMustRow{Name: "n" + strconv.Itoa(i), Match: config.WAFExpectIf{Labels: l}})
	}
	src := wafSource()
	src.Collect = config.CollectHourlyMode
	col, _ := New(src, with, &cwlogstest.Fake{})
	if long := col.LongQueries(); len(long) != 1 || !strings.Contains(long[0], "waf_rule_expect") {
		t.Fatalf("%v", long)
	}
}

// 条件を書く前・変える前に読んだ時は、値も読み終えた印も作らない。読み直しもしない。
func TestWAFExpectAfterChange(t *testing.T) {
	evs := []cwlogstest.Event{expectEv(1, "BLOCK", expectTool, "GET", "/x", "JP", "", "curl/8.0", 9), expectEv(3, "BLOCK", expectTool, "GET", "/x", "JP", "", "curl/8.0", 9)}
	parts := &memParts{}
	start := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	run := func(c config.Checks, from, hour int) map[string]float64 {
		f := &cwlogstest.Fake{}
		sim := &cwlogstest.Sim{Events: evs}
		registerWAF(f, sim, wafPreds{c: c})
		f.On("as k by acl, grp, n", sim.Response(nil))
		src := wafSource()
		src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
		col, err := New(src, c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Parts = parts
		at := start.Add(time.Duration(hour)*time.Hour + 7*time.Minute)
		col.Now = func() time.Time { return at }
		got, _ := runHourly(t, col, start.Add(time.Duration(from)*time.Hour), []time.Time{at})
		for _, q := range f.Queries() {
			if strings.Contains(q, "as lines_total") && from > 0 && !strings.Contains(q, "xe_") {
				t.Fatalf("印の列が無い: %s", q)
			}
		}
		return got
	}
	before := wafEquivChecks()
	if m := run(before, 0, 2); len(expectMetrics(m)) != 0 {
		t.Fatalf("%v", m)
	}
	c := expectChecks()
	rule, _, _ := expectMark12(c)
	m := run(c, 2, 4)
	if got := expectMetrics(m); !reflect.DeepEqual(got, map[string]float64{expectTool + "|" + rule + "|BLOCK|out|03": 9}) {
		t.Fatalf("%v", got)
	}
	if r := expectRead(m, rule); strings.Join(r, ",") != "02,03" {
		t.Fatalf("%v", r)
	}
	// 条件の並びの順だけを変えても同じ印。中身を変えれば別の印
	same, other := c.WAFRuleExpect.Rules[0].MayStop, c.WAFRuleExpect.Rules[0].MayStop
	same.Methods, other.Methods = []string{"HEAD", "GET"}, []string{"GET"}
	if WAFExpectMark(same, expectFamilies) != rule || WAFExpectMark(other, expectFamilies) == rule {
		t.Fatal("印")
	}
	// strip_path_prefix・client_mismatch の claim を変えても、前の部品とは混ざらない
	if x := (expectMark{mark: rule}); x.stampName("/v1") == x.stampName("") || x.stampName("/v1") == x.stampName("/v2") {
		t.Fatal("strip_path_prefix")
	}
	if WAFExpectMark(same, []config.ClientFamily{{Name: "tool", Claim: "wget/"}}) == rule {
		t.Fatal("claim")
	}
}

// 行数の上限で切れた時は、数は下限として残し、読み終えた印は書かない。
func TestWAFExpectTruncated(t *testing.T) {
	c := expectChecks()
	rule, _, _ := expectMark12(c)
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		from := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
		n := 1
		if from.Hour() == 1 {
			n = MaxRows
		}
		var rows []map[string]string
		for i := 0; i < n; i++ {
			rows = append(rows, cwlogstest.Rows("day", from.Format("2006-01-02 15:00:00.000"), "acl", "prod-waf", "rule", expectTool, "action", "BLOCK", "x", strconv.Itoa(i),
				"lines_total", "3", "lines_matched", "3", "xe_"+rule, "1"))
		}
		return rows
	}})
	for _, q := range []string{`filter action = "BLOCK" or`, `action in ["CHALLENGE", "CAPTCHA"] or`, "as waf_rule_count_match", "as k by acl, grp, n"} {
		f.On(q, cwlogstest.Response{})
	}
	col, _ := hourlyCollector(t, f, &memParts{})
	col.checks = c
	start := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	at := start.Add(2*time.Hour + 7*time.Minute)
	col.Now = func() time.Time { return at }
	sink := &sinkRecorder{}
	if err := col.Collect(context.Background(), collect.Window{From: start, To: at}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	if r := expectRead(m, rule); strings.Join(r, ",") != "00" {
		t.Fatalf("%v", r)
	}
	if got := expectMetrics(m); got[expectTool+"|"+rule+"|BLOCK|out|01"] != 2*MaxRows || got[expectTool+"|"+rule+"|BLOCK|in|00"] != 1 {
		t.Fatalf("%v", got)
	}
}

func TestCountriesNot(t *testing.T) {
	re := regexp.MustCompile("^" + countriesNot([]string{"JP", "JM", "US", "AZ"}) + "$")
	for a := 'A'; a <= 'Z'; a++ {
		for b := 'A'; b <= 'Z'; b++ {
			c := string(a) + string(b)
			if got := re.MatchString(c); got == slices.Contains([]string{"JP", "JM", "US", "AZ"}, c) {
				t.Errorf("%s: %v", c, got)
			}
		}
	}
	for _, s := range []string{"", "-", "J", "jp", "FRA"} {
		if re.MatchString(s) {
			t.Errorf("%q に当たる", s)
		}
	}
}

// 設定の検証を通った条件 (値は架空の候補から選ぶ) と、信用できない要求の値について:
//   - 文は Sim が受け付け (同じ名前・同じ正規表現・引数の数)、印の数は Go で条件を 1 つずつ当てた答えと同じ (ほかの条件を一緒に書いても変わらない)
//   - 結果の行に、要求の値 (国・JA4・UA・パス) が出ない
func FuzzWAFExpect(f *testing.F) {
	f.Add(uint64(0x1ff), uint64(0x35), "POST", "/orders/42?a=1", "US", expectJA4, "curl/8.0", true)
	f.Add(uint64(0x0f0f), uint64(0xffff), "GET", `/a"b POST /orders/1`, "JP", "", `Mozilla/5.0 "x`, false)
	f.Add(uint64(1<<20-1), uint64(3), "POSTX", "/orders/1", "-", expectJA4+"x", "", true)
	pick := func(bits uint64, at int, all ...string) []string {
		var out []string
		for i, s := range all {
			if bits>>(at+i)&1 == 1 {
				out = append(out, s)
			}
		}
		return out
	}
	cond := func(b uint64) config.WAFExpectIf {
		m := config.WAFExpectIf{Methods: pick(b, 0, "GET", "POST"), JA4: pick(b, 2, expectJA4, "*_cccccccccccc", "t12d0809h1_aaaaaaaaaaaa"), Clients: pick(b, 5, "tool", "browser"), Labels: pick(b, 7, expectBot, "awswaf:example:a")}
		if c := pick(b, 9, "JP", "US"); b>>11&1 == 1 {
			m.Countries = c
		} else {
			m.CountriesNot = c
		}
		for _, p := range pick(b, 12, "/orders/:id", "/a/*", "/") {
			m.Entries = append(m.Entries, config.Endpoint{Methods: []string{"GET", "POST"}, Path: p, AnyExtension: b>>15&1 == 1})
		}
		if len(m.Methods) > 0 {
			for i := range m.Entries {
				m.Entries[i].Methods = m.Methods
			}
		}
		if reflect.DeepEqual(m, config.WAFExpectIf{}) {
			m.Methods = []string{"GET"}
		}
		return m
	}
	f.Fuzz(func(t *testing.T, a, b uint64, method, uri, country, fp, ua string, label bool) {
		if strings.ContainsAny(method+uri+country+fp+ua, "\n\r") || len(method+uri+country+fp+ua) > 600 || strings.ContainsAny(ua, `"\\`) {
			return // UA は JSON の文字列の中の形 (" と \ は逃がされる) だけを読む
		}
		if strings.ContainsAny(method+country+fp, `" `) {
			return // メソッドは HTTP の token、国と JA4 は WAF が作る値。どちらにも " と空白は入らない
		}
		c := expectChecks()
		c.WAFRuleExpect.Rules[0].MayStop = cond(a)
		c.WAFRuleExpect.MustStop = c.WAFRuleExpect.MustStop[:1]
		c.WAFRuleExpect.MustStop[0].Match = cond(b)
		src := wafSource()
		src.Collect = config.CollectHourlyMode
		col, err := New(src, c, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		var labels []string
		if label {
			labels = []string{expectBot}
		}
		ev := expectEv(1, "BLOCK", expectTool, method, uri, country, fp, ua, 1, labels...)
		q := col.formatQueries()[0].Query
		rows := (&cwlogstest.Sim{Events: []cwlogstest.Event{ev}}).Rows(strings.ReplaceAll(q, "bin(1d)", "bin(1h)"), ev.Time, ev.Time.Add(time.Minute), nil)
		if len(rows) != 1 {
			t.Fatalf("%v", rows)
		}
		for _, x := range col.expectMarks() {
			m := x.m
			ok := len(m.Methods) == 0 || slices.Contains(m.Methods, method)
			ok = ok && (len(m.Countries) == 0 || slices.Contains(m.Countries, country))
			known := regexp.MustCompile(`^[A-Z]{2}$`).MatchString(country)
			ok = ok && (len(m.CountriesNot) == 0 || known && !slices.Contains(m.CountriesNot, country))
			ok = ok && (len(m.JA4) == 0 || slices.ContainsFunc(m.JA4, func(p string) bool { return ja4.MatchPattern(p, fp) }))
			ok = ok && (len(m.Clients) == 0 || slices.Contains(m.Clients, "tool") && strings.HasPrefix(ua, "curl/") || slices.Contains(m.Clients, "browser") && strings.HasPrefix(ua, "Mozilla/5.0 "))
			ok = ok && (len(m.Labels) == 0 || label && slices.Contains(m.Labels, expectBot))
			ok = ok && (len(m.Entries) == 0 || slices.ContainsFunc(m.Entries, func(e config.Endpoint) bool {
				return slices.Contains(e.MethodList(), method) && matchGlob("", strings.ToLower(e.Path), strings.ToLower(uri), e.AnyExtension)
			}))
			if got := rows[0][expectColumn(x.mark)] == "1"; got != ok {
				t.Fatalf("%+v: got %v want %v\n%s", m, got, ok, q)
			}
		}
		for k, v := range rows[0] {
			if strings.HasPrefix(k, "xc") || strings.HasPrefix(k, "xu") || strings.HasPrefix(k, "xl") || strings.HasPrefix(k, "xm") {
				t.Fatalf("%s=%q が結果に出た", k, v)
			}
		}
	})
}

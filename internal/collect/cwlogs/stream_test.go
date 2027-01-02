package cwlogs

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// stream_prefix の外のストリームの行 (ADR 0097) のテスト。

// streamTestSources は形式ごとのソース (stream_prefix なし)。日の単位と時の単位の両方。
func streamTestSources() []config.Source {
	alb := nginxSource()
	alb.ID, alb.Format = "alb", config.FormatALBAccess
	js := nginxSource()
	js.ID, js.Format, js.Fields = "json", config.FormatJSON, map[string]string{"ip": "remote_ip", "path": "path", "status": "status", "method": "method"}
	re := nginxSource()
	re.ID, re.Format, re.Regex = "regex", config.FormatRegex, `Started (?P<method>\w+) "(?P<path>[^"]*)" for (?P<ip>[\d.]+)`
	waf := wafSource()
	wafRes := wafSource()
	wafRes.ID, wafRes.Resources, wafRes.StripPathPrefix = "waf-res", []string{"arn:aws:apigateway:*::/restapis/abc/stages/prod"}, "/prod"
	srcs := []config.Source{nginxSource(), alb, js, re, waf, wafRes, railsSource(), userSource(actorRegex, authRegex), userOnlySource()}
	n := len(srcs)
	for i := 0; i < n; i++ {
		h := srcs[i]
		h.ID += "-hourly"
		h.Collect = config.CollectHourlyMode
		srcs = append(srcs, h)
	}
	return srcs
}

// dumpQueries は collector が流すクエリと doctor のクエリを、名前の順に並べる。
func dumpQueries(t *testing.T, srcs []config.Source, checks config.Checks) string {
	t.Helper()
	var b strings.Builder
	for _, src := range srcs {
		col, err := New(src, checks, &cwlogstest.Fake{})
		if err != nil {
			t.Fatalf("%s: %v", src.ID, err)
		}
		qs := col.Queries()
		p := col.Profile()
		qs["doctor:lines"] = LinesQuery(p)
		qs["doctor:sample"] = SampleQuery(p, 3)
		qs["doctor:rows"] = DoctorQuery(p, 100)
		names := make([]string, 0, len(qs))
		for k := range qs {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Fprintf(&b, "# %s %s\n%s\n\n", src.ID, k, qs[k])
		}
	}
	return b.String()
}

// stream_prefix の無いソースのクエリは、この機能で 1 バイトも変わらない (ゴールデンは機能を足す前のコードで作った)。
func TestQueriesWithoutStreamPrefixUnchanged(t *testing.T) {
	checks := httpEquivChecks()
	checks.WAFReview = wafEquivChecks().WAFReview
	checkGolden(t, "queries_no_stream_prefix.golden", dumpQueries(t, streamTestSources(), checks))
}

// withStream は行に @logStream を付けた写し。
func withStream(ev []cwlogstest.Event, stream string) []cwlogstest.Event {
	out := make([]cwlogstest.Event, len(ev))
	for i, e := range ev {
		f := map[string]string{"@logStream": stream}
		for k, v := range e.Fields {
			f[k] = v
		}
		out[i] = cwlogstest.Event{Time: e.Time, Fields: f, N: e.N}
	}
	return out
}

func streamPrefixed(src config.Source) config.Source {
	src.StreamPrefix = "web/"
	return src
}

// 決定 (ADR 0097): stream_prefix のあるソースは、解釈率のクエリ (qs[0]) だけ `filter @logStream like` をやめ、
// 接頭辞に当たる行に印 (arata_stream) を付けて集計の軸に足す。ほかのクエリと doctor のクエリは filter のまま。
func TestStreamPrefixQueries(t *testing.T) {
	checks := httpEquivChecks()
	checks.WAFReview = wafEquivChecks().WAFReview
	var srcs []config.Source
	for _, s := range streamTestSources() {
		srcs = append(srcs, streamPrefixed(s))
	}
	for _, src := range srcs {
		col, err := New(src, checks, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		for i, q := range col.queries() {
			(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil) // 同じ名前を 2 度定義しない
			marked := strings.Contains(q.Query, `| parse @logStream /^(?<`+StreamField+`>web\/)/`)
			filtered := strings.HasPrefix(q.Query, `filter @logStream like /^web\//`+"\n| ")
			if i == 0 && (!marked || filtered || !strings.Contains(q.Query, ", "+StreamField)) {
				t.Errorf("%s %s: 解釈率のクエリは印を付けて軸に足す:\n%s", src.ID, q.Name, q.Query)
			}
			if i > 0 && (marked || !filtered) {
				t.Errorf("%s %s: ほかのクエリは filter のまま:\n%s", src.ID, q.Name, q.Query)
			}
		}
		p := col.Profile()
		for _, q := range []string{LinesQuery(p), SampleQuery(p, 3), DoctorQuery(p, 100)} {
			if !strings.HasPrefix(q, `filter @logStream like /^web\//`) || strings.Contains(q, StreamField) {
				t.Errorf("%s: doctor のクエリは filter のまま:\n%s", src.ID, q)
			}
		}
	}
	checkGolden(t, "queries_stream_prefix.golden", dumpQueries(t, srcs, checks))
}

// 同じロググループのほかのソースの stream_prefix に当たるストリームは外に数えない。接頭辞の無いソースがあれば (全部を読む)、印を付けない。
func TestStreamSiblings(t *testing.T) {
	src := streamPrefixed(nginxSource())
	col, _ := New(src, httpEquivChecks(), &cwlogstest.Fake{})
	col.SetStreamSiblings([]string{"proxy/", "web/", "proxy/", "a|b"})
	q := col.queries()[0].Query
	if !strings.Contains(q, `| parse @logStream /^(?<`+StreamField+`>web\/)/`+"\n| filter ispresent("+StreamField+`) or @logStream not like /^(proxy\/|a\|b)/`) {
		t.Fatalf("siblings:\n%s", q)
	}
	(&cwlogstest.Sim{}).Rows(q, now, now, nil)

	plain, _ := New(src, httpEquivChecks(), &cwlogstest.Fake{})
	col, _ = New(src, httpEquivChecks(), &cwlogstest.Fake{})
	col.SetStreamSiblings([]string{"proxy/", ""})
	plain.prof.streamPrefix = "" // 比べる相手: 印を付けない形
	if got, want := col.queries()[0].Query, plain.queries()[0].Query; got != want || strings.Contains(got, StreamField) {
		t.Fatalf("a sibling reading all streams covers everything:\n%s\nwant\n%s", got, want)
	}
}

type streamCase struct {
	name     string
	src      config.Source
	checks   config.Checks
	in       []cwlogstest.Event
	register func(f *cwlogstest.Fake, sim *cwlogstest.Sim, c config.Checks, srcID string)
	hourly   bool
}

func streamCases() []streamCase {
	regHTTP := func(f *cwlogstest.Fake, sim *cwlogstest.Sim, c config.Checks, _ string) {
		registerHTTP(f, sim, httpPreds{c: c})
	}
	regWAF := func(f *cwlogstest.Fake, sim *cwlogstest.Sim, c config.Checks, _ string) {
		registerWAF(f, sim, wafPreds{c: c})
		f.On("as waf_ip_rate_p50", wafRateResp())
		f.On("as k by acl, grp, n", sim.Response(nil))
	}
	var rails []cwlogstest.Event
	for i, e := range httpEvents() {
		if i%3 == 0 {
			rails = append(rails, railsReq(e.Time, "", rid(i), "GET", "/.env", "198.51.100.8", 404)...)
		}
		rails = append(rails, railsReq(e.Time.Add(time.Second), "", rid(1000+i), "POST", "/users/sign_in", "198.51.100.7", 401)...)
	}
	rails = append(rails, cwlogstest.Event{Time: now.Add(-3 * time.Hour), Fields: map[string]string{"@message": "garbage line"}, N: 4})
	hourly := func(s config.Source) config.Source {
		s.Collect, s.IngestDelay = config.CollectHourlyMode, 5*time.Minute
		return s
	}
	return []streamCase{
		{"nginx", nginxSource(), httpEquivChecks(), httpEvents(), regHTTP, false},
		{"waf", wafSource(), wafEquivChecks(), wafEvents(), regWAF, false},
		{"request_lines", railsSource(), httpEquivChecks(), rails, registerRequests, false},
		{"nginx-hourly", hourly(nginxSource()), httpEquivChecks(), httpEvents(), regHTTP, true},
		{"waf-hourly", hourly(wafSource()), wafEquivChecks(), wafEvents(), regWAF, true},
	}
}

// runStream は c を流した metrics (時の単位で読むソースは何回かに分けて読む)。
func runStream(t *testing.T, sc streamCase, c *Collector) map[string]float64 {
	t.Helper()
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	if sc.hourly {
		c.Parts = &memParts{}
		got, _ := runHourly(t, c, now.Add(-24*time.Hour), []time.Time{now.Add(-19*time.Hour + 5*time.Minute), now.Add(5 * time.Minute)})
		return got
	}
	c.Now = func() time.Time { return now }
	sink := &sinkRecorder{}
	if err := c.Collect(context.Background(), collect.Window{From: now.Add(-24 * time.Hour), To: now}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

// 決定 (ADR 0097): 外の行の値は、今の値 (解釈率・metric・部分の行から作る日の値) に混ざらない。
// 「filter で絞った今のクエリの結果」(接頭辞の中の行だけのログ) と「印を付けて Go で中だけにした結果」(外の行を足したログ) が同じになる。
func TestStreamOutsideEquivalence(t *testing.T) {
	for _, sc := range streamCases() {
		t.Run(sc.name, func(t *testing.T) {
			in := withStream(sc.in, "web/app/1")
			// 外: 同じ行が移行先のストリームに出た (形式に合う)。合わない行も混ぜる
			out := append(withStream(sc.in, "web-arm64/app/1"), withStream([]cwlogstest.Event{{Time: now.Add(-2 * time.Hour), Fields: map[string]string{"@message": "other app"}, N: 7}}, "worker/1")...)
			for i := range out {
				out[i].Lag = time.Hour // 外の行の遅れも混ざらない (ADR 0189)
			}

			// 今の形: filter で中だけを読む (Sim は filter を解釈しないので、中の行だけのログで同じ意味にする)
			f := &cwlogstest.Fake{}
			sc.register(f, &cwlogstest.Sim{Events: in}, sc.checks, sc.src.ID)
			want, err := New(sc.src, sc.checks, f)
			if err != nil {
				t.Fatal(err)
			}
			wantM := runStream(t, sc, want)

			// 新しい形: 解釈率のクエリは全部の行を読み、Go で中だけにする。ほかのクエリは今までどおり filter で中だけ
			f = &cwlogstest.Fake{}
			sc.register(f, &cwlogstest.Sim{Events: in}, sc.checks, sc.src.ID)
			f.On("| parse @logStream", (&cwlogstest.Sim{Events: append(append([]cwlogstest.Event{}, in...), out...)}).Response(nil))
			got, err := New(streamPrefixed(sc.src), sc.checks, f)
			if err != nil {
				t.Fatal(err)
			}
			gotM := runStream(t, sc, got)
			if !reflect.DeepEqual(gotM, wantM) {
				t.Fatalf("metrics differ:\n got %v\nwant %v", gotM, wantM)
			}
			gs, ws := got.FormatStats(), want.FormatStats()
			if gs.Total != ws.Total || gs.Matched != ws.Matched || !reflect.DeepEqual(gs.Requests, ws.Requests) {
				t.Fatalf("stats differ:\n got %+v\nwant %+v", gs, ws)
			}
			// 外で形式に合った行 (移行先の写し) を数える。hourly は最後の回が読んだ日の分
			if ws.OutsideMatched != 0 || gs.OutsideMatched == 0 || len(gs.OutsideDays) == 0 {
				t.Fatalf("outside: got %d %v, want(no prefix) %d", gs.OutsideMatched, gs.OutsideDays, ws.OutsideMatched)
			}
			if !sc.hourly && gs.OutsideMatched != gs.Matched {
				t.Fatalf("outside matched %d, want the copy's matched %d", gs.OutsideMatched, gs.Matched)
			}
		})
	}
}

// 下限 (ADR 0097): 日ごとに、外で形式に合った行が OutsideMinLines 行以上で、中で形式に合った行の OutsideMinRate 以上。
func TestOutsideDays(t *testing.T) {
	in := dayCounts{}
	out := dayCounts{}
	in.add("2026-10-20", MetricLinesMatched, 10000)
	out.add("2026-10-20", MetricLinesMatched, 100) // 1% ちょうど: 知らせる
	in.add("2026-10-21", MetricLinesMatched, 10000)
	out.add("2026-10-21", MetricLinesMatched, 99) // 1% 未満
	in.add("2026-10-22", MetricLinesMatched, 100)
	out.add("2026-10-22", MetricLinesMatched, 9)  // 割合は超えるが行が少ない
	out.add("2026-10-23", MetricLinesMatched, 10) // 中が 0 行: 行の数だけ
	out.add("2026-10-24", MetricLinesTotal, 500)  // 形式に合わない行だけ
	got := outsideDays(in, out)
	if want := []string{"2026-10-20", "2026-10-23"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("outside days %v, want %v", got, want)
	}
}

// WARN のログ (code STREAM_PREFIX_OUTSIDE) を下限を超えた日ごとに出す。下限に届かなければ出さず、数だけを残す。
func TestStreamOutsideWarn(t *testing.T) {
	run := func(outside int) (*collect.FormatStats, string) {
		in := map[string]string{"day": "2026-10-21 00:00:00.000", StreamField: "web/", MetricLinesTotal: "1000", MetricLinesMatched: "1000"}
		rows := []map[string]string{in}
		if outside > 0 {
			rows = append(rows, map[string]string{"day": "2026-10-21 00:00:00.000", MetricLinesTotal: strconv.Itoa(outside + 5), MetricLinesMatched: strconv.Itoa(outside)})
		}
		f := &cwlogstest.Fake{}
		f.On("as lines_total", cwlogstest.Response{Rows: rows})
		c, err := New(streamPrefixed(nginxSource()), httpEquivChecks(), f)
		if err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		c.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
		c.Sleep = func(context.Context, time.Duration) error { return nil }
		if err := c.Collect(context.Background(), collect.Window{From: now.Add(-time.Hour), To: now}, &sinkRecorder{}); err != nil {
			t.Fatal(err)
		}
		return c.FormatStats(), logs.String()
	}
	st, logs := run(40)
	if st.OutsideMatched != 40 || !reflect.DeepEqual(st.OutsideDays, []string{"2026-10-21"}) || st.Total != 1000 {
		t.Fatalf("stats: %+v", st)
	}
	if !strings.Contains(logs, `"code":"`+codes.StreamPrefixOutside+`"`) || !strings.Contains(logs, `"outside_matched":40`) || !strings.Contains(logs, `"stream_prefix":"web/"`) {
		t.Fatalf("logs: %s", logs)
	}
	st, logs = run(9)
	if st.OutsideMatched != 9 || len(st.OutsideDays) != 0 || strings.Contains(logs, codes.StreamPrefixOutside) {
		t.Fatalf("below the floor: %+v %s", st, logs)
	}
	st, _ = run(0)
	if st.OutsideMatched != 0 || len(st.OutsideDays) != 0 {
		t.Fatalf("none: %+v", st)
	}
}

// hourlyStreamWAF は stream_prefix のある、時の単位で読む WAF のソース (hourlyWAF と同じ。行は lines)。
func hourlyStreamWAF(t *testing.T, parts *memParts, at time.Time, lines ...map[string]string) *Collector {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{Rows: lines})
	f.On("as waf_actions", cwlogstest.Response{})
	f.On("as waf_rule_count_match", cwlogstest.Response{})
	f.On("as k by acl", cwlogstest.Response{})
	src := streamPrefixed(wafSource())
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = parts
	c.Now = func() time.Time { return at }
	return c
}

func inHour(h time.Time, total, matched int) map[string]string {
	r := linesHour(h, total, matched)
	r[StreamField] = "web/"
	return r
}

// 決定 (ADR 0097 と 0096): FORMAT_MISMATCH で止めた日 (held) にも、外の数を出す (行が接頭辞の外に移ったことが崩れの原因なら、すぐ分かる)。
// 崩れが続く間に新しい時だけを読む回 (probeHeld) も、その日の頭からの部分の行で数える (読み取りは増えない)。
func TestStreamOutsideOnHeldDay(t *testing.T) {
	day := DayStart(now).Add(24 * time.Hour)
	parts := &memParts{}
	for h := day.Add(-24 * time.Hour); h.Before(day); h = h.Add(time.Hour) {
		if err := parts.PutParts(context.Background(), "waf", wafLines, h, []map[string]string{inHour(h, 100, 95)}, 3); err != nil {
			t.Fatal(err)
		}
	}
	// 新しい日の 00:00: 中は読めない行だけ、外に形式の行が 300
	c := hourlyStreamWAF(t, parts, day.Add(69*time.Minute), inHour(day, 20, 0), linesHour(day, 300, 300))
	err := c.Collect(context.Background(), collect.Window{From: day, To: day.Add(69 * time.Minute)}, &sinkRecorder{})
	if got := heldFrom(t, err); !got.Equal(day) {
		t.Fatalf("held from %v", got)
	}
	st := c.FormatStats()
	if st.Total != 20 || st.Matched != 0 || st.OutsideMatched != 300 || !reflect.DeepEqual(st.OutsideDays, []string{day.Format(record.DateLayout)}) {
		t.Fatalf("held day: %+v", st)
	}
	// 2 回目: 01:00 も同じ。新しい時だけを読んで止め、外の数はその日の頭から (600)
	c = hourlyStreamWAF(t, parts, day.Add(129*time.Minute), inHour(day.Add(time.Hour), 20, 0), linesHour(day.Add(time.Hour), 300, 300))
	err = c.Collect(context.Background(), collect.Window{From: day, To: day.Add(129 * time.Minute)}, &sinkRecorder{})
	if got := heldFrom(t, err); !got.Equal(day) {
		t.Fatalf("held from %v", got)
	}
	if st := c.FormatStats(); st.Total != 20 || st.OutsideMatched != 600 || len(st.OutsideDays) != 1 {
		t.Fatalf("probe: %+v", st)
	}
}

// splitStream の規則 (ADR 0097。Insights の結果は信用できない入力): 印が接頭辞と同じ行だけが中 (印の列を除く)。
// 印の無い行は外。印が接頭辞と違う行 (起きないはず) はどちらにも入れない。行は捨てても増やしても書き換えてもいない。
func FuzzSplitStream(f *testing.F) {
	f.Add("web/", "web/", "", "x")
	f.Add("web/", "", "web/", "web")
	f.Add("a|b", "a|b", "A|B", "")
	f.Fuzz(func(t *testing.T, prefix, a, b, c string) {
		var rows []map[string]string
		for i, v := range []string{a, b, c} {
			r := map[string]string{"day": "2026-10-21", MetricLinesMatched: strconv.Itoa(i)}
			if v != "" {
				r[StreamField] = v
			}
			rows = append(rows, r)
		}
		in, out := splitStream(rows, prefix)
		if len(in)+len(out) > len(rows) {
			t.Fatalf("rows grew: %d + %d > %d", len(in), len(out), len(rows))
		}
		for _, r := range in {
			if _, ok := r[StreamField]; ok {
				t.Fatalf("inside rows keep the mark: %v", r)
			}
		}
		for _, r := range out {
			if r[StreamField] != "" {
				t.Fatalf("outside rows have no mark: %v", r)
			}
		}
		for i, v := range []string{a, b, c} {
			if (v == prefix && prefix != "") != containsRow(in, strconv.Itoa(i)) || (v == "") != containsRow(out, strconv.Itoa(i)) {
				t.Fatalf("row %d (%q, prefix %q): in %v out %v", i, v, prefix, in, out)
			}
			if rows[i][StreamField] != v && v != "" {
				t.Fatalf("the input row was changed: %v", rows[i])
			}
		}
	})
}

func containsRow(rows []map[string]string, n string) bool {
	for _, r := range rows {
		if r[MetricLinesMatched] == n {
			return true
		}
	}
	return false
}

// doctor (ADR 0097): stream_prefix のあるソースは、接頭辞 (最初の `/` まで) ごとに形式に合う行を数える。filter を付けない。
func TestStreamsQuery(t *testing.T) {
	if _, ok := StreamsQuery(mustProfile(t, nginxSource())); ok {
		t.Fatal("no stream_prefix: no query")
	}
	q, ok := StreamsQuery(mustProfile(t, streamPrefixed(nginxSource())))
	if !ok || strings.Contains(q, "filter @logStream") || !strings.Contains(q, "| parse @logStream /^(?<"+streamHead+`>[^\/]{0,128}\/?)/`) ||
		!strings.HasSuffix(q, "| stats count(*) as lines_total, count(path) as lines_matched by "+streamHead+"\n| sort lines_matched desc\n| limit 100") {
		t.Fatalf("query:\n%s", q)
	}
	(&cwlogstest.Sim{}).Rows(q, now, now, nil)
}

func mustProfile(t *testing.T, src config.Source) Profile {
	t.Helper()
	p, err := ProfileFor(src)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOutsideStreams(t *testing.T) {
	p := mustProfile(t, streamPrefixed(nginxSource()))
	p.siblings = []string{"proxy/"}
	rows := []map[string]string{
		{streamHead: "web/", MetricLinesTotal: "1000", MetricLinesMatched: "990"},
		{streamHead: "web-arm64/", MetricLinesTotal: "1500", MetricLinesMatched: "1490"},
		{streamHead: "proxy/", MetricLinesTotal: "50", MetricLinesMatched: "50"}, // ほかのソースが読む
		{streamHead: "worker/", MetricLinesTotal: "70", MetricLinesMatched: "0"}, // 形式に合わない
		{streamHead: "we", MetricLinesTotal: "3", MetricLinesMatched: "3"},       // 接頭辞より短い名前 (判別できない)
		{streamHead: "a\x1b[31m/", MetricLinesTotal: "2", MetricLinesMatched: "2"},
		{MetricLinesTotal: "9", MetricLinesMatched: "9"},
	}
	out, unknown := OutsideStreams(p, rows)
	want := []StreamHead{{Head: "web-arm64/", Matched: 1490}, {Head: "(名前なし)", Matched: 9}, {Head: `a\x1b[31m/`, Matched: 2}}
	if !reflect.DeepEqual(out, want) || !reflect.DeepEqual(unknown, []StreamHead{{Head: "we", Matched: 3}}) {
		t.Fatalf("got %+v %+v\nwant %+v", out, unknown, want)
	}
}

// 決定: 接頭辞を取る深さは、自分とほかのソースの stream_prefix の `/` の数 (末尾の `/` を除く) + 1 段の最大。
// `web` や `web/` は 1 段 (クエリは今と同じ形)、`app/web/` は 2 段。浅いと `app/web-x/…` も `app/api/…` も `app/` になり、外を見落とす。
func TestStreamsQueryDepth(t *testing.T) {
	src := nginxSource()
	src.StreamPrefix = "app/web/"
	p := mustProfile(t, src)
	q, _ := StreamsQuery(p)
	if !strings.Contains(q, "| parse @logStream /^(?<"+streamHead+`>[^\/]{0,128}(?:\/[^\/]{0,128}){0,1}\/?)/`) {
		t.Fatalf("depth 2:\n%s", q)
	}
	p.siblings = []string{"x/y/z"}
	if q, _ = StreamsQuery(p); !strings.Contains(q, `(?:\/[^\/]{0,128}){0,2}\/?)/`) {
		t.Fatalf("the deepest sibling:\n%s", q)
	}
	// シミュレーターで、名前から取れる接頭辞を確かめる
	var ev []cwlogstest.Event
	for _, s := range []string{"app/web/1", "app/web-x/1", "app/api/1", "app", "x/y/z/1"} {
		ev = append(ev, withStream([]cwlogstest.Event{nginxEv(now.Add(-time.Hour), "198.51.100.1", "GET", "/", 200, "B/1", 1)}, s)...)
	}
	p.siblings = nil
	q, _ = StreamsQuery(p)
	rows := (&cwlogstest.Sim{Events: ev}).Rows(q, now.Add(-2*time.Hour), now, nil)
	out, unknown := OutsideStreams(p, rows)
	var heads []string
	for _, s := range out {
		heads = append(heads, s.Head)
	}
	sort.Strings(heads)
	if want := []string{"app/api/", "app/web-x/", "x/y/"}; !reflect.DeepEqual(heads, want) || len(unknown) != 1 || unknown[0].Head != "app" {
		t.Fatalf("outside %v, unknown %+v", heads, unknown)
	}
}

// OutsideStreams の規則 (ストリームの名前はログを送る側が決める、信用できない入力): 返す名前に制御文字を含まず 140 文字以内で、形式に合う行がある。
// 外に返す名前は、自分とほかのソースの接頭辞のどれにも当たらず、どれの一部でもない。判別できないものは、どれかの接頭辞の一部の名前だけ。
func FuzzOutsideStreams(f *testing.F) {
	f.Add("web/", "proxy/", "web-arm64/", "12")
	f.Add("web/", "q", "\x00\n/", "1")
	f.Add("a/b", "c", "a/", "3")
	f.Fuzz(func(t *testing.T, prefix, sibling, head, matched string) {
		if prefix == "" || sibling == "" {
			return
		}
		p := Profile{streamPrefix: prefix, siblings: []string{sibling}}
		out, unknown := OutsideStreams(p, []map[string]string{{streamHead: head, MetricLinesMatched: matched}})
		for _, s := range append(append([]StreamHead{}, out...), unknown...) {
			if s.Matched <= 0 || len([]rune(s.Head)) > 140 || strings.ContainsFunc(s.Head, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				t.Fatalf("bad head %+v", s)
			}
		}
		covered := head != "" && (strings.HasPrefix(head, prefix) || strings.HasPrefix(head, sibling))
		partial := head != "" && !covered && (strings.HasPrefix(prefix, head) || strings.HasPrefix(sibling, head))
		if (len(out) > 0 && (covered || partial)) || (len(unknown) > 0 && !partial) || len(out)+len(unknown) > 1 {
			t.Fatalf("head %q (prefix %q, sibling %q): out %+v unknown %+v", head, prefix, sibling, out, unknown)
		}
	})
}

// 決定 (ADR 0097): 印を付けた解釈率のクエリは、部分の行の名前を変える (前の版が残した、印の無い部分の行を外の行と取り違えない)。
// 名前が変わると、その日の部分の行が無いので、既存の決まり (ADR 0065) どおり日の頭から読み直す (版を上げた日に 1 度だけ)。
func TestStreamHourlyUpgradeRereadsDay(t *testing.T) {
	day := DayStart(now)
	parts := &memParts{}
	for h := day; h.Before(day.Add(6 * time.Hour)); h = h.Add(time.Hour) {
		// 前の版の部分の行 (filter で絞った中の行。印が無い)
		if err := parts.PutParts(context.Background(), "waf", wafLines, h, []map[string]string{linesHour(h, 100, 95)}, 3); err != nil {
			t.Fatal(err)
		}
	}
	var lines []map[string]string
	for h := day; h.Before(day.Add(7 * time.Hour)); h = h.Add(time.Hour) {
		lines = append(lines, inHour(h, 100, 95))
	}
	c := hourlyStreamWAF(t, parts, day.Add(7*time.Hour+10*time.Minute), lines...)
	name := c.queries()[0].Name
	if name == wafLines || !strings.HasPrefix(name, wafLines) {
		t.Fatalf("marked query name: %s", name)
	}
	sink := &sinkRecorder{}
	if err := c.Collect(context.Background(), collect.Window{From: day.Add(6 * time.Hour), To: day.Add(7*time.Hour + 10*time.Minute)}, sink); err != nil {
		t.Fatal(err)
	}
	if st := c.FormatStats(); st.Total != 700 || st.OutsideMatched != 0 {
		t.Fatalf("the day is read again from its start under the new name: %+v", st)
	}
}

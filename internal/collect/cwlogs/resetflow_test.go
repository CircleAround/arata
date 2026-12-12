package cwlogs

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 再設定の流れの段 (ADR 0107 の 3 節・7 節。クエリ C)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func resetFlowChecks() config.Checks {
	c := checksCfg()
	c.UserInactiveAccess.Flow = config.ResetFlow{Sources: []string{"web"},
		Request: []config.Endpoint{{Method: "POST", Path: "/password/reset"}, {Method: "POST", Path: "/api/v1/password/reset"}},
		Link:    []config.Endpoint{{Method: "GET", Path: "/password/reset/edit"}},
		Update:  []config.Endpoint{{Method: "PUT", Path: "/password/reset"}, {Method: "PATCH", Path: "/password/reset"}, {Method: "PUT", Path: "/api/v1/users/:id/password"}},
		Window:  "15m", MaxUpdateAttempts: 5}
	return c
}

var resetFlowNow = time.Date(2026, 10, 21, 4, 3, 0, 0, time.UTC)

func resetFlowEvents() []cwlogstest.Event {
	at := func(d, h, m, s int) time.Time { return time.Date(2026, 10, d, h, m, s, 0, time.UTC) }
	return []cwlogstest.Event{
		nginxEv(at(21, 1, 0, 0), "192.0.2.200", "GET", "/", 200, "Browser/1", 50),
		// 本人の形: 申し込み → リンク → 更新 (同じ /24 の別の IP からも)
		nginxEv(at(21, 2, 1, 5), "203.0.113.7", "POST", "/password/reset", 302, "Browser/1", 1),
		nginxEv(at(21, 2, 3, 0), "203.0.113.8", "GET", "/password/reset/edit?reset_password_token=x", 200, "Browser/1", 1),
		nginxEv(at(21, 2, 3, 40), "203.0.113.8", "PUT", "/password/reset", 422, "Browser/1", 2), // 失敗も数える
		nginxEv(at(21, 2, 4, 10), "203.0.113.8", "PUT", "/password/reset", 302, "Browser/1", 1),
		// API の経路の更新の繰り返し (リンクなし)
		nginxEv(at(21, 3, 10, 0), "2001:db8:5::9", "PUT", "/api/v1/users/42/password", 200, "Tool/1", 7),
		// 段でない要求 (メソッドが違う・パスが違う)
		nginxEv(at(21, 3, 11, 0), "198.51.100.5", "GET", "/password/reset", 200, "Browser/1", 3),
		nginxEv(at(21, 3, 12, 0), "198.51.100.5", "POST", "/password/reset/other", 200, "Browser/1", 3),
		// 前の日の終わり (窓が日をまたぐ)
		nginxEv(at(20, 23, 59, 0), "198.51.100.77", "POST", "/password/reset", 302, "Browser/1", 1),
	}
}

func resetFlowCollector(t *testing.T, sim *cwlogstest.Sim, parts *memParts, at time.Time) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as "+resetFlowCol("update"), sim.Response(nil))
	col, err := New(nginxSource(), resetFlowChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return at }
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	return col, f
}

func TestResetFlowQuery(t *testing.T) {
	p, err := ProfileFor(nginxSource())
	if err != nil {
		t.Fatal(err)
	}
	q, err := ResetFlowQuery(p, resetFlowChecks().UserInactiveAccess.Flow)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, resetFlowNow, resetFlowNow, nil) // 同じ一時フィールドを 2 度定義していない・concat の引数の数
	checkGolden(t, "reset_flow_query.golden", q.Query+"\n")
	// link_window・link_near (ADR 0113・0125) は評価だけで使い、クエリは変わらない
	f := resetFlowChecks().UserInactiveAccess.Flow
	f.LinkWindow, f.LinkNear = "1h", "2m"
	if q2, err := ResetFlowQuery(p, f); err != nil || !reflect.DeepEqual(q2, q) {
		t.Fatalf("link_window・link_near でクエリが変わった: %v", err)
	}
	if q.Name != ResetFlowPartsQuery || len(q.Query) > UserQueryLen {
		t.Fatalf("name %q, len %d", q.Name, len(q.Query))
	}
	// 上限の数の入口でも、concat の引数の上限と Insights の長さに収まる
	var many []config.Endpoint
	for i := 0; i < config.MaxResetEndpoints; i++ {
		many = append(many, config.Endpoint{Method: "PATCH", Path: "/api/v1/**/password/:id/" + strings.Repeat("x", 20) + "/*.json"})
	}
	big := config.ResetFlow{Sources: []string{"web"}, Request: many, Link: many, Update: many, Window: "15m", MaxUpdateAttempts: 5}
	q, err = ResetFlowQuery(p, big)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, resetFlowNow, resetFlowNow, nil)
	if len(q.Query) > UserQueryLen {
		t.Fatalf("上限の入口で len %d > %d", len(q.Query), UserQueryLen)
	}
}

func TestCollectResetFlow(t *testing.T) {
	sim := &cwlogstest.Sim{Events: resetFlowEvents()}
	parts := &memParts{}
	col, f := resetFlowCollector(t, sim, parts, resetFlowNow)
	if got := col.Yields(); len(got) != 1 || got[0] != record.KindHTTPUserActivity {
		t.Fatalf("C だけを選んだ収集の種類: %v", got)
	}
	if col.QueryCount() != 3 || col.Queries()[ResetFlowPartsQuery] == "" {
		t.Fatalf("QueryCount = %d, queries %v (解釈率・http_hits・C)", col.QueryCount(), col.Queries())
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: resetFlowNow.Add(-24 * time.Hour), To: resetFlowNow}, sink); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 28 {
		t.Fatalf("queries = %d, want 28 (前の日の頭から 03:00 まで)", n)
	}
	m := sink.metrics()
	day, prev := "2026-10-21", "2026-10-20"
	min := func(h, mi int) string { return itoa(time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC).Unix()) }
	want := map[string]float64{
		day + "|" + MetricResetFlowSteps + "|request|203.0.113.7|" + min(2, 1):                                                       1,
		day + "|" + MetricResetFlowSteps + "|link|203.0.113.8|" + min(2, 3):                                                          1,
		day + "|" + MetricResetFlowSteps + "|update|203.0.113.8|" + min(2, 3):                                                        2,
		day + "|" + MetricResetFlowSteps + "|update|203.0.113.8|" + min(2, 4):                                                        1,
		day + "|" + MetricResetFlowSteps + "|update|2001:db8:5::9|" + min(3, 10):                                                     7,
		day + "|" + MetricResetFlowHours + "|":                                                                                       4,
		prev + "|" + MetricResetFlowSteps + "|request|198.51.100.77|" + itoa(time.Date(2026, 10, 20, 23, 59, 0, 0, time.UTC).Unix()): 1,
		prev + "|" + MetricResetFlowHours + "|":                                                                                      24,
	}
	for k, v := range want {
		if got, ok := m[k]; !ok || got != v {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, v)
		}
	}
	for k := range m {
		if strings.Contains(k, MetricResetFlowSteps) && strings.Contains(k, "198.51.100.5") {
			t.Errorf("段でない要求を数えた: %s", k)
		}
	}
	if n := countPrefix(m, MetricResetFlowSteps); n != 6 {
		t.Errorf("steps %d, want 6: %v", n, m)
	}
	for _, r := range sink.recs {
		if r.(record.Metric).From != record.KindHTTPUserActivity {
			t.Fatalf("From = %q", r.(record.Metric).From)
		}
	}
	// 同じ時刻にもう一度回しても、読んだ時を読み直さない
	col, f = resetFlowCollector(t, sim, parts, resetFlowNow)
	if err := col.Collect(t.Context(), collect.Window{From: resetFlowNow.Add(-time.Hour), To: resetFlowNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 0 {
		t.Fatalf("読み直した: %d", n)
	}
	// 流れを書いていないソースは C を流さない
	c := checksCfg()
	col, err := New(nginxSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	if col.resetFlowSelected() || col.Queries()[ResetFlowPartsQuery] != "" {
		t.Fatal("flow の無い設定で C を流す")
	}
}

func countPrefix(m map[string]float64, metric string) int {
	n := 0
	for k := range m {
		if strings.Contains(k, "|"+metric+"|") {
			n++
		}
	}
	return n
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// C の結果の行はログ由来 (ADR 0041)。読む関数と日の値を作る関数に任意の行を渡し、出す値の規則を確かめる。
func FuzzResetFlowRows(f *testing.F) {
	f.Add("2026-10-21 02:01:00.000", "203.0.113.7", "1", "0", "2")
	f.Add("2026-10-21 02:01:00.000", "fe80::1%eth0", "1", "1", "1")
	f.Add("1700000000000", "::ffff:192.0.2.1", "1e308", "NaN", "-1")
	f.Add("x", "2001:db8::1", "Inf", "1.5", "3|4")
	f.Fuzz(func(t *testing.T, at, ip, req, link, upd string) {
		row := map[string]string{"t": at, "ip": ip, resetFlowCol("request"): req, resetFlowCol("link"): link, resetFlowCol("update"): upd, "rf_n_other": req}
		for _, h := range readResetFlowRow(row) {
			// 規則: 段は決まった名前だけ、数は 1 以上で上限で丸める、送り元はゾーンなし・IPv4 に写した形なし、時刻は分
			if !slices.Contains(config.FlowSteps, h.step) || !(h.n >= 1) || h.n > maxRequestCount || h.n != math.Floor(h.n) {
				t.Fatalf("段 %+v", h)
			}
			if !h.ip.IsValid() || h.ip.Zone() != "" || h.ip.Is4In6() || !h.t.Equal(h.t.Truncate(time.Minute)) {
				t.Fatalf("送り元・時刻 %+v", h)
			}
		}
		for day, hs := range resetFlowDays([]map[string]string{row, row}) {
			if _, err := time.Parse(record.DateLayout, day); err != nil {
				t.Fatalf("日 %q", day)
			}
			for _, h := range hs {
				if h.t.Format(record.DateLayout) != day || h.n > maxRequestCount {
					t.Fatalf("日の値 %s %+v", day, h)
				}
				// key の形 (日の値の key にログ由来の任意の文字列が入らない)
				k := h.step + "|" + ipString(h.ip) + "|" + strconv.FormatInt(h.t.Unix(), 10)
				if strings.Count(k, "|") != 2 || strings.ContainsAny(k, " %") {
					t.Fatalf("key %q", k)
				}
			}
		}
	})
}

// 決定 (ADR 0107 の追記): flow.sources は、アプリの監査の行 (request_lines の request の行。yields: http_user) も受ける。
// Rails のフォームは _method=put で更新を送るので、入口の nginx の行では更新が POST に見え、同じパスの申し込みと見分けられない。
// アプリの request の行 (Started PUT …) には PUT と出る。同じ 1 回の再設定 (申し込み → リンク → 更新) を、両方のソースに置いて比べる。
func TestCollectResetFlowRequestLines(t *testing.T) {
	at := func(m, s int) time.Time { return time.Date(2026, 10, 21, 2, m, s, 0, time.UTC) }
	flow := config.ResetFlow{Sources: []string{"web"},
		Request: []config.Endpoint{{Method: "POST", Path: "/password/reset"}},
		Link:    []config.Endpoint{{Method: "GET", Path: "/password/reset/edit"}},
		Update:  []config.Endpoint{{Method: "PUT", Path: "/password/reset"}},
		Window:  "15m", MaxUpdateAttempts: 5}
	collectSteps := func(t *testing.T, src config.Source, ev []cwlogstest.Event) map[string]float64 {
		t.Helper()
		c := checksCfg()
		c.UserInactiveAccess.Flow = flow
		sim := &cwlogstest.Sim{Events: ev}
		f := &cwlogstest.Fake{}
		f.On("as "+resetFlowCol("update"), sim.Response(nil))
		col, err := New(src, c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Sleep = func(context.Context, time.Duration) error { return nil }
		col.Now = func() time.Time { return resetFlowNow }
		col.Parts = &memParts{}
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
		if !col.resetFlowSelected() || col.Queries()[ResetFlowPartsQuery] == "" {
			t.Fatalf("%s (%s) で C を流さない", src.Format, src.Yields)
		}
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: resetFlowNow.Add(-24 * time.Hour), To: resetFlowNow}, sink); err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for k, v := range sink.metrics() {
			if strings.Contains(k, "|"+MetricResetFlowSteps+"|") {
				out[k[strings.Index(k, MetricResetFlowSteps)+len(MetricResetFlowSteps)+1:]] = v
			}
		}
		return out
	}
	min := func(m int) string { return itoa(at(m, 0).Truncate(time.Minute).Unix()) }
	// nginx: 更新 (フォームの POST + _method=put) は POST に見え、申し込みとして数えられる。更新は 0
	nginx := collectSteps(t, nginxSource(), []cwlogstest.Event{
		nginxEv(at(1, 5), "203.0.113.7", "POST", "/password/reset", 302, "Browser/1", 1),
		nginxEv(at(3, 0), "203.0.113.7", "GET", "/password/reset/edit?reset_password_token=x", 200, "Browser/1", 1),
		nginxEv(at(4, 10), "203.0.113.7", "POST", "/password/reset", 302, "Browser/1", 1),
	})
	if want := map[string]float64{"request|203.0.113.7|" + min(1): 1, "request|203.0.113.7|" + min(4): 1, "link|203.0.113.7|" + min(3): 1}; !mapsEqual(nginx, want) {
		t.Fatalf("nginx の段: %v, want %v", nginx, want)
	}
	// アプリの request の行: 同じ要求の更新は PUT と出て、更新として数える
	app := userSource(actorStateByRegex, "")
	app.Yields = config.YieldsHTTPUser
	var ev []cwlogstest.Event
	ev = append(ev, railsReq(at(1, 5), "", rid(1), "POST", "/password/reset", "203.0.113.7", 302)...)
	ev = append(ev, railsReq(at(3, 0), "", rid(2), "GET", "/password/reset/edit?reset_password_token=x", "203.0.113.7", 200)...)
	ev = append(ev, railsReq(at(4, 10), "", rid(3), "PUT", "/password/reset", "203.0.113.7", 302)...)
	got := collectSteps(t, app, ev)
	if want := map[string]float64{"request|203.0.113.7|" + min(1): 1, "link|203.0.113.7|" + min(3): 1, "update|203.0.113.7|" + min(4): 1}; !mapsEqual(got, want) {
		t.Fatalf("request_lines の段: %v, want %v", got, want)
	}
}

func mapsEqual(a, b map[string]float64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// 申し込みと更新が同じパスでメソッドだけ違うアプリ (POST と PUT の /users/password)。パスの印の parse は 1 本にまとめ、両方の段で共有する
// (Insights は、同じ項目に名前だけ違う同じ正規表現の parse を 2 度当てる文を「Query cannot be compiled」で断る。Sim も断る)。
func TestResetFlowQuerySamePath(t *testing.T) {
	f := config.ResetFlow{Sources: []string{"web"},
		Request: []config.Endpoint{{Method: "POST", Path: "/users/password"}},
		Link:    []config.Endpoint{{Method: "GET", Path: "/users/password/edit"}},
		Update:  []config.Endpoint{{Method: "PUT", Path: "/users/password"}, {Method: "PATCH", Path: "/users/password"}},
		Window:  "15m", MaxUpdateAttempts: 5}
	at := func(m int) time.Time { return time.Date(2026, 10, 21, 2, m, 0, 0, time.UTC) }
	for _, src := range []config.Source{nginxSource(), railsSource()} {
		p, err := ProfileFor(src)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ResetFlowQuery(p, f)
		if err != nil {
			t.Fatal(err)
		}
		var ev []cwlogstest.Event
		if src.Format == config.FormatNginxAccess {
			ev = []cwlogstest.Event{
				nginxEv(at(1), "203.0.113.7", "POST", "/users/password", 302, "Browser/1", 1),
				nginxEv(at(2), "203.0.113.7", "GET", "/users/password/edit?reset_password_token=x", 200, "Browser/1", 1),
				nginxEv(at(3), "203.0.113.7", "PUT", "/users/password", 302, "Browser/1", 1),
			}
		} else {
			ev = append(ev, railsReq(at(1), "", rid(1), "POST", "/users/password", "203.0.113.7", 302)...)
			ev = append(ev, railsReq(at(2), "", rid(2), "GET", "/users/password/edit?reset_password_token=x", "203.0.113.7", 200)...)
			ev = append(ev, railsReq(at(3), "", rid(3), "PUT", "/users/password", "203.0.113.7", 302)...)
		}
		rows := (&cwlogstest.Sim{Events: ev}).Rows(q.Query, at(0), at(10), nil)
		got := map[string]string{}
		for _, r := range rows {
			for _, s := range config.FlowSteps {
				if v := r[resetFlowCol(s)]; v != "" && v != "0" {
					got[s] += v
				}
			}
		}
		if got["request"] != "1" || got["link"] != "1" || got["update"] != "1" {
			t.Errorf("%s: 段の数 %v (rows %v)", src.Format, got, rows)
		}
		checkGolden(t, "reset_flow_query_same_path_"+string(src.Format)+".golden", q.Query+"\n")
	}
}

// 再設定の流れの段の数を coverage (FormatStats.ResetFlow) にも出す。集計の流入を、ストアを読めない人が Actions のログで確かめる材料。
// 数は、この run が日の値を作り直した日 (読んだ日とその前の日) の、段ごとの要求の数の和。送り元・時刻は出さない。
func TestResetFlowCoverage(t *testing.T) {
	sim := &cwlogstest.Sim{Events: resetFlowEvents()}
	col, f := resetFlowCollector(t, sim, &memParts{}, resetFlowNow)
	f.On("", sim.Response(nil))
	f.On("as "+resetFlowCol("update"), sim.Response(nil))
	col.Select(map[record.Kind]bool{record.KindHTTPAccess: true, record.KindHTTPUserActivity: true})
	if err := col.Collect(t.Context(), collect.Window{From: resetFlowNow.Add(-24 * time.Hour), To: resetFlowNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	st := col.FormatStats()
	if st == nil || st.ResetFlow == nil {
		t.Fatalf("reset_flow の coverage が無い: %+v", st)
	}
	got := *st.ResetFlow
	if got.Days != 2 || got.Hours != 28 || got.Dropped != 0 || fmt.Sprint(got.Steps) != "map[link:1 request:2 update:10]" {
		t.Fatalf("reset_flow = %+v", got)
	}
	// 流れを書いていないソースは出さない
	plain, err := New(nginxSource(), checksCfg(), f)
	if err != nil {
		t.Fatal(err)
	}
	plain.Now = func() time.Time { return resetFlowNow }
	plain.Parts = &memParts{}
	plain.Select(map[record.Kind]bool{record.KindHTTPAccess: true})
	if err := plain.Collect(t.Context(), collect.Window{From: resetFlowNow.Add(-24 * time.Hour), To: resetFlowNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if st := plain.FormatStats(); st == nil || st.ResetFlow != nil {
		t.Fatalf("流れの無いソースに reset_flow: %+v", st)
	}
}

package cwlogs

import (
	"context"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// endpoint_error_spike の材料 (クエリ B の束の 5xx の行。ADR 0145 の 2 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func errorChecks(signup, own bool) config.Checks {
	c := deniedChecks(signup)
	c.EndpointErrorSpike = config.EndpointErrorSpike{ErrorStatuses: []int{500, 503}, ALBOwnErrors: own}
	return c
}

func TestErrorQueryShape(t *testing.T) {
	nginx := mustProfile(t, nginxSource())
	src := nginxSource()
	src.Format = config.FormatALBAccess
	alb := mustProfile(t, src)

	// error_statuses を書かなければ B は 1 バイトも変わらない
	for _, signup := range []bool{false, true} {
		for _, p := range []Profile{nginx, alb} {
			c := deniedChecks(signup)
			before, _ := BQuery(p, "web", c)
			c.EndpointErrorSpike = config.DefaultChecks().EndpointErrorSpike
			after, err := BQuery(p, "web", c)
			if err != nil || before.Query != after.Query || after.Stamp != nil {
				t.Fatalf("B が変わった: %v\n%s", err, after.Query)
			}
		}
	}
	want := `| filter status in [401, 403, 422] and ((`
	if q, _ := BQuery(nginx, "web", deniedChecks(false)); !strings.Contains(q.Query, want) || strings.Contains(q.Query, "d_m") || !strings.HasSuffix(q.Query, "\n| sort signup_hits desc\n| limit 10000") {
		t.Fatalf("5xx を数えない B:\n%s", q.Query)
	}

	for _, c := range []struct {
		p      Profile
		signup bool
		own    bool
		want   []string
		not    string
	}{
		{nginx, false, true, []string{"status in [401, 403, 422, 500, 503] and (", "| parse status /^(?<d_m>4)/", "count(d_m) as d_mark by bin(1m) as t, ip, status, method, ed0, ed1",
			"| fields coalesce(d_mark, 0) * 1000000 + signup_hits as rk", "| sort rk desc"}, "like /^-$/"},
		{nginx, true, false, []string{"count(s_m) as s_mark, count(d_m) as d_mark",
			"| fields coalesce(s_mark, 0) * 1000000 * 1000000 + coalesce(d_mark, 0) * 1000000 + signup_hits as rk"}, "like /^-$/"},
		{alb, false, false, []string{"app_status in [401, 403, 422, 500, 503]", "| parse app_status /^(?<d_m>4)/", "t, ip, app_status, method"}, "like /^-$/"},
		{alb, false, true, []string{"(app_status in [401, 403, 422, 500, 503] or (app_status like /^-$/ and status in [502, 503, 504])) and (", "t, ip, app_status, status, method"}, "s_mark"},
	} {
		q, err := BQuery(c.p, "web", errorChecks(c.signup, c.own))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(q.Query, w) {
				t.Errorf("%q が無い:\n%s", w, q.Query)
			}
		}
		if strings.Contains(q.Query, c.not) {
			t.Errorf("%q がある:\n%s", c.not, q.Query)
		}
		(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	}
	rq, err := BQuery(mustProfile(t, railsSource()), "web", errorChecks(true, false))
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(rq.Query, now, now, nil)
}

// 束とパスを上限まで書き、5xx と登録も数えても、Insights の文の長さの上限に収まる。5xx で足す字数は束の数に依らない。
func TestErrorQueryLength(t *testing.T) {
	with, without := errorChecks(true, false), deniedChecks(true)
	var gs []config.DeniedGroup
	for i := 0; i < 6; i++ {
		var paths []string
		for j := 0; j < 5; j++ {
			paths = append(paths, "/api/v1/entry"+strconv.Itoa(i)+"/action"+strconv.Itoa(j))
		}
		gs = append(gs, config.DeniedGroup{Name: "g" + strconv.Itoa(i), Paths: paths, Methods: []string{"POST"}})
	}
	with.EndpointDeniedSpike.Groups, without.EndpointDeniedSpike.Groups = gs, gs
	a, _ := BQuery(mustProfile(t, nginxSource()), "web", with)
	b, _ := BQuery(mustProfile(t, nginxSource()), "web", without)
	t.Logf("B: %d 字 (5xx なし %d 字)", len(a.Query), len(b.Query))
	if len(a.Query) > 9000 || len(a.Query)-len(b.Query) > 200 {
		t.Fatalf("B: %d 字 (5xx なし %d 字)", len(a.Query), len(b.Query))
	}
}

// 並びは 登録 > 拒否 > 5xx。5xx がどれだけ多くても、1 件の登録と 1 件の拒否が先に来る (上限に当たって落ちるのは 5xx から)。
func TestErrorRowsSortLast(t *testing.T) {
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	ev := []cwlogstest.Event{
		nginxEv(at, "203.0.113.1", "POST", "/users/sign_in", 503, "Browser/1", 50000),
		nginxEv(at, "203.0.113.2", "POST", "/users/sign_in", 500, "Browser/1", 40000),
		nginxEv(at, "203.0.113.3", "POST", "/users/sign_in", 401, "Browser/1", 1),
		nginxEv(at, "203.0.113.4", "POST", "/users/sign_in", 401, "Browser/1", 30000),
		nginxEv(at, "203.0.113.5", "POST", "/users", 201, "Browser/1", 1),
	}
	for _, signup := range []bool{false, true} {
		q, err := BQuery(mustProfile(t, nginxSource()), "web", errorChecks(signup, false))
		if err != nil {
			t.Fatal(err)
		}
		evs, want := ev, "5 4 3 1 2"
		if !signup {
			evs, want = ev[:4], "4 3 1 2"
		}
		var got []string
		for _, r := range (&cwlogstest.Sim{Events: evs}).Rows(q.Query, at, at.Add(time.Hour), func(map[string]string) bool { return true }) {
			got = append(got, strings.TrimPrefix(r["ip"], "203.0.113."))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("signup=%v: %v, want %s", signup, got, want)
		}
	}
}

func collectErrors(t *testing.T, c config.Checks, src config.Source, parts *memParts, resp cwlogstest.Response) map[string]float64 {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as "+signupHits, resp)
	src.IngestDelay = 2 * time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return deniedNow }
	col.Parts = parts
	col.DeniedSource = deniedSourceKey
	col.Select(map[record.Kind]bool{record.KindHTTPDenied: true, record.KindHTTPSignup: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: deniedNow.Add(-time.Hour), To: deniedNow}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

func errorPred(c config.Checks, statusCol string) func(map[string]string) bool {
	denied := deniedPred(c, statusCol)
	e := c
	e.SignupBurst = config.SignupBurst{}
	e.EndpointDeniedSpike.Statuses = c.EndpointErrorSpike.ErrorStatuses
	errs := deniedPred(e, statusCol)
	return func(f map[string]string) bool { return denied(f) || errs(f) }
}

func TestCollectEndpointErrors(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 10, 21, h, m, 0, 0, time.UTC) }
	ev := append(deniedEvents(),
		nginxEv(at(10, 5), "203.0.113.50", "POST", "/users/sign_in", 503, "Browser/1", 7),
		nginxEv(at(10, 6), "203.0.113.51", "POST", "/users/sign_in", 500, "Browser/1", 2),
		nginxEv(at(10, 7), "192.0.2.1", "POST", "/users/sign_in", 500, "Browser/1", 9),    // source_ips は数えない
		nginxEv(at(10, 8), "203.0.113.52", "POST", "/users/sign_in", 502, "Browser/1", 9), // 書いていないステータス
		nginxEv(at(10, 9), "203.0.113.53", "GET", "/api/v1/items", 500, "App/1", 1))
	sim := &cwlogstest.Sim{Events: ev}
	c := errorChecks(true, false)
	m := collectErrors(t, c, nginxSource(), &memParts{}, sim.Response(errorPred(c, "status")))
	day := "2026-10-21|"
	for k, want := range map[string]float64{
		day + MetricErrorHours + "|500":                      12,
		day + MetricErrorHours + "|503":                      12,
		day + MetricErrorDay + "|login":                      9,
		day + MetricErrorSourcesDay + "|login":               2,
		day + MetricErrorStatus + "|login|503":               7,
		day + MetricErrorWindow + "|login|10:00":             9,
		day + MetricErrorWindowSources + "|login|10:00":      2,
		day + MetricErrorWindowPerSource + "|login|10:00":    7,
		day + MetricErrorWindowStatus + "|login|10:00|503":   7,
		day + MetricErrorWindowStatus + "|login|10:00|500":   2,
		day + MetricErrorWindowStatus + "|app_api|10:00|500": 1,
		day + MetricErrorWindowMax + "|login":                9,
		day + MetricErrorTruncated + "|":                     0,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
	// 拒否と登録の値は、5xx を数えないときと同じ
	d := deniedChecks(true)
	before := collectErrors(t, d, nginxSource(), &memParts{}, sim.Response(deniedPred(d, "status")))
	for k, v := range before {
		if m[k] != v {
			t.Errorf("%s: %v → %v", k, v, m[k])
		}
	}
	for k := range m {
		if _, ok := before[k]; !ok && !strings.Contains(k, "|endpoint_error_") {
			t.Errorf("余分な値: %s", k)
		}
		if strings.Contains(k, "endpoint_error_") && strings.Contains(k, "203.0.113.") {
			t.Errorf("IP を key に残した: %s", k)
		}
	}
	for k := range before {
		if strings.Contains(k, "endpoint_error_") {
			t.Errorf("error_statuses を書かないのに %s を出した", k)
		}
	}
}

// 5xx を数えずに読んだ部品は、5xx を読んだ時に数えない (平常帯の日にしない)。後から足したステータスも同じ。
func TestErrorHoursCountOnlyStampedParts(t *testing.T) {
	parts := &memParts{}
	d := deniedChecks(false)
	collectErrors(t, d, nginxSource(), parts, cwlogstest.Response{})
	k := "web|" + SignupPartsQuery
	h := func(n int) time.Time { return time.Date(2026, 10, 21, n, 0, 0, 0, time.UTC) }
	delete(parts.m[k], h(10))
	c := errorChecks(false, false)
	collectErrors(t, c, nginxSource(), parts, cwlogstest.Response{})
	delete(parts.m[k], h(11))
	c.EndpointErrorSpike.ErrorStatuses = []int{500, 502, 503}
	m := collectErrors(t, c, nginxSource(), parts, cwlogstest.Response{})
	day := "2026-10-21|"
	if m[day+MetricDeniedHours+"|"] != 12 || m[day+MetricErrorHours+"|500"] != 2 || m[day+MetricErrorHours+"|502"] != 1 {
		t.Fatalf("%v", m)
	}
}

// alb_own_errors のときだけ、ターゲットに届いていない 502・503・504 を数える。WAF の 403 は数えない。
func TestCollectErrorsALBOwn(t *testing.T) {
	src := nginxSource()
	src.Format = config.FormatALBAccess
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	row := func(ip, status, app string, n int) cwlogstest.Event {
		return cwlogstest.Event{Time: at, Fields: map[string]string{"ip": ip, "method": "POST", "path": "/users/sign_in", "status": status, "app_status": app}, N: n}
	}
	sim := &cwlogstest.Sim{Events: []cwlogstest.Event{row("203.0.113.1", "500", "500", 1), row("203.0.113.2", "504", "-", 2), row("203.0.113.3", "502", "-", 4),
		row("203.0.113.4", "403", "-", 8), row("203.0.113.5", "500", "-", 16), row("203.0.113.6", "502", "502", 32)}}
	for own, want := range map[bool]float64{false: 1, true: 7} {
		// filter を通った後の行の見分けも確かめるため、全部の行を通す
		m := collectErrors(t, errorChecks(false, own), src, &memParts{}, sim.Response(func(map[string]string) bool { return true }))
		if got := m["2026-10-21|"+MetricErrorDay+"|login"]; got != want {
			t.Errorf("own=%v: %v, want %v", own, got, want)
		}
		if _, ok := m["2026-10-21|"+MetricErrorHours+"|504"]; ok != own {
			t.Errorf("own=%v: 504 を読んだ時: %v", own, ok)
		}
	}
}

// 上限に当たった部品: 5xx の行が残っていれば落ちたのは 5xx だけで、拒否は欠けていない。5xx の行が無ければ両方が欠けうる。
func TestCollectErrorsTruncated(t *testing.T) {
	for _, c := range []struct {
		last                string
		wantErr, wantDenied float64
	}{{"503", 1, 0}, {"401", 1, 1}} {
		resp := cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			start := time.Unix(*in.StartTime, 0).UTC()
			if start.Hour() != 10 {
				return nil
			}
			rows := make([]map[string]string, MaxRows)
			for i := range rows {
				rows[i] = map[string]string{"t": start.Format("2006-01-02 15:04:05.000"), "ip": "10.0." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256),
					"status": "401", "method": "POST", "ed0": "/", signupHits: "1"}
			}
			rows[MaxRows-1]["status"] = c.last
			return rows
		}}
		m := collectErrors(t, errorChecks(false, false), nginxSource(), &memParts{}, resp)
		if m["2026-10-21|"+MetricErrorTruncated+"|"] != c.wantErr || m["2026-10-21|"+MetricDeniedTruncated+"|"] != c.wantDenied {
			t.Errorf("%s: error %v denied %v", c.last, m["2026-10-21|"+MetricErrorTruncated+"|"], m["2026-10-21|"+MetricDeniedTruncated+"|"])
		}
	}
}

// FuzzErrorRows は B の結果の行 (信用しない入力) から作る 5xx の値の規則: 数えるステータスは error_statuses と、alb_own_errors のときの
// ターゲットに届いていない 502・503・504 だけ。同じ行を拒否と 5xx の両方には数えない。窓のステータスごとの和は窓の件数、送り元の数 ≤ 件数。
func FuzzErrorRows(f *testing.F) {
	f.Add("2026-10-21 10:00:00.000", "203.0.113.1", "500", "500", "3", false)
	f.Add("2026-10-21 23:59:00.000", "2001:DB8::1", "-", "504", "2", true)
	f.Add("2026-10-21 10:00:00.000", "203.0.113.1", "-", "403", "1", true)
	f.Add("2026-10-21 10:00:00.000", "203.0.113.1|x", "401", "401", "1e300", true)
	f.Fuzz(func(t *testing.T, ts, ip, app, status, n string, own bool) {
		c := errorChecks(false, own)
		src := nginxSource()
		src.Format = config.FormatALBAccess
		p := mustProfile(t, src)
		rows := []map[string]string{{"t": ts, "ip": ip, "app_status": app, "status": status, "method": "POST", signupHits: n, "ed0": "/"}}
		groups := deniedGroupsOf(c.EndpointDeniedSpike)
		errs := readGroupRows(rows, groups, errorStatusOf(p, c.EndpointErrorSpike), nil)
		if len(errs) > 0 && len(readDeniedRows(rows, groups, "app_status", c.EndpointDeniedSpike.Statuses, nil)) > 0 {
			t.Fatal("同じ行を拒否と 5xx の両方に数えた")
		}
		for _, h := range errs {
			direct := intIn(h.status, c.EndpointErrorSpike.ErrorStatuses)
			if !direct && !(own && strings.TrimSpace(app) == "-" && intIn(h.status, config.ALBOwnErrorStatuses)) {
				t.Fatalf("数えないステータス: %+v (app %q status %q)", h, app, status)
			}
		}
		for _, byGroup := range deniedDays(errs, 15*time.Minute) {
			for _, v := range byGroup {
				for hm, w := range v.windows {
					var sum float64
					for _, x := range w.status {
						sum += x
					}
					if sum != w.count || math.IsInf(sum, 0) || float64(w.sources) > w.count {
						t.Fatalf("window %q %+v", hm, w)
					}
				}
			}
		}
	})
}

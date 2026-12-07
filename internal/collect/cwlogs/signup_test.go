package cwlogs

import (
	"context"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// signup_burst のパスで数える形 (ADR 0098 の 3 節・5 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func signupChecks() config.Checks {
	c := checksCfg()
	c.SignupBurst = config.SignupBurst{PathSources: []string{"web"}, Paths: []string{"/users", "/api/:id/signup"}, Methods: []string{"POST"},
		SuccessStatuses: []int{201}, Window: "10m", MinCount: 3, SharedMinCount: 15}
	return c
}

// signupPred はクエリ B の filter を Go で書いたもの (Sim は複合の filter を読まないので、テストが渡す)。
func signupPred(c config.SignupBurst) func(map[string]string) bool {
	return func(f map[string]string) bool {
		if !strIn(f["method"], c.Methods) || !intIn(f["status"], c.SuccessStatuses) {
			return false
		}
		for _, g := range c.Paths {
			if globMatch(g, f["path"]) {
				return true
			}
		}
		return false
	}
}

// globMatch は endpoint_abuse の glob の、テストで使う分だけ (固定の区間と :id)。
func globMatch(glob, path string) bool {
	gs, ps := strings.Split(glob, "/"), strings.Split(path, "/")
	if len(gs) != len(ps) {
		return false
	}
	for i := range gs {
		if gs[i] == ":id" {
			if _, err := strconv.Atoi(ps[i]); err != nil {
				return false
			}
			continue
		}
		if gs[i] != ps[i] {
			return false
		}
	}
	return true
}

func TestSignupPathsQuery(t *testing.T) {
	p, err := ProfileFor(nginxSource())
	if err != nil {
		t.Fatal(err)
	}
	q, err := SignupPathsQuery(p, signupChecks().SignupBurst)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`path like /^\/users\/?([?#].*)?$/`, `method in ["POST"]`, `status in [201]`,
		"| stats count(*) as " + signupHits + " by bin(1m) as t, ip", "| sort " + signupHits + " desc", "| limit 10000",
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("クエリに %q が無い:\n%s", want, q.Query)
		}
	}
	if q.Name != SignupPartsQuery {
		t.Fatalf("name = %q", q.Name)
	}
	// method を取り出さない形式では作らない (config check の外で来ても、黙って全部のメソッドを数えない)
	p.fields = map[string]bool{"ip": true, "path": true, "status": true}
	if _, err := SignupPathsQuery(p, signupChecks().SignupBurst); err == nil || !strings.Contains(err.Error(), "method") {
		t.Fatalf("err = %v", err)
	}
}

func signupRow(at string, ip string, n int) map[string]string {
	return cwlogstest.Rows("t", at, "ip", ip, signupHits, strconv.Itoa(n))
}

func TestSignupWindows(t *testing.T) {
	rows := []map[string]string{
		// 30 秒に 4 件 (同じ 1 分)。窓 10 分の最大は、10:58 からの 4 + 1 (11:03)
		signupRow("2026-10-21 10:58:00.000", "203.0.113.7", 4),
		signupRow("2026-10-21 11:03:00.000", "203.0.113.7", 1),
		signupRow("2026-10-21 11:09:00.000", "203.0.113.7", 1), // 10:58 から 11 分後: 10:58 の窓に入らない
		signupRow("2026-10-21 12:00:00.000", "203.0.113.8", 1),
		// 日をまたぐ集中は、窓の始まりの日に数える (23:57 の窓に 00:02 も入る)
		signupRow("2026-10-21 23:57:00.000", "203.0.113.9", 2),
		signupRow("2026-10-22 00:02:00.000", "203.0.113.9", 2),
		// 読めない値は捨てる (Insights の結果は信用しない入力)
		signupRow("2026-10-21 10:00:00.000", "not-an-ip", 9),
		signupRow("not-a-time", "203.0.113.10", 9),
		signupRow("2026-10-21 10:00:00.000", "203.0.113.11", -3),
		cwlogstest.Rows("t", "2026-10-21 10:00:00.000", "ip", "203.0.113.12", signupHits, "NaN"),
	}
	got := signupWindows(rows, 10*time.Minute)
	want := map[string]signupDay{
		"2026-10-21|203.0.113.7": {max: 5, at: time.Date(2026, 10, 21, 10, 58, 0, 0, time.UTC), count: 6},
		"2026-10-21|203.0.113.8": {max: 1, at: time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC), count: 1},
		"2026-10-21|203.0.113.9": {max: 4, at: time.Date(2026, 10, 21, 23, 57, 0, 0, time.UTC), count: 2},
		"2026-10-22|203.0.113.9": {max: 2, at: time.Date(2026, 10, 22, 0, 2, 0, 0, time.UTC), count: 2},
	}
	n := 0
	for _, ips := range got {
		n += len(ips)
	}
	if n != len(want) {
		t.Fatalf("got %+v", got)
	}
	for k, w := range want {
		day, ip, _ := strings.Cut(k, "|")
		if g := got[day][ip]; g != w {
			t.Errorf("%s: got %+v, want %+v", k, g, w)
		}
	}
	// IPv6 は正規化した形で数える
	got = signupWindows([]map[string]string{signupRow("2026-10-21 10:00:00.000", "2001:DB8::1", 1), signupRow("2026-10-21 10:01:00.000", "2001:db8::1", 1)}, 10*time.Minute)
	if got["2026-10-21"]["2001:db8::1"].max != 2 {
		t.Fatalf("IPv6: %+v", got)
	}
}

// signupNow は B を読む時刻。時 H は H + 1h + ingest_delay を過ぎてから読む。
var signupNow = time.Date(2026, 10, 21, 9, 3, 0, 0, time.UTC)

func signupEvents() []cwlogstest.Event {
	at := func(h, m, s int) time.Time { return time.Date(2026, 10, 21, h, m, s, 0, time.UTC) }
	return []cwlogstest.Event{
		nginxEv(at(1, 0, 0), "192.0.2.200", "GET", "/", 200, "Browser/1", 50),
		nginxEv(at(2, 10, 5), "203.0.113.7", "POST", "/users", 201, "Browser/1", 4),
		nginxEv(at(2, 13, 0), "203.0.113.7", "POST", "/api/42/signup?ref=x", 201, "Browser/1", 1),
		nginxEv(at(2, 14, 0), "203.0.113.7", "POST", "/users", 422, "Browser/1", 9), // 失敗は数えない
		nginxEv(at(2, 15, 0), "203.0.113.7", "GET", "/users", 201, "Browser/1", 9),  // メソッドが違う
		nginxEv(at(3, 0, 0), "198.51.100.5", "POST", "/users", 201, "Browser/1", 1),
		// 読み終えていない時 (08:00 は 09:00 + ingest_delay 5m を過ぎていない) の行は、まだ読まない
		nginxEv(at(8, 30, 0), "203.0.113.20", "POST", "/users", 201, "Browser/1", 3),
	}
}

func signupCollector(t *testing.T, sim *cwlogstest.Sim, parts *memParts, at time.Time) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	c := signupChecks()
	f := &cwlogstest.Fake{}
	registerHTTP(f, sim, httpPreds{c: c})
	f.On("as "+signupHits, sim.Response(signupPred(c.SignupBurst)))
	src := nginxSource()
	src.IngestDelay = 5 * time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return at }
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindHTTPSignup: true})
	return col, f
}

func signupQueries(f *cwlogstest.Fake) []string {
	var out []string
	for _, q := range f.Queries() {
		if strings.Contains(q, "as "+signupHits) {
			out = append(out, q)
		}
	}
	return out
}

func TestCollectSignupHourly(t *testing.T) {
	sim := &cwlogstest.Sim{Events: signupEvents()}
	parts := &memParts{}
	col, f := signupCollector(t, sim, parts, signupNow)
	if got := col.Yields(); len(got) != 1 || got[0] != record.KindHTTPSignup {
		t.Fatalf("B だけを選んだ収集の種類: %v", got)
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-time.Hour), To: signupNow}, sink); err != nil {
		t.Fatal(err)
	}
	// 形式の集計 (解釈率など) は流さず、B を日の頭から読み終えた時 (08:00 の前) まで 1 時間ずつ流す
	if n := len(f.Queries()); n != 8 || len(signupQueries(f)) != 8 {
		t.Fatalf("queries = %d (signup %d), want 8 (00:00〜07:00)", n, len(signupQueries(f)))
	}
	if col.FormatStats() != nil {
		t.Fatal("B だけの収集は形式の解釈率を出さない (coverage の解釈率を 0 件にしない)")
	}
	m := sink.metrics()
	day := "2026-10-21"
	for k, want := range map[string]float64{
		day + "|" + MetricSignupWindowMax + "|203.0.113.7": 5,
		day + "|" + MetricSignupCount + "|203.0.113.7":     5,
		day + "|" + MetricSignupWindowAt + "|203.0.113.7":  float64(time.Date(2026, 10, 21, 2, 10, 0, 0, time.UTC).Unix()),
		day + "|" + MetricSignupTotal + "|":                6,
		day + "|" + MetricSignupHours + "|":                8,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
	// 1 件だけの送り元は、窓の最大が 2 未満なので残さない (ストアを送り元の数で増やさない)
	if _, ok := m[day+"|"+MetricSignupWindowMax+"|198.51.100.5"]; ok {
		t.Fatal("1 件だけの送り元を残した")
	}
	for _, r := range sink.recs {
		if r.(record.Metric).From != record.KindHTTPSignup {
			t.Fatalf("From = %q", r.(record.Metric).From)
		}
	}

	// 同じ時刻にもう一度回しても、読んだ時を読み直さない
	col, f = signupCollector(t, sim, parts, signupNow)
	sink = &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-time.Hour), To: signupNow}, sink); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 0 || len(sink.recs) != 0 {
		t.Fatalf("読み直した: queries %d, records %d", n, len(sink.recs))
	}

	// 1 時間後は 08:00 の 1 時間だけを読み、その日の値を全部の時から作り直す
	later := signupNow.Add(time.Hour)
	col, f = signupCollector(t, sim, parts, later)
	sink = &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: later.Add(-time.Hour), To: later}, sink); err != nil {
		t.Fatal(err)
	}
	if n := len(signupQueries(f)); n != 1 {
		t.Fatalf("queries = %d, want 1 (08:00)", n)
	}
	m = sink.metrics()
	if m[day+"|"+MetricSignupWindowMax+"|203.0.113.7"] != 5 || m[day+"|"+MetricSignupWindowMax+"|203.0.113.20"] != 3 || m[day+"|"+MetricSignupHours+"|"] != 9 {
		t.Fatalf("作り直した日の値: %v", m)
	}
}

// 形式の集計と一緒に選ばれたとき (daily) は、両方を流す。B を選ばない収集 (collect・init) は B を流さない。
func TestCollectSignupWithFormat(t *testing.T) {
	sim := &cwlogstest.Sim{Events: signupEvents()}
	col, f := signupCollector(t, sim, &memParts{}, signupNow)
	col.Select(map[record.Kind]bool{record.KindHTTPAccess: true, record.KindHTTPSignup: true})
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-24 * time.Hour), To: signupNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if len(signupQueries(f)) == 0 || len(f.Queries()) == len(signupQueries(f)) {
		t.Fatalf("両方を流していない: %d / %d", len(signupQueries(f)), len(f.Queries()))
	}
	if col.QueryCount() != 3 {
		t.Fatalf("QueryCount = %d, want 3 (解釈率・http_hits・B)", col.QueryCount())
	}

	col, f = signupCollector(t, sim, &memParts{}, signupNow)
	col.selected = nil
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-24 * time.Hour), To: signupNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if len(signupQueries(f)) != 0 {
		t.Fatal("種類を選ばない収集で B を流した")
	}
}

// 行数の上限に当たった時は、WARN を出して下限として残す (時を割って読み直さない。ADR 0065)。
func TestCollectSignupTruncated(t *testing.T) {
	var rows []map[string]string
	for i := 0; i < MaxRows; i++ {
		rows = append(rows, signupRow("2026-10-21 02:00:00.000", "203.0.113."+strconv.Itoa(i%250), 1))
	}
	f := &cwlogstest.Fake{}
	f.On("as "+signupHits, cwlogstest.Response{Rows: rows})
	src := nginxSource()
	col, err := New(src, signupChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC) }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPSignup: true})
	if err := col.Collect(t.Context(), collect.Window{From: col.Now().Add(-time.Hour), To: col.Now()}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if !col.SignupTruncated() {
		t.Fatal("上限に当たったことを残していない")
	}
}

func FuzzSignupWindows(f *testing.F) {
	f.Add("2026-10-21 10:58:00.000", "203.0.113.7", "4", "2026-10-21 11:03:00.000", "2001:db8::1", "1")
	f.Add("1700000000000", "::ffff:192.0.2.1", "1e308", "", "", "-1")
	f.Add("2026-10-21 10:00:00.000", "fe80::1%eth0", "5", "2026-10-21 10:01:00.000", "fe80::1%eth0", "5")
	f.Add("2026-10-21 23:59:59.999", "203.0.113.7", "NaN", "2026-10-22 00:00:00.000", "203.0.113.7", "Inf")
	f.Fuzz(func(t *testing.T, t1, ip1, n1, t2, ip2, n2 string) {
		rows := []map[string]string{signupRowRaw(t1, ip1, n1), signupRowRaw(t2, ip2, n2)}
		got := signupWindows(rows, 10*time.Minute)
		for day, ips := range got {
			d, err := time.Parse(record.DateLayout, day)
			if err != nil {
				t.Fatalf("日の key %q が日付でない", day)
			}
			for ip, v := range ips {
				// 規則: key は正規化した IP だけ (ゾーンなし、IPv4 に写した IPv6 は IPv4。ログ由来の任意の文字列が key にならない)
				if a, err := netip.ParseAddr(ip); err != nil || a.String() != ip || a.Zone() != "" || a.Is4In6() {
					t.Fatalf("IP でない key %q", ip)
				}
				// 規則: 数は 1 以上の有限の値で、上限で丸める。窓の始まりはその日の中
				if v.max < 1 || v.count < 1 || math.IsInf(v.max, 0) || math.IsNaN(v.max) || v.max > maxRequestCount*2 || v.count > maxRequestCount*2 {
					t.Fatalf("数 %+v", v)
				}
				if v.at.Before(d) || !v.at.Before(d.Add(24*time.Hour)) {
					t.Fatalf("窓の始まり %v が日 %s の外", v.at, day)
				}
			}
		}
	})
}

func signupRowRaw(at, ip, n string) map[string]string {
	return map[string]string{"t": at, "ip": ip, signupHits: n}
}

// request_lines では、時の境目をまたぐ要求を最初の行の時に 1 回だけ数える (後ろの余白で最後の行を拾い、余白の中で始まった要求は次の時が数える)。
func TestCollectSignupRequestLines(t *testing.T) {
	at := func(h, m, s, ms int) time.Time {
		return time.Date(2026, 10, 21, h, m, s, ms*int(time.Millisecond), time.UTC)
	}
	var ev []cwlogstest.Event
	ev = append(ev, railsReq(at(2, 59, 59, 995), "", "r1", "POST", "/users", "203.0.113.7", 201)...) // 最後の行は 03:00:00.007
	ev = append(ev, railsReq(at(2, 30, 0, 0), "", "r2", "POST", "/users", "203.0.113.7", 201)...)
	ev = append(ev, railsReq(at(3, 10, 0, 0), "", "r3", "POST", "/users", "203.0.113.7", 422)...)
	ev = append(ev, railsReq(at(3, 20, 0, 0), "", "r4", "POST", "/users", "203.0.113.7", 201)...)
	sim := &cwlogstest.Sim{Events: ev}
	c := signupChecks()
	f := &cwlogstest.Fake{}
	f.On("as "+signupHits, sim.Response(signupPred(c.SignupBurst)))
	src := railsSource()
	src.IngestDelay = 5 * time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	parts := &memParts{}
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindHTTPSignup: true})
	run := func(now time.Time) map[string]float64 {
		col.Now = func() time.Time { return now }
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: now.Add(-time.Hour), To: now}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.metrics()
	}
	// 04:05:30 では、03:00 の時は 04:00 + 余白 60s + ingest_delay 5m (04:06) を過ぎていないので読まない
	m := run(time.Date(2026, 10, 21, 4, 5, 30, 0, time.UTC))
	if got := m["2026-10-21|"+MetricSignupTotal+"|"]; got != 2 {
		t.Fatalf("02:00 までの数 = %v, want 2 (境目をまたぐ要求を 1 回): %v", got, m)
	}
	if got := m["2026-10-21|"+MetricSignupHours+"|"]; got != 3 {
		t.Fatalf("読んだ時 = %v, want 3", got)
	}
	m = run(time.Date(2026, 10, 21, 4, 7, 0, 0, time.UTC))
	if got := m["2026-10-21|"+MetricSignupTotal+"|"]; got != 3 {
		t.Fatalf("03:00 を読んだ後の数 = %v, want 3: %v", got, m)
	}
}

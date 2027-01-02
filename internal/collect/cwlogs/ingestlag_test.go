package cwlogs

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 行が届くまでの遅れ (ADR 0189)。値はすべて架空。実 AWS には接続しない。

// dropLagColumns は文から遅れの列を除く (ほかの部分が前と同じことを比べるため)。
func dropLagColumns(text string) string {
	return strings.NewReplacer(", "+lagExpr+" as "+lagFirst, "", ", max("+lagFirst+") as "+lagColumn, "", ", "+lagExpr+" as "+lagColumn, "").Replace(text)
}

// 足すのは列だけ。名前・定義・印・軸は変わらない (版を上げても、読み終えた部品を読み直さない)。
func TestWithIngestLagAddsOnlyAColumn(t *testing.T) {
	waf, err := New(wafSource(), wafEquivChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	web, err := New(signalSource(), activityChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := web.activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []MergedQuery{waf.queries()[0], a} {
		got := withIngestLag(q)
		if got.Query == q.Query || dropLagColumns(got.Query) != q.Query {
			t.Errorf("%s: 列のほかが変わった\n%s", q.Name, got.Query)
		}
		if got.Name != q.Name || got.Def != q.Def || !reflect.DeepEqual(got.Stamp, q.Stamp) || got.Bin != q.Bin {
			t.Errorf("%s: 名前か定義が変わった: %+v", q.Name, got)
		}
		if len(got.Query)-len(q.Query) > 90 {
			t.Errorf("%s: %d 文字増えた", q.Name, len(got.Query)-len(q.Query))
		}
	}
	// 知らない形 (stats が無い・3 段・軸が無い) は変えない
	for _, text := range []string{"fields @message", "x\n| stats count(*) as n", "x\n| stats count(*) as n by a\n| stats count(*) as m by b\n| stats count(*) as k by c"} {
		if got := withIngestLag(MergedQuery{Query: text}); got.Query != text {
			t.Errorf("%q → %q", text, got.Query)
		}
	}
}

// 文の長さ: 今まで収まっていた設定は、列を足しても上限を超えない。入らなければ足さない (測らないだけで、収集は止めない)。
func TestIngestLagQueryLength(t *testing.T) {
	// クエリ A が上限に収まる、いちばん長い設定を、入口を 1 つずつ足して作る (罠・凍結・除外の入口・再設定の後)
	build := func(n int) *Collector {
		src, ch := signalSource(), activityChecks()
		src.Request.Trap, src.Request.Suspension = &config.RequestTrap{Regex: trapRegex}, &config.RequestSuspension{Regex: suspensionRegex}
		ch.TrapHit = config.TrapHit{Sources: []string{"web"}}
		ch.UserInactiveAccess.AfterReset.Outbound = []config.Endpoint{{Method: "POST", Path: "/api/v1/messages/:id/a"}, {Method: "POST", Path: "/api/v1/messages/:id/b"}}
		ch.UserInactiveAccess.PassedExempt = []config.PassedExempt{{States: []string{"locked"}, Method: "GET", Path: "/api/v1/version/" + strings.Repeat("a", n)}}
		col, err := New(src, ch, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		return col
	}
	longest, added := 0, 0
	for n := 1; ; n++ {
		col := build(n)
		q, err := col.activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		if len(q.Query) > UserQueryLen {
			break
		}
		got := withIngestLag(q)
		(&cwlogstest.Sim{}).Rows(got.Query, now, now, nil)
		if len(got.Query) > ListedQueryLen {
			t.Fatalf("列を足して上限を超えた: %d", len(got.Query))
		}
		if fits := len(q.Query)+len(withIngestLag(MergedQuery{Query: "| stats x by y\n| stats x by y"}).Query)-len("| stats x by y\n| stats x by y") <= ListedQueryLen; fits != (got.Query != q.Query) {
			t.Fatalf("A %d 文字: 入る %v なのに、足した %v", len(q.Query), fits, got.Query != q.Query)
		}
		if got.Query != q.Query {
			added = len(got.Query)
		}
		longest = len(q.Query)
		if l := col.LongQueries(); len(l) != 0 {
			t.Fatalf("今まで収まっていた設定を止めた: %v", l)
		}
		if col.Queries()[ActivityPartsQuery] != got.Query {
			t.Fatal("doctor の検査する文が、収集の流す文と違う")
		}
	}
	t.Logf("列なしの最長 %d、列ありの最長 %d", longest, added)
	if longest < UserQueryLen-10 || added < ListedQueryLen-10 {
		t.Fatalf("上限の近くを試していない: %d, %d", longest, added)
	}
}

func lagMetrics(sink *sinkRecorder) map[string]float64 {
	out := map[string]float64{}
	for _, r := range sink.recs {
		if m := r.(record.Metric); m.Metric == MetricIngestLagMax {
			out[string(m.From)+"|"+m.Date+"|"+m.Key] = m.Value
		}
	}
	return out
}

// 部品ごとの最大を、読んだクエリと同じ種類で出す。部品の行には列を残さない (列を足す前の版が貯めた行と同じ形)。
func TestCollectIngestLagActivity(t *testing.T) {
	for _, parts := range []string{"", config.PartsQuarter} {
		run := func(lag bool, mem *memParts, at time.Time) (*sinkRecorder, *cwlogstest.Fake) {
			ev := activityEvents()
			if lag {
				for i := range ev {
					ev[i].Lag = time.Duration(i%7) * time.Second
				}
				// 01 時台のいちばん遅れた行
				for i := range ev {
					if ev[i].Time.UTC().Hour() == 1 && ev[i].Time.UTC().Day() == 21 {
						ev[i].Lag = 7*time.Minute + 250*time.Millisecond
					}
				}
			}
			col, f := activityCollector(t, &cwlogstest.Sim{Events: ev}, mem, at, record.KindHTTPUserActivity, record.KindHTTPSignup)
			setParts(col, parts)
			sink := &sinkRecorder{}
			if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, sink); err != nil {
				t.Fatal(err)
			}
			return sink, f
		}
		plain, late := &memParts{}, &memParts{}
		run(false, plain, activityNow)
		sink, _ := run(true, late, activityNow)
		if !reflect.DeepEqual(plain.m, late.m) {
			t.Errorf("parts %q: 部品の行が遅れで変わった", parts)
		}
		for _, ps := range late.m {
			for _, p := range ps {
				for _, r := range p.rows {
					if _, ok := r[lagColumn]; ok {
						t.Fatalf("parts %q: 部品に遅れの列が残った: %v", parts, r)
					}
				}
			}
		}
		got, n := lagMetrics(sink), 0
		want := "http_user_activity|2026-10-21|user_activity|01:00|60"
		if parts != "" {
			want = "http_user_activity|2026-10-21|user_activity|01:00|15"
		}
		for k, v := range got {
			if strings.Contains(k, "|01:") {
				n++
				if v != 420.25 {
					t.Errorf("%s = %v, want 420.25", k, v)
				}
			} else if v > 6 {
				t.Errorf("%s = %v", k, v)
			}
		}
		if _, ok := got[want]; !ok || n == 0 {
			t.Errorf("parts %q: %s が無い: %v", parts, want, got)
		}
		// 読み終えた部品 (遅れの列を足す前の版が読んだ物と同じ中身) は、もう一度回しても読み直さない
		if _, f := run(true, plain, activityNow); len(f.Queries()) != 0 {
			t.Errorf("parts %q: 読み終えた部品を %d 本読み直した", parts, len(f.Queries()))
		}
	}
}

// 時の単位で読む形式の 1 本目だけで測る。本数は変わらず、ほかのクエリと、日の頭から読むソースの文は変わらない。
func TestIngestLagHourlyFormat(t *testing.T) {
	ev := wafEvents()
	for i := range ev {
		ev[i].Lag = 90 * time.Second
	}
	sim := &cwlogstest.Sim{Events: ev}
	for _, hourly := range []bool{true, false} {
		f := &cwlogstest.Fake{}
		registerWAF(f, sim, wafPreds{c: wafEquivChecks()})
		f.On("as k by acl, grp, n", sim.Response(nil))
		src := wafSource()
		if hourly {
			src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
		}
		c, err := New(src, wafEquivChecks(), f)
		if err != nil {
			t.Fatal(err)
		}
		c.Parts = &memParts{}
		sink := &sinkRecorder{}
		if err := c.Collect(t.Context(), collect.Window{From: now.Add(-3 * time.Hour), To: now}, sink); err != nil {
			t.Fatal(err)
		}
		with := 0
		for _, q := range f.Queries() {
			if strings.Contains(q, lagColumn) {
				with++
				if !strings.Contains(q, "as "+MetricLinesTotal) {
					t.Errorf("1 本目のほかに足した: %s", q)
				}
			}
		}
		got := lagMetrics(sink)
		if hourly != (with > 0) || hourly != (len(got) > 0) {
			t.Fatalf("hourly %v: 列のある文 %d 本、値 %v", hourly, with, got)
		}
		for k, v := range got {
			if v != 90 || !strings.HasPrefix(k, "waf_action|") || !strings.Contains(k, "|"+wafLines+"|") || !strings.HasSuffix(k, ":00|60") {
				t.Errorf("%s = %v", k, v)
			}
		}
	}
}

// 途中の部品で失敗しても、読み終えた部品の遅れは出す (次の回は、その部品を読み直さない)。
func TestIngestLagKeptOnFailure(t *testing.T) {
	ev := activityEvents()
	col, f := activityCollector(t, &cwlogstest.Sim{Events: ev}, &memParts{}, activityNow, record.KindHTTPUserActivity)
	col.Parts = &failingParts{memParts: &memParts{}, at: DayStart(activityNow).Add(4 * time.Hour)}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err == nil {
		t.Fatal("失敗しなかった")
	}
	if got := lagMetrics(sink); len(got) == 0 || len(f.Queries()) == 0 {
		t.Fatalf("読み終えた部品の遅れが無い: %v", got)
	}
}

type failingParts struct {
	*memParts
	at time.Time
}

func (p *failingParts) PutPart(ctx context.Context, source, query string, start time.Time, length time.Duration, rows []map[string]string, days int) error {
	if !start.Before(p.at) {
		return fmt.Errorf("disk full")
	}
	return p.memParts.PutPart(ctx, source, query, start, length, rows, days)
}

// B と write_ip は、そのクエリの部品から作る値と同じ種類で出す。
func TestIngestLagKindOfB(t *testing.T) {
	col, _ := signupCollector(t, &cwlogstest.Sim{Events: signupEvents()}, &memParts{}, signupNow)
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-time.Hour), To: signupNow}, sink); err != nil {
		t.Fatal(err)
	}
	got := lagMetrics(sink)
	if len(got) == 0 {
		t.Fatal("B の遅れが無い")
	}
	for k := range got {
		if !strings.HasPrefix(k, "http_signup|") || !strings.Contains(k, "|"+SignupPartsQuery+"|") {
			t.Error(k)
		}
	}
}

// 1 つの部品の値は、どの行にあっても、その最大 (数でない値の行は飛ばす)。全部の行が読めなければ値を出さず、0 は出す。
func TestTakeLagMax(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want []float64
	}{{[]string{"1000", "9000", "x", "2000"}, []float64{9}}, {[]string{"0", "-5"}, []float64{0}}, {[]string{"x", ""}, nil}, {nil, nil}} {
		c, rows := &Collector{}, []map[string]string{}
		for _, v := range tc.in {
			rows = append(rows, map[string]string{lagColumn: v})
		}
		c.takeLag(MergedQuery{Name: ActivityPartsQuery}, now, time.Hour, rows)
		var got []float64
		for _, m := range c.lags {
			got = append(got, m.Value)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v → %v, want %v", tc.in, got, tc.want)
		}
	}
}

// 守る規則: 列の値も日の値も信用できない入力。読んだ遅れは必ず 0 以上・14 日以下の有限の値で、出した値は読み直せて同じになる。
func FuzzIngestLag(f *testing.F) {
	for _, s := range []string{"0", "1234", "-5", "1e300", "NaN", "Inf", "1.5E3", "", "2026-10-21 00:00:00.000"} {
		f.Add(s, "user_activity|02:15|15", 1.5)
	}
	f.Add("1", "a|b", -1.0)
	f.Add("1", "|25:00|60", math.Inf(1))
	f.Fuzz(func(t *testing.T, v, key string, value float64) {
		d, ok := parseLag(v)
		if d < 0 || d > maxIngestLag {
			t.Fatalf("%q → %v", v, d)
		}
		c := &Collector{}
		start := time.Date(2026, 10, 21, 2, 15, 0, 0, time.UTC)
		rows := []map[string]string{{lagColumn: v, "ip": "192.0.2.1"}, {"ip": "192.0.2.2"}}
		c.takeLag(MergedQuery{Name: ActivityPartsQuery}, start, 15*time.Minute, rows)
		if _, left := rows[0][lagColumn]; left || len(c.lags) == 1 != ok {
			t.Fatalf("%q: 残った %v、値 %v", v, rows[0], c.lags)
		}
		if ok {
			p, back := ParseIngestLag(c.lags[0])
			if !back || p.Query != ActivityPartsQuery || !p.Start.Equal(start) || p.Length != 15*time.Minute || (p.Lag-d).Abs() > time.Microsecond {
				t.Fatalf("%q: %+v → %+v", v, c.lags[0], p)
			}
		}
		if p, ok := ParseIngestLag(record.Metric{Date: "2026-10-21", Metric: MetricIngestLagMax, Key: key, Value: value}); ok {
			if p.Lag < 0 || p.Lag > maxIngestLag || p.Query == "" || p.Start.Format("15:04") != strings.Split(key, "|")[1] || strconv.Itoa(int(p.Length/time.Minute)) != strings.Split(key, "|")[2] {
				t.Fatalf("%q %v → %+v", key, value, p)
			}
		}
	})
}

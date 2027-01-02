package cwlogs

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 口の設定の並びを変えた後に、貯めた部品を正しく数え直すこと (ADR 0155)。値はすべて架空。実 AWS には接続しない。

// markStore はストアと同じく、同じ key の値を後の値で置き換える日の値の置き場所。
type markStore map[string]float64

func (m markStore) Emit(_ context.Context, r record.Record) error {
	if v, ok := r.(record.Metric); ok && v.Hour == "" {
		m[v.Date+"|"+v.Metric+"|"+v.Key] = v.Value
	}
	return nil
}

// nonZero は 0 の値を除いた写し (0 は値の無い窓と同じ)。
func (m markStore) nonZero(prefix ...string) map[string]float64 {
	out := map[string]float64{}
	for k, v := range m {
		_, name, _ := strings.Cut(k, "|")
		for _, p := range prefix {
			if v != 0 && strings.HasPrefix(name, p) {
				out[k] = v
			}
		}
	}
	return out
}

func sameMetrics(t *testing.T, got, want map[string]float64) {
	t.Helper()
	if len(want) == 0 {
		t.Fatal("比べる値が無い")
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("余分な値 %s = %v", k, v)
		}
	}
}

// before・after は、同じ口を、違う並びで書いた設定。
func reorderChecks(reordered bool) config.Checks {
	c := errorChecks(true, false)
	gs := c.EndpointDeniedSpike.Groups
	if reordered {
		// 前に 1 行足すと、後ろの印の番号がすべてずれる
		c.EndpointDeniedSpike.Groups = append([]config.DeniedGroup{{Name: "password_reset", Paths: []string{"/users/password"}, Methods: []string{"POST"}}}, gs...)
	}
	return c
}

func markEvents() []cwlogstest.Event {
	at := func(d, h, m int) time.Time { return time.Date(2026, 10, d, h, m, 0, 0, time.UTC) }
	ev := append(deniedEvents(),
		nginxEv(at(21, 10, 5), "203.0.113.50", "POST", "/users/sign_in", 503, "Browser/1", 7),
		nginxEv(at(21, 9, 5), "203.0.113.51", "GET", "/api/v1/items", 500, "App/1", 3))
	for i := 0; i < 6; i++ {
		ev = append(ev, nginxEv(at(20, 22, i), "203.0.113.6"+string(rune('0'+i)), "POST", "/users/sign_in", 401, "Browser/1", 4),
			nginxEv(at(20, 23, 40+i), "203.0.113.7"+string(rune('0'+i)), "GET", "/api/v1/items", 403, "App/1", 2))
	}
	return ev
}

func markCollector(t *testing.T, c config.Checks, src config.Source, parts *memParts, now time.Time, bytes float64) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	sim := &cwlogstest.Sim{Events: markEvents()}
	f := &cwlogstest.Fake{}
	resp := sim.Response(errorPred(c, "status"))
	resp.BytesScanned = bytes
	f.On("as "+signupHits, resp)
	src.IngestDelay = 2 * time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return now }
	col.Parts = parts
	col.DeniedSource = deniedSourceKey
	col.Select(map[record.Kind]bool{record.KindHTTPDenied: true, record.KindHTTPSignup: true})
	return col, f
}

func collectMarks(t *testing.T, col *Collector, from, to time.Time, st markStore) {
	t.Helper()
	if err := col.Collect(t.Context(), collect.Window{From: from, To: to}, st); err != nil {
		t.Fatal(err)
	}
}

// stripMarks は部品から定義の印を除く (この版より前に読んだ部品)。
func stripMarks(p *memParts) {
	for _, parts := range p.m {
		for _, part := range parts {
			for _, r := range part.rows {
				delete(r, partDef)
			}
		}
	}
}

var markStart = time.Date(2026, 10, 20, 1, 0, 0, 0, time.UTC)

// 前の番号の行を今の番号で読むと、別の束に入る (直しの要る理由)。今の定義の部品だけを読むと入らない。
func TestReorderedMarksPointElsewhere(t *testing.T) {
	old, cur := reorderChecks(false).EndpointDeniedSpike, reorderChecks(true).EndpointDeniedSpike
	row := map[string]string{"method": "POST", "ed0": "/", partDef: deniedDef("", old)}
	if g, _ := deniedGroupOf(row, deniedGroupsOf(old)); g != "login" {
		t.Fatalf("前の設定では %q", g)
	}
	if g, _ := deniedGroupOf(row, deniedGroupsOf(cur)); g != "password_reset" {
		t.Fatalf("今の設定では %q (並びの違いを再現していない)", g)
	}
	if partCurrent(deniedDef("", cur), []map[string]string{row}) {
		t.Fatal("前の定義の部品を、今の定義の部品とした")
	}
	// 名前だけの変更では読み直さない
	renamed := reorderChecks(false).EndpointDeniedSpike
	renamed.Groups = append([]config.DeniedGroup{}, renamed.Groups...)
	renamed.Groups[0].Name = "sign_in"
	if deniedDef("", renamed) != deniedDef("", old) {
		t.Fatal("名前だけの変更で定義が変わった")
	}
}

// 並びを変えた後の収集は、前の日と今日の部品を読み直し、初めからその設定で読んだときと同じ値になる (拒否・5xx・登録)。
// 印の無い部品 (この版より前) と、前の版が誤って書いた値も直る。
func TestReorderedGroupsRereadParts(t *testing.T) {
	quarter := nginxSource()
	quarter.Parts = "15m"
	for name, src := range map[string]config.Source{"1h": nginxSource(), "15m": quarter} {
		for _, unmarked := range []bool{false, true} {
			t.Run(name+map[bool]string{true: "/印の無い部品"}[unmarked], func(t *testing.T) {
				later := deniedNow.Add(time.Hour)
				parts, st := &memParts{}, markStore{}
				col, _ := markCollector(t, reorderChecks(false), src, parts, deniedNow, 1)
				collectMarks(t, col, markStart, deniedNow, st)
				if unmarked {
					stripMarks(parts)
					// 前の版が、ずれた番号で書いた値
					for _, m := range []string{MetricDeniedWindow, MetricDeniedWindowSources, MetricErrorWindow} {
						st["2026-10-21|"+m+"|password_reset|10:00"] = 41
						st["2026-10-20|"+m+"|password_reset|22:00"] = 27
					}
					st["2026-10-20|"+MetricDeniedDay+"|password_reset"] = 27
					st["2026-10-20|"+MetricErrorWindowStatus+"|password_reset|22:00|500"] = 27
				}
				col, _ = markCollector(t, reorderChecks(true), src, parts, later, 1)
				collectMarks(t, col, deniedNow, later, st)

				want := markStore{}
				col, _ = markCollector(t, reorderChecks(true), src, &memParts{}, later, 1)
				collectMarks(t, col, markStart, later, want)
				pre := []string{"endpoint_denied_", "endpoint_error_", "signup"}
				sameMetrics(t, st.nonZero(pre...), want.nonZero(pre...))

				// 2 回目からは読み直さない。読み直しの印も残らない
				next := later.Add(time.Hour)
				col, f := markCollector(t, reorderChecks(true), src, parts, next, 1)
				collectMarks(t, col, later, next, st)
				if n, w := len(f.Queries()), int(time.Hour/col.src.PartLength()); n != w {
					t.Errorf("次の回の問い合わせ = %d, want %d", n, w)
				}
				for _, ps := range parts.m {
					for at, p := range ps {
						if partRedoValue(p.rows) != "" {
							t.Errorf("%s に読み直しの印が残った", at)
						}
					}
				}
			})
		}
	}
}

// 上限を超える見込みなら読み直しを止めて WARN を出し、新しい時は読む。残りは次の回が続きを読む。
func TestRereadStopsAtLimit(t *testing.T) {
	src := nginxSource()
	parts, st := &memParts{}, markStore{}
	col, _ := markCollector(t, reorderChecks(false), src, parts, deniedNow, 1)
	collectMarks(t, col, markStart, deniedNow, st)
	stale := len(parts.m["web|"+SignupPartsQuery]) // 36 時
	end, total := deniedNow, 0
	for i := 0; i < 4; i++ {
		from := end
		end = end.Add(time.Hour)
		c, f := markCollector(t, reorderChecks(true), src, parts, end, 1.5e8) // 13 個で 1.95 GB
		var logs bytes.Buffer
		c.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
		collectMarks(t, c, from, end, st)
		n := len(f.Queries()) - 1 // 新しい時の 1 つを除く
		total += n
		if n > 13 {
			t.Fatalf("%d 回目: %d 個を読み直した", i, n)
		}
		if warned := strings.Contains(logs.String(), "PARTS_REREAD_LIMITED"); warned != (total < stale) {
			t.Fatalf("%d 回目: 警告 %v、読み直し %d/%d\n%s", i, warned, total, stale, logs.String())
		}
	}
	if total != stale {
		t.Fatalf("読み直し %d, want %d", total, stale)
	}
	want := markStore{}
	c, _ := markCollector(t, reorderChecks(true), src, &memParts{}, end, 1)
	collectMarks(t, c, markStart, end, want)
	sameMetrics(t, st.nonZero("endpoint_denied_", "endpoint_error_"), want.nonZero("endpoint_denied_", "endpoint_error_"))
}

// collect: hourly のソースの endpoint_abuse も、画面の並びを変えた後に今日の部品を読み直す。
func TestReorderedEndpointsRereadParts(t *testing.T) {
	src := nginxSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	base := httpEquivChecks()
	moved := httpEquivChecks()
	eps := append([]config.AbuseEndpoint{}, moved.EndpointAbuse.Endpoints...)
	for i, j := 0, len(eps)-1; i < j; i, j = i+1, j-1 {
		eps[i], eps[j] = eps[j], eps[i]
	}
	if len(eps) < 2 {
		t.Fatal("並びを変える画面が足りない")
	}
	moved.EndpointAbuse.Endpoints = eps
	run := func(c config.Checks, parts *memParts, st markStore, from time.Time, end time.Time) time.Time {
		sim := &cwlogstest.Sim{Events: httpEvents()}
		f := &cwlogstest.Fake{}
		registerHTTP(f, sim, httpPreds{c: c})
		col, err := New(src, c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Sleep = func(context.Context, time.Duration) error { return nil }
		col.Now = func() time.Time { return end }
		col.Parts = parts
		if err := col.Collect(t.Context(), collect.Window{From: from, To: end, ScanFrom: from.Add(-src.IngestDelay)}, st); err != nil {
			t.Fatal(err)
		}
		return col.CoveredTo()
	}
	day := DayStart(now)
	mid, end := day.Add(now.Sub(day).Truncate(time.Hour)).Add(-time.Hour+5*time.Minute), now.Add(5*time.Minute)
	parts, st, want := &memParts{}, markStore{}, markStore{}
	covered := run(base, parts, st, day, mid)
	stripMarks(parts)
	// 前の版が、ずれた番号で書いた値
	name := endpointSpecs(mustProfile(t, src), "web", moved.EndpointAbuse)[0].ep.Name
	for _, m := range []string{MetricEndpointCount, MetricEndpointIPs} {
		st[day.Format(record.DateLayout)+"|"+m+"|"+name+"|00:10"] = 99
	}
	run(moved, parts, st, covered, end)
	run(moved, &memParts{}, want, day, end)
	names := []string{MetricEndpointCount, MetricEndpointIPs, MetricEndpointUAIPs, MetricEndpointFollow}
	sameMetrics(t, st.nonZero(names...), want.nonZero(names...))
}

// 前の番号の行を今の番号で数えたときの、UA の値の key を出す (読み直した後に 0 を書くため)。
func TestEndpointUAKeysOfMisread(t *testing.T) {
	specs := endpointSpecs(mustProfile(t, nginxSource()), "web", config.EndpointAbuse{Endpoints: []config.AbuseEndpoint{{Name: "contact", Paths: []string{"/contact"}}}})
	row := func(ip string) map[string]string {
		return map[string]string{"t": "2026-10-21 10:10:00.000", "ip": ip, "ua": "Bot/1", endpointHits: "1", "ep0_0": "/"}
	}
	got := endpointUAKeys(specs, []map[string]string{row("203.0.113.1"), row("203.0.113.2"), {"t": "壊れた", "ip": "x"}})
	if len(got) != 1 || got[0] != "contact|10:10|"+UAHash("Bot/1") {
		t.Fatalf("%q", got)
	}
}

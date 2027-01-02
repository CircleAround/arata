package cwlogs

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// その時を何分読んだか (ADR 0187)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

// collectMinutes は at に A を読んだ日の値のうち、hour_minutes とほか。
func collectMinutes(t *testing.T, parts string, mem *memParts, at time.Time) (minutes, rest map[string]float64) {
	t.Helper()
	c := writeChecks()
	c.UserWatch = config.UserWatch{Users: []config.UserWatchUser{{User: "user:80", MaxRequests: 1}}, Severity: "medium"}
	src := signalSource()
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, (&cwlogstest.Sim{Events: benignEvents()}).Response(nil))
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	if parts != "" {
		setParts(col, parts)
	}
	col.Parts, col.Now = mem, func() time.Time { return at }
	col.LastSeen = &memLastSeen{since: "2026-01-01"}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true, record.KindHTTPSignup: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, sink); err != nil {
		t.Fatal(err)
	}
	minutes, rest = map[string]float64{}, map[string]float64{}
	for k, v := range sink.metrics() {
		if key, ok := strings.CutPrefix(k, "2026-10-21|"+MetricHourMinutes+"|"); ok {
			minutes[key] = v
		} else {
			rest[k] = v
		}
	}
	return minutes, rest
}

// 15 分の部品では、材料ごとに、読んだ分を出す。続きを読むと伸びて 60 になる。1 時間の部品では 1 行も出さず、ほかの日の値は同じ。
func TestHourMinutes(t *testing.T) {
	mem := &memParts{}
	for _, x := range []struct {
		at   time.Time
		want map[string]float64
	}{
		{day21(2, 33, 0), map[string]float64{"01": 60, "02": 30}},
		{day21(2, 48, 0), map[string]float64{"01": 60, "02": 45}},
		{day21(3, 18, 0), map[string]float64{"01": 60, "02": 60}},
	} {
		got, _ := collectMinutes(t, config.PartsQuarter, mem, x.at)
		for _, m := range []string{MinutesWrite, MinutesWatch, MinutesSignup} {
			for h, v := range x.want {
				if got[m+"|"+h] != v {
					t.Errorf("%s %s|%s: %v, want %v (%v)", x.at.Format("15:04"), m, h, got[m+"|"+h], v, got)
				}
			}
		}
	}
	got, hour := collectMinutes(t, "", &memParts{}, day21(9, 3, 0))
	if len(got) != 0 {
		t.Errorf("1 時間の部品で出た: %v", got)
	}
	quarter := &memParts{}
	_, rest := collectMinutes(t, config.PartsQuarter, quarter, day21(9, 18, 0)) // 09:00 まで (1 時間の部品と同じ所) は全部読む
	compared := 0
	for k, v := range hour {
		mine := strings.Contains(k, "|write_repeat_") || strings.Contains(k, "|user_watch_") || strings.Contains(k, "|signup_via")
		if compared += map[bool]int{true: 1}[mine]; mine && rest[k] != v {
			t.Errorf("%s: %v, want %v", k, rest[k], v)
		}
	}
	if compared == 0 {
		t.Error("比べる日の値が無い")
	}
}

// 部品が抜けた時は、読んだ分だけを数える。口を読んでいない部品は、口の材料では数えない。
func TestHourMinutesGap(t *testing.T) {
	m := hourMinutes{}
	for _, mm := range []int{0, 30} {
		m.add(store.PartSpan{Start: day21(3, mm, 0), Length: store.PartQuarter})
	}
	m.add(store.PartSpan{Start: day21(4, 45, 0), Length: store.PartQuarter})
	got := map[string]float64{}
	if err := m.emitDay(day21(0, 0, 0), MinutesWatch, func(name, key string, v float64) error { got[name+"|"+key] = v; return nil }); err != nil {
		t.Fatal(err)
	}
	if want := (map[string]float64{"hour_minutes|user_watch|03": 30, "hour_minutes|user_watch|04": 15}); !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

// 送り元の単位と WAF の側も、読んだ分を出す。送り元の単位で読んでいない部品は数えない。
func TestHourMinutesIPAndWAF(t *testing.T) {
	d := day21(0, 0, 0)
	mem := &memParts{}
	for _, q := range []string{WAFSignupPartsQuery, ActivityPartsQuery} {
		for _, mm := range []int{0, 15, 30} {
			row := map[string]string{"t": day21(3, mm, 0).Format(partTimeLayout), activityWriteRead: "1", activityIPRead: "1"}
			if mm == 30 {
				delete(row, activityIPRead)
			}
			if err := mem.PutPart(t.Context(), "web", q, day21(3, mm, 0), store.PartQuarter, []map[string]string{row}, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	c := &Collector{src: config.Source{ID: "web"}, checks: watchWAFChecks(), Parts: mem, Write: ipPlan()}
	got := map[string]float64{}
	if err := c.emitWatchWAF(t.Context(), d, nil, func(_, name, key string, v float64) error { got[name+"|"+key] = v; return nil }); err != nil {
		t.Fatal(err)
	}
	spans, err := mem.PartSpans(t.Context(), "web", ActivityPartsQuery, d, d.AddDate(0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := c.emitWriteIP(t.Context(), d, d.AddDate(0, 0, 1), spans, sink); err != nil {
		t.Fatal(err)
	}
	if w, ip := got["hour_minutes|user_watch_waf|03"], sink.metrics()["2026-10-21|hour_minutes|write_repeat_ip|03"]; w != 45 || ip != 30 {
		t.Errorf("WAF %v、送り元 %v", w, ip)
	}
}

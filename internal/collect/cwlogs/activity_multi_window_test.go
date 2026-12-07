package cwlogs

import (
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// user_multi_source の 15 分の格子の上の 60 分の窓 (ADR 0101 の 2 節) と、日をまたぐ一続き (ADR 0101 の 5 節・0103 の 5 節)。
// 値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func multiWindowCollect(t *testing.T, ev []cwlogstest.Event, from, now time.Time, parts string) map[string]float64 {
	t.Helper()
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(activitySource(), multiChecks(false), f)
	if err != nil {
		t.Fatal(err)
	}
	setParts(col, parts)
	col.Now = func() time.Time { return now }
	col.Parts = &memParts{}
	col.IPUsers = &memIPUsers{}
	col.IPUsersRetentionDays = 15
	col.LastSeenRetentionDays = 400
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: from, To: now}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

// 15 分の部品のソースは、始点が 0・15・30・45 分の 60 分の窓で数える。正時をまたぐ 84 (1 時間の箱では 3) が 6 になる。
// 窓の始点 (detail の hour) は、最も多い窓のうち早いもの。
func TestCollectMultiSourceSlidingWindow(t *testing.T) {
	m := multiWindowCollect(t, multiEvents(), activityNow.Add(-time.Hour), activityNow, config.PartsQuarter)
	day := "2026-10-21"
	at := func(hh, mm int) float64 { return float64(day21(hh, mm, 0).Unix()) }
	want := map[string]float64{
		day + "|" + MetricMultiWide + "|user:84":           6,
		day + "|" + MetricMultiDetail + "|user:84|hour":    at(5, 15),
		day + "|" + MetricMultiDetail + "|user:84|wide_2h": 6,
		day + "|" + MetricMultiDetail + "|user:84|ips":     6,
		day + "|" + MetricMultiWide + "|user:80":           6,
		day + "|" + MetricMultiDetail + "|user:80|hour":    at(1, 30),
		day + "|" + MetricMultiDetail + "|user:80|ips":     6, // 01:30〜02:30 (02:30・02:35 の 2 つは窓の外)
		day + "|" + MetricMultiWide + "|user:81":           4,
		day + "|" + MetricMultiDetail + "|user:81|hour":    at(2, 30),
		day + "|" + MetricMultiWide + "|user:82":           4,
		day + "|" + MetricMultiMarks + "|user:82|new_id":   at(4, 0),
		day + "|" + MetricMultiDist + "|wide|max":          6,
		day + "|" + MetricMultiDist + "|wide|ge5":          2,
		day + "|" + MetricMultiDist + "|wide|ge3":          4,
	}
	for k, w := range want {
		if got, ok := m[k]; !ok || got != w {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, w)
		}
	}
	for k, v := range m {
		if strings.Contains(k, "|"+MetricMultiWide+"|") {
			if _, ok := want[k]; !ok {
				t.Errorf("余分な利用者 %s = %v", k, v)
			}
		}
	}
	// 1 時間の部品のソースは今までどおり正時の時 (84 は 3)
	m = multiWindowCollect(t, multiEvents(), activityNow.Add(-time.Hour), activityNow, "")
	if got := m[day+"|"+MetricMultiWide+"|user:84"]; got != 3 {
		t.Errorf("1 時間の部品: user:84 = %v, want 3", got)
	}
	if got := m[day+"|"+MetricMultiDetail+"|user:84|hour"]; got != at(5, 0) {
		t.Errorf("1 時間の部品: user:84 の hour = %v, want 05:00", got)
	}
}

// 日をまたぐ一続き: 閾値 (critical_wide) 以上の窓が切れ目なく続くと、最初に超えた窓の日の値に入れ、次の日の値を作らない。
// 途切れた後に次の日に超えたら次の日。15 分でも 1 時間でも同じ規則。
func TestCollectMultiSourceAcrossMidnight(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, ip, user string) {
		n++
		ev = append(ev, userReq(at, rid(n), "GET", "/items", ip, 200, "actor kind=user id="+user)...)
	}
	day22 := func(h, m int) time.Time { return time.Date(2026, 10, 22, h, m, 0, 0, time.UTC) }
	// 90: 23:50・23:55 に 2 つ、00:00〜00:15 に 4 つ。15 分では 23:30 の窓が 6 で、00:00 の窓 (4) へ続く。1 時間では 23 時が 2 で続かない
	for i, ip := range []string{"203.0.113.1", "198.51.100.2"} {
		add(day21(23, 50+5*i, 0), ip, "90")
	}
	for i, ip := range []string{"192.0.2.3", "192.168.0.4", "10.1.0.5", "172.16.0.6"} {
		add(day22(0, 5*i), ip, "90")
	}
	// 93: 23:10〜23:25 に 4 つ、00:10〜00:25 に別の 4 つ。どちらの長さでも切れ目なく続く
	for i, ip := range []string{"203.0.113.11", "198.51.100.12", "192.0.2.13", "192.168.0.14"} {
		add(day21(23, 10+5*i, 0), ip, "93")
	}
	for i, ip := range []string{"10.2.0.15", "172.17.0.16", "10.3.0.17", "2001:db8:3::1"} {
		add(day22(0, 10+5*i), ip, "93")
	}
	// 91: 次の日の 01:00〜01:15 だけ (続きではない)
	for i, ip := range []string{"203.0.113.21", "198.51.100.22", "192.0.2.23", "192.168.0.24"} {
		add(day22(1, 5*i), ip, "91")
	}
	now := day22(2, 33)
	d21, d22 := "2026-10-21", "2026-10-22"
	for _, tc := range []struct {
		parts string
		want  map[string]float64
		none  []string
	}{
		{config.PartsQuarter, map[string]float64{
			d21 + "|" + MetricMultiWide + "|user:90":        6,
			d21 + "|" + MetricMultiDetail + "|user:90|hour": float64(day21(23, 30, 0).Unix()),
			d21 + "|" + MetricMultiWide + "|user:93":        4,
			d21 + "|" + MetricMultiDetail + "|user:93|hour": float64(day21(22, 30, 0).Unix()), // 同じ数なら早い窓 (22:30〜23:30 に 23:10〜23:25 の 4 つ)
			d22 + "|" + MetricMultiWide + "|user:91":        4,
		}, []string{d22 + "|" + MetricMultiWide + "|user:90", d22 + "|" + MetricMultiWide + "|user:93"}},
		{"", map[string]float64{
			d21 + "|" + MetricMultiWide + "|user:93":        4,
			d21 + "|" + MetricMultiDetail + "|user:93|hour": float64(day21(23, 0, 0).Unix()),
			d22 + "|" + MetricMultiWide + "|user:90":        4,
			d22 + "|" + MetricMultiWide + "|user:91":        4,
		}, []string{d22 + "|" + MetricMultiWide + "|user:93", d21 + "|" + MetricMultiWide + "|user:90"}},
	} {
		m := multiWindowCollect(t, ev, day21(22, 0, 0), now, tc.parts) // 21 日から読む
		for k, w := range tc.want {
			if got, ok := m[k]; !ok || got != w {
				t.Errorf("parts %q: %s = %v (ok %v), want %v", tc.parts, k, got, ok, w)
			}
		}
		for _, k := range tc.none {
			// 一続きの窓は前の日に入る。途切れた後の閾値より下の窓 (報告しない数) は次の日に残ってよい
			if v, ok := m[k]; ok && v >= 4 {
				t.Errorf("parts %q: %s = %v: 前の日の一続きの窓が次の日にある", tc.parts, k, v)
			}
		}
	}
}

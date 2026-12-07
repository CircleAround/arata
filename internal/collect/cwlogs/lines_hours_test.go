package cwlogs

import (
	"context"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// 読み終えた時の数 (lines_hours。ADR 0109 の 2 節)。値はすべて架空。実 AWS には接続しない。
//
// 行が 1 本も無い日は Insights の結果に行が出ず、lines_total が残らない。「完全に止まった日」と「収集していない日」を見分けるため、
// 読み終えた時の数を日ごとに残す (行が 0 の時も数える)。

// 日の頭から読むソース: 読んだ範囲 [窓の始まりの日の頭, 窓の終わり) が覆った時の数。窓の終わりは今 − ingest_delay より先にしない。
func TestLinesHoursDaily(t *testing.T) {
	f := &cwlogstest.Fake{}
	// 10-20 と 10-22 にだけ行がある。10-21 は 1 本も無い (結果に行が出ない)
	f.On("as lines_total", cwlogstest.Response{Rows: []map[string]string{
		cwlogstest.Rows("day", "2026-10-20 00:00:00.000", "status", "200", "lines_total", "500", "lines_matched", "500"),
		cwlogstest.Rows("day", "2026-10-22 00:00:00.000", "status", "200", "lines_total", "40", "lines_matched", "40"),
	}})
	src := nginxSource()
	src.IngestDelay = 10 * time.Minute
	c := newCollector(t, src, f)
	end := time.Date(2026, 10, 22, 9, 5, 0, 0, time.UTC)
	c.Now = func() time.Time { return end }
	sink := &sinkRecorder{}
	if err := c.Collect(context.Background(), collect.Window{From: time.Date(2026, 10, 20, 9, 0, 0, 0, time.UTC), To: end}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	want := map[string]float64{
		"2026-10-20|" + MetricLinesHours + "|": 24,
		"2026-10-21|" + MetricLinesHours + "|": 24, // 行が 0 でも読み終えた
		"2026-10-22|" + MetricLinesHours + "|": 8,  // 09:05 − 10 分 = 08:55 → 終わった時は 00〜07 の 8 つ
	}
	for k, v := range want {
		if got, ok := m[k]; !ok || got != v {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, v)
		}
	}
	if _, ok := m["2026-10-21|"+MetricLinesTotal+"|"]; ok {
		t.Errorf("行の無い日に lines_total を出した (今までどおり出さない): %v", m)
	}
}

// 時の単位で読むソース (ADR 0065): その日の部分の行のある時の数 (行が 0 の時も部分は残る)。何回かに分けて読んでも、日の値は読み終えた時の和。
func TestLinesHoursHourly(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{}) // どの時も 0 行
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = &memParts{}
	at := time.Date(2026, 10, 21, 3, 7, 0, 0, time.UTC)
	c.Now = func() time.Time { return at }
	got, _ := runHourly(t, c, time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC), []time.Time{at})
	if v := got["2026-10-21|"+MetricLinesHours+"|"]; v != 3 {
		t.Fatalf("1 回目 (00〜02 時): %v, want 3 (%v)", v, got)
	}
	at = time.Date(2026, 10, 22, 0, 6, 0, 0, time.UTC)
	got, _ = runHourly(t, c, c.CoveredTo(), []time.Time{at})
	if v := got["2026-10-21|"+MetricLinesHours+"|"]; v != 24 {
		t.Fatalf("2 回目で日を読み終えた: %v, want 24 (%v)", v, got)
	}
}

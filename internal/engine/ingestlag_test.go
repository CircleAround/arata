package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
)

// 行が届くまでの遅れ (ADR 0189): 収集 → 日の値 → 報告の coverage.ingest_lag と注記。値はすべて架空。実 AWS には接続しない。

// lagEngine は、毎時の行の遅れが lag[<時>] 秒 (無ければ 3 秒) の wafv2 のソース 1 つ。
func lagEngine(t *testing.T, lag map[int]float64) (*harness, *Engine) {
	t.Helper()
	h := newHarnessWith(t, strings.Replace(wafSources, "    format: wafv2\n", "    format: wafv2\n    collect: hourly\n", 1), "")
	h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		at, s := time.Unix(aws.ToInt64(in.StartTime), 0).UTC(), 3.0
		if v, ok := lag[at.Hour()]; ok {
			s = v
		}
		return []map[string]string{cwlogstest.Rows("day", at.Format("2006-01-02 15:00:00.000"), "acl", "prod-waf", "rule", "r", "action", "ALLOW",
			"lines_total", "10", "lines_matched", "10", "lag_ms", fmt.Sprint(s*1000))}
	}})
	return h, h.open(t)
}

func lagRun(t *testing.T, lag map[int]float64) report.Coverage {
	t.Helper()
	h, e := lagEngine(t, lag)
	h.now = time.Date(2026, 10, 21, 10, 30, 0, 0, time.UTC)
	// 毎時の取得が先に読む (報告は作らない)
	if _, err := e.CollectIncremental(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Hour)
	res, err := e.Run(context.Background(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.Report.Findings.New); n != 0 {
		t.Fatalf("遅れで指摘を作った: %+v", res.Report.Findings.New)
	}
	return res.Report.Coverage
}

func lagNotesOf(c report.Coverage) string {
	var out []string
	for _, n := range c.Notes {
		if strings.Contains(n, "ingest_delay") {
			out = append(out, n)
		}
	}
	return strings.Join(out, "\n")
}

func TestIngestLagCoverage(t *testing.T) {
	for _, c := range []struct {
		name string
		lag  map[int]float64
		max  float64
		part string
		late int
		note string // 空なら注記なし
	}{
		{"短い", nil, 3, "", 0, ""},
		{"半分より少し短い", map[int]float64{8: 149.9}, 149.9, "2026-10-21T08:00:00Z", 0, ""},
		{"半分", map[int]float64{8: 150}, 150, "2026-10-21T08:00:00Z", 0, "2m30s で、読むまでに待つ時間 (ingest_delay) の 5m0s に近い"},
		{"ちょうど待つ時間", map[int]float64{8: 300}, 300, "2026-10-21T08:00:00Z", 0, "5m0s に近い"},
		{"超えた", map[int]float64{7: 200, 8: 400, 9: 301}, 400, "2026-10-21T08:00:00Z", 2, "を超えた (超えた部品は 2 / "},
	} {
		t.Run(c.name, func(t *testing.T) {
			cov := lagRun(t, c.lag)
			if len(cov.IngestLag) != 1 {
				t.Fatalf("ingest_lag: %+v", cov.IngestLag)
			}
			v := cov.IngestLag[0]
			if v.Source != "waf" || v.Query != "waf_lines" || v.WaitSeconds != 300 || v.MaxSeconds != c.max || v.LateParts != c.late || v.Parts < 11 || c.part != "" && v.MaxPart != c.part {
				t.Fatalf("%+v", v)
			}
			if got := lagNotesOf(cov); c.note == "" && got != "" || !strings.Contains(got, c.note) {
				t.Fatalf("注記: %q", got)
			}
		})
	}
}

// 測っていない・窓の外・形の違う値は出さない。
func TestIngestLagIgnoresOthers(t *testing.T) {
	_, e := lagEngine(t, nil)
	put := func(date, src, key string, v float64) {
		t.Helper()
		if err := e.Store().UpsertMetric(t.Context(), record.Metric{Date: date, Source: src, From: record.KindWAFAction, Metric: cwlogs.MetricIngestLagMax, Key: key, Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	to := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	w := collectWindow(to.Add(-time.Hour), to)
	w.ScanFrom = to.Add(-2 * time.Hour)
	put("2026-10-21", "waf", "waf_lines|09:00|60", 999) // 始まりの前に終わった部品
	put("2026-10-21", "waf", "waf_lines|12:00|60", 999) // 終わりの後に始まる部品
	put("2026-10-21", "gone", "waf_lines|10:00|60", 999)
	put("2026-10-21", "waf", "waf_lines|10:00", 999)
	put("2026-10-21", "waf", "waf_lines|10:00|7", 999)
	if got, err := e.ingestLags(t.Context(), w); err != nil || len(got) != 0 {
		t.Fatalf("%+v, %v", got, err)
	}
	put("2026-10-21", "waf", "waf_lines|10:00|60", 0)
	put("2026-10-21", "waf", "user_activity|11:45|15", 20)
	got, err := e.ingestLags(t.Context(), w)
	if err != nil || len(got) != 2 || got[0].Query != "user_activity" || got[1].MaxSeconds != 0 || got[1].MaxPart != "2026-10-21T10:00:00Z" {
		t.Fatalf("%+v, %v", got, err)
	}
	// 待たない設定 (0) で遅れが無いなら書かない。1 つのソースは、遅れの大きいクエリの 1 行だけ
	if n := lagNotes([]report.IngestLag{{Source: "a", MaxSeconds: 0, WaitSeconds: 0}, {Source: "b", Query: "x", MaxSeconds: 200, WaitSeconds: 300}, {Source: "b", Query: "y", MaxSeconds: 250, WaitSeconds: 300}}); len(n) != 1 || !strings.Contains(n[0], "クエリ y") {
		t.Fatalf("%v", n)
	}
}

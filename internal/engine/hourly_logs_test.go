package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/store"
)

// startOf は lines_total のクエリの StartTime (秒)。
func linesStarts(h *harness) []time.Time {
	var out []time.Time
	for _, in := range h.logs.Started {
		if strings.Contains(*in.QueryString, "as lines_total") {
			out = append(out, time.Unix(*in.StartTime, 0).UTC())
		}
	}
	return out
}

// 決定 (ADR 0065): collect: hourly の cloudwatch-logs は、位置 (読み終えた時) から続きだけを読み、部分の行をストアに残す。
// 位置は「今 − ingest_delay」を切り捨てた時までで、窓の終わりより前でも遅れ (SOURCE_CATCHUP) にしない。collect --incremental も集める。
func TestHourlyLogsSource(t *testing.T) {
	h := newHarnessWith(t, nginxSource+"    collect: hourly\n", "")
	ctx := context.Background()
	h.logs.On("as lines_total", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("day", "2026-10-21 05:00:00.000", "lines_total", "10", "lines_matched", "10")}})
	e := h.open(t)
	h.now = day0 // 09:00
	if _, err := e.Run(ctx, "daily"); err != nil {
		t.Fatal(err)
	}
	// 初回: 窓の始まり (前日 09:00) の日の頭から、09:00 − 5m を切り捨てた 08:00 まで。1 時間ずつ流す (32 本)
	if s := linesStarts(h); len(s) != 32 || !s[0].Equal(day0.Add(-33*time.Hour)) || !s[31].Equal(day0.Add(-2*time.Hour)) {
		t.Fatalf("first starts %v", s)
	}
	rows, hours, err := e.Store().Parts(ctx, "web", "http_lines", day0.Add(-33*time.Hour), day0)
	if err != nil || hours != 32 || len(rows) != 1 {
		t.Fatalf("parts: %d hours, %d rows, %v", hours, len(rows), err)
	}
	// 6 時間後の収集だけの run は 08:00 の続きから
	h.now = day0.Add(6 * time.Hour)
	if _, err := e.CollectIncremental(ctx); err != nil {
		t.Fatal(err)
	}
	if s := linesStarts(h)[32:]; len(s) != 6 || !s[0].Equal(day0.Add(-time.Hour)) {
		t.Fatalf("incremental starts %v", s)
	}
	// 次の daily は 14:00 の続きから。遅れの警告は出ない
	h.stderr.Reset()
	h.now = day0.Add(24 * time.Hour)
	if _, err := e.Run(ctx, "daily"); err != nil {
		t.Fatal(err)
	}
	if s := linesStarts(h)[38:]; len(s) != 18 || !s[0].Equal(day0.Add(5*time.Hour)) {
		t.Fatalf("second daily starts %v", s)
	}
	if strings.Contains(h.stderr.String(), CodeSourceCatchup) {
		t.Fatalf("an hourly source behind by less than an hour is not catching up: %s", h.stderr.String())
	}
}

// 収集だけの run も、ソースごとの読み取り量を profile の run と同じ形で stats (bytes_scanned) とログ ("collect ok") に残す。
func TestIncrementalScanStats(t *testing.T) {
	h := newHarnessWith(t, nginxSource+"    collect: hourly\n", "")
	h.logs.On("as lines_total", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("day", "2026-10-21 05:00:00.000", "lines_total", "10", "lines_matched", "10")}, BytesScanned: 2e6})
	e := h.open(t)
	h.now = day0
	if _, err := e.CollectIncremental(context.Background()); err != nil {
		t.Fatal(err)
	}
	runs, _ := e.Store().RecentRuns(context.Background(), 1)
	scanned, ok := runs[0].Stats["bytes_scanned"].(map[string]any)
	if !ok || scanned["web"].(float64) <= 0 {
		t.Fatalf("stats: %+v", runs[0].Stats)
	}
	if !strings.Contains(h.stderr.String(), `"msg":"collect ok","source":"web"`) || !strings.Contains(h.stderr.String(), `"bytes_scanned":`) {
		t.Fatalf("collect ok must carry bytes_scanned: %s", h.stderr.String())
	}
}

// 窓を指定する収集 (collect --window) も、クエリごとの費用と読み取りの量を、ほかの run と同じ形で stats に残す (ADR 0132)。
// 決定: FORMAT_DRIFT の平均には、この run の解釈率を入れない (人が過去の日を引くと、その日の崩れが今の判定に混ざる)。
func TestCollectWindowQueryStats(t *testing.T) {
	h := newHarnessWith(t, nginxSource, "")
	h.logs.On("as lines_total", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("day", "2026-10-21 00:00:00.000", "lines_total", "10", "lines_matched", "9")}, BytesScanned: 2e6})
	e := h.open(t)
	h.now = day0
	ctx := context.Background()
	if _, err := e.CollectOnly(ctx, 24*time.Hour, []string{"web"}); err != nil {
		t.Fatal(err)
	}
	runs, _ := e.Store().RecentRuns(ctx, 1)
	st := runs[0].Stats
	if b, _ := st["bytes_scanned"].(map[string]any); b["web"] != 2e6 {
		t.Fatalf("bytes_scanned: %+v", st)
	}
	if r, _ := st["match_rates"].(map[string]any); r["web"] != 0.9 {
		t.Fatalf("match_rates: %+v", st)
	}
	qs, _ := st["queries"].(map[string]any)
	l, _ := qs["web"].([]any)
	if len(l) == 0 {
		t.Fatalf("queries: %+v", st)
	}
	if q := l[0].(map[string]any); q["query"] != "http_lines" || q["runs"] != 1.0 || q["bytes_scanned"] != 2e6 {
		t.Fatalf("queries[0]: %+v", q)
	}
	if _, n, err := e.recentMatchRate(ctx, "web"); err != nil || n != 0 {
		t.Fatalf("collect --window must not feed FORMAT_DRIFT: n = %d, %v", n, err)
	}
}

// hoursRows は day の 0〜23 時に、時ごとに total 行のうち matched 行を読めた解釈率の行。
func hoursRows(day time.Time, total, matched int) cwlogstest.Response {
	var rows []map[string]string
	for h := 0; h < 24; h++ {
		rows = append(rows, cwlogstest.Rows("day", day.Add(time.Duration(h)*time.Hour).Format("2006-01-02 15:04:05.000"),
			"lines_total", fmt.Sprint(total), "lines_matched", fmt.Sprint(matched)))
	}
	return cwlogstest.Response{Rows: rows}
}

// 決定 (ADR 0096): 毎時の収集が前の日を読み終えた後、新しい日の最初の 1 時間で行が読めなくなったら、daily は FORMAT_MISMATCH を
// ERROR・partial (終了コード 3) で出すが、前の日の値で評価する (http_access を要るチェックを skip しない)。
// 評価した値の終わりは coverage.sources_failed[].evaluated_until に機械が読める値で出す。位置は新しい日の頭のまま。
func TestHourlyMismatchOnNewDayKeepsPreviousDayChecks(t *testing.T) {
	h := newHarnessWith(t, nginxSource+"    collect: hourly\n", "")
	ctx := context.Background()
	prev := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	day := prev.Add(24 * time.Hour)
	h.logs.On("as lines_total", hoursRows(prev, 100, 95))
	e := h.open(t)
	h.now = day.Add(10 * time.Minute)
	if _, err := e.CollectIncremental(ctx); err != nil {
		t.Fatal(err)
	}
	// 新しい日の 00:00 は、残りの (nginx でない) 行だけが届き、1 行も読めない
	h.logs.On("as lines_total", hoursRows(day, 300, 0))
	h.now = day.Add(69 * time.Minute)
	r, err := e.Run(ctx, "daily")
	if err != nil {
		t.Fatal(err)
	}
	if r.Exit != ExitPartial {
		t.Fatalf("exit %d", r.Exit)
	}
	sf := r.Report.Coverage.SourcesFailed
	if len(sf) != 1 || sf[0].Source != "web" || sf[0].Code != "FORMAT_MISMATCH" || sf[0].EvaluatedUntil != day.Format(time.RFC3339) {
		t.Fatalf("sources_failed: %+v", sf)
	}
	if fc := r.Report.Coverage.Formats; len(fc) != 1 || fc[0].Code != "FORMAT_MISMATCH" || *fc[0].MatchRate != 0 {
		t.Fatalf("formats: %+v", fc)
	}
	for _, s := range r.Report.Coverage.ChecksSkipped {
		if strings.Contains(s.Reason, "web") {
			t.Fatalf("checks on the previous day must run: %+v", s)
		}
	}
	h.logLine(t, "FORMAT_MISMATCH")
	// 位置は新しい日の頭のまま (直った後に、その日の頭から読み直す)
	runs, _ := e.Store().RecentRuns(ctx, 1)
	if got := runs[0].Stats[sourceCoveredStat].(map[string]any)["web"]; got != day.Format(time.RFC3339) {
		t.Fatalf("covered: %v", got)
	}
}

// 決定 (ADR 0096): 前の日が崩れていれば (読み始めの日で閾値を下回った)、今までどおりソースの失敗で、その値を要るチェックは skip する。
func TestHourlyMismatchOnPreviousDaySkipsChecks(t *testing.T) {
	h := newHarnessWith(t, nginxSource+"    collect: hourly\n", "")
	ctx := context.Background()
	prev := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	day := prev.Add(24 * time.Hour)
	h.logs.On("as lines_total", hoursRows(prev, 100, 0))
	e := h.open(t)
	h.now = day.Add(69 * time.Minute)
	r, err := e.Run(ctx, "daily")
	if err != nil {
		t.Fatal(err)
	}
	sf := r.Report.Coverage.SourcesFailed
	if len(sf) != 1 || sf[0].Code != "FORMAT_MISMATCH" || sf[0].EvaluatedUntil != "" {
		t.Fatalf("sources_failed: %+v", sf)
	}
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || strings.Contains(s.Reason, "source web failed")
	}
	if !skipped {
		t.Fatalf("checks on a broken day must be skipped: %+v", r.Report.Coverage.ChecksSkipped)
	}
}

// 決定 (ADR 0096): 位置が前の日の途中なら、daily は前の日の残りと新しい日を読み、日ごとに判定する。前の日は出し、位置を新しい日の頭まで進める
// (失敗したソースは位置を進めない、の例外)。新しい日の崩れは、前の日の行に薄められずに FORMAT_MISMATCH になる。
func TestHourlyMismatchAdvancesToBrokenDay(t *testing.T) {
	h := newHarnessWith(t, nginxSource+"    collect: hourly\n", "")
	ctx := context.Background()
	prev := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	day := prev.Add(24 * time.Hour)
	h.logs.On("as lines_total", hoursRows(prev, 100, 95))
	e := h.open(t)
	h.now = prev.Add(22*time.Hour + 10*time.Minute)
	if _, err := e.CollectIncremental(ctx); err != nil {
		t.Fatal(err)
	}
	broken := hoursRows(day, 100, 0)
	broken.Rows = append(hoursRows(prev, 100, 95).Rows, broken.Rows...)
	h.logs.On("as lines_total", broken)
	h.now = day.Add(69 * time.Minute)
	r, err := e.Run(ctx, "daily")
	if err != nil {
		t.Fatal(err)
	}
	if sf := r.Report.Coverage.SourcesFailed; len(sf) != 1 || sf[0].EvaluatedUntil != day.Format(time.RFC3339) {
		t.Fatalf("sources_failed: %+v", sf)
	}
	runs, _ := e.Store().RecentRuns(ctx, 1)
	if got := runs[0].Stats[sourceCoveredStat].(map[string]any)["web"]; got != day.Format(time.RFC3339) {
		t.Fatalf("covered: %v, want the start of the broken day", got)
	}
	ms, _ := e.Store().Metrics(ctx, store.MetricFilter{Metric: "lines_total"})
	for _, m := range ms {
		if m.Date == day.Format("2006-01-02") {
			t.Fatalf("the broken day must not be stored: %+v", m)
		}
	}
}

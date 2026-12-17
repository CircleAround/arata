package cwlogs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// truncatingWAF は、full に入れた時 (UTC) だけ、そのクエリ (filter の一部 → 時) の結果が行の上限に当たる偽物。
func truncatingWAF(full map[string]int) *cwlogstest.Fake {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{BytesScanned: 10, RecordsMatched: 7, RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		at := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
		return []map[string]string{row("day", at.Format("2006-01-02 15:04:05.000"), "acl", "prod-waf", "rule", "Default_Action", "action", "ALLOW", "lines_total", "7", "lines_matched", "7")}
	}})
	for _, q := range []struct{ contains, action string }{{`filter action = "BLOCK" or`, "BLOCK"}, {`action in ["CHALLENGE", "CAPTCHA"] or`, "CAPTCHA"}} {
		f.On(q.contains, cwlogstest.Response{BytesScanned: 100, RecordsMatched: 12500, RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			at := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
			n := 1
			if h, ok := full[q.contains]; ok && at.Hour() == h {
				n = MaxRows
			}
			rows := make([]map[string]string, n)
			for i := range rows {
				rows[i] = row("day", at.Format("2006-01-02 15:04:05.000"), "acl", "prod-waf", "rule", "r", "action", q.action, "method", "GET", "path", "/",
					"ip", fmt.Sprintf("10.0.%d.%d", i/256, i%256), "waf_actions", "1")
			}
			return rows
		}})
	}
	f.On("as waf_rule_count_match", cwlogstest.Response{BytesScanned: 1})
	f.On("as k by acl, grp, n", cwlogstest.Response{BytesScanned: 0.5})
	return f
}

func hourlyCollector(t *testing.T, f *cwlogstest.Fake, parts PartStore) (*Collector, *strings.Builder) {
	t.Helper()
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = parts
	var logs strings.Builder
	c.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	return c, &logs
}

func queryStat(t *testing.T, c *Collector, name string) collect.QueryStat {
	t.Helper()
	for _, q := range c.FormatStats().Queries {
		if q.Name == name {
			return q
		}
	}
	t.Fatalf("no query %s in %+v", name, c.FormatStats().Queries)
	return collect.QueryStat{}
}

// クエリごとの本数・量・範囲・切れた量を数え (ADR 0132)、和はソースの読み取りの量と合う。
func TestQueryStatsHourly(t *testing.T) {
	blocks := `filter action = "BLOCK" or`
	c, _ := hourlyCollector(t, truncatingWAF(map[string]int{blocks: 2}), &memParts{})
	sink := &sinkRecorder{}
	if err := c.Collect(context.Background(), collect.Window{From: DayStart(now), To: DayStart(now).Add(4*time.Hour + 5*time.Minute)}, sink); err != nil {
		t.Fatal(err)
	}
	b := queryStat(t, c, wafBlocks)
	b.Seconds = 0
	// 0 時は 10 分 × 6、1 時は 60 分、2 時は 60 分で当たって 10 分 × 6 と 5 分 × 4 (引き直し 60 + 20 分。どの区間も当たる)、3 時は 5 分 × 12
	if want := (collect.QueryStat{Name: wafBlocks, Runs: 30, RangeMinutes: 320, RereadMinutes: 80, BytesScanned: 3000, TruncatedMinutes: 60, TruncatedHours: 1,
		HasRecords: true, RecordsMatched: 27 * 12500, RecordsKept: 8*MaxRows + 19}); b != want {
		t.Errorf("blocks = %+v\nwant %+v", b, want)
	}
	if ch := queryStat(t, c, wafChallenges); ch.TruncatedMinutes != 0 || ch.TruncatedHours != 0 {
		t.Errorf("challenges must not be truncated: %+v", ch)
	}
	if r := queryStat(t, c, wafRateHist); r.HasRecords || r.Runs != 4 || r.BytesScanned != 2 {
		t.Errorf("rate = %+v", r)
	}
	var sum float64
	for _, q := range c.FormatStats().Queries {
		sum += q.BytesScanned
	}
	if sum != c.FormatStats().BytesScanned || sum != c.Scanned() {
		t.Errorf("bytes: queries %v, source %v, scanned %v", sum, c.FormatStats().BytesScanned, c.Scanned())
	}
	m := sink.metrics()
	if m["2026-10-21|"+MetricWAFBlocksTruncated+"|"] != 60 {
		t.Errorf("day value: %v", m["2026-10-21|"+MetricWAFBlocksTruncated+"|"])
	}
	if _, ok := m["2026-10-21|"+MetricWAFChallengesTruncated+"|"]; ok {
		t.Error("a query without truncation must not emit the day value")
	}
}

// 後の回が切れていない時だけを読んでも、その日の値は切れた分数を残す (部分の行に書き添える)。この回の queries には出さない。
func TestWAFTruncatedSurvivesLaterRuns(t *testing.T) {
	parts := &memParts{}
	f := truncatingWAF(map[string]int{`action in ["CHALLENGE", "CAPTCHA"] or`: 1})
	c, _ := hourlyCollector(t, f, parts)
	if err := c.Collect(context.Background(), collect.Window{From: DayStart(now), To: DayStart(now).Add(2*time.Hour + 5*time.Minute)}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := c.Collect(context.Background(), collect.Window{From: c.CoveredTo(), To: DayStart(now).Add(3*time.Hour + 5*time.Minute)}, sink); err != nil {
		t.Fatal(err)
	}
	if q := queryStat(t, c, wafChallenges); q.RangeMinutes != 60 || q.TruncatedMinutes != 0 {
		t.Errorf("the second run read one clean hour: %+v", q)
	}
	if v := sink.metrics()["2026-10-21|"+MetricWAFChallengesTruncated+"|"]; v != 60 {
		t.Errorf("day value after a clean run = %v, want 60", v)
	}
}

// WARN は切れたクエリごとに 1 行で、止めた要求のクエリを先に出す (流した順によらない)。
func TestTruncatedWarnOrder(t *testing.T) {
	c, logs := hourlyCollector(t, &cwlogstest.Fake{}, nil)
	at := DayStart(now)
	full := make([]map[string]string, MaxRows)
	for _, name := range []string{wafChallenges, wafBlocks, wafChallenges} {
		if !c.accept(MergedQuery{Name: name}, at, at.Add(10*time.Minute), full) {
			t.Fatal("a full result must be reported as truncated")
		}
		at = at.Add(10 * time.Minute)
	}
	c.finishQueries()
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		if m["code"] == "AGGREGATE_TRUNCATED" {
			got = append(got, fmt.Sprintf("%v %v %v", m["query"], m["truncated_minutes"], m["truncated_hours"]))
		}
	}
	if want := []string{"waf_blocks 10 1", "waf_challenges 20 1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("warnings = %v, want %v", got, want)
	}
}

// 日の頭から読むソースは、分けて引き直した分と、1h まで分けても切れた分を数える。
func TestQueryStatsDaily(t *testing.T) {
	sink, c, _ := runWAFEquiv(t, func(f *cwlogstest.Fake, sim *cwlogstest.Sim, p wafPreds) {
		registerWAF(f, sim, p)
		full := make([]map[string]string, MaxRows)
		for i := range full {
			full[i] = row("day", "2026-10-21 00:00:00.000", "acl", "prod-waf", "action", "BLOCK", "rule", "r", "path", "/", "ip", fmt.Sprintf("10.0.%d.%d", i/256, i%256), "waf_actions", "1")
		}
		f.On(`filter action = "BLOCK" or`, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			// 21 日 03 時を含む範囲だけが上限に当たる
			at := time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC).Unix()
			if aws.ToInt64(in.StartTime) <= at && at <= aws.ToInt64(in.EndTime) {
				return full
			}
			return nil
		}})
	})
	q := queryStat(t, c, wafBlocks)
	if q.TruncatedMinutes != 60 || q.TruncatedHours != 1 || q.RereadMinutes == 0 || q.RangeMinutes != q.RereadMinutes+33*60 {
		t.Errorf("blocks = %+v", q)
	}
	if v := sink.metrics()["2026-10-21|"+MetricWAFBlocksTruncated+"|"]; v != 60 {
		t.Errorf("day value = %v", v)
	}
}

// かかった秒数と、同時実行の上限で待った回数を数える。
func TestQueryStatsTimeAndRetries(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("fields", cwlogstest.Response{Polls: 2, BytesScanned: 0.1, StartErr: cwlogstest.APIError{Code: "LimitExceededException"}, StartErrTimes: 2})
	c, err := New(wafSource(), wafChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	clock := now
	c.clock = func() time.Time { return clock }
	c.Sleep = func(_ context.Context, d time.Duration) error { clock = clock.Add(d); return nil }
	if _, err := c.query(context.Background(), MergedQuery{Name: "q", Query: "fields x"}, now.Add(-10*time.Minute), now); err != nil {
		t.Fatal(err)
	}
	// 上限の待ち 2 + 4 秒、結果の待ち 1 + 2 秒
	if got, want := c.uses[0].stat, (collect.QueryStat{Name: "q", Runs: 1, RangeMinutes: 10, BytesScanned: 0.1, Seconds: 9, LimitRetries: 2}); got != want {
		t.Fatalf("stat = %+v\nwant %+v", got, want)
	}
}

// 途中で失敗した収集も、それまでに読んだ量を残す。
func TestQueryStatsOnError(t *testing.T) {
	f := truncatingWAF(nil)
	f.On(`filter action = "BLOCK" or`, cwlogstest.Response{StartErr: errors.New("boom")})
	c, _ := hourlyCollector(t, f, &memParts{})
	if err := c.Collect(context.Background(), collect.Window{From: DayStart(now), To: DayStart(now).Add(time.Hour + 5*time.Minute)}, &sinkRecorder{}); err == nil {
		t.Fatal("want an error")
	}
	if q := queryStat(t, c, wafLines); q.Runs != 1 || q.BytesScanned != 10 {
		t.Errorf("lines = %+v", q)
	}
	if q := queryStat(t, c, wafBlocks); q.Runs != 0 || q.BytesScanned != 0 {
		t.Errorf("a query that did not start: %+v", q)
	}
}

// FuzzPartTruncated: 部分の行 (Insights の結果を置いたもの。信用できない入力) の切れた分数と、件数の和を読む。
// 規則: パニックしない。分数は 0 以上で部品の長さを超えない。件数の和は JSON に書ける (無限大・NaN にならない) 0 以上の数。
func FuzzPartTruncated(f *testing.F) {
	f.Add("60", "1", "10", false)
	f.Add("-1", "1e308", "1e308", true)
	f.Add("NaN", "Inf", "x", false)
	f.Fuzz(func(t *testing.T, minutes, a, b string, quarter bool) {
		length := time.Hour
		if quarter {
			length = 15 * time.Minute
		}
		rows := []map[string]string{{"waf_actions": a}, {"waf_actions": b}, {partTruncated: minutes}, {partTruncated: minutes}}
		if v := partTruncatedMinutes(rows, length); !(v >= 0 && v <= length.Minutes()) {
			t.Fatalf("minutes = %v for %q", v, minutes)
		}
		c := &Collector{Logger: slog.New(slog.DiscardHandler)}
		c.accept(MergedQuery{Name: wafBlocks, Count: wafActions}, now, now.Add(length), rows)
		if v := c.uses[0].stat.RecordsKept; !(v >= 0) || math.IsInf(v, 0) {
			t.Fatalf("kept = %v for %q %q", v, a, b)
		}
	})
}

// 書き添える前の版が残した部品は、行が上限の数だけあれば全体が切れたとみなす。
func TestPartTruncatedLegacy(t *testing.T) {
	full := make([]map[string]string, MaxRows)
	for _, tc := range []struct {
		name string
		rows []map[string]string
		want float64
	}{
		{"old part at the limit", full, 60},
		{"old part below the limit", full[:MaxRows-1], 0},
		{"marked part", append(full[:MaxRows-1:MaxRows-1], truncatedMarker(10)), 10},
	} {
		if got := partTruncatedMinutes(tc.rows, time.Hour); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// ソースの読み取りの量には、時の部品で読むクエリ (signup_paths など) の分も入る (以前は形式の集計の分だけだった)。
func TestBytesScannedIncludesPartQueries(t *testing.T) {
	col, f := signupCollector(t, &cwlogstest.Sim{}, &memParts{}, signupNow)
	f.On("as lines_total", cwlogstest.Response{BytesScanned: 5, Rows: []map[string]string{row("day", "2026-10-21 00:00:00.000", "lines_total", "10", "lines_matched", "10")}})
	f.On("as "+signupHits, cwlogstest.Response{BytesScanned: 3})
	col.Select(map[record.Kind]bool{record.KindHTTPAccess: true, record.KindHTTPSignup: true})
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-time.Hour), To: signupNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if q := queryStat(t, col, SignupPartsQuery); q.Runs == 0 || q.BytesScanned != float64(3*q.Runs) {
		t.Errorf("signup_paths = %+v", q)
	}
	if got := col.FormatStats().BytesScanned; got != col.Scanned() || got <= 5 {
		t.Errorf("bytes_scanned = %v, scanned = %v", got, col.Scanned())
	}
}

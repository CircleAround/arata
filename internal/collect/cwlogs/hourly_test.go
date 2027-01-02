package cwlogs

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// memParts は部分の行の置き場所の偽物 (ストアと同じく、(ソース, クエリ, 始まり) ごとに丸ごと置き換える。部品の長さは 1 時間か 15 分。
// 同じ時間の範囲に別の長さの部品は置けない。ADR 0101 の 1 節)。
type memParts struct {
	m map[string]map[time.Time]memPart
}

type memPart struct {
	length time.Duration
	rows   []map[string]string
}

func (p *memParts) PutParts(ctx context.Context, source, query string, hour time.Time, rows []map[string]string, retentionDays int) error {
	return p.PutPart(ctx, source, query, hour.UTC().Truncate(time.Hour), time.Hour, rows, retentionDays)
}

func (p *memParts) PutPart(_ context.Context, source, query string, start time.Time, length time.Duration, rows []map[string]string, retentionDays int) error {
	if p.m == nil {
		p.m = map[string]map[time.Time]memPart{}
	}
	start = start.UTC()
	if (length != time.Hour && length != 15*time.Minute) || !start.Truncate(length).Equal(start) {
		return fmt.Errorf("memParts: bad part %s %s", start, length)
	}
	k := source + "|" + query
	if p.m[k] == nil {
		p.m[k] = map[time.Time]memPart{}
	}
	h := start.Truncate(time.Hour)
	for x, part := range p.m[k] {
		if part.length != length && !x.Before(h) && x.Before(h.Add(time.Hour)) {
			return fmt.Errorf("%w (memParts)", store.ErrPartOverlap)
		}
	}
	p.m[k][start] = memPart{length: length, rows: append([]map[string]string{}, rows...)}
	// ストアと同じく、書いた時の日から retentionDays 日より前の、そのソースの部分の行を消す
	if retentionDays > 0 {
		cut := DayStart(start).AddDate(0, 0, -retentionDays)
		for kk, parts := range p.m {
			if !strings.HasPrefix(kk, source+"|") {
				continue
			}
			for x := range parts {
				if x.Before(cut) {
					delete(parts, x)
				}
			}
		}
	}
	return nil
}

func (p *memParts) PartSpans(_ context.Context, source, query string, from, to time.Time) ([]store.PartSpan, error) {
	var starts []time.Time
	for x := range p.m[source+"|"+query] {
		if !x.Before(from) && x.Before(to) {
			starts = append(starts, x)
		}
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })
	var out []store.PartSpan
	for _, x := range starts {
		part := p.m[source+"|"+query][x]
		out = append(out, store.PartSpan{Start: x, Length: part.length, Rows: part.rows})
	}
	return out, nil
}

func (p *memParts) Parts(ctx context.Context, source, query string, from, to time.Time) ([]map[string]string, int, error) {
	spans, _ := p.PartSpans(ctx, source, query, from.UTC().Truncate(time.Hour), to.UTC())
	var out []map[string]string
	hours := map[time.Time]bool{}
	for _, s := range spans {
		out = append(out, s.Rows...)
		hours[s.Start.Truncate(time.Hour)] = true
	}
	return out, len(hours), nil
}

// goldenMetrics は同値のゴールデンの metric の行 (date|metric|key → 値)。skip の metric は除く。
func goldenMetrics(t *testing.T, name string, skip ...string) map[string]float64 {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(l, " = ")
		if !ok || skipMetric(k, skip) {
			continue
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			t.Fatalf("golden %s: %q", name, l)
		}
		out[k] = f
	}
	return out
}

// wafHourOnly は時の単位で読むソースだけが作る値 (日の頭から読む同値のゴールデンには無い。ADR 0141。wafrulehours_test.go が確かめる)。
var wafHourOnly = []string{MetricWAFRuleHour, MetricWAFRuleHoursRead, MetricIngestLagMax}

// hourOnly は、時の単位で読むソースだけが作る、読み終えた時ごとの行の数と切れた印 (ADR 0162。hourgap_test.go が確かめる)。
var hourOnly = []string{MetricHourLines, MetricHourLinesTruncated, MetricIngestLagMax}

func skipMetric(key string, skip []string) bool {
	parts := strings.SplitN(key, "|", 3)
	return len(parts) < 2 || strIn(parts[1], skip)
}

// runHourly は時の単位で読むソースを、窓の終わりを ends の順に変えて何回か流す (各回は前の回の CoveredTo から)。
// 戻り値は最後に出た値 (同じ date|metric|key は後の値で置き換える。ストアと同じ)。
func runHourly(t *testing.T, c *Collector, from time.Time, ends []time.Time) (map[string]float64, *sinkRecorder) {
	t.Helper()
	sink := &sinkRecorder{}
	for _, end := range ends {
		if err := c.Collect(context.Background(), collect.Window{From: from, To: end, ScanFrom: from.Add(-c.src.IngestDelay)}, sink); err != nil {
			t.Fatal(err)
		}
		if c.CoveredTo().IsZero() {
			t.Fatalf("CoveredTo is zero after collecting to %v", end)
		}
		from = c.CoveredTo()
	}
	out := map[string]float64{}
	for _, r := range sink.recs {
		if m := r.(record.Metric); m.Hour == "" {
			out[m.Date+"|"+m.Metric+"|"+m.Key] = m.Value
		}
	}
	return out, sink
}

// 決定 (ADR 0065): 時の単位で何回かに分けて読み、部分の行から日の値を作ると、1 日分を 1 本で引いた値 (同値のゴールデン) と同じになる。
// レートは度数から Go で分位数を取るので、別に確かめる (TestHistPercentiles)。
func TestWAFHourlyEquivalence(t *testing.T) {
	sim := &cwlogstest.Sim{Events: wafEvents()}
	f := &cwlogstest.Fake{}
	registerWAF(f, sim, wafPreds{c: wafEquivChecks()})
	f.On("as k by acl, grp, n", sim.Response(nil))
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = &memParts{}
	got, _ := runHourly(t, c, now.Add(-24*time.Hour), []time.Time{now.Add(-19*time.Hour + 5*time.Minute), now.Add(-6*time.Hour + 5*time.Minute), now.Add(5 * time.Minute)})
	rate := []string{MetricWAFIPRateP50, MetricWAFIPRateP99, MetricWAFIPRateMax}
	for k := range got {
		if skipMetric(k, rate) || skipMetric(k, wafHourOnly) {
			delete(got, k)
		}
	}
	if want := goldenMetrics(t, "equiv_waf.golden", rate...); !reflect.DeepEqual(got, want) {
		t.Fatalf("hourly WAF metrics differ from the daily golden:\n got %v\nwant %v", got, want)
	}
	// 時の軸のクエリを流し、同じ時を 2 度読まない (各回の始まりは前の回の終わり)
	for _, q := range f.Queries() {
		if strings.Contains(q, "bin(1d)") {
			t.Fatalf("an hourly source must not query by day: %s", q)
		}
	}
}

func TestHTTPHourlyEquivalence(t *testing.T) {
	sim := &cwlogstest.Sim{Events: httpEvents()}
	f := &cwlogstest.Fake{}
	registerHTTP(f, sim, httpPreds{c: httpEquivChecks()})
	src := nginxSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, httpEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = &memParts{}
	got, sink := runHourly(t, c, now.Add(-24*time.Hour), []time.Time{now.Add(-28*time.Hour + 5*time.Minute), now.Add(-5*time.Hour + 35*time.Minute), now.Add(5 * time.Minute)})
	if want := goldenMetrics(t, "equiv_http.golden"); !reflect.DeepEqual(dropMetrics(got, hourOnly...), want) {
		t.Fatalf("hourly HTTP metrics differ from the daily golden:\n got %v\nwant %v", got, want)
	}
	// 時ごとの sign-in の失敗の和 (sign_in_failures_hourly)。日の和は sign_in_failures の日の和と同じ
	hourly, daily := map[string]float64{}, map[string]float64{}
	for _, r := range sink.recs {
		m := r.(record.Metric)
		if m.Metric == MetricSignInFailuresHourly {
			if m.Hour == "" || m.Key != "" {
				t.Fatalf("sign_in_failures_hourly: %+v", m)
			}
			hourly[m.Hour] = m.Value
		}
	}
	for k, v := range got {
		if p := strings.SplitN(k, "|", 3); p[1] == MetricSignInFailures {
			daily[p[0]] += v
		}
	}
	sums := map[string]float64{}
	for h, v := range hourly {
		sums[h[:10]] += v
	}
	if len(hourly) == 0 || !reflect.DeepEqual(sums, daily) {
		t.Fatalf("hourly sign-in failures %v do not add up to the daily %v", hourly, daily)
	}
}

// 時の単位で読み始める日にその日の 0 時からの部分の行が無ければ、日の頭から読む。終わっていない時は読まない。
func TestHourlyRange(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{})
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Parts = &memParts{}
	c.Now = func() time.Time { return now.Add(3 * time.Minute) }
	w := collect.Window{From: now.Add(-90 * time.Minute), To: now.Add(3 * time.Minute)} // 07:30 〜 09:03
	if err := c.Collect(context.Background(), w, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if !c.CoveredTo().Equal(now.Add(-time.Hour)) { // 09:03 − 5m を切り捨てた 08:00
		t.Fatalf("covered to %v", c.CoveredTo())
	}
	in := f.Started[0]
	if got := time.Unix(*in.StartTime, 0).UTC(); !got.Equal(DayStart(now)) {
		t.Fatalf("first query starts at %v, want the start of the day", got)
	}
	// 次の回は続きから。終わった時がまだ無ければ何も読まず、位置も変えない
	n := len(f.Started)
	if err := c.Collect(context.Background(), collect.Window{From: c.CoveredTo(), To: now.Add(-time.Hour + 30*time.Minute)}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if len(f.Started) != n || !c.CoveredTo().IsZero() {
		t.Fatalf("calls %d → %d, covered to %v", n, len(f.Started), c.CoveredTo())
	}
}

func TestHistPercentiles(t *testing.T) {
	// 1 が 98 回、5 が 1 回、300 が 1 回 (100 件): p50 = 1、p99 = 5 (99 番目)、max = 300
	p50, p99, mx := HistPercentiles(map[float64]float64{1: 98, 5: 1, 300: 1})
	if p50 != 1 || p99 != 5 || mx != 300 {
		t.Fatalf("p50=%v p99=%v max=%v", p50, p99, mx)
	}
	if a, b, c := HistPercentiles(nil); a != 0 || b != 0 || c != 0 {
		t.Fatal("empty histogram")
	}
	// 2 段目を度数にしたクエリ
	q := WAFRateHistQuery(WAFRateQuery(wafProfile(t), wafEquivChecks()))
	if !strings.HasSuffix(q, "\n| stats count(*) as k by acl, grp, n") || strings.Contains(q, "pct(") {
		t.Fatalf("hist query: %s", q)
	}
}

func wafProfile(t *testing.T) Profile {
	t.Helper()
	p, err := ProfileFor(wafSource())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// FuzzHistPercentiles: レートの度数は Insights の結果 (信用できない入力。ADR 0041) から作る。
// 規則: パニックしない。p50 ≤ p99 ≤ max で、どれも度数の値 (件数が正のもの) のどれか。件数が無ければ全部 0。
func FuzzHistPercentiles(f *testing.F) {
	f.Add("1", "98", "5", "1", "300", "1")
	f.Add("NaN", "1", "-1", "2", "1e308", "1e308")
	f.Add("0", "0", "", "", "x", "y")
	f.Fuzz(func(t *testing.T, v1, k1, v2, k2, v3, k3 string) {
		h := map[float64]float64{}
		for _, p := range [][2]string{{v1, k1}, {v2, k2}, {v3, k3}} {
			h[num(p[0])] += num(p[1])
		}
		p50, p99, mx := HistPercentiles(h)
		seen := map[float64]bool{}
		for v, k := range h {
			if k > 0 {
				seen[v] = true
			}
		}
		if len(seen) == 0 {
			if p50 != 0 || p99 != 0 || mx != 0 {
				t.Fatalf("empty: %v %v %v", p50, p99, mx)
			}
			return
		}
		if !seen[p50] || !seen[p99] || !seen[mx] || p50 > p99 || p99 > mx {
			t.Fatalf("h=%v → p50=%v p99=%v max=%v", h, p50, p99, mx)
		}
	})
}

// 決定 (ADR 0065。実データで直した): 時の単位で読むソースは、初めから 1 時間ずつ流す (各時を 1 回だけ読む)。
// 1 時間でも行数の上限に当たったら割らず、上位の行だけを残して truncated (下限) にする。範囲を半分に割り直すと、同じ範囲を何度も読む。
// waf_blocks・waf_challenges だけは時の中を分けて読む (ADR 0132。wafhours_test.go)。
func TestHourlyQueriesEachHourOnce(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{Rows: []map[string]string{row("day", "2026-10-21 05:00:00.000", "acl", "prod-waf", "rule", "Default_Action", "action", "ALLOW", "lines_total", "10", "lines_matched", "10")}})
	full := make([]map[string]string, MaxRows)
	for i := range full {
		full[i] = row("day", "2026-10-21 05:00:00.000", "acl", "prod-waf", "rule", "block-all", "action", "BLOCK", "ip", "198.51.100."+strconv.Itoa(i%250), "waf_actions", "1")
	}
	f.On("as waf_actions", cwlogstest.Response{Rows: full}) // どの時も上限
	f.On("as waf_rule_count_match", cwlogstest.Response{})
	f.On("as k by acl, grp, n", cwlogstest.Response{})
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = &memParts{}
	var logs strings.Builder
	c.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	// 00:00 〜 06:00 の 6 時間
	if err := c.Collect(context.Background(), collect.Window{From: DayStart(now), To: DayStart(now).Add(6*time.Hour + 5*time.Minute)}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]map[int64]int{}
	for _, in := range f.Started {
		q := aws.ToString(in.QueryString)
		if strings.Contains(q, "as waf_actions") {
			continue
		}
		name := "other"
		for _, n := range []string{"as lines_total", "as waf_rule_count_match", "as k by acl"} {
			if strings.Contains(q, n) {
				name = n
			}
		}
		if got := aws.ToInt64(in.EndTime) + 1 - aws.ToInt64(in.StartTime); got != 3600 {
			t.Fatalf("%s: a query must cover exactly one hour, got %ds", name, got)
		}
		if seen[name] == nil {
			seen[name] = map[int64]int{}
		}
		seen[name][aws.ToInt64(in.StartTime)]++
	}
	for name, hours := range seen {
		if len(hours) != 6 {
			t.Fatalf("%s: %d hours, want 6", name, len(hours))
		}
		for h, n := range hours {
			if n != 1 {
				t.Fatalf("%s: hour %d read %d times", name, h, n)
			}
		}
	}
	if tr := c.FormatStats().Truncated; len(tr) == 0 {
		t.Fatal("the hours at the row limit must be marked truncated")
	}
	// AGGREGATE_TRUNCATED の WARN は、収集の終わりにクエリごとに 1 行だけ出す (ADR 0132)。当たった分数・時の数と、truncated にした metric (metrics。カンマ区切り) を持つ
	warns := 0
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if !strings.Contains(l, `"AGGREGATE_TRUNCATED"`) {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		want := []struct{ query, metric string }{{wafBlocks, MetricWAFBlockIP}, {wafChallenges, MetricWAFChallengeIssued}}
		if warns >= len(want) {
			t.Fatalf("one warning per query: %s", l)
		}
		// rows_by_action: 上限を埋めた行の action ごとの数の和 (ここでは全部 BLOCK)。初めの時は 10 分ずつで 8 区間、後の 5 時間は 5 分ずつで 16 区間ずつ
		// (どの区間も当たり、引き直しは時ごとに 20 分ぶんで止まる)
		if w := want[warns]; m["query"] != w.query || m["truncated_minutes"] != 360.0 || m["truncated_hours"] != 6.0 || m["range_minutes"] != 480.0 ||
			!strings.Contains(m["metrics"].(string), w.metric) || m["rows_by_action"].(map[string]any)["BLOCK"].(float64) != float64((8+5*16)*MaxRows) {
			t.Fatalf("warn line: %s", l)
		}
		warns++
	}
	if warns != 2 {
		t.Fatalf("%d AGGREGATE_TRUNCATED warnings, want 2: %s", warns, logs.String())
	}
}

// max_collect (ADR 0064) は collect: hourly の cloudwatch-logs にも効く。古い側から決めた時間の分だけ読み、位置をそこまで進める (初回の日の頭からの読み直しを含む)。
func TestHourlyMaxCollect(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{})
	src := wafSource()
	src.Collect, src.IngestDelay, src.MaxCollect = config.CollectHourlyMode, 5*time.Minute, 4*time.Hour
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Parts = &memParts{}
	c.Now = func() time.Time { return now }
	if err := c.Collect(context.Background(), collect.Window{From: now.Add(-2 * time.Hour), To: now}, &sinkRecorder{}); err != nil { // 位置なし: 日の頭 (00:00) から
		t.Fatal(err)
	}
	if !c.CoveredTo().Equal(DayStart(now).Add(4*time.Hour)) || !c.Limited() {
		t.Fatalf("covered to %v (limited %v), want 04:00", c.CoveredTo(), c.Limited())
	}
	if err := c.Collect(context.Background(), collect.Window{From: c.CoveredTo(), To: now}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if !c.CoveredTo().Equal(now.Add(-time.Hour)) || c.Limited() { // 04:00 〜 08:00 (09:00 − 5m を切り捨て)
		t.Fatalf("covered to %v (limited %v), want 08:00", c.CoveredTo(), c.Limited())
	}
}

// 1 回の収集で、部分の行を残す日数 (PartRetentionDays) より長い範囲を読んでも、読んでいる範囲の部分の行は消さない。
// 消すと、日の値を組み立てるときに前の日の部分の行が無く、その日の値が空になる (実データで 8 日を 1 回で集めて起きた)。
func TestHourlyLongCollectKeepsParts(t *testing.T) {
	sim := &cwlogstest.Sim{Events: wafEvents()}
	f := &cwlogstest.Fake{}
	registerWAF(f, sim, wafPreds{c: wafEquivChecks()})
	f.On("as k by acl, grp, n", sim.Response(nil))
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = &memParts{}
	c.PartRetentionDays = 1
	later := now.Add(48 * time.Hour) // 10-23 まで 1 回で読む (部分の行を残す日数 1 日より長い)
	c.Now = func() time.Time { return later.Add(5 * time.Minute) }
	got, _ := runHourly(t, c, now.Add(-72*time.Hour), []time.Time{later.Add(5 * time.Minute)})
	// lines_hours は読んだ進み具合 (ADR 0109)。この回は 10-21 も読み終えるので 24 で、短い窓のゴールデン (9) とは違ってよい
	rate := []string{MetricWAFIPRateP50, MetricWAFIPRateP99, MetricWAFIPRateMax, MetricLinesHours}
	for k := range got {
		if skipMetric(k, rate) || got[k] == 0 && !strings.HasPrefix(k, "2026-10-20|") && !strings.HasPrefix(k, "2026-10-21|") {
			delete(got, k)
		}
	}
	want := goldenMetrics(t, "equiv_waf.golden", rate...)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v (the parts of the first days must survive a long collect)", k, got[k], v)
		}
	}
}

// linesHour は WAF の解釈率のクエリが時 h に返す行 (total 行のうち matched 行を読めた)。
func linesHour(h time.Time, total, matched int) map[string]string {
	return row("day", h.Format("2006-01-02 15:04:05.000"), "acl", "prod-waf", "rule", "Default_Action", "action", "ALLOW",
		"lines_total", strconv.Itoa(total), "lines_matched", strconv.Itoa(matched))
}

// hourlyWAF は時の単位で読む WAF のソースの collector (部分の行の置き場所は parts、今は at)。解釈率のクエリは lines を返し、ほかは空。
func hourlyWAF(t *testing.T, parts *memParts, at time.Time, lines ...map[string]string) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{Rows: lines})
	f.On("as waf_actions", cwlogstest.Response{})
	f.On("as waf_rule_count_match", cwlogstest.Response{})
	f.On("as k by acl", cwlogstest.Response{})
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, wafEquivChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = parts
	c.Now = func() time.Time { return at }
	return c, f
}

// linesStartHours は解釈率のクエリを流した時 (StartTime)。
func linesStartHours(f *cwlogstest.Fake) []time.Time {
	var out []time.Time
	for _, in := range f.Started {
		if strings.Contains(aws.ToString(in.QueryString), "as lines_total") {
			out = append(out, time.Unix(aws.ToInt64(in.StartTime), 0).UTC())
		}
	}
	return out
}

func heldFrom(t *testing.T, err error) time.Time {
	t.Helper()
	ce, ok := err.(*collect.Error)
	if !ok || ce.Code != collect.CodeFormatMismatch {
		t.Fatalf("want FORMAT_MISMATCH, got %v", err)
	}
	return ce.HeldFrom
}

// 決定 (ADR 0096): 時の単位で読むソースは、解釈率を UTC の日ごとに判定する。前の日を読み終えた後に、新しい日の最初の 1 時間で
// 行が読めなくなった (ストリームの名前が変わり、stream_prefix の外に移った) ら、その 1 時間で FORMAT_MISMATCH にする (遅れなく気づく)。
// 値は出さず、位置も進めない。前の日の値は出してあるので、止めた所 (HeldFrom) は新しい日の頭。
func TestHourlyMismatchOnNewDayHoldsFromThatDay(t *testing.T) {
	day := DayStart(now).Add(24 * time.Hour) // 新しい日 (10-22) の 0 時
	parts := &memParts{}
	c, _ := hourlyWAF(t, parts, day.Add(69*time.Minute), linesHour(day, 300, 0))
	// 前の日は毎時の収集が読み終えている (部分の行が 24 時間分ある)
	for h := day.Add(-24 * time.Hour); h.Before(day); h = h.Add(time.Hour) {
		if err := parts.PutParts(context.Background(), "waf", wafLines, h, []map[string]string{linesHour(h, 100, 95)}, 3); err != nil {
			t.Fatal(err)
		}
	}
	sink := &sinkRecorder{}
	err := c.Collect(context.Background(), collect.Window{From: day, To: day.Add(69 * time.Minute)}, sink)
	if got := heldFrom(t, err); !got.Equal(day) {
		t.Fatalf("held from %v, want %v", got, day)
	}
	if len(sink.recs) != 0 || !c.CoveredTo().IsZero() {
		t.Fatalf("a broken day must not emit metrics nor move the position: %d records, covered to %v", len(sink.recs), c.CoveredTo())
	}
	if st := c.FormatStats(); st.Total != 300 || st.Matched != 0 {
		t.Fatalf("the rate reported is the broken day's: %+v", st)
	}
}

// 決定 (ADR 0096): 読む範囲が日をまたぐときは、日ごとに判定する。前の日が閾値を通れば、その日の値は出して位置を新しい日の頭まで進め、
// 新しい日から後だけを止める。まとめて測ると、新しい日の崩れが前の日の行に薄められて気づけない (前の版はこの例で通っていた)。
func TestHourlyMismatchJudgedPerDay(t *testing.T) {
	day := DayStart(now).Add(24 * time.Hour)
	parts := &memParts{}
	prev := day.Add(-24 * time.Hour)
	for h := prev; h.Before(day.Add(-2 * time.Hour)); h = h.Add(time.Hour) {
		if err := parts.PutParts(context.Background(), "waf", wafLines, h, []map[string]string{linesHour(h, 100, 95)}, 3); err != nil {
			t.Fatal(err)
		}
	}
	// 位置は前の日の 22:00。22:00・23:00 は読める行、新しい日の 00:00 は読めない行
	c, _ := hourlyWAF(t, parts, day.Add(69*time.Minute), linesHour(day.Add(-2*time.Hour), 100, 95), linesHour(day.Add(-time.Hour), 100, 95), linesHour(day, 100, 0))
	sink := &sinkRecorder{}
	err := c.Collect(context.Background(), collect.Window{From: day.Add(-2 * time.Hour), To: day.Add(69 * time.Minute)}, sink)
	if got := heldFrom(t, err); !got.Equal(day) {
		t.Fatalf("held from %v, want %v", got, day)
	}
	if !c.CoveredTo().Equal(day) {
		t.Fatalf("covered to %v, want the start of the broken day", c.CoveredTo())
	}
	m := sink.metrics()
	if m[prev.Format(record.DateLayout)+"|"+MetricLinesTotal+"|"] != 2400 {
		t.Fatalf("the previous day must be emitted whole: %v", m)
	}
	// 読み終えた時の数 (ADR 0109): 前の日は 24。止めた日は出さない (下の検査。読み終えていない日として量の判定もしない)
	if m[prev.Format(record.DateLayout)+"|"+MetricLinesHours+"|"] != 24 {
		t.Fatalf("lines_hours of the previous day: %v", m)
	}
	for k := range m {
		if strings.HasPrefix(k, day.Format(record.DateLayout)) {
			t.Fatalf("the broken day must not be emitted: %s", k)
		}
	}
}

// 決定 (ADR 0096): 崩れが続く間は、前の回に読んで残した時を読み直さず、新しい時だけで判定する (読み取り量が 1 時間ずつ増えない)。
// 新しい時が閾値を通ったら (設定を直した・揺れだった)、日の頭から読み直して、その日全体で判定する。
func TestHourlyMismatchProbesOnlyNewHours(t *testing.T) {
	day := DayStart(now).Add(24 * time.Hour)
	parts := &memParts{}
	for h := day.Add(-24 * time.Hour); h.Before(day); h = h.Add(time.Hour) {
		if err := parts.PutParts(context.Background(), "waf", wafLines, h, []map[string]string{linesHour(h, 100, 95)}, 3); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := hourlyWAF(t, parts, day.Add(69*time.Minute), linesHour(day, 300, 0))
	if err := c.Collect(context.Background(), collect.Window{From: day, To: day.Add(69 * time.Minute)}, &sinkRecorder{}); err == nil {
		t.Fatal("want FORMAT_MISMATCH")
	}
	// 2 回目: 01:00 も読めない。01:00 だけを流して止める
	c, f := hourlyWAF(t, parts, day.Add(129*time.Minute), linesHour(day.Add(time.Hour), 300, 0))
	err := c.Collect(context.Background(), collect.Window{From: day, To: day.Add(129 * time.Minute)}, &sinkRecorder{})
	if got := heldFrom(t, err); !got.Equal(day) {
		t.Fatalf("held from %v", got)
	}
	if s := linesStartHours(f); len(s) != 1 || !s[0].Equal(day.Add(time.Hour)) {
		t.Fatalf("while still broken, only the new hour is read: %v", s)
	}
	// 3 回目: 直った (02:00 も 00:00・01:00 も読める)。02:00 で確かめた後、日の頭から読み直して値を出し、位置を進める
	c, f = hourlyWAF(t, parts, day.Add(189*time.Minute), linesHour(day, 100, 95), linesHour(day.Add(time.Hour), 100, 95), linesHour(day.Add(2*time.Hour), 100, 95))
	sink := &sinkRecorder{}
	if err := c.Collect(context.Background(), collect.Window{From: day, To: day.Add(189 * time.Minute)}, sink); err != nil {
		t.Fatal(err)
	}
	if s := linesStartHours(f); len(s) != 4 || !s[0].Equal(day.Add(2*time.Hour)) || !s[1].Equal(day) {
		t.Fatalf("after recovery, the day is read again from its start: %v", s)
	}
	if !c.CoveredTo().Equal(day.Add(3*time.Hour)) || sink.metrics()[day.Format(record.DateLayout)+"|"+MetricLinesTotal+"|"] != 300 {
		t.Fatalf("covered to %v, metrics %v", c.CoveredTo(), sink.metrics())
	}
}

// ロググループを時の途中で作った日も、時の頭から 1 時間ずつ読む (以前は作成の時刻から 1 時間ずつに区切り、部品の時と合わずに行が落ち、
// まだ終わっていない時まで読んでいた)。作成より前の時は読まない。
func TestHourlyLogGroupCreatedMidHour(t *testing.T) {
	day := DayStart(now)
	for _, tc := range []struct {
		created   time.Duration
		firstHour int
	}{
		{95 * time.Minute, 1},
		{2 * time.Hour, 2},
		// 時の最後の 1 秒の中に作った: その時の問い合わせの終わり (01:59:59) は作成より前で、Insights が断る
		{2*time.Hour - 500*time.Millisecond, 2},
	} {
		t.Run(tc.created.String(), func(t *testing.T) {
			created := day.Add(tc.created)
			var ev []cwlogstest.Event
			for at := created.Truncate(time.Minute).Add(time.Minute); at.Before(day.Add(5 * time.Hour)); at = at.Add(10 * time.Minute) {
				e := wafEv(21, 0, "prod-waf", "BLOCK", "block-admin", "REGULAR", "GET", "/admin", "198.51.100.7", 1)
				e.Time = at
				ev = append(ev, e)
			}
			want := 0
			for _, e := range ev {
				if e.Time.Before(day.Add(4 * time.Hour)) {
					want++
				}
			}
			f := &cwlogstest.Fake{Groups: map[string]cwlogstest.Group{wafSource().LogGroup: {Created: created}}, Now: func() time.Time { return now }}
			sim := &cwlogstest.Sim{Events: ev}
			registerWAF(f, sim, wafPreds{c: wafEquivChecks()})
			f.On("as k by acl, grp, n", sim.Response(nil))
			parts := &memParts{}
			c, _ := hourlyCollector(t, f, parts)
			c.Now = func() time.Time { return now }
			got, _ := runHourly(t, c, day, []time.Time{day.Add(4*time.Hour + 5*time.Minute)})
			for _, k := range []string{MetricLinesTotal + "|", MetricWAFBlockIP + "|198.51.100.7"} {
				if v := got["2026-10-21|"+k]; v != float64(want) {
					t.Errorf("%s = %v, want %d", k, v, want)
				}
			}
			for _, in := range f.Started {
				from, to := time.Unix(aws.ToInt64(in.StartTime), 0).UTC(), time.Unix(aws.ToInt64(in.EndTime)+1, 0).UTC()
				// 1 本は時の境目をまたがない (またぐと、部品の時と合わない)
				if to.After(day.Add(4*time.Hour)) || !from.Truncate(time.Hour).Equal(to.Add(-time.Second).Truncate(time.Hour)) {
					t.Errorf("a query covers %s - %s", from.Format(time.TimeOnly), to.Format(time.TimeOnly))
				}
			}
			spans, _ := parts.PartSpans(t.Context(), wafSource().ID, wafLines, day, day.Add(24*time.Hour))
			if len(spans) != 4-tc.firstHour || spans[0].Start.Hour() != tc.firstHour {
				t.Errorf("parts = %+v", spans)
			}
		})
	}
}

// 保持期間より古い時から読み始めても失敗しない。途中からしか読めない日は、その日の部品があるときだけ続きから読み、
// 無ければ次の日の頭から読む (前に集めた完全な日の値を、一部だけの値で置き換えない)。
func TestHourlyBeyondRetention(t *testing.T) {
	// 保持 1 日、今は 10-21 09:30。境目は 10-20 09:30 で、余裕 1 時間を見て 10-20 10:00 から読める
	yesterday := DayStart(now.Add(-24 * time.Hour))
	var ev []cwlogstest.Event
	for h := yesterday; h.Before(now); h = h.Add(time.Hour) {
		e := wafEv(20, 0, "prod-waf", "BLOCK", "block-admin", "REGULAR", "GET", "/admin", "198.51.100.7", 1)
		e.Time = h.Add(45 * time.Minute)
		ev = append(ev, e)
	}
	for _, tc := range []struct {
		name  string
		parts int           // 10-20 の頭から、前に読んである時の数
		tick  time.Duration // 解釈率のクエリの結果を待つたびに進む時間
		day20 float64       // 10-20 の値 (負なら出さない)
		first time.Time
	}{
		{"no parts", 0, 0, -1, DayStart(now)},
		{"continues the day", 6, 0, 6 + 14, yesterday.Add(10 * time.Hour)},
		{"time passes while collecting", 6, 3 * time.Minute, 6 + 14, yesterday.Add(10 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := yesterday.Add(time.Duration(tc.parts)*time.Hour + 5*time.Minute)
			f := &cwlogstest.Fake{Groups: map[string]cwlogstest.Group{wafSource().LogGroup: {Created: now.AddDate(-1, 0, 0), RetentionDays: 1}}, Now: func() time.Time { return clock }}
			sim := &cwlogstest.Sim{Events: ev}
			registerWAF(f, sim, wafPreds{c: wafEquivChecks()})
			lines := sim.Response(nil)
			lines.Polls = 1
			f.On("as lines_total", lines)
			f.On("as k by acl, grp, n", cwlogstest.Response{})
			c, _ := hourlyCollector(t, f, &memParts{})
			c.Now = func() time.Time { return clock }
			from := yesterday
			if tc.parts > 0 {
				runHourly(t, c, from, []time.Time{clock})
				from = c.CoveredTo()
			}
			clock, f.Started = now.Add(30*time.Minute), nil
			c.Sleep = func(context.Context, time.Duration) error { clock = clock.Add(tc.tick); return nil }
			got, _ := runHourly(t, c, from, []time.Time{now.Add(5 * time.Minute)})
			for _, k := range []string{MetricLinesTotal + "|", MetricLinesHours + "|", MetricWAFBlockIP + "|198.51.100.7"} {
				if v, ok := got["2026-10-20|"+k]; ok != (tc.day20 >= 0) || ok && v != tc.day20 {
					t.Errorf("10-20 %s = %v (%v), want %v", k, v, ok, tc.day20)
				}
				if v := got["2026-10-21|"+k]; v != 9 {
					t.Errorf("10-21 %s = %v, want 9", k, v)
				}
			}
			if at := time.Unix(aws.ToInt64(f.Started[0].StartTime), 0).UTC(); !at.Equal(tc.first) {
				t.Errorf("starts at %v, want %v", at, tc.first)
			}
		})
	}
}

// 読む範囲の全部が、途中からしか読めない日の中なら (max_collect)、何も出さず、位置を次の日の頭に進める (同じ所で止まり続けない)。
func TestHourlyBeyondRetentionLimited(t *testing.T) {
	at := now.Add(30 * time.Minute)
	f := &cwlogstest.Fake{Groups: map[string]cwlogstest.Group{wafSource().LogGroup: {Created: now.AddDate(-1, 0, 0), RetentionDays: 1}}, Now: func() time.Time { return at }}
	c, _ := hourlyCollector(t, f, &memParts{})
	c.Now, c.src.MaxCollect = func() time.Time { return at }, 12*time.Hour
	sink := &sinkRecorder{}
	if err := c.Collect(t.Context(), collect.Window{From: DayStart(now.Add(-24 * time.Hour)), To: at}, sink); err != nil {
		t.Fatal(err)
	}
	if len(f.Started) != 0 || len(sink.recs) != 0 || !c.CoveredTo().Equal(DayStart(now)) {
		t.Errorf("queries = %d, records = %d, covered to %v", len(f.Started), len(sink.recs), c.CoveredTo())
	}
}

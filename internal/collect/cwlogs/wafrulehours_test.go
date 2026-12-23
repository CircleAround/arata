package cwlogs

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// 終了ルールごとの時の値 (waf_rule_hour) と、読み終えた時の印 (waf_rule_hours_read)。ADR 0141 の 2 節。値はすべて架空。

func ruleHourMetrics(m map[string]float64) (hours, read map[string]float64) {
	hours, read = map[string]float64{}, map[string]float64{}
	for k, v := range m {
		switch p := strings.SplitN(k, "|", 3); p[1] {
		case MetricWAFRuleHour:
			hours[p[0]+"|"+p[2]] = v
		case MetricWAFRuleHoursRead:
			read[p[0]+"|"+p[2]] = v
		}
	}
	return hours, read
}

// 時の値の和は日の値 (waf_rule_action) と同じ。読み終えた時は、行が無くても印がある (その時の行の数。0 も書く)。
func TestWAFRuleHours(t *testing.T) {
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	sink, _, _ := runLabels(t, src, labelChecks(), &memParts{}, now.Add(-3*time.Hour+5*time.Minute), now.Add(5*time.Minute))
	m := sink.metrics()
	hours, read := ruleHourMetrics(m)
	sum, lines := map[string]float64{}, map[string]float64{}
	for k, v := range hours {
		i := strings.LastIndex(k, "|")
		sum[k[:i]] += v
		lines[k[:strings.Index(k, "|")]+k[i:]] += v
	}
	want := map[string]float64{}
	for k, v := range m {
		if p := strings.SplitN(k, "|", 3); p[1] == MetricWAFRuleAction {
			want[p[0]+"|"+p[2]] = v
		}
	}
	if len(want) == 0 || !reflect.DeepEqual(sum, want) {
		t.Fatalf("時の値の和\ngot  %v\nwant %v", sum, want)
	}
	if hours["2026-10-21|stg-waf|Default_Action|ALLOW|07"] != 2 {
		t.Fatalf("%v", hours)
	}
	// 10-20 は 24 時、10-21 は 00〜08 時 (now は 09:00)
	if len(read) != 33 {
		t.Fatalf("読み終えた時: %d (%v)", len(read), read)
	}
	for k, v := range read {
		if v != lines[k] {
			t.Errorf("%s = %v, want %v (その時の行の数)", k, v, lines[k])
		}
	}
	if _, ok := read["2026-10-21|09"]; ok {
		t.Error("終わっていない時に印を書いた")
	}
}

// 日の頭から読むソースは時の軸が無いので作らない。
func TestWAFRuleHoursDailySource(t *testing.T) {
	sink, _, _ := runLabels(t, wafSource(), labelChecks(), nil)
	if h, r := ruleHourMetrics(sink.metrics()); len(h)+len(r) != 0 {
		t.Fatalf("%v %v", h, r)
	}
}

// 行が 1 本も無い時だけを読んだときも、読み終えた印を書く (止めなくなったことを 0 で見る)。
func TestWAFRuleHoursNoLines(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{})
	c, _ := hourlyCollector(t, f, &memParts{})
	at := time.Date(2026, 10, 21, 3, 7, 0, 0, time.UTC)
	c.Now = func() time.Time { return at }
	got, _ := runHourly(t, c, time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC), []time.Time{at})
	_, read := ruleHourMetrics(got)
	if want := map[string]float64{"2026-10-21|00": 0, "2026-10-21|01": 0, "2026-10-21|02": 0}; !reflect.DeepEqual(read, want) {
		t.Fatalf("%v", read)
	}
}

// 行数の上限で切れた時は、数は書くが、読み終えた印は書かない (数が下限なので、減りと取り違える)。後の run でも変わらない。
func TestWAFRuleHoursTruncated(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		from := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
		h := from.Format("2006-01-02 15:00:00.000")
		n := 1
		if from.Hour() == 1 {
			n = MaxRows
		}
		rows := make([]map[string]string, 0, n)
		for i := 0; i < n; i++ {
			rows = append(rows, cwlogstest.Rows("day", h, "acl", "prod-waf", "rule", "block-example", "action", "BLOCK", "x", strconv.Itoa(i), "lines_total", "1", "lines_matched", "1"))
		}
		return rows
	}})
	for _, q := range []string{`filter action = "BLOCK" or`, `action in ["CHALLENGE", "CAPTCHA"] or`, "as waf_rule_count_match", "as k by acl, grp, n"} {
		f.On(q, cwlogstest.Response{})
	}
	c, _ := hourlyCollector(t, f, &memParts{})
	start := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	var got map[string]float64
	for _, hour := range []int{2, 3} { // 2 回目は、切れた時の部品を読み直さずに使う
		at := start.Add(time.Duration(hour)*time.Hour + 7*time.Minute)
		c.Now = func() time.Time { return at }
		from := start
		if hour == 3 {
			from = c.CoveredTo()
		}
		sink := &sinkRecorder{}
		if err := c.Collect(context.Background(), collect.Window{From: from, To: at}, sink); err != nil {
			t.Fatal(err)
		}
		got = sink.metrics()
	}
	hours, read := ruleHourMetrics(got)
	if hours["2026-10-21|prod-waf|block-example|BLOCK|01"] != MaxRows {
		t.Fatalf("%v", hours)
	}
	if want := map[string]float64{"2026-10-21|00": 1, "2026-10-21|02": 1}; !reflect.DeepEqual(read, want) {
		t.Fatalf("%v", read)
	}
}

// checks.waf_rule_shift を書いても、クエリの文と本数は変わらない (Logs Insights の読みを増やさない)。
func TestWAFRuleShiftKeepsQueries(t *testing.T) {
	src := wafSource()
	src.Collect = config.CollectHourlyMode
	queries := func(c config.Checks) []MergedQuery {
		col, err := New(src, c, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		return col.formatQueries()
	}
	with := wafEquivChecks()
	with.WAFRuleShift.Rules = []config.WAFRuleShiftRule{{Rule: "block-example", Direction: "both", Severity: "high"}}
	if a, b := queries(wafEquivChecks()), queries(with); !reflect.DeepEqual(a, b) {
		t.Fatalf("クエリが変わった:\n%v\n%v", a, b)
	}
}

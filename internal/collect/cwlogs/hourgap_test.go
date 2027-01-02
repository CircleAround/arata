package cwlogs

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 部品ごとの数 (source_hour_gap の材料。ADR 0162 の 2 節)。クエリの文・本数・範囲は変えない。値はすべて架空。

// gapMetrics は日の値のうち、部品ごとの数と切れた印だけを "<日>|<名前>|<key>" で返す。
func gapMetrics(m map[string]float64) map[string]float64 {
	out := map[string]float64{}
	for k, v := range m {
		switch strings.SplitN(k, "|", 3)[1] {
		case MetricHourLines, MetricHourLinesTruncated, MetricActivityPartRequests, MetricActivityPartTruncated:
			out[k] = v
		}
	}
	return out
}

// 時の単位で読む HTTP のソースは、読み終えた時ごとの行の数を残す。和は日の行の数と同じ。終わっていない時は書かない。
func TestHourLinesHTTP(t *testing.T) {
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
	all, _ := runHourly(t, c, now.Add(-24*time.Hour), []time.Time{now.Add(-28*time.Hour + 5*time.Minute), now.Add(-5*time.Hour + 35*time.Minute), now.Add(5 * time.Minute)})
	got := gapMetrics(all)
	sums, hours := map[string]float64{}, 0
	for k, v := range got {
		p := strings.SplitN(k, "|", 3)
		if p[1] != MetricHourLines || len(p[2]) != 2 {
			t.Fatalf("時の単位で読む HTTP のソースに、行の数でない値: %s", k)
		}
		sums[p[0]] += v
		hours++
	}
	want := map[string]float64{}
	for k, v := range all {
		if p := strings.SplitN(k, "|", 3); p[1] == MetricLinesTotal {
			want[p[0]] = v
		}
	}
	// 10-20 は 24 時、10-21 は 00〜08 時 (now は 09:00)
	if hours != 33 || len(want) == 0 || !reflect.DeepEqual(sums, want) {
		t.Fatalf("時の数 %d、時の和 %v、日の行の数 %v", hours, sums, want)
	}
	if _, ok := got["2026-10-21|"+MetricHourLines+"|09"]; ok {
		t.Error("終わっていない時に数を書いた")
	}
}

// wafv2 のソースは今ある waf_rule_hours_read を使うので、行の数を二重に残さない。日の頭から読むソースは時の軸が無いので何も残さない。
func TestHourLinesWAFAndDailySource(t *testing.T) {
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	sink, _, _ := runLabels(t, src, labelChecks(), &memParts{}, now.Add(-3*time.Hour+5*time.Minute), now.Add(5*time.Minute))
	if got := gapMetrics(sink.metrics()); len(got) != 0 {
		t.Fatalf("wafv2: %v", got)
	}
	if _, read := ruleHourMetrics(sink.metrics()); len(read) == 0 {
		t.Fatal("waf_rule_hours_read が無い (比べになっていない)")
	}
	sink, _, _ = runLabels(t, wafSource(), labelChecks(), nil)
	if got := gapMetrics(sink.metrics()); len(got) != 0 {
		t.Fatalf("日の頭から読むソース: %v", got)
	}
}

// 行数の上限で切れた時は、数を書かず、切れた印だけを書く (wafv2 も。数は下限なので、減りと取り違える)。後の run でも変わらない。
func TestHourLinesTruncated(t *testing.T) {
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
	for _, hour := range []int{2, 3} {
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
		got = gapMetrics(sink.metrics())
	}
	if want := map[string]float64{"2026-10-21|" + MetricHourLinesTruncated + "|01": 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

// partCounts は、部品の行から部品ごとの数と切れた印を作る (行の無い部品は 0。切れた部品は数を出さない。印の行・時刻の読めない行は数えない)。
func TestActivityPartCounts(t *testing.T) {
	row := func(at string, n string, trunc bool) map[string]string {
		r := map[string]string{"t": at, "ip": "198.51.100.40", "user_kind": "user", "user_id": "500", activityHits: n}
		if trunc {
			r[activityTrunc] = "1"
		}
		return r
	}
	spans := []store.PartSpan{
		{Start: day21(2, 0, 0), Length: time.Hour, Rows: []map[string]string{row("2026-10-21 02:00:00.000", "30", false), row("2026-10-21 02:00:00.000", "12", false), {"part_def": "x"},
			{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.41", activityHits: "99"}}}, // 利用者の番号の無い行は数えない
		{Start: day21(3, 0, 0), Length: time.Hour}, // 行の無い部品は 0
		{Start: day21(4, 0, 0), Length: time.Hour, Rows: []map[string]string{row("2026-10-21 04:00:00.000", "9", true), row("2026-10-21 04:00:00.000", "7", true)}},
		{Start: day21(5, 0, 0), Length: 15 * time.Minute, Rows: []map[string]string{row("2026-10-21 05:00:00.000", "4", false)}},
		{Start: day21(5, 15, 0), Length: 15 * time.Minute, Rows: []map[string]string{row("2026-10-21 05:15:00.000", "-3", false), row("2026-10-21 05:15:00.000", "x", false), row("2026-10-21 05:15:00.000", "6", false)}},
		{Start: day21(6, 0, 0), Length: 7 * time.Minute, Rows: []map[string]string{row("2026-10-21 06:00:00.000", "5", false)}}, // 知らない長さは数えない
	}
	counts, truncated := partCounts(spans)
	if want := (dayCounts{"2026-10-21": {"02:00|60": 42, "03:00|60": 0, "05:00|15": 4, "05:15|15": 6}}); !reflect.DeepEqual(counts, want) {
		t.Fatalf("数: %v", counts)
	}
	if want := (dayCounts{"2026-10-21": {"04:00|60": 1}}); !reflect.DeepEqual(truncated, want) {
		t.Fatalf("切れた印: %v", truncated)
	}
}

// gapEvents は、利用者の番号のある要求 (actor・auth の行) と、番号の無い要求。order は 1 つの要求の中の行の順:
// 0 は request → actor → auth、1 は actor・auth が request より前、2 は actor が auth の後。
func gapEvents(order int) []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 70000
	add := func(at time.Time, ip string, status int, extra ...string) {
		n++
		lines := userReq(at, rid(n), "GET", "/items", ip, status, extra...)
		if len(extra) > 0 {
			// 足した行は lines[3:3+len(extra)] (Started・Processing・Parameters の後、Completed の前)
			own := lines[3 : 3+len(extra)]
			switch order {
			case 1: // 足した行を、最初の行より前の時刻にする (同じ部品の中)
				for i := range own {
					own[i].Time = at.Add(-time.Duration(len(own)-i) * time.Millisecond)
				}
			case 2: // 足した行どうしの順を逆にする
				for i, j := 0, len(own)-1; i < j; i, j = i+1, j-1 {
					own[i].Time, own[j].Time = own[j].Time, own[i].Time
				}
			}
		}
		ev = append(ev, lines...)
	}
	for i := 0; i < 12; i++ { // 02 時: 利用者 500 の要求が 12、ログインの要求が 1、番号の無い要求が 5
		add(day21(2, 5+i, 0), "198.51.100.40", 200, "actor kind=user id=500")
	}
	add(day21(2, 30, 30), "198.51.100.41", 302, "auth result=success kind=user id=501 via=password", "actor kind=user id=501")
	for i := 0; i < 5; i++ {
		add(day21(2, 40+i, 0), "198.51.100.42", 200)
	}
	for i := 0; i < 4; i++ { // 04 時: 4。03 時は利用者の要求が無い (読み終えた 0)
		add(day21(4, 10+i, 0), "198.51.100.40", 200, "actor kind=user id=500")
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	return ev
}

// 利用者の動きの部品を持つソースは、部品ごとの、利用者の番号のある要求の数を残す。回す間隔を変えても、1 つの要求の行の順が入れ替わっても同じ値。
// このチェックを設定に書かなくても残す (後から書いた日に平常が貯まっている)。
func TestActivityPartRequests(t *testing.T) {
	var first map[string]float64
	for order := 0; order <= 2; order++ {
		for _, step := range []time.Duration{time.Hour, 3 * time.Hour} {
			got := map[string]float64{}
			for k, v := range gapMetrics(collectWrite(t, contentionChecks(), gapEvents(order), step).metrics()) {
				if rest, ok := strings.CutPrefix(k, "2026-10-21|"); ok {
					got[rest] = v
				}
			}
			want := map[string]float64{}
			for h := 0; h <= 8; h++ {
				want[fmt.Sprintf("%s|%02d:00|60", MetricActivityPartRequests, h)] = 0
			}
			want[MetricActivityPartRequests+"|02:00|60"] = 13
			want[MetricActivityPartRequests+"|04:00|60"] = 4
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("行の順 %d、間隔 %v:\n got %v\nwant %v", order, step, got, want)
			}
			if first == nil {
				first = got
			}
		}
	}
}

// partFormMetric は、部品の形 (長さ・古い版の列) ごとに key や値が変わる、部品ごとの数の日の値か (同じ日の値になることを比べるテストで除く)。
func partFormMetric(key string) bool {
	return strings.Contains(key, "|"+MetricActivityPartRequests+"|") || strings.Contains(key, "|"+MetricActivityPartTruncated+"|") ||
		strings.Contains(key, "|"+MetricIngestLagMax+"|")
}

// 15 分の部品で読むと、部品ごとの数は 15 分ごとになり、1 時間ごとの和は、1 時間の部品で読んだ数と同じ。
func TestActivityPartRequestsQuarter(t *testing.T) {
	run := func(parts string) map[string]float64 {
		sim := &cwlogstest.Sim{Events: gapEvents(0)}
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, sim.Response(nil))
		col, err := New(signalSource(), contentionChecks(), f)
		if err != nil {
			t.Fatal(err)
		}
		setParts(col, parts)
		col.Parts = &memParts{}
		col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{}}
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
		at := day21(9, 3, 0)
		col.Now = func() time.Time { return at }
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: at.Add(-24 * time.Hour), To: at}, sink); err != nil {
			t.Fatal(err)
		}
		return gapMetrics(sink.metrics())
	}
	hour, quarter := run(""), run(config.PartsQuarter)
	sums := map[string]float64{}
	for k, v := range quarter {
		p := strings.Split(k, "|") // 日・名前・HH:MM・分
		if len(p) != 4 || p[3] != "15" {
			t.Fatalf("15 分の部品の key: %s", k)
		}
		sums[p[0]+"|"+p[1]+"|"+p[2][:2]+":00|60"] += v
	}
	if len(quarter) != 4*len(hour) || !reflect.DeepEqual(sums, hour) || hour["2026-10-21|"+MetricActivityPartRequests+"|02:00|60"] != 13 {
		t.Fatalf("15 分の和 %v\n1 時間 %v", sums, hour)
	}
	if quarter["2026-10-21|"+MetricActivityPartRequests+"|02:30|15"] != 1 || quarter["2026-10-21|"+MetricActivityPartRequests+"|02:45|15"] != 0 {
		t.Fatalf("%v", quarter)
	}
}

// 部品の行 (ログ由来の値) から作る部品ごとの数 (ADR 0162): key は <HH:MM>|<60 か 15> だけ、値は 0 以上の有限の数。
// 切れた部品は数を出さず、印だけを出す。利用者の番号の無い行・時の軸の読めない行は数えない。
func FuzzActivityPartCounts(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "30", "400", "", "12", "", true)
	f.Add("2026-10-21 02:45:00.000", "1e308", "4|00", "1", "1e308", "x", false)
	f.Add("x", "-1", "", "1", "NaN", "", true)
	f.Add("", "", "", "", "", "", false)
	keyRe := regexp.MustCompile(`^(?:[01][0-9]|2[0-3]):(?:00|15|30|45)\|(?:60|15)$`)
	f.Fuzz(func(t *testing.T, at, n, id, trunc, n2, id2 string, quarter bool) {
		length := time.Hour
		if quarter {
			length = store.PartQuarter
		}
		rows := []map[string]string{{"t": at, activityHits: n, "user_id": id, activityTrunc: trunc}, {"t": at, activityHits: n2, "user_id": id2}}
		spans := []store.PartSpan{{Start: day21(2, 0, 0), Length: length, Rows: rows}, {Start: day21(3, 0, 0), Length: 7 * time.Minute, Rows: rows}}
		counts, truncated := partCounts(spans)
		c := &Collector{src: config.Source{ID: "web"}}
		sink := &sinkRecorder{}
		if err := c.emitGapCounts(t.Context(), sink, record.KindHTTPUserActivity, gapCounts{MetricActivityPartRequests, counts}, gapCounts{MetricActivityPartTruncated, truncated}); err != nil {
			t.Fatal(err)
		}
		got := sink.metrics()
		if len(got) != 1 {
			t.Fatalf("部品 1 つに値が %d: %v", len(got), got)
		}
		_, readable := parseTime(at)
		for k, v := range got {
			name, key, _ := strings.Cut(strings.TrimPrefix(k, "2026-10-21|"), "|")
			if !keyRe.MatchString(key) || !(v >= 0) || v > maxGapCount {
				t.Fatalf("%q = %v", k, v)
			}
			cut := readable && trunc == "1"
			if (name == MetricActivityPartTruncated) != cut || cut && v != 1 {
				t.Fatalf("切れた印: %q = %v (trunc %q)", k, v, trunc)
			}
			if name == MetricActivityPartRequests && (!readable || id == "" && id2 == "") && v != 0 {
				t.Fatalf("数えない行を数えた: %q = %v", k, v)
			}
		}
	})
}

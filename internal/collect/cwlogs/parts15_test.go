package cwlogs

import (
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 15 分の部品 (ADR 0101 の 1 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

// setParts は作った後の Collector の部品の長さを変える (設定の parts と同じ。クエリの時の軸もそろえる)。
func setParts(col *Collector, parts string) {
	col.src.Parts = parts
	col.prof.partBin = partBinOf(col.src)
}

// partStarts は StartQuery に渡された、contains を含むクエリの範囲の始まり (UTC の時:分)。
func partStarts(f *cwlogstest.Fake, contains string) []string {
	var out []string
	for _, in := range f.Started {
		if strings.Contains(*in.QueryString, contains) {
			out = append(out, time.Unix(*in.StartTime, 0).UTC().Format("15:04"))
		}
	}
	return out
}

// parts: 15m のソースは、B を 15 分ずつ続きから読み、部品を 15 分の長さで置く。日の値は 1 時間の部品と同じ。
func TestCollectSignupQuarterParts(t *testing.T) {
	sim := &cwlogstest.Sim{Events: signupEvents()}
	hourParts, quarterParts := &memParts{}, &memParts{}
	// 1 時間の部品 (今まで) の日の値
	col, _ := signupCollector(t, sim, hourParts, signupNow)
	hourSink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-time.Hour), To: signupNow}, hourSink); err != nil {
		t.Fatal(err)
	}
	// 15 分の部品: 09:03 − ingest_delay 5m = 08:58 → 08:45 まで読める
	col, f := signupCollector(t, sim, quarterParts, signupNow)
	setParts(col, config.PartsQuarter)
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: signupNow.Add(-time.Hour), To: signupNow}, sink); err != nil {
		t.Fatal(err)
	}
	starts := partStarts(f, "as "+signupHits)
	if len(starts) != 35 || starts[0] != "00:00" || starts[1] != "00:15" || starts[34] != "08:30" {
		t.Fatalf("15 分ずつ 00:00〜08:30 (35 本) を読む: %v", starts)
	}
	spans, _ := quarterParts.PartSpans(t.Context(), "web", SignupPartsQuery, DayStart(signupNow), signupNow)
	if len(spans) != 35 || spans[0].Length != 15*time.Minute {
		t.Fatalf("parts = %d", len(spans))
	}
	// 08:30 の部品の行 (203.0.113.20) が入るほかは、1 時間の部品の日の値と同じ
	hm, qm := hourSink.metrics(), sink.metrics()
	day := "2026-10-21"
	for k, v := range hm {
		if k == day+"|"+MetricSignupHours+"|" || k == day+"|"+MetricSignupTotal+"|" {
			continue
		}
		if qm[k] != v {
			t.Errorf("%s = %v, want %v (1 時間の部品と同じ)", k, qm[k], v)
		}
	}
	if qm[day+"|"+MetricSignupHours+"|"] != 9 || qm[day+"|"+MetricSignupWindowMax+"|203.0.113.20"] != 3 {
		t.Fatalf("08 時の部品を読んだ日の値: %v", qm)
	}
	// 15 分後は 08:45 の部品だけを読む
	later := signupNow.Add(15 * time.Minute)
	col, f = signupCollector(t, sim, quarterParts, later)
	setParts(col, config.PartsQuarter)
	if err := col.Collect(t.Context(), collect.Window{From: later.Add(-time.Hour), To: later}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if got := partStarts(f, "as "+signupHits); len(got) != 1 || got[0] != "08:45" {
		t.Fatalf("15 分後に読む部品: %v", got)
	}
}

// 長さの切り替え: 1 時間の部品のある時は読み直さず、その後を 15 分で読む。15 分 → 1 時間に戻すときは、
// 15 分の部品が欠けている時の残りを 15 分で埋め、次の正時から 1 時間で読む (同じ時間に 2 つの形を置かない)。
func TestCollectPartsSwitchLength(t *testing.T) {
	sim := &cwlogstest.Sim{Events: signupEvents()}
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 3, 3, 0, 0, time.UTC)
	col, _ := signupCollector(t, sim, parts, at) // 1 時間: 00・01 時 (02:58 まで)
	if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	at = time.Date(2026, 10, 21, 3, 33, 0, 0, time.UTC)
	col, f := signupCollector(t, sim, parts, at) // 15 分: 02:00〜03:00 (03:28 まで)
	setParts(col, config.PartsQuarter)
	if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if got := partStarts(f, "as "+signupHits); strings.Join(got, ",") != "02:00,02:15,02:30,02:45,03:00" {
		t.Fatalf("15 分に変えた後: %v", got)
	}
	at = time.Date(2026, 10, 21, 6, 3, 0, 0, time.UTC)
	col, f = signupCollector(t, sim, parts, at) // 1 時間に戻す: 03:15〜03:45 を 15 分で埋め、04 時を 1 時間で (05:58 まで)
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, sink); err != nil {
		t.Fatal(err)
	}
	if got := partStarts(f, "as "+signupHits); strings.Join(got, ",") != "03:15,03:30,03:45,04:00" {
		t.Fatalf("1 時間に戻した後: %v", got)
	}
	if h := sink.metrics()["2026-10-21|"+MetricSignupHours+"|"]; h != 5 {
		t.Fatalf("signup_hours = %v, want 5 (00〜04 時)", h)
	}
}

// A と client_mix の時の軸は部品の長さで取る (15 分の部品の行の t が部品の中に入る)。1 時間の部品は今までどおり bin(1h)。
func TestPartQueriesBinByPartLength(t *testing.T) {
	for _, tc := range []struct {
		parts, want string
	}{{"", "bin(1h)"}, {config.PartsHour, "bin(1h)"}, {config.PartsQuarter, "bin(15m)"}} {
		src := activitySource()
		src.Parts = tc.parts
		p, err := ProfileFor(src)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ActivityQuery(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(q.Query, tc.want+" as ") || (tc.want != "bin(1h)" && strings.Contains(q.Query, "bin(1h)")) {
			t.Errorf("parts %q: A に %s が無い:\n%s", tc.parts, tc.want, q.Query)
		}
		ws := wafSource()
		ws.Parts = tc.parts
		wp, err := ProfileFor(ws)
		if err != nil {
			t.Fatal(err)
		}
		cq, err := ClientMixQuery(wp, clientChecks())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(cq.Query, "by "+tc.want+" as t") {
			t.Errorf("parts %q: client_mix に %s が無い:\n%s", tc.parts, tc.want, cq.Query)
		}
	}
}

// A を 15 分の部品で読んでも、同じログから同じ日の値になる (日の値は時の単位のまま。ADR 0101 の 1 節。60 分の滑る窓は別の段)。
func TestCollectActivityQuarterPartsSameDayValues(t *testing.T) {
	run := func(parts string) (map[string]float64, int) {
		sim := &cwlogstest.Sim{Events: activityEvents()}
		col, f := activityCollector(t, sim, &memParts{}, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
		setParts(col, parts)
		col.LastSeen = &memLastSeen{since: "2026-06-01", last: map[string]string{"user:42": "2026-06-01", "user:43": "2026-10-20"}, prev: map[string]string{}}
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.metrics(), len(f.Queries())
	}
	hour, nh := run("")
	quarter, nq := run(config.PartsQuarter)
	if nh != 9 || nq != 36 {
		t.Fatalf("queries: 1 時間 %d (want 9), 15 分 %d (want 36。00:00〜08:45)", nh, nq)
	}
	if len(hour) == 0 {
		t.Fatal("日の値が無い")
	}
	for k, v := range hour {
		// 部品ごとの数 (ADR 0162) は部品の長さごとの key になる (時ごとの和が同じことは TestActivityPartRequestsQuarter)
		if partFormMetric(k) {
			continue
		}
		if quarter[k] != v {
			t.Errorf("%s = %v, want %v (1 時間の部品と同じ)", k, quarter[k], v)
		}
	}
	minutes := 0
	for k := range quarter {
		// 時ごとに読めた分 (ADR 0187) は、15 分の部品で読んだ日にだけ残す
		if strings.Contains(k, "|"+MetricHourMinutes+"|") {
			minutes++
			continue
		}
		if _, ok := hour[k]; !ok && !partFormMetric(k) {
			t.Errorf("15 分の部品だけに %s がある", k)
		}
	}
	if minutes == 0 {
		t.Errorf("15 分の部品で、%s が無い", MetricHourMinutes)
	}
}

// client_mix を 15 分の部品で読んでも、同じ行から同じ日の値になる (時の値は時に足す)。
// 偽の結果は時の頭の部品にだけ行を返す (1 時間の部品と同じ行が 1 回だけ届く)。
func TestCollectClientMixQuarterPartsSameDayValues(t *testing.T) {
	run := func(parts string) (map[string]float64, []string) {
		f := &cwlogstest.Fake{}
		f.On("ja4Fingerprint as ja4", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			if time.Unix(*in.StartTime, 0).UTC().Minute() != 0 {
				return nil
			}
			return clientRows(in)
		}})
		src := wafSource()
		src.Parts = parts
		col, err := New(src, clientChecks(), f)
		if err != nil {
			t.Fatal(err)
		}
		col.Now = func() time.Time { return clientNow }
		col.Parts = &memParts{}
		col.Select(map[record.Kind]bool{record.KindWAFClient: true})
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: clientNow.Add(-3 * time.Hour), To: clientNow}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.metrics(), partStarts(f, "ja4Fingerprint as ja4")
	}
	hour, hs := run("")
	quarter, qs := run(config.PartsQuarter)
	if len(qs) <= len(hs) || !strings.Contains(strings.Join(qs, ","), "02:15") {
		t.Fatalf("15 分の部品で読んでいない: %v (1 時間 %v)", qs, hs)
	}
	if len(hour) == 0 {
		t.Fatal("日の値が無い")
	}
	// 15 分の部品は終わっていない時の頭の部品まで読むので、読んだ時の数 (部品のある時の数) は 1 つ多い。ほかは同じ
	hk := "2026-10-21|" + MetricClientMixHours + "|"
	if quarter[hk] != hour[hk]+1 {
		t.Errorf("%s = %v, want %v", hk, quarter[hk], hour[hk]+1)
	}
	for k, v := range hour {
		if k != hk && quarter[k] != v {
			t.Errorf("%s = %v, want %v", k, quarter[k], v)
		}
	}
	if len(quarter) != len(hour) {
		t.Errorf("日の値の数: 15 分 %d、1 時間 %d", len(quarter), len(hour))
	}
}

// 前の日に部品が 1 つでもあれば、その日の欠けた時も埋める (ADR 0147。ソースだけ失敗した後の run は窓が次の日から始まる)。
// 部品の無い前の日 (読み始める前の日) は読まない。
func TestCollectPartsFillPrevDay(t *testing.T) {
	sim := &cwlogstest.Sim{Events: signupEvents()}
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 22, 3, 0, 0, time.UTC)
	col, _ := signupCollector(t, sim, parts, at)
	if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	at = time.Date(2026, 10, 22, 2, 3, 0, 0, time.UTC)
	col, f := signupCollector(t, sim, parts, at) // 窓は次の日の 01:03 から
	if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if got := partStarts(f, "as "+signupHits); strings.Join(got, ",") != "21:00,22:00,23:00,00:00" {
		t.Fatalf("前の日の欠けた時: %v", got)
	}
	col, f = signupCollector(t, sim, &memParts{}, at) // 部品の無い前の日
	if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if got := partStarts(f, "as "+signupHits); strings.Join(got, ",") != "00:00" {
		t.Fatalf("部品の無い前の日は読まない: %v", got)
	}
}

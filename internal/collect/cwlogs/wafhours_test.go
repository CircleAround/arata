package cwlogs

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/store"
)

// 時の中を分けて読む WAF のクエリ (ADR 0132 の 2〜4 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

var wafRateMetrics = []string{MetricWAFIPRateP50, MetricWAFIPRateP99, MetricWAFIPRateMax}

const (
	blocksFilter     = `filter action = "BLOCK" or`
	challengesFilter = `action in ["CHALLENGE", "CAPTCHA"] or`
)

// widthParts は、前の時の行数を rows に見せる置き場所 (初めの幅を選ばせる)。rows が負ならそのまま。
type widthParts struct {
	*memParts
	rows int
}

func (p widthParts) PutParts(ctx context.Context, source, query string, hour time.Time, rows []map[string]string, days int) error {
	if p.rows >= 0 {
		for _, r := range rows {
			if _, ok := r[partRows]; ok {
				r[partRows] = strconv.Itoa(p.rows)
			}
		}
	}
	return p.memParts.PutParts(ctx, source, query, hour, rows, days)
}

func simWAF(t *testing.T, events []cwlogstest.Event, parts PartStore) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	sim := &cwlogstest.Sim{Events: events}
	registerWAF(f, sim, wafPreds{c: wafEquivChecks()})
	f.On("as k by acl, grp, n", sim.Response(nil))
	c, _ := hourlyCollector(t, f, parts)
	return c, f
}

// windows は contains を含むクエリの、流した範囲の長さ → 本数。
func windows(f *cwlogstest.Fake, contains string) map[time.Duration]int {
	out := map[time.Duration]int{}
	for _, in := range f.Started {
		if strings.Contains(aws.ToString(in.QueryString), contains) {
			out[time.Duration(aws.ToInt64(in.EndTime)-aws.ToInt64(in.StartTime)+1)*time.Second]++
		}
	}
	return out
}

// diffMetrics は値の違う key だけを返す。
func diffMetrics(got, want map[string]float64) []string {
	var out []string
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			out = append(out, fmt.Sprintf("%s: got %v (%v), want %v", k, g, ok, v))
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			out = append(out, fmt.Sprintf("%s: got %v, want none", k, v))
		}
	}
	sort.Strings(out)
	return out
}

func dropMetrics(m map[string]float64, skip ...string) map[string]float64 {
	for k := range m {
		if skipMetric(k, skip) {
			delete(m, k)
		}
	}
	return m
}

// spread は、繰り返しのある行を 1 時間の中の違う時刻に散らす (値の合計は同じ)。
func spread(events []cwlogstest.Event) []cwlogstest.Event {
	var out []cwlogstest.Event
	for i, e := range events {
		n := max(e.N, 1)
		const parts = 7
		for j := 0; j < parts; j++ {
			k := n / parts
			if j < n%parts {
				k++
			}
			if k > 0 {
				out = append(out, cwlogstest.Event{Time: e.Time.Add(time.Duration((i*13+j*9)%60) * time.Minute), Fields: e.Fields, N: k})
			}
		}
	}
	return out
}

// どの幅で読んでも、1 日分を 1 本で引いた値 (同値のゴールデン) と同じ。
func TestWAFWidthsEquivalence(t *testing.T) {
	for _, tc := range []struct {
		rows  int
		width time.Duration
	}{{0, time.Hour}, {5000, 10 * time.Minute}, {30000, 5 * time.Minute}} {
		t.Run(tc.width.String(), func(t *testing.T) {
			c, f := simWAF(t, spread(wafEvents()), widthParts{&memParts{}, tc.rows})
			got, _ := runHourly(t, c, DayStart(now.Add(-24*time.Hour)), []time.Time{now.Add(5 * time.Minute)}) // 33 時間
			if d := diffMetrics(dropMetrics(dropMetrics(got, wafHourOnly...), wafRateMetrics...), goldenMetrics(t, "equiv_waf.golden", wafRateMetrics...)); len(d) > 0 {
				t.Errorf("metrics differ from the golden:\n%s", strings.Join(d, "\n"))
			}
			for _, q := range []string{blocksFilter, challengesFilter} {
				// 初めの 1 時間は前の部品が無いので 10 分
				want := map[time.Duration]int{10 * time.Minute: 6}
				want[tc.width] += 32 * int(time.Hour/tc.width)
				if w := windows(f, q); !reflect.DeepEqual(w, want) {
					t.Errorf("%s: windows = %v, want %v", q, w, want)
				}
			}
		})
	}
}

// 版を上げた日は、前の版の形の部品 (クエリの行そのまま) と新しい形の部品が混ざる。値は同じ。
func TestWAFOldAndNewParts(t *testing.T) {
	parts := &memParts{}
	c, f := simWAF(t, spread(wafEvents()), parts)
	start := DayStart(now.Add(-24 * time.Hour))
	first, _ := runHourly(t, c, start, []time.Time{now.Add(-time.Hour + 5*time.Minute)})
	old := 0
	for _, q := range c.queries()[1:3] {
		for h := start; h.Before(now.Add(-time.Hour)); h = h.Add(2 * time.Hour) {
			r, err := c.query(context.Background(), q, h, h.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			old += len(r)
			if err := c.putHours(context.Background(), q.Name, r, h, h.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if old == 0 {
		t.Fatal("no rows in the old form")
	}
	f.Started = nil
	last, _ := runHourly(t, c, now.Add(-time.Hour), []time.Time{now.Add(5 * time.Minute)})
	for k, v := range last {
		first[k] = v
	}
	if d := diffMetrics(dropMetrics(dropMetrics(first, wafHourOnly...), wafRateMetrics...), goldenMetrics(t, "equiv_waf.golden", wafRateMetrics...)); len(d) > 0 {
		t.Errorf("metrics differ from the golden:\n%s", strings.Join(d, "\n"))
	}
}

func TestFirstWidth(t *testing.T) {
	full := make([]map[string]string, MaxRows)
	for _, tc := range []struct {
		name string
		part []store.PartSpan
		want time.Duration
	}{
		{"no part", nil, 10 * time.Minute},
		{"empty", []store.PartSpan{{}}, time.Hour},
		{"1,999 rows", []store.PartSpan{{Rows: []map[string]string{hourMarker(0, 1999)}}}, time.Hour},
		{"2,000 rows", []store.PartSpan{{Rows: []map[string]string{hourMarker(0, 2000)}}}, 10 * time.Minute},
		{"19,999 rows", []store.PartSpan{{Rows: []map[string]string{hourMarker(0, 19999)}}}, 10 * time.Minute},
		{"20,000 rows", []store.PartSpan{{Rows: []map[string]string{hourMarker(0, 20000)}}}, 5 * time.Minute},
		{"truncated", []store.PartSpan{{Rows: []map[string]string{hourMarker(5*time.Minute, 100)}}}, 5 * time.Minute},
		{"old form, below the limit", []store.PartSpan{{Rows: full[:3000]}}, 10 * time.Minute},
		{"old form, at the limit", []store.PartSpan{{Rows: full}}, 5 * time.Minute},
		{"old form, marked", []store.PartSpan{{Rows: append(full[:10:10], truncatedMarker(60))}}, 5 * time.Minute},
		{"unreadable count", []store.PartSpan{{Rows: []map[string]string{{partTruncated: "x", partRows: "NaN"}}}}, time.Hour},
	} {
		for i := range tc.part {
			tc.part[i].Length = time.Hour
		}
		if got := firstWidth(tc.part); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// burst は at から 1 秒に perSec 個の IP に CAPTCHA を出した行 (secs 秒間)。IP は 10.0.0.0 から順に 1 つずつ違う。
func burst(at time.Time, secs, perSec int) []cwlogstest.Event {
	var out []cwlogstest.Event
	for i := 0; i < secs*perSec; i++ {
		out = append(out, cwlogstest.Event{Time: at.Add(time.Duration(i/perSec) * time.Second), Fields: map[string]string{
			"webaclId": fmt.Sprintf(testACLArn, "prod-waf"),
			"action":   "CAPTCHA", "terminatingRuleId": "captcha-all", "terminatingRuleType": "REGULAR", "httpRequest.httpMethod": "GET", "httpRequest.uri": "/list",
			"httpRequest.clientIp": fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)}})
	}
	return out
}

func oneHour(t *testing.T, c *Collector, h time.Time) map[string]float64 {
	t.Helper()
	got, _ := runHourly(t, c, h, []time.Time{h.Add(time.Hour + 5*time.Minute)})
	return got
}

const captchaKey = "|prod-waf|captcha|captcha-all|GET|/list"

// 上限に当たった区間だけを割って引き直し、件数と IP の数を落とさない。
func TestWAFSplitsOnlyTheFullWindow(t *testing.T) {
	h := DayStart(now)
	c, f := simWAF(t, burst(h.Add(20*time.Minute), 600, 25), &memParts{}) // 20〜30 分に 15,000 行
	got := oneHour(t, c, h)
	for _, m := range []string{MetricWAFChallengeIssued, MetricWAFChallengeIssuedIPs} {
		if v := got["2026-10-21|"+m+captchaKey]; v != 15000 {
			t.Errorf("%s = %v, want 15000", m, v)
		}
	}
	if w, want := windows(f, challengesFilter), (map[time.Duration]int{10 * time.Minute: 6, 5 * time.Minute: 2}); !reflect.DeepEqual(w, want) {
		t.Errorf("windows = %v, want %v", w, want)
	}
	if q := queryStat(t, c, wafChallenges); q.RangeMinutes != 70 || q.RereadMinutes != 10 || q.TruncatedMinutes != 0 || q.RecordsKept != 15000 {
		t.Errorf("stat = %+v", q)
	}
	if tr := c.FormatStats().Truncated; len(tr) != 0 {
		t.Errorf("truncated = %v", tr)
	}
}

// 60 分で読んで当たったら、10 分ずつで引き直す。
func TestWAFFullHourIsReadAgainInTenMinutes(t *testing.T) {
	h := DayStart(now)
	parts := &memParts{}
	if err := parts.PutParts(context.Background(), wafSource().ID, wafChallenges, h.Add(-time.Hour), []map[string]string{hourMarker(0, 5)}, 3); err != nil {
		t.Fatal(err)
	}
	c, f := simWAF(t, burst(h, 3600, 4), parts) // 1 時間に均等に 14,400 行
	if v := oneHour(t, c, h)["2026-10-21|"+MetricWAFChallengeIssuedIPs+captchaKey]; v != 14400 {
		t.Errorf("issued ips = %v, want 14400", v)
	}
	if w, want := windows(f, challengesFilter), (map[time.Duration]int{time.Hour: 1, 10 * time.Minute: 6}); !reflect.DeepEqual(w, want) {
		t.Errorf("windows = %v, want %v", w, want)
	}
	if q := queryStat(t, c, wafChallenges); q.RereadMinutes != 60 {
		t.Errorf("stat = %+v", q)
	}
}

// 引き直しは、クエリと時ごとに合計 20 分ぶんまで、区間は 1 分 15 秒まで。使い切ったら、切れたまま使って報告する。
func TestWAFSplitLimits(t *testing.T) {
	h := DayStart(now)
	t.Run("budget", func(t *testing.T) {
		parts := &memParts{}
		c, _ := hourlyCollector(t, truncatingWAF(map[string]int{challengesFilter: 0}), parts) // どの区間も必ず当たる
		got := oneHour(t, c, h)
		q := queryStat(t, c, wafChallenges)
		if q.RereadMinutes != 20 || q.RangeMinutes != 80 || q.TruncatedMinutes != 60 || q.TruncatedHours != 1 {
			t.Errorf("stat = %+v", q)
		}
		if v := got["2026-10-21|"+MetricWAFChallengesTruncated+"|"]; v != 60 {
			t.Errorf("day value = %v", v)
		}
		if b := queryStat(t, c, wafBlocks); b.TruncatedMinutes != 0 || b.RereadMinutes != 0 {
			t.Errorf("blocks = %+v", b)
		}
		if tr := c.FormatStats().Truncated; !reflect.DeepEqual(tr, []string{MetricWAFChallengeIssued, challengeSolved}) {
			t.Errorf("truncated = %v", tr)
		}
		spans, _ := parts.PartSpans(context.Background(), wafSource().ID, wafChallenges, h, h.Add(time.Hour))
		if w := firstWidth(spans); w != 5*time.Minute {
			t.Errorf("the next hour starts with %v, want 5m", w)
		}
	})
	t.Run("shortest window", func(t *testing.T) {
		c, f := simWAF(t, burst(h.Add(20*time.Minute), 60, 200), &memParts{}) // 1 分に 12,000 行
		oneHour(t, c, h)
		want := map[time.Duration]int{10 * time.Minute: 6, 5 * time.Minute: 2, 150 * time.Second: 2, 75 * time.Second: 2}
		if w := windows(f, challengesFilter); !reflect.DeepEqual(w, want) {
			t.Errorf("windows = %v, want %v", w, want)
		}
		if q := queryStat(t, c, wafChallenges); q.TruncatedMinutes != 2 || q.RecordsKept != MaxRows { // 1 分 15 秒は切り上げて 2
			t.Errorf("stat = %+v", q)
		}
	})
}

// 上限に当たっても、解いた (トークンが受理された) 行と、件数の多い行が残る。落ちるのは件数の少ない、出しただけの行。
func TestWAFRowsKeptAtTheLimit(t *testing.T) {
	h := DayStart(now)
	at := h.Add(20 * time.Minute)
	ev := burst(at, 60, 200)
	solved := burst(at, 1, 50) // 出した行と同じ IP が、1 回ずつ解いた
	for i := range solved {
		solved[i].Fields["action"] = "ALLOW"
		solved[i].Fields["terminatingRuleId"] = "Default_Action"
		solved[i].Fields["captchaResponse.solveTimestamp"] = "1792990000"
	}
	many := burst(at, 1, 50)
	for i := range many {
		many[i].N = 7
	}
	c, _ := simWAF(t, append(append(ev, many...), solved...), &memParts{})
	got := oneHour(t, c, h)
	if q := queryStat(t, c, wafChallenges); q.TruncatedMinutes == 0 {
		t.Fatalf("the test must hit the limit: %+v", q)
	}
	if v := got["2026-10-21|"+MetricWAFChallengeSolvedIPs+captchaKey]; v != 50 {
		t.Errorf("solved ips = %v, want 50", v)
	}
	// 解いた 50 行 + 件数 8 の 50 行 + 件数 1 の 9,900 行
	if v := got["2026-10-21|"+MetricWAFChallengeIssued+captchaKey]; v != 50*8+9900 {
		t.Errorf("issued = %v, want %v", v, 50*8+9900)
	}
}

// Challenge / CAPTCHA の部品は、IP ごとの行や生のパスを持たず、出した・解いたの組ごとに 1 行になる。
func TestWAFChallengePartForm(t *testing.T) {
	h := DayStart(now)
	parts := &memParts{}
	ev := burst(h, 10, 30)
	for i := range ev {
		ev[i].Fields["httpRequest.uri"] = fmt.Sprintf("/list/%d?token=secret", i)
	}
	c, _ := simWAF(t, ev, parts)
	oneHour(t, c, h)
	spans, _ := parts.PartSpans(context.Background(), wafSource().ID, wafChallenges, h, h.Add(time.Hour))
	if len(spans) != 1 || len(spans[0].Rows) != 2 {
		t.Fatalf("parts = %+v, want one row and the marker", spans)
	}
	if s := fmt.Sprint(spans[0].Rows); strings.Contains(s, "secret") || !strings.Contains(s, "/list/:id") {
		t.Errorf("rows = %.200s", s)
	}
	if n := num(spans[0].Rows[1][partRows]); n != 300 {
		t.Errorf("rows read = %v, want 300", n)
	}
}

// 作ったばかりのロググループでは、作成より前の区間を「行なし」として読み進める (ソースの失敗にしない)。
func TestWAFWindowBeforeCreation(t *testing.T) {
	h := DayStart(now)
	f := truncatingWAF(nil)
	f.Groups = map[string]cwlogstest.Group{wafSource().LogGroup: {Created: h.Add(25 * time.Minute)}}
	f.Now = func() time.Time { return now }
	c, _ := hourlyCollector(t, f, &memParts{})
	c.Now = func() time.Time { return now }
	c.stats = &collect.FormatStats{}
	rows, _, err := c.querySubHour(context.Background(), c.queries()[1], h, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if w := windows(f, blocksFilter); len(rows) != 4 || w[10*time.Minute] != 3 || w[5*time.Minute] != 1 {
		t.Errorf("rows = %d, windows = %v", len(rows), w)
	}
}

func wafDayValues(t testing.TB, c *Collector, blocks, challenges []map[string]string) []string {
	sink := &sinkRecorder{}
	limits := dayCounts{}
	if err := c.emitActions(context.Background(), blocks, challenges, limits, sink); err != nil {
		t.Fatal(err)
	}
	if err := limits.emit(context.Background(), c, sink); err != nil {
		t.Fatal(err)
	}
	var out []string
	for k, v := range sink.metrics() {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			t.Fatalf("%s = %v", k, v)
		}
		out = append(out, fmt.Sprintf("%s = %v", k, v))
	}
	sort.Strings(out)
	return out
}

// jsonRows は行を JSON に書いて読み直す (ストアの部品と同じ)。
func jsonRows(t *testing.T, rows []map[string]string) []map[string]string {
	t.Helper()
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]string
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// FuzzWAFHourRows: 1 時間の部品にまとめる関数 (Insights の結果は信用できない入力)。
// 規則: まとめた行から作る日の値は、まとめる前の行から作る値と同じ。まとめた行をもう一度まとめた形に読んでも壊れない。
// 部品の中身が壊れていても (IP の並びが JSON でないなど) パニックせず、値は JSON に書ける 0 以上の数になる。
func FuzzWAFHourRows(f *testing.F) {
	f.Add("CAPTCHA", "ALLOW", "/a/1?x=1", "/a/2", "192.0.2.1", "192.0.2.2", "r", "", "GET", uint16(3), uint16(4), "[")
	f.Add("ALLOW", "BLOCK", "/.env", "/a|b", "", "x y\"", "g|h", "CHALLENGE", "POST", uint16(0), uint16(9), `["192.0.2.1"]`)
	f.Add("BLOCK", "CHALLENGE", "", "\x00", "203.0.113.8", "203.0.113.8", "", "CAPTCHA", "", uint16(1), uint16(1), `{"a":1}`)
	c, err := New(wafSource(), wafEquivChecks(), &cwlogstest.Fake{})
	if err != nil {
		f.Fatal(err)
	}
	c.Logger, c.IPList = slog.New(slog.DiscardHandler), true
	f.Fuzz(func(t *testing.T, a1, a2, p1, p2, ip1, ip2, rule, pos, method string, n1, n2 uint16, broken string) {
		var rows []map[string]string
		for _, a := range []string{a1, a2} {
			for _, x := range []struct {
				path, ip string
				n        uint16
			}{{p1, ip1, n1}, {p2, ip2, n2}, {p1, ip2, n1}, {p1, ip1, n2}} {
				rows = append(rows, row("day", "2026-10-21 03:00:00.000", "acl", "prod|waf", "rule", rule, "action", a, "terminatingRuleType", "GROUP",
					"ruleGroupList.0.terminatingRule.ruleId", rule, groupSentinel, pos, "nonTerminatingMatchingRules.0.action", pos,
					"method", method, "path", x.path, "ip", x.ip, "waf_actions", strconv.Itoa(int(x.n))))
			}
		}
		rows = jsonRows(t, rows) // Insights の応答は JSON なので、UTF-8 として読めない値は来ない
		want := wafDayValues(t, c, rows, rows)
		blocks, ch := jsonRows(t, c.compactHour(wafBlocks, rows)), jsonRows(t, c.compactHour(wafChallenges, rows))
		if got := wafDayValues(t, c, blocks, ch); !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %q\nwant %q", got, want)
		}
		for _, r := range ch {
			r[chIPs], r[chKey] = broken, p1
			r[wafActions] = broken
		}
		wafDayValues(t, c, blocks, ch)
		firstWidth([]store.PartSpan{{Length: time.Hour, Rows: []map[string]string{{partRows: broken, partTruncated: broken}}}})
	})
}

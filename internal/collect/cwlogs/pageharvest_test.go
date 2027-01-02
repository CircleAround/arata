package cwlogs

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// page_harvest (ADR 0183) の材料。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

const (
	harvestBot  = "awswaf:managed:aws:bot-control:bot:verified"
	harvestTool = "t13d311100_eeeeeeeeeeee_ffffffffffff"
)

func harvestChecks(maxLookups int) config.Checks {
	c := wafEquivChecks()
	c.PageHarvest = config.PageHarvest{Sources: []string{"waf"}, Window: "60m", MinCount: 600, Factor: 5, BaselineDays: 14, MaxLookups: maxLookups,
		ExcludeWAFLabels: []string{harvestBot}, Paths: []string{"/items", "/items/:id"}}
	return c
}

func harvestEv(at time.Time, ip, method, path, action string, n int, labels ...string) cwlogstest.Event {
	e := qev(at, ip, method, path, "", action, labels...)
	e.Fields["ja4Fingerprint"] = harvestTool
	e.Fields["terminatingRuleId"] = "Default_Action"
	e.N = n
	return e
}

// harvestSteady は、at から 5 分ごとに n 件ずつ、count 回の要求。
func harvestSteady(at time.Time, ip string, n, count int) []cwlogstest.Event {
	var ev []cwlogstest.Event
	for i := range count {
		ev = append(ev, harvestEv(at.Add(time.Duration(i)*5*time.Minute+time.Minute), ip, "GET", fmt.Sprintf("/items/%d?page=2", i), "ALLOW", n))
	}
	return ev
}

func harvestCollector(t *testing.T, checks config.Checks, ev []cwlogstest.Event, parts *memParts) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	p := wafPreds{c: checks}
	// 引き直しの文の filter (action・method・正規の送信元) は、シミュレーターが読まないので Go で渡す
	f.On("as c10", sim.Response(func(r map[string]string) bool { return r["action"] == "ALLOW" && r["method"] == "GET" && p.trusted(r) }))
	registerWAF(f, sim, p)
	f.On("as k by acl, grp, n", sim.Response(p.trusted))
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	c, err := New(src, checks, f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Parts = parts
	return c, f
}

func harvestLookups(f *cwlogstest.Fake) []string {
	var out []string
	for _, in := range f.Started {
		if strings.Contains(*in.QueryString, "as c10") {
			out = append(out, time.Unix(*in.StartTime, 0).UTC().Format("02T15"))
		}
	}
	return out
}

// onlyHarvest は page_harvest の値だけを、要約を落として返す。
func onlyHarvest(c config.Checks, m map[string]float64) map[string]float64 {
	out := map[string]float64{}
	for k, v := range m {
		if strings.Contains(k, "|page_harvest_") {
			out[strings.Replace(k, "|"+c.PageHarvest.Sig(c.WAFReview.TrustedCIDRs), "", 1)] = v
		}
	}
	return out
}

func h21(h int) time.Time { return time.Date(2026, 10, 21, h, 0, 0, 0, time.UTC) }

// harvestRuns は、times の時刻ごとに 1 回ずつ収集した後の値と、引いた時間。
func harvestRuns(t *testing.T, c config.Checks, ev []cwlogstest.Event, from time.Time, times ...time.Time) (map[string]float64, []string) {
	t.Helper()
	col, f := harvestCollector(t, c, ev, &memParts{})
	for i := range times {
		times[i] = times[i].Add(5 * time.Minute)
	}
	got, _ := runHourly(t, col, from, times)
	return onlyHarvest(c, got), harvestLookups(f)
}

func hourlyTimes(from, to time.Time) []time.Time {
	var out []time.Time
	for h := from.Add(time.Hour); !h.After(to); h = h.Add(time.Hour) {
		out = append(out, h)
	}
	return out
}

// 静かな日は 1 時間も引かない。線に届きうる時間だけを引き、通した GET の、画面の口だけを送り元ごとに数える。
func TestHarvestLooksOnlyAtSuspectHours(t *testing.T) {
	c := harvestChecks(6)
	quiet := []cwlogstest.Event{harvestEv(h21(1).Add(time.Minute), "198.51.100.7", "GET", "/items", "ALLOW", 49)} // 49 × 12 < 600
	got, looked := harvestRuns(t, c, quiet, h21(0), h21(3))
	if len(looked) != 0 {
		t.Fatalf("静かな日に引いた: %v", looked)
	}
	if want := map[string]float64{"2026-10-21|page_harvest_hour|00": HarvestQuiet, "2026-10-21|page_harvest_hour|01": HarvestQuiet, "2026-10-21|page_harvest_hour|02": HarvestQuiet}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	ev := append(quiet, harvestSteady(h21(1), "198.51.100.9", 60, 12)...)
	at := h21(1).Add(2 * time.Minute)
	ev = append(ev,
		harvestEv(at, "198.51.100.9", "GET", "/items/5/edit", "ALLOW", 1000), // 別の画面
		harvestEv(at, "198.51.100.9", "POST", "/items", "ALLOW", 1000),       // GET でない
		harvestEv(at, "198.51.100.9", "GET", "/items", "BLOCK", 1000),        // 止めた
		harvestEv(at, "203.0.113.9", "GET", "/items", "ALLOW", 1000),         // trusted_cidrs
		harvestEv(at, "198.51.100.30", "GET", "/items", "ALLOW", 700, "awswaf:managed:aws:bot-control:bot:category:search_engine", harvestBot),
		harvestEv(at, "::ffff:198.51.100.40", "GET", "/ITEMS/3", "ALLOW", 300), // IPv4 に写した IPv6・大文字
		harvestEv(at, "198.51.100.41", "GET", "/items", "ALLOW", 119))          // 600 ÷ 5 に届かない
	got, looked = harvestRuns(t, c, ev, h21(0), h21(3))
	if !reflect.DeepEqual(looked, []string{"21T01"}) {
		t.Fatalf("引いた時間: %v", looked)
	}
	want := map[string]float64{
		"2026-10-21|page_harvest_hour|00":                             HarvestQuiet,
		"2026-10-21|page_harvest_hour|01":                             HarvestLooked,
		"2026-10-21|page_harvest_hour|02":                             HarvestQuiet,
		"2026-10-21|page_harvest_cut|01":                              0,
		"2026-10-21|page_harvest_bots|01":                             700,
		"2026-10-21|page_harvest_window|198.51.100.9|01":              720,
		"2026-10-21|page_harvest_at|198.51.100.9|01":                  float64(h21(1).Unix()),
		"2026-10-21|page_harvest_ja4|198.51.100.9|01|" + harvestTool:  1,
		"2026-10-21|page_harvest_window|198.51.100.40|01":             300,
		"2026-10-21|page_harvest_at|198.51.100.40|01":                 float64(h21(1).Add(-55 * time.Minute).Unix()),
		"2026-10-21|page_harvest_ja4|198.51.100.40|01|" + harvestTool: 1,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && !strings.Contains(k, "_upper|") {
			t.Errorf("余分な値: %s = %v", k, got[k])
		}
	}
}

// 時の境目をまたぐ動きも窓で数える。両方の時間がふるいに当たれば確かな数、片方だけなら「届きうる」数を残す。
func TestHarvestWindowAcrossHours(t *testing.T) {
	c := harvestChecks(6)
	// 01:30 から 1 時間、5 分に 60 件。1 時間の箱では 360 件ずつ
	got, looked := harvestRuns(t, c, harvestSteady(h21(1).Add(30*time.Minute), "198.51.100.9", 60, 12), h21(0), h21(4))
	if !reflect.DeepEqual(looked, []string{"21T01", "21T02"}) || got["2026-10-21|page_harvest_window|198.51.100.9|02"] != 720 ||
		got["2026-10-21|page_harvest_at|198.51.100.9|02"] != float64(h21(1).Add(30*time.Minute).Unix()) || got["2026-10-21|page_harvest_window|198.51.100.9|01"] != 360 {
		t.Fatalf("%v %v", looked, got)
	}
	// 02 時台は 5 分に 40 件で、ふるいに届かない (40 × 12 < 600)。確かな数は 01 時台の 360 件だけ。届きうる数は足した 600 件
	ev := append(harvestSteady(h21(1).Add(30*time.Minute), "198.51.100.9", 60, 6), harvestSteady(h21(2), "198.51.100.9", 40, 6)...)
	got, looked = harvestRuns(t, c, ev, h21(0), h21(4))
	if !reflect.DeepEqual(looked, []string{"21T01"}) || got["2026-10-21|page_harvest_window|198.51.100.9|01"] != 360 || got["2026-10-21|page_harvest_upper|198.51.100.9|02"] < 600 {
		t.Fatalf("%v %v", looked, got)
	}
}

// 夜中をまたぐ窓は始まった日に数える。次の日に入った分も残す (次の日の指摘と重ねないため)。
func TestHarvestAcrossMidnight(t *testing.T) {
	c := harvestChecks(6)
	ev := harvestSteady(h21(23).Add(30*time.Minute), "198.51.100.9", 60, 12)
	d22 := h21(24)
	got, _ := harvestRuns(t, c, ev, h21(0), append(hourlyTimes(h21(0), d22), d22.Add(time.Hour), d22.Add(2*time.Hour))...)
	if got["2026-10-21|page_harvest_window|198.51.100.9|24"] != 720 || got["2026-10-21|page_harvest_after|198.51.100.9|24"] != 360 ||
		got["2026-10-21|page_harvest_at|198.51.100.9|24"] != float64(h21(23).Add(30*time.Minute).Unix()) || got["2026-10-22|page_harvest_window|198.51.100.9|00"] != 360 {
		t.Fatalf("%v", got)
	}
}

// harvestMix は、止めた要求・集める動き・夜中をまたぐ動きの混ざった 2 日分。
func harvestMix() []cwlogstest.Event {
	ev := harvestSteady(h21(1).Add(30*time.Minute), "198.51.100.9", 60, 12)
	ev = append(ev, harvestSteady(h21(5), "198.51.100.10", 90, 24)...)
	for h := 7; h < 12; h++ { // 止めた攻撃
		ev = append(ev, harvestEv(h21(h).Add(time.Minute), "198.51.100.66", "GET", "/items", "BLOCK", 5000))
	}
	ev = append(ev, harvestSteady(h21(23).Add(30*time.Minute), "198.51.100.11", 70, 12)...)
	return append(ev, harvestSteady(h21(26), "198.51.100.12", 70, 12)...)
}

// 回し方 (1 回で全部・毎時・3 時間ごと) を変えても、値も引いた時間も同じ。1 日の上限も超えない。
func TestHarvestSameForAnySchedule(t *testing.T) {
	end := h21(28)
	every3 := []time.Time{h21(3), h21(6), h21(9), h21(12), h21(15), h21(18), h21(21), h21(24), h21(27), end}
	for _, limit := range []int{1, 3, 6} {
		c := harvestChecks(limit)
		want, looked := harvestRuns(t, c, harvestMix(), h21(0), end)
		perDay := map[string]int{}
		for _, h := range looked {
			perDay[h[:2]]++
		}
		if perDay["21"] != limit || perDay["22"] == 0 || perDay["22"] > limit {
			t.Fatalf("上限 %d: 引いた時間 %v", limit, looked)
		}
		for name, times := range map[string][]time.Time{"毎時": hourlyTimes(h21(0), end), "3 時間ごと": every3} {
			got, l := harvestRuns(t, c, harvestMix(), h21(0), times...)
			if !reflect.DeepEqual(l, looked) {
				t.Errorf("上限 %d・%s: 引いた時間 %v, want %v", limit, name, l, looked)
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("上限 %d・%s: %s = %v, want %v", limit, name, k, got[k], v)
				}
			}
			for k := range got {
				if _, ok := want[k]; !ok {
					t.Errorf("上限 %d・%s: 余分な %s", limit, name, k)
				}
			}
		}
	}
	// 止めた攻撃で上限を使い切った後の時間は、引けなかった印が残る
	got, _ := harvestRuns(t, harvestChecks(6), harvestMix(), h21(0), end)
	if got["2026-10-21|page_harvest_hour|23"] != HarvestOver || got["2026-10-21|page_harvest_hour|11"] != HarvestOver || got["2026-10-21|page_harvest_hour|05"] != HarvestLooked {
		t.Fatalf("%v", got)
	}
}

// 同じ範囲を読み直した回と、設定を変えた回は、引いた時間を引き直さない。別の数え方で決めた時間は「分からない」。
func TestHarvestNeverReadsTwice(t *testing.T) {
	c, parts := harvestChecks(6), &memParts{}
	col, f := harvestCollector(t, c, harvestMix(), parts)
	runHourly(t, col, h21(0), []time.Time{h21(6).Add(5 * time.Minute)})
	if n := len(harvestLookups(f)); n != 3 {
		t.Fatalf("%d", n)
	}
	col, f = harvestCollector(t, c, harvestMix(), parts)
	first, _ := runHourly(t, col, h21(0), []time.Time{h21(6).Add(5 * time.Minute)})
	if n := len(harvestLookups(f)); n != 0 || first["2026-10-21|page_harvest_window|198.51.100.9|02|"+c.PageHarvest.Sig(c.WAFReview.TrustedCIDRs)] != 720 {
		t.Fatalf("引き直した: %d %v", n, first)
	}
	c.PageHarvest.Paths = []string{"/items/*"}
	c.PageHarvest.MaxLookups = 4
	col, f = harvestCollector(t, c, harvestMix(), parts)
	got, _ := runHourly(t, col, h21(6), []time.Time{h21(9).Add(5 * time.Minute)})
	m := onlyHarvest(c, got)
	if l := harvestLookups(f); !reflect.DeepEqual(l, []string{"21T06"}) { // 前の数え方で引いた 3 時間も上限に数える
		t.Fatalf("%v", l)
	}
	if m["2026-10-21|page_harvest_hour|01"] != HarvestUnread || m["2026-10-21|page_harvest_hour|06"] != HarvestLooked || m["2026-10-21|page_harvest_hour|07"] != HarvestOver {
		t.Fatalf("%v", m)
	}
}

// 度数の部品が無い・行の上限で切れた時間は「分からない」。行の無い時間 (部品も無い) は静か。
func TestHarvestUnreadHours(t *testing.T) {
	c, parts := harvestChecks(6), &memParts{}
	col, f := harvestCollector(t, c, harvestSteady(h21(1), "198.51.100.9", 10, 1), parts)
	runHourly(t, col, h21(0), []time.Time{h21(4).Add(5 * time.Minute)})
	delete(parts.m["waf|"+HarvestPartsQuery], h21(1))
	delete(parts.m["waf|"+wafRateHist], h21(1))
	delete(parts.m["waf|"+HarvestPartsQuery], h21(2))
	delete(parts.m["waf|"+wafRateHist], h21(2)) // 行の無い時間
	delete(parts.m["waf|"+HarvestPartsQuery], h21(3))
	var many []map[string]string
	for i := range MaxRows {
		many = append(many, map[string]string{"day": "2026-10-21 03:00:00.000", "acl": "a", "grp": "g", "n": fmt.Sprint(i%40 + 1), "k": "1"})
	}
	if err := parts.PutParts(t.Context(), "waf", wafRateHist, h21(3), many, 3); err != nil {
		t.Fatal(err)
	}
	got, _ := runHourly(t, col, h21(4), []time.Time{h21(5).Add(5 * time.Minute)})
	m := onlyHarvest(c, got)
	for h, want := range map[string]float64{"00": HarvestQuiet, "01": HarvestUnread, "02": HarvestQuiet, "03": HarvestUnread, "04": HarvestQuiet} {
		if m["2026-10-21|page_harvest_hour|"+h] != want {
			t.Errorf("%s 時 = %v, want %v", h, m["2026-10-21|page_harvest_hour|"+h], want)
		}
	}
	if l := harvestLookups(f); len(l) != 0 {
		t.Fatalf("%v", l)
	}
}

// 送り元の多い時間は件数の多い順に残し、残さなかった送り元の件数の上限を残す。居ない送り元は、その上限までありえたとして「届きうる」に足す。
func TestHarvestKeepsTheLargest(t *testing.T) {
	var rows []map[string]string
	for i := range harvestTop + 1 {
		n := 7
		if i < 3 {
			n = 500 - i
		}
		rows = append(rows, map[string]string{"ip": fmt.Sprintf("10.0.%d.%d", i>>8, i&255), "n": fmt.Sprint(n), "c10": fmt.Sprint(n)})
	}
	ips, cut, _ := foldHarvest(rows)
	if len(ips) != harvestTop || cut != 7 || ips["10.0.0.0"].total() != 500 {
		t.Fatalf("%d %v", len(ips), cut)
	}
	if _, cut, _ := foldHarvest(rows[:harvestTop]); cut != 0 {
		t.Fatalf("切れていない時間の cut: %v", cut)
	}
	looked := &harvestHour{state: "looked", ips: map[string]harvestSource{"198.51.100.9": {n: [harvestBuckets]float64{11: 590}}}}
	p := harvestPeaks(looked, &harvestHour{state: "looked", cut: 9}, "198.51.100.9", 12, true, true)
	if p.n != 590 || p.upper != 599 {
		t.Fatalf("%+v", p)
	}
	for _, st := range []string{"over", "unread"} { // 時間の印のほうで出す
		if p := harvestPeaks(looked, &harvestHour{state: st, bound: 1e6}, "198.51.100.9", 12, true, true); p.upper != 590 {
			t.Fatalf("%s: %+v", st, p)
		}
	}
}

// 書かなければ、流す文も値も 1 つも変わらない。
func TestHarvestOffChangesNothing(t *testing.T) {
	on, off := harvestChecks(6), wafEquivChecks()
	run := func(c config.Checks) ([]string, map[string]float64) {
		col, f := harvestCollector(t, c, harvestMix(), &memParts{})
		got, _ := runHourly(t, col, h21(0), []time.Time{h21(12).Add(5 * time.Minute)})
		var qs []string
		for _, q := range f.Queries() {
			if !strings.Contains(q, "as c10") {
				qs = append(qs, q)
			}
		}
		if c.PageHarvest.Enabled() == (len(qs) == len(f.Queries())) {
			t.Fatalf("引き直しの文: %d 本中 %d 本", len(f.Queries())-len(qs), len(f.Queries()))
		}
		for k := range got {
			if strings.Contains(k, "|page_harvest_") {
				if !c.PageHarvest.Enabled() {
					t.Fatalf("書いていないのに値がある: %s", k)
				}
				delete(got, k)
			}
		}
		return qs, got
	}
	q1, m1 := run(on)
	q2, m2 := run(off)
	if !reflect.DeepEqual(q1, q2) || !reflect.DeepEqual(m1, m2) {
		t.Fatal("ほかの文か値が変わった")
	}
}

func TestPageHarvestQuery(t *testing.T) {
	c := harvestChecks(6)
	prof, err := ProfileFor(wafSource())
	if err != nil {
		t.Fatal(err)
	}
	q, err := PageHarvestQuery(prof, c)
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "page_harvest_query.golden", q+"\n")
	c.PageHarvest.Paths = nil
	for range 20 {
		c.PageHarvest.Paths = append(c.PageHarvest.Paths, "/"+strings.Repeat("a", 190)+"/**/x/**/y/**/z/**")
	}
	c.PageHarvest.Paths = append(c.PageHarvest.Paths, c.PageHarvest.Paths...)
	if _, err := PageHarvestQuery(prof, c); err == nil || !strings.Contains(err.Error(), "up to") {
		t.Fatalf("長い文: %v", err)
	}
	// config check と doctor にも出る (部品の置き場が無くても)
	src := wafSource()
	src.Collect = config.CollectHourlyMode
	col, err := New(src, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l := col.LongQueries(); len(l) != 1 || !strings.Contains(l[0], "page_harvest: the query is") {
		t.Fatalf("%v", l)
	}
}

// 守る規則: パニックしない。読めた送り元は正規の形で、5 分ごとの件数は 0 以上の整数、和は n と同じ。部品に書いて読み直しても同じ物になる。
func FuzzReadHarvestResult(f *testing.F) {
	f.Add("198.51.100.9", "10", "3", "7", harvestTool, "2")
	f.Add("::ffff:192.0.2.4", "1e400", "-1", "NaN", "x", "0")
	f.Add("fe80::1%eth0", "5", "9", "1", "", "")
	f.Fuzz(func(t *testing.T, ip, n, c0, c5, fp, kinds string) {
		got, s, _, ok := readHarvestResult(map[string]string{"ip": ip, "n": n, "c0": c0, "c5": c5, "ja4": fp, "ja4s": kinds})
		if !ok {
			return
		}
		if again, ok := harvestIP(got); !ok || again != got || s.total() < 1 || s.total() > maxRequestCount || math.IsNaN(s.total()) {
			t.Fatalf("%q %+v", got, s)
		}
		for _, v := range s.n {
			if v < 0 || v != math.Floor(v) {
				t.Fatalf("%+v", s)
			}
		}
		h := &harvestHour{state: "looked", sig: "abcd", bound: 9, cut: 2, bots: 1, ips: map[string]harvestSource{got: s}}
		if back := readHarvestHour(h.rows(h21(1))); !reflect.DeepEqual(back, h) {
			t.Fatalf("%+v → %+v", h, back)
		}
	})
}

// 守る規則: 部品の行が壊れていてもパニックしない。送り元 1 つの 5 分の件数は、その行から出したふるいの上限を超えない。
func FuzzHarvestBound(f *testing.F) {
	f.Add("a", "g", "10", "b", "g", "20")
	f.Add("a", "g", "NaN", "a", "g", "-5")
	f.Fuzz(func(t *testing.T, a1, g1, n1, a2, g2, n2 string) {
		rows := []map[string]string{{"acl": a1, "grp": g1, "n": n1}, {"acl": a2, "grp": g2, "n": n2}}
		got, _ := harvestBound(rows)
		x, y := harvestCount(n1), harvestCount(n2)
		if got < max(x, y) || got > x+y || (a1 != a2 || g1 != g2) && got != x+y {
			t.Fatalf("%v %v → %v", x, y, got)
		}
		_ = readHarvestHour(rows)
	})
}

// 守る規則: 確かな数は、その窓の本当の数を超えず、届きうる数は下回らない (隣の時間をどう決めていても)。
func FuzzHarvestPeaks(f *testing.F) {
	f.Add(int64(1), uint8(12), uint8(1), uint8(2))
	f.Add(int64(7), uint8(3), uint8(0), uint8(1))
	f.Fuzz(func(t *testing.T, seed int64, k8, a, b uint8) {
		k := 3 + int(k8)%10
		r := uint64(seed)
		next := func(n uint64) float64 { r = r*6364136223846793005 + 1442695040888963407; return float64((r >> 33) % n) }
		const ip = "198.51.100.9"
		var truth [2][harvestBuckets]float64
		hour := func(i int, kind uint8) *harvestHour {
			bound, total := 0.0, 0.0
			for j := range truth[i] {
				truth[i][j] = next(50)
				bound, total = max(bound, truth[i][j]), total+truth[i][j]
			}
			switch kind % 3 {
			case 0:
				return &harvestHour{state: "looked", ips: map[string]harvestSource{ip: {n: truth[i]}}}
			case 1:
				return &harvestHour{state: "quiet", bound: bound}
			}
			return &harvestHour{state: "looked", cut: total}
		}
		prev, cur := hour(0, a), hour(1, b)
		p := harvestPeaks(prev, cur, ip, k, true, true)
		all := append(truth[0][:], truth[1][:]...)
		best := 0.0
		for end := harvestBuckets; end < 2*harvestBuckets; end++ {
			sum := 0.0
			for i := end - k + 1; i <= end; i++ {
				sum += all[i]
			}
			best = max(best, sum)
		}
		if p.n > best || p.upper < best || a%3 == 0 && b%3 == 0 && (p.n != best || p.upper != best) {
			t.Fatalf("%+v, 本当は %v", p, best)
		}
	})
}

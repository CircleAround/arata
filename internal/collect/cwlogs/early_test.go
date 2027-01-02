package cwlogs

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// 終わっていない時を 15 分ずつ先に読む (#384)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

const earlyLabel = "awswaf:managed:aws:bot-control:bot:verified"

func earlyChecks() config.Checks {
	c := collateralChecks(true)
	x := expectChecks()
	c.WAFRuleExpect, c.ClientMismatch = x.WAFRuleExpect, x.ClientMismatch
	c.WAFManagedLabels = config.WAFManagedLabels{Sources: []string{wafSource().ID}, Labels: []string{earlyLabel}}
	return c
}

// earlyEvents は、00〜08 時の中の違う時刻に散らした行。
func earlyEvents() []cwlogstest.Event {
	evs := collateralEvents()
	for h := 0; h < 9; h++ {
		evs = append(evs, expectEv(h, "BLOCK", expectTool, "POST", "/x", "JP", "", "curl/8.0", 40+h, earlyLabel),
			expectEv(h, "ALLOW", "Default_Action", "POST", "/orders/42", "JP", expectJA4, "x", 30))
	}
	return spread(evs)
}

// earlyRun は 1 つのソースを、時刻を進めながら続きから読む。
type earlyRun struct {
	t     *testing.T
	c     config.Checks
	evs   []cwlogstest.Event
	parts *memParts
	quart string // parts の設定
	sink  *sinkRecorder
	from  time.Time
	edit  func(*Collector)
}

func newEarlyRun(t *testing.T, quart string) *earlyRun {
	return &earlyRun{t: t, c: earlyChecks(), evs: earlyEvents(), parts: &memParts{}, quart: quart, sink: &sinkRecorder{}, from: DayStart(now)}
}

// at は時刻 t に 1 回集める。
func (r *earlyRun) at(t time.Time) (*Collector, *cwlogstest.Fake, error) {
	r.t.Helper()
	f := &cwlogstest.Fake{}
	sim := &cwlogstest.Sim{Events: r.evs}
	registerWAF(f, sim, wafPreds{c: r.c})
	f.On("as k by acl, grp, n", sim.Response(nil))
	src := wafSource()
	src.Collect, src.IngestDelay, src.Parts = config.CollectHourlyMode, 5*time.Minute, r.quart
	col, err := New(src, r.c, f)
	if err != nil {
		r.t.Fatal(err)
	}
	col.Parts, col.Now = r.parts, func() time.Time { return t }
	if r.edit != nil {
		r.edit(col)
	}
	err = col.Collect(r.t.Context(), collect.Window{From: r.from, To: t, ScanFrom: r.from.Add(-src.IngestDelay)}, r.sink)
	if err == nil && !col.CoveredTo().IsZero() {
		r.from = col.CoveredTo()
	}
	return col, f, err
}

func (r *earlyRun) must(t time.Time) *cwlogstest.Fake {
	r.t.Helper()
	_, f, err := r.at(t)
	if err != nil {
		r.t.Fatal(err)
	}
	return f
}

var earlyOnly = []string{MetricHourMinutes, MetricIngestLagMax}

func clock(h, m int) time.Time { return DayStart(now).Add(time.Duration(h*60+m) * time.Minute) }

// wholeValues は、1 時間の部品だけで clock(9, 5) まで読んだ値。
func wholeValues(t *testing.T) map[string]float64 {
	r := newEarlyRun(t, "")
	r.must(clock(9, 5))
	m := r.sink.metrics()
	if m["2026-10-21|"+MetricWAFCollateralEndpoint+"|payment-notify|BLOCK|block-example|01"] != 4 || m["2026-10-21|"+MetricWAFLabelHour+"|prod-waf|"+earlyLabel+"|03"] == 0 || len(expectMetrics(m)) == 0 {
		t.Fatalf("材料が足りない: %v", m)
	}
	return dropMetrics(m, earlyOnly...)
}

// 15 分ごと・30 分ごと・不ぞろいの間隔で読んでも、終わった時の値は 1 時間の部品と全部同じ。同じ 15 分を 2 度読まない。
func TestEarlySameValues(t *testing.T) {
	want := wholeValues(t)
	for name, steps := range map[string][]int{"15 分": {15}, "30 分": {30}, "不ぞろい": {15, 75, 20, 55}, "1 時間": {60}} {
		t.Run(name, func(t *testing.T) {
			r := newEarlyRun(t, config.PartsQuarter)
			read := map[string]int{}
			at := clock(1, 5)
			for i := 0; ; i++ {
				f := r.must(at)
				for _, in := range f.Started {
					for _, q := range []string{"as lines_total", blocksFilter} {
						if !strings.Contains(*in.QueryString, q) {
							continue
						}
						for m := *in.StartTime / 900; m <= *in.EndTime/900; m++ {
							read[fmt.Sprint(q, m)]++
						}
					}
				}
				if at.Equal(clock(9, 5)) {
					break
				}
				if at = at.Add(time.Duration(steps[i%len(steps)]) * time.Minute); at.After(clock(9, 5)) {
					at = clock(9, 5)
				}
			}
			for k, n := range read {
				if strings.Contains(k, "lines_total") && n != 1 {
					t.Errorf("%s を %d 度読んだ", k, n)
				}
			}
			m := r.sink.metrics()
			minutes := 0
			for k, v := range m {
				if strings.Contains(k, MetricHourMinutes) {
					minutes++
					if v != 60 {
						t.Errorf("終わった時が途中のまま: %s %v", k, v)
					}
				}
			}
			if (minutes > 0) != (name != "1 時間") {
				t.Errorf("読んだ分の数: %d", minutes)
			}
			if d := diffMetrics(dropMetrics(m, earlyOnly...), want); len(d) > 0 {
				t.Errorf("1 時間の部品と違う:\n%s", strings.Join(d, "\n"))
			}
		})
	}
}

// 途中の回が出すのは時の値と読んだ分だけ。その時の日の値・読み終えた印・位置は動かない。
func TestEarlyEmitsOnlyHourValues(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.must(clock(7, 5))
	r.sink = &sinkRecorder{}
	col, f, err := r.at(clock(7, 35))
	if err != nil || !col.CoveredTo().IsZero() || col.FormatStats() != nil {
		t.Fatal(err, col.CoveredTo(), col.FormatStats())
	}
	if got := partStarts(f, "as lines_total"); !slices.Equal(got, []string{"07:00", "07:15"}) {
		t.Errorf("読んだ範囲: %v", got)
	}
	m := r.sink.metrics()
	day := "2026-10-21|"
	if m[day+MetricHourMinutes+"|"+MinutesWAFLines+"|07"] != 30 || m[day+MetricHourMinutes+"|"+MinutesWAFBlocks+"|07"] != 30 {
		t.Errorf("読んだ分: %v", m)
	}
	names := map[string]bool{}
	for k := range m {
		p := strings.Split(k, "|")
		names[p[1]] = true
		if p[1] != MetricIngestLagMax && p[1] != MetricWAFCollateralStoppedIP && p[len(p)-1] != "07" {
			t.Errorf("途中の時でない値: %s", k)
		}
	}
	for _, n := range []string{MetricWAFRuleHour, MetricWAFLabelHour, MetricWAFLabelActionHour, MetricWAFExpectRuleHour, MetricWAFExpectPassHour, MetricWAFCollateralSession} {
		if !names[n] {
			t.Errorf("%s が無い: %v", n, slices.Sorted(maps.Keys(names)))
		}
	}
	for n := range names {
		if !slices.Contains(append(slices.Clone(earlyValues), earlyOnly...), n) {
			t.Errorf("途中で出した: %s", n)
		}
	}
	if strings.Contains(strings.Join(f.Queries(), "\n"), challengesFilter) {
		t.Error("CAPTCHA・Challenge を先に読んだ")
	}
}

// parts を書かない設定では、途中の時を 1 本も読まず、別の名前の部品も置かない。
func TestEarlyOffByDefault(t *testing.T) {
	for _, quart := range []string{"", config.PartsHour} {
		r := newEarlyRun(t, quart)
		r.must(clock(1, 5))
		if f := r.must(clock(1, 50)); len(f.Started) != 0 {
			t.Errorf("%q: %v", quart, f.Queries())
		}
		r.must(clock(2, 5))
		for k := range r.parts.m {
			if strings.HasSuffix(k, earlySuffix) {
				t.Errorf("%q: %s", quart, k)
			}
		}
		for k := range r.sink.metrics() {
			if strings.Contains(k, MetricHourMinutes) {
				t.Errorf("%q: %s", quart, k)
			}
		}
	}
}

// waf_blocks を先に読むのは、waf_collateral に入口か session を書いた時だけ。
func TestEarlyBlocksOnlyForCollateral(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.c.WAFCollateral = config.WAFCollateral{}
	r.must(clock(1, 5))
	f := r.must(clock(1, 35))
	if len(partStarts(f, "as lines_total")) != 2 || len(partStarts(f, blocksFilter)) != 0 {
		t.Errorf("%v", f.Queries())
	}
}

// 設定を変えて文が変わったら、先に読んだ 15 分を使わずに読み直す。設定を 1 時間に戻したら、1 時間を 1 本で読む。
func TestEarlyAfterChange(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.must(clock(1, 5))
	r.must(clock(1, 35))
	r.c.WAFManagedLabels.Labels = append(r.c.WAFManagedLabels.Labels, "awswaf:managed:aws:bot-control:bot:other")
	if got := partStarts(r.must(clock(1, 50)), "as lines_total"); !slices.Equal(got, []string{"01:00", "01:15", "01:30"}) {
		t.Errorf("文が変わった後: %v", got)
	}
	r.quart = ""
	if got := partStarts(r.must(clock(2, 5)), "as lines_total"); !slices.Equal(got, []string{"01:00"}) {
		t.Errorf("1 時間に戻した後: %v", got)
	}
}

// 終わった時を読む途中で失敗しても、次の回で値がそろい、「途中」のまま残らない。
func TestEarlyAfterFailure(t *testing.T) {
	want := wholeValues(t)
	r := newEarlyRun(t, config.PartsQuarter)
	r.must(clock(7, 5))
	r.must(clock(7, 35))
	// waf_lines の 1 時間の部品を書いた後の、3 本目のクエリだけが失敗する
	r.edit = func(c *Collector) {
		c.api.(*cwlogstest.Fake).On(challengesFilter, cwlogstest.Response{Status: types.QueryStatusFailed})
	}
	if _, _, err := r.at(clock(8, 5)); err == nil {
		t.Fatal("失敗していない")
	}
	r.edit = nil
	r.must(clock(8, 20))
	r.must(clock(9, 5))
	m := r.sink.metrics()
	if m["2026-10-21|"+MetricHourMinutes+"|"+MinutesWAFLines+"|07"] != 60 {
		t.Errorf("途中のまま: %v", m)
	}
	if d := diffMetrics(dropMetrics(m, earlyOnly...), want); len(d) > 0 {
		t.Errorf("1 度で読んだ時と違う:\n%s", strings.Join(d, "\n"))
	}
}

// 読み終えた時は、過ぎた範囲を指定した収集でも途中の数に戻さない。
func TestEarlyKeepsFinishedHour(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.must(clock(9, 5))
	want := r.sink.metrics()
	r.from = clock(6, 0)
	col, _, err := r.at(clock(9, 6))
	if err != nil {
		t.Fatal(err)
	}
	if err := col.collectEarly(t.Context(), collect.Window{From: clock(6, 0), To: clock(7, 35)}, r.sink); err != nil {
		t.Fatal(err)
	}
	if got := r.sink.metrics(); !reflect.DeepEqual(got, want) {
		t.Errorf("%s", strings.Join(diffMetrics(got, want), "\n"))
	}
}

// 途中の行の解釈率が低くても、エラーにせず、値も出さない (時が終わってから判定する)。
func TestEarlyBrokenLines(t *testing.T) {
	parts := &memParts{}
	c, _ := hourlyWAF(t, parts, clock(0, 35), linesHour(clock(0, 0), 100, 1))
	c.src.Parts = config.PartsQuarter
	sink := &sinkRecorder{}
	if err := c.Collect(t.Context(), collect.Window{From: clock(0, 0), To: clock(0, 35)}, sink); err != nil {
		t.Fatal(err)
	}
	if m := dropMetrics(sink.metrics(), MetricIngestLagMax); len(m) != 0 {
		t.Errorf("%v", m)
	}
}

// 15 分が行数の上限に当たったら、読み終えた印を出さず、切れた分だけを残す。
func TestEarlyTruncated(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.c.WAFCollateral = config.WAFCollateral{}
	r.evs = nil
	for i := 0; i < MaxRows+5; i++ {
		r.evs = append(r.evs, wafEv(21, 1, "prod-waf", "BLOCK", fmt.Sprintf("r%d", i), "REGULAR", "GET", "/", "192.0.2.1", 1))
	}
	r.must(clock(1, 20))
	r.must(clock(2, 5))
	m := r.sink.metrics()
	if _, ok := m["2026-10-21|"+MetricWAFRuleHoursRead+"|01"]; ok || m["2026-10-21|"+MetricHourMinutes+"|"+MinutesWAFLines+"|01"] != 60 {
		t.Errorf("切れた時に読み終えた印を出した")
	}
	spans, _ := r.parts.PartSpans(t.Context(), wafSource().ID, wafLines, clock(1, 0), clock(2, 0))
	if len(spans) != 1 || partTruncatedMinutes(spans[0].Rows, time.Hour) != 15 {
		t.Errorf("切れた分が違う: %d", len(spans))
	}
}

// 先に読んだ 15 分を合わせた行が上限の数を超えても、切れたと読まない。
func TestEarlyManyRows(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.c.WAFCollateral = config.WAFCollateral{}
	r.evs = nil
	for i := 0; i < MaxRows+5; i++ {
		e := wafEv(21, 1, "prod-waf", "BLOCK", fmt.Sprintf("r%d", i), "REGULAR", "GET", "/", "192.0.2.1", 1)
		e.Time = e.Time.Add(time.Duration(i%4) * 15 * time.Minute)
		r.evs = append(r.evs, e)
	}
	r.must(clock(1, 20))
	r.must(clock(2, 5))
	if v := r.sink.metrics()["2026-10-21|"+MetricWAFRuleHoursRead+"|01"]; v != MaxRows+5 {
		t.Errorf("読み終えた時の行の数: %v", v)
	}
}

// 先に読んだ 15 分が、どれも古い文の物なら、終わった時は 1 時間を 1 本で読む。
func TestEarlyAllStale(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.must(clock(1, 5))
	r.must(clock(1, 35))
	r.c.WAFManagedLabels.Labels = append(r.c.WAFManagedLabels.Labels, "awswaf:managed:aws:bot-control:bot:other")
	f := r.must(clock(2, 5))
	// waf_blocks の文は変わらないので、残りの 15 分だけを読む
	for q, want := range map[string]map[time.Duration]int{"as lines_total": {time.Hour: 1}, blocksFilter: {15 * time.Minute: 2}} {
		if got := windows(f, q); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", q, got)
		}
	}
}

// まとめた後は、15 分の部品に行を残さない。
func TestEarlyDropped(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.must(clock(1, 5))
	r.must(clock(1, 50))
	early := func() (parts, rows int) {
		for k, m := range r.parts.m {
			if strings.HasSuffix(k, earlySuffix) {
				for _, p := range m {
					parts, rows = parts+1, rows+len(p.rows)
				}
			}
		}
		return parts, rows
	}
	if p, n := early(); p != 6 || n == 0 {
		t.Fatalf("先に読んだ部品: %d (%d 行)", p, n)
	}
	r.must(clock(2, 5))
	if p, n := early(); p != 8 || n != 0 {
		t.Errorf("まとめた後: %d (%d 行)", p, n)
	}
}

// 追いつきの途中 (max_collect で止めた回) では、先の時を読まない。
func TestEarlyNotWhileCatchingUp(t *testing.T) {
	r := newEarlyRun(t, config.PartsQuarter)
	r.edit = func(c *Collector) { c.src.MaxCollect = 2 * time.Hour }
	f := r.must(clock(7, 35))
	if got := partStarts(f, "as lines_total"); !slices.Equal(got, []string{"00:00", "01:00"}) {
		t.Errorf("%v", got)
	}
}

// 流した範囲の外の時の行は、先に読んだ部品に入れない (Insights の結果は信用できない入力)。
func TestEarlyDropsOtherHours(t *testing.T) {
	parts := &memParts{}
	c, _ := hourlyWAF(t, parts, clock(1, 20), linesHour(clock(1, 0), 10, 10), linesHour(clock(3, 0), 99, 99), map[string]string{"lines_total": "7"})
	c.src.Parts = config.PartsQuarter
	e, err := c.readQuarter(t.Context(), c.queries()[0], clock(1, 0), clock(1, 0))
	if err != nil || len(e.rows) != 1 || e.rows[0]["lines_total"] != "10" {
		t.Errorf("%v %v", e.rows, err)
	}
}

// ストリームの外の行は、途中の数にも入れない。
func TestEarlyIgnoresOtherStreams(t *testing.T) {
	in, out := linesHour(clock(0, 0), 10, 10), linesHour(clock(0, 0), 500, 500)
	in[StreamField] = "waf/"
	c, _ := hourlyWAF(t, &memParts{}, clock(0, 20), in, out)
	src := c.src
	src.Parts, src.StreamPrefix = config.PartsQuarter, "waf/"
	nc, err := New(src, earlyChecks(), c.api)
	if err != nil {
		t.Fatal(err)
	}
	nc.Parts, nc.Now = c.Parts, c.Now
	sink := &sinkRecorder{}
	if err := nc.Collect(t.Context(), collect.Window{From: clock(0, 0), To: clock(0, 20)}, sink); err != nil {
		t.Fatal(err)
	}
	if v := sink.metrics()["2026-10-21|"+MetricWAFRuleHour+"|prod-waf|Default_Action|ALLOW|00"]; v != 10 {
		t.Errorf("%v: %v", v, sink.metrics())
	}
}

// 引き直しの上限は 4 つの 15 分で分け合う。1 つの 15 分が、1 時間の分を使い切らない。
func TestEarlyRereadBudget(t *testing.T) {
	var evs []cwlogstest.Event
	for i := 0; i < 3; i++ { // 5 分の中の 1 分ごとに、上限を超える行
		for j := 0; j < MaxRows+1; j++ {
			e := collEv(1, i*5, "BLOCK", "block-example", "POST", "/webhooks/payment", fmt.Sprintf("10.%d.%d.%d", i, j/256, j%256), "", "", 1)
			evs = append(evs, e)
		}
	}
	r := newEarlyRun(t, config.PartsQuarter)
	r.evs = evs
	col, _, err := r.at(clock(1, 20))
	if err != nil {
		t.Fatal(err)
	}
	reread := 0
	for _, u := range col.uses {
		if u.stat.Name == wafBlocks {
			reread = u.stat.RereadMinutes
		}
	}
	// 15 分の全部 (1 度だけ。予算の外) と、予算の 5 分
	if want := int((store.PartQuarter + subHourReread/4).Minutes()); reread == 0 || reread > want {
		t.Errorf("読み直した分: %d, 上限 %d", reread, want)
	}
}

// 守る規則: 部品の行の印がどんな形でも、先に読んだ部品として使うのは今の文の印のある物だけ。切れた長さは 0〜15 分。
func FuzzEarlyParts(f *testing.F) {
	f.Add("x", "10", "900", "1")
	f.Add("", "-1", "1e300", "NaN")
	for _, cut := range []string{"900", "901", "-1", "1e300", "NaN", "+Inf", "x"} {
		f.Add(queryHash("x"), "10", cut, "1")
	}
	f.Fuzz(func(t *testing.T, hash, rows, cut, n string) {
		parts := &memParts{}
		c, _ := hourlyWAF(&testing.T{}, parts, clock(1, 35))
		q := MergedQuery{Name: wafLines, Query: "x"}
		if err := parts.PutPart(t.Context(), c.src.ID, wafLines+earlySuffix, clock(1, 0), 15*time.Minute,
			[]map[string]string{{"lines_total": n}, {earlyHash: hash, partRows: rows, earlyCut: cut}}, 0); err != nil {
			t.Fatal(err)
		}
		got, any, err := c.earlyParts(t.Context(), q, clock(1, 0), clock(2, 0))
		if err != nil || !any || (len(got) == 1) != (hash == queryHash("x")) {
			t.Fatalf("%q: %v %v %v", hash, got, any, err)
		}
		for _, e := range got {
			if e.cut < 0 || e.cut > 15*time.Minute || len(e.rows) != 1 {
				t.Fatalf("%+v", e)
			}
		}
	})
}

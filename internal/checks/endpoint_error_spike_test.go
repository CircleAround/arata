package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// endpoint_error_spike (ADR 0145)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

func errorSpikeCheck() EndpointErrorSpike {
	c := config.DefaultChecks()
	c.EndpointDeniedSpike = deniedSpikeCheck().Config
	c.EndpointDeniedSpike.Groups = append(c.EndpointDeniedSpike.Groups, config.DeniedGroup{Name: "signup", Paths: []string{"/users"}},
		config.DeniedGroup{Name: "payment", Paths: []string{"/payments/**"}})
	c.EndpointErrorSpike.ErrorStatuses = []int{500, 503}
	return EndpointErrorSpike{Config: c.EndpointErrorSpike, Denied: c.EndpointDeniedSpike}
}

type errSeed struct{ metricSeed }

func (m errSeed) put(date, metric, key string, v float64) {
	m.t.Helper()
	if err := m.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: "web", From: record.KindHTTPDenied, Metric: metric, Key: key, Value: v}); err != nil {
		m.t.Fatal(err)
	}
}

func (m errSeed) win(date, g, hm string, n, s, per float64) {
	m.put(date, cwlogs.MetricErrorWindow, g+"|"+hm, n)
	m.put(date, cwlogs.MetricErrorWindowSources, g+"|"+hm, s)
	m.put(date, cwlogs.MetricErrorWindowPerSource, g+"|"+hm, per)
}

// readStatus は [from, to] の日に、ステータス st を数えて B を読んだことにする (10-21 は 9 時まで)。
func (m errSeed) readStatus(st, from, to int) {
	for d := from; d <= to; d++ {
		h := 24.0
		if d == 21 {
			h = 9
		}
		m.put(fmt.Sprintf("2026-10-%02d", d), cwlogs.MetricErrorHours, strconv.Itoa(st), h)
	}
}

func (m errSeed) read(from, to int) {
	m.readStatus(500, from, to)
	m.readStatus(503, from, to)
}

func errObs(t *testing.T, c EndpointErrorSpike, m errSeed) (map[string]Observation, []string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		if _, dup := got[o.Key]; dup {
			t.Fatalf("同じ Key を 2 度: %s", o.Key)
		}
		got[o.Key] = o
	}
	return got, notes
}

func newErrSeed(t *testing.T) errSeed {
	m := errSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	return m
}

const errDay = "2026-10-21"

func TestEndpointErrorSpike(t *testing.T) {
	m := newErrSeed(t)
	for d := 1; d <= 20; d++ {
		m.win(fmt.Sprintf("2026-10-%02d", d), "login", "02:00", 5, 2, 3)
	}
	m.win(errDay, "login", "02:00", 40, 25, 3)
	m.win(errDay, "app_api", "04:00", 500, 1, 500) // 1 つの送り元の再試行 → medium のまま
	m.win(errDay, "nope", "04:00", 999, 99, 9)
	m.put(errDay, cwlogs.MetricDeniedWindow, "signup|05:00", 999) // 拒否の値は読まない
	got, notes := errObs(t, errorSpikeCheck(), m)
	if len(notes) != 0 || len(got) != 2 {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	o := got["web:login|"+errDay]
	if o.Severity != High || fmt.Sprint(o.Data["reasons"]) != "[many_sources volume]" || o.Data["band_count"] != 5.0 || o.Data["count"] != 40.0 || o.Data["sources"] != 25.0 {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	o = got["web:app_api|"+errDay]
	if o.Severity != Medium || o.Data["count"] != 500.0 || o.Data["sources"] != 1.0 || o.Data["max_per_source"] != 500.0 {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	for _, w := range []string{"500 件", "送り元 1 ", "1 つの送り元の最大 500 件"} {
		if !strings.Contains(o.Summary, w) {
			t.Errorf("summary に %q が無い: %s", w, o.Summary)
		}
	}
	// 拒否のチェックは 5xx の値を読まない
	if d, _ := spikeObs(t, deniedSpikeCheck(), spikeSeed(m)); len(d) != 0 {
		t.Fatalf("%v", keysOf(d))
	}
}

// 束の上書き: min_count を書いた束だけ平常帯の 1 の下支えを外す。severity は送り元の数を問わず、書いたとおり。
func TestEndpointErrorSpikeOverrides(t *testing.T) {
	c := errorSpikeCheck()
	c.Config.GroupOverrides = []config.ErrorGroupOverride{{Group: "signup", MinCount: 1, Severity: "high"}, {Group: "login", Severity: "medium"}}
	c.Config.MergeMinGroups = 8
	m := newErrSeed(t)
	m.win(errDay, "signup", "02:00", 1, 1, 1)
	m.win(errDay, "login", "02:00", 90, 60, 2)
	got, _ := errObs(t, c, m)
	if o := got["web:signup|"+errDay]; o.Severity != High || fmt.Sprint(o.Data["reasons"]) != "[volume]" || o.Data["min_count"] != 1.0 {
		t.Fatalf("1 件で high: %+v", o)
	}
	if o := got["web:login|"+errDay]; o.Severity != Medium {
		t.Fatalf("severity: medium の束は送り元が多くても medium: %+v", o)
	}

	// 平常帯が 1 以上なら倍率は効く
	m = newErrSeed(t)
	m.win("2026-10-15", "signup", "02:00", 1, 1, 1)
	m.win("2026-10-15", "signup", "03:00", 1, 1, 1)
	m.win(errDay, "signup", "02:00", 2, 1, 1)
	c.Config.MinBaselineDays = 7
	got, _ = errObs(t, c, m)
	if len(got) != 1 { // 10-15 の 1 件は超えた印が付いて平常帯から外れるので、2 件は鳴る
		t.Fatalf("%v", keysOf(got))
	}

	// 上書きの無い束は、min_count が 1 でも下支えの 3 件が要る
	c = errorSpikeCheck()
	c.Config.MinCount = 1
	m = newErrSeed(t)
	m.win(errDay, "signup", "02:00", 2, 1, 1)
	m.win(errDay, "payment", "02:00", 3, 1, 1)
	got, _ = errObs(t, c, m)
	if keysOf(got) != "web:payment|"+errDay {
		t.Fatalf("%v", keysOf(got))
	}
}

func TestEndpointErrorSpikeNewStatus(t *testing.T) {
	put := func(m errSeed, n float64) {
		m.win(errDay, "login", "02:00", n, 2, 4)
		m.put(errDay, cwlogs.MetricErrorWindowStatus, "login|02:00|503", n)
	}
	m := newErrSeed(t)
	put(m, 5)
	got, _ := errObs(t, errorSpikeCheck(), m)
	o := got["web:login|"+errDay]
	if o.Severity != Medium || fmt.Sprint(o.Data["reasons"]) != "[new_status]" || fmt.Sprint(o.Data["new_statuses"]) != "map[503:5]" || o.Data["sources"] != 2.0 {
		t.Fatalf("%+v", o)
	}
	// 下限の手前
	m = newErrSeed(t)
	put(m, 4)
	if got, _ := errObs(t, errorSpikeCheck(), m); len(got) != 0 {
		t.Fatalf("%v", keysOf(got))
	}
	// 平常帯の日に 1 件でも出ていれば新しくない
	m = newErrSeed(t)
	put(m, 5)
	m.put("2026-10-12", cwlogs.MetricErrorStatus, "login|503", 1)
	if got, _ := errObs(t, errorSpikeCheck(), m); len(got) != 0 {
		t.Fatalf("%v", keysOf(got))
	}
	// 入れた直後: 平常帯の日が足りない間は鳴らさず、注記を出す。拒否を読んだ日 (endpoint_denied_hours) は平常帯の日に数えない
	m = errSeed{metricSeed{newStore(t), t}}
	for d := 1; d <= 21; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), cwlogs.MetricDeniedHours, "", 24)
	}
	m.read(18, 21)
	put(m, 80)
	got, notes := errObs(t, errorSpikeCheck(), m)
	if len(got) != 0 || len(notes) != 2 || !strings.Contains(notes[0]+notes[1], "新しい種類 (503)") || !strings.Contains(notes[0], "あと 4 日") {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	// 後から足したステータスは、足した日から数え直す (ほかのステータスの日がそろっていても、新しい種類にしない)
	m = errSeed{metricSeed{newStore(t), t}}
	m.readStatus(500, 1, 21)
	m.readStatus(503, 19, 21)
	put(m, 6)
	got, notes = errObs(t, errorSpikeCheck(), m)
	if len(got) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "あと 5 日") {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	// 件数の判定は、どれかのステータスを数えて読んだ日で続く
	put(m, 40)
	if got, _ := errObs(t, errorSpikeCheck(), m); fmt.Sprint(got["web:login|"+errDay].Data["reasons"]) != "[volume]" {
		t.Fatalf("%v", keysOf(got))
	}
}

func TestEndpointErrorSpikeMerge(t *testing.T) {
	m := newErrSeed(t)
	m.win(errDay, "login", "01:15", 40, 2, 20) // まとめの窓に続く前の窓 → まとめに入る
	for i, g := range []string{"login", "app_api", "signup"} {
		n := float64(100 * (i + 1))
		m.win(errDay, g, "02:00", n, 5, 50)
	}
	m.win(errDay, "app_api", "02:00", 200, 50, 9) // この束だけ high
	m.win(errDay, "login", "03:00", 45, 3, 20)    // まとめの束の続き → まとめに入る
	m.win(errDay, "payment", "03:00", 60, 4, 20)  // まとめに入らなかった束 → 束ごと
	m.win(errDay, "login", "07:00", 70, 6, 20)    // 離れた窓 → 束ごと
	got, _ := errObs(t, errorSpikeCheck(), m)
	if len(got) != 3 {
		t.Fatalf("%v", keysOf(got))
	}
	o := got["web:*|"+errDay]
	if o.Severity != High || o.Data["count"] != 600.0 || o.Data["sources"] != 50.0 || o.Data["max_per_source"] != 50.0 || o.Data["group"] != "*" ||
		fmt.Sprint(o.Data["hours"]) != "[01:15 02:00 03:00]" || o.Data["window_start"] != "2026-10-21T02:00:00Z" || fmt.Sprint(o.Data["reasons"]) != "[many_sources volume]" {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	var rows []string
	for _, g := range o.Data["groups"].([]map[string]any) {
		rows = append(rows, fmt.Sprint(g["group"], " ", g["severity"], " ", g["count"], " ", g["sources"]))
	}
	if strings.Join(rows, ",") != "app_api high 200 50,login medium 100 5,signup medium 300 5" {
		t.Fatalf("%v", rows)
	}
	for _, w := range []string{"login 100 件・送り元 5", "app_api 200 件・送り元 50", "signup 300 件・送り元 5"} {
		if !strings.Contains(o.Summary, w) {
			t.Errorf("summary に %q が無い: %s", w, o.Summary)
		}
	}
	if fmt.Sprint(got["web:login|"+errDay].Data["hours"]) != "[07:00]" || got["web:payment|"+errDay].Data["count"] != 60.0 {
		t.Fatalf("%v", keysOf(got))
	}

	// 2 つの束ならまとめない
	m = newErrSeed(t)
	m.win(errDay, "login", "02:00", 100, 5, 50)
	m.win(errDay, "signup", "02:00", 100, 5, 50)
	if got, _ := errObs(t, errorSpikeCheck(), m); len(got) != 2 || got["web:*|"+errDay].Key != "" {
		t.Fatalf("%v", keysOf(got))
	}
}

// 日の判定も件数と送り元の数を両方出す。まとめに入った束の日の判定は、まとめの中に入れる。
func TestEndpointErrorSpikeDayTotal(t *testing.T) {
	m := newErrSeed(t)
	day := "2026-10-20"
	m.put(day, cwlogs.MetricErrorDay, "login", 120)
	m.put(day, cwlogs.MetricErrorSourcesDay, "login", 33)
	got, _ := errObs(t, errorSpikeCheck(), m)
	o := got["web:login|"+day]
	if o.Severity != Medium || o.Data["day_count"] != 120.0 || o.Data["day_sources"] != 33.0 || !strings.Contains(o.Summary, "日の件数 120") || !strings.Contains(o.Summary, "日の送り元 33") {
		t.Fatalf("%+v", o)
	}
	for _, g := range []string{"login", "signup", "payment"} {
		m.win(day, g, "02:00", 100, 5, 50)
	}
	got, _ = errObs(t, errorSpikeCheck(), m)
	if keysOf(got) != "web:*|"+day || fmt.Sprint(got["web:*|"+day].Data["reasons"]) != "[day_total volume]" {
		t.Fatalf("%v", keysOf(got))
	}
}

func TestEndpointErrorSpikeTruncated(t *testing.T) {
	m := newErrSeed(t)
	m.win(errDay, "login", "02:00", 40, 3, 20)
	m.put(errDay, cwlogs.MetricErrorTruncated, "", 2)
	got, notes := errObs(t, errorSpikeCheck(), m)
	if o := got["web:login|"+errDay]; o.Data["truncated"] != true || !strings.Contains(o.Summary, "下限") || len(notes) != 1 || !strings.Contains(notes[0], "行の上限") {
		t.Fatalf("%+v %v", o, notes)
	}
}

func TestEndpointErrorSpikeDisabled(t *testing.T) {
	c := errorSpikeCheck()
	if c.Disabled() != "" {
		t.Fatal("書けば判定する")
	}
	c.Config.ErrorStatuses = nil
	if c.Disabled() == "" {
		t.Fatal("error_statuses が無ければ skip")
	}
}

// memMetrics は日の値だけを返すメモリのストア (SQLite を開かずに探索する)。
type memMetrics struct {
	store.Query
	ms []record.Metric
}

func (m *memMetrics) put(date, metric, key string, v float64) {
	m.ms = append(m.ms, record.Metric{Date: date, Source: "web", From: record.KindHTTPDenied, Metric: metric, Key: key, Value: v})
}

func (m *memMetrics) Metrics(_ context.Context, f store.MetricFilter) ([]record.Metric, error) {
	var out []record.Metric
	for _, x := range m.ms {
		if x.Metric == f.Metric && x.Date >= f.From && x.Date <= f.To {
			out = append(out, x)
		}
	}
	return out, nil
}

// FuzzEndpointErrorSpike はストアの日の値 (key と値はログ由来) の規則: 設定に無い束・ステータス・時刻の key は観測を変えない。
// Key は <ソース>:<設定の束か *>|<評価する日かその前の日> だけ。重大度は medium か high。窓があれば件数と送り元の数が必ず両方ある。
func FuzzEndpointErrorSpike(f *testing.F) {
	f.Add("login|02:00", "login|02:00|503", 40.0, 25.0, 6.0)
	f.Add("*|02:00", "login|02:00|404", 40.0, 25.0, 6.0)
	f.Add("login|23:45", "login|23:45|+503", 1e300, -1.0, 5.0)
	f.Add("signup|24:00", "signup|02:00|0503", 1.0, 0.0, 5.0)
	check := errorSpikeCheck()
	names := map[string]bool{"*": true}
	for _, g := range check.Denied.Groups {
		names[g.Name] = true
	}
	f.Fuzz(func(t *testing.T, winKey, statusKey string, n, s, sn float64) {
		if n != n || s != s || sn != sn {
			return // NaN はストアに置けない
		}
		var m memMetrics
		for d := 1; d <= 21; d++ {
			m.put(fmt.Sprintf("2026-10-%02d", d), cwlogs.MetricErrorHours, "500", 9)
			m.put(fmt.Sprintf("2026-10-%02d", d), cwlogs.MetricErrorHours, "503", 9)
		}
		m.put(errDay, cwlogs.MetricErrorWindow, "payment|02:00", 100)
		m.put(errDay, cwlogs.MetricErrorWindowSources, "payment|02:00", 5)
		m.put(errDay, cwlogs.MetricErrorWindow, winKey, n)
		m.put(errDay, cwlogs.MetricErrorWindowSources, winKey, s)
		m.put(errDay, cwlogs.MetricErrorWindowStatus, statusKey, sn)
		obs, _, err := check.EvaluateWithNotes(context.Background(), &m, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			rest, ok := strings.CutPrefix(o.Key, "web:")
			g, day, ok2 := strings.Cut(rest, "|")
			if !ok || !ok2 || !names[g] || (day != errDay && day != "2026-10-20" && day != "2026-10-19") {
				t.Fatalf("Key: %q", o.Key)
			}
			if o.Severity != Medium && o.Severity != High {
				t.Fatalf("重大度: %q", o.Severity)
			}
			if o.Data["window_start"] != nil && (o.Data["count"] == nil || o.Data["sources"] == nil) {
				t.Fatalf("件数と送り元の数: %+v", o.Data)
			}
			if fresh, ok := o.Data["new_statuses"].(map[string]float64); ok {
				for st := range fresh {
					if st != "500" && st != "503" {
						t.Fatalf("新しい種類: %q", st)
					}
				}
			}
		}
		if _, _, okW := parseDeniedWindowKey(errDay, winKey, names); !okW {
			if _, _, _, okS := parseWindowStatusKey(errDay, statusKey, names, check.statuses()); !okS && len(obs) != 1 {
				t.Fatalf("読めない key が観測を変えた: %+v", obs)
			}
		}
	})
}

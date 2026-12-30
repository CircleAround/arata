package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// endpoint_denied_spike (ADR 0112)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

func deniedSpikeCheck() EndpointDeniedSpike {
	c := config.DefaultChecks().EndpointDeniedSpike
	c.Sources = []string{"web"}
	c.Statuses = []int{401, 403, 422}
	c.Groups = []config.DeniedGroup{{Name: "login", Paths: []string{"/users/sign_in"}, Methods: []string{"POST"}}, {Name: "app_api", Paths: []string{"/api/v1/**"}}}
	return EndpointDeniedSpike{Config: c}
}

type spikeSeed struct{ metricSeed }

func (m spikeSeed) put(date, metric, key string, v float64) {
	m.t.Helper()
	if err := m.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: "web", From: record.KindHTTPDenied, Metric: metric, Key: key, Value: v}); err != nil {
		m.t.Fatal(err)
	}
}

// win は束 g の窓 (始まり hm) の件数・送り元の数・1 つの送り元の最大。
func (m spikeSeed) win(date, g, hm string, n, s, per float64) {
	m.put(date, cwlogs.MetricDeniedWindow, g+"|"+hm, n)
	m.put(date, cwlogs.MetricDeniedWindowSources, g+"|"+hm, s)
	m.put(date, cwlogs.MetricDeniedWindowPerSource, g+"|"+hm, per)
}

// read は [from, to] の日に B を読んだことにする (10-21 は 9 時まで)。
func (m spikeSeed) read(from, to int) {
	for d := from; d <= to; d++ {
		h := 24.0
		if d == 21 {
			h = 9
		}
		m.put(fmt.Sprintf("2026-10-%02d", d), cwlogs.MetricDeniedHours, "", h)
	}
}

func spikeObs(t *testing.T, c EndpointDeniedSpike, m spikeSeed) (map[string]Observation, []string) {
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

func TestEndpointDeniedSpike(t *testing.T) {
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	for d := 1; d <= 20; d++ {
		day := fmt.Sprintf("2026-10-%02d", d)
		m.win(day, "login", "02:00", 5, 2, 3) // 平常: 02 時に 5 件・2 送り元
		m.win(day, "login", "03:00", 4, 2, 2)
	}
	day := "2026-10-21"
	m.win(day, "login", "02:00", 40, 25, 3) // 件数と送り元の両方が増えた → high
	m.win(day, "login", "03:00", 35, 3, 20) // 件数だけ → medium (同じ Key の中)
	m.win(day, "app_api", "04:00", 29, 29, 1)
	m.put(day, cwlogs.MetricDeniedStatus, "login|401", 70)
	m.put(day, cwlogs.MetricDeniedStatus, "login|422", 5)
	m.put(day, cwlogs.MetricDeniedTruncated, "", 1)
	m.put(day, "endpoint_denied_window", "nope|05:00", 999) // 設定に無い束は読まない
	m.put(day, "endpoint_denied_window", "login|5:00", 999) // 形の違う key は読まない
	got, notes := spikeObs(t, deniedSpikeCheck(), m)
	if len(notes) != 0 || keysOf(got) != "web:login|2026-10-21" {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	o := got["web:login|2026-10-21"]
	if o.Severity != High || fmt.Sprint(o.Data["reasons"]) != "[many_sources volume]" || fmt.Sprint(o.Data["hours"]) != "[02:00 03:00]" ||
		o.Data["window_start"] != "2026-10-21T02:00:00Z" || o.Data["window_end"] != "2026-10-21T03:00:00Z" || o.Data["count"] != 40.0 || o.Data["sources"] != 25.0 ||
		o.Data["band_count"] != 5.0 || o.Data["band_sources"] != 2.0 || o.Data["band_days"] != 14 || o.Data["max_per_source"] != 3.0 ||
		fmt.Sprint(o.Data["statuses"]) != "map[401:70 422:5]" || o.Data["truncated"] != true || o.Data["group"] != "login" || o.Data["source"] != "web" {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	if !strings.Contains(o.Summary, "login") || strings.Contains(o.Summary, "203.0.113.") {
		t.Fatalf("summary: %s", o.Summary)
	}
}

// 正時をまたぐ窓 (15 分の格子) は、またいだ 2 つの時の平常帯の大きいほうと比べる。
func TestEndpointDeniedSpikeCrossHour(t *testing.T) {
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	for d := 1; d <= 20; d++ {
		m.win(fmt.Sprintf("2026-10-%02d", d), "login", "03:00", 20, 2, 3)
	}
	m.win("2026-10-21", "login", "02:30", 50, 3, 3) // 02 時の帯は 0 だが、03 時の帯 20 × 3 = 60 に届かない
	m.win("2026-10-21", "login", "01:30", 50, 3, 3) // 01 時・02 時の帯は 0 → medium
	got, _ := spikeObs(t, deniedSpikeCheck(), m)
	if o := got["web:login|2026-10-21"]; o.Severity != Medium || fmt.Sprint(o.Data["hours"]) != "[01:30]" {
		t.Fatalf("%+v", o.Data)
	}
}

// 平常帯の日が min_baseline_days に満たない間は判定せず、下限を超える窓があれば注記を出す。
func TestEndpointDeniedSpikeWaiting(t *testing.T) {
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(17, 21)
	m.win("2026-10-21", "login", "02:00", 80, 40, 2)
	got, notes := spikeObs(t, deniedSpikeCheck(), m)
	if len(got) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "あと 3 日") {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
}

// 超えた印のある日の同じ時は、平常帯から外す (繰り返しの攻撃を見落とさない)。印は規則で付け、finding に依らない。
func TestEndpointDeniedSpikeOverMarks(t *testing.T) {
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	for d := 1; d <= 20; d++ {
		m.win(fmt.Sprintf("2026-10-%02d", d), "login", "02:00", 5, 2, 3)
	}
	m.win("2026-10-14", "login", "02:00", 60, 30, 3) // 1 週間前の攻撃。印が付く
	m.win("2026-10-21", "login", "02:00", 40, 25, 3) // 帯に 60 を入れれば鳴らない。外せば high
	got, _ := spikeObs(t, deniedSpikeCheck(), m)
	if o := got["web:login|2026-10-21"]; o.Severity != High || o.Data["band_count"] != 5.0 || o.Data["band_over_days"] != nil {
		t.Fatalf("%+v", o.Data)
	}

	// 印のある日が平常帯の日の半分以上になれば、新しいふだんとして帯に入れる
	for d := 7; d <= 13; d++ {
		m.win(fmt.Sprintf("2026-10-%02d", d), "login", "02:00", 60, 30, 3)
	}
	got, _ = spikeObs(t, deniedSpikeCheck(), m)
	if o, ok := got["web:login|2026-10-21"]; ok {
		t.Fatalf("半分を超えて続く量は帯に吸う: %+v", o.Data)
	}
}

// 日の判定: 読み終えた日の件数が min_day_count 以上かつ中央値の day_factor 倍を超えたら medium (day_total)。
func TestEndpointDeniedSpikeDayTotal(t *testing.T) {
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	for d := 1; d <= 19; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), cwlogs.MetricDeniedDay, "app_api", 40)
	}
	m.put("2026-10-20", cwlogs.MetricDeniedDay, "app_api", 120) // 1 時間あたりは少ないが、1 日じゅう続いた
	m.put("2026-10-21", cwlogs.MetricDeniedDay, "app_api", 500) // 読み終えていない日は日の判定をしない
	got, _ := spikeObs(t, deniedSpikeCheck(), m)
	if keysOf(got) != "web:app_api|2026-10-20" {
		t.Fatalf("%v", keysOf(got))
	}
	o := got["web:app_api|2026-10-20"]
	if o.Severity != Medium || fmt.Sprint(o.Data["reasons"]) != "[day_total]" || o.Data["day_count"] != 120.0 || o.Data["day_median"] != 40.0 {
		t.Fatalf("%+v", o.Data)
	}
}

// 日をまたいで続く超えた窓の一続きは、最初に超えた窓の日の Key に入れる (ADR 0103 の 5 節)。
func TestEndpointDeniedSpikeRunAcrossMidnight(t *testing.T) {
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	m.win("2026-10-20", "login", "23:00", 50, 3, 3)
	m.win("2026-10-21", "login", "00:00", 60, 30, 3)
	got, _ := spikeObs(t, deniedSpikeCheck(), m)
	if keysOf(got) != "web:login|2026-10-20" {
		t.Fatalf("%v", keysOf(got))
	}
	if o := got["web:login|2026-10-20"]; o.Severity != High || fmt.Sprint(o.Data["hours"]) != "[2026-10-21T00:00 23:00]" {
		t.Fatalf("%+v", o.Data)
	}
}

func TestEndpointDeniedSpikeDisabled(t *testing.T) {
	c := EndpointDeniedSpike{Config: config.DefaultChecks().EndpointDeniedSpike}
	if c.Disabled() == "" {
		t.Fatal("束が無ければ skip")
	}
	if deniedSpikeCheck().Disabled() != "" {
		t.Fatal("束があれば判定する")
	}
}

// 窓の key (<束>|<HH:MM>) の解釈は、設定にある束で、時刻が 00:00〜23:59 のものだけを受け、窓の始まりはその日の中に収まる。
func FuzzDeniedWindowKey(f *testing.F) {
	for _, s := range []string{"login|02:00", "login|23:59", "login|24:00", "login|2:00", "nope|02:00", "login|02:00|x", "login|", "|02:00", "LOGIN|02:00", "login|02:60"} {
		f.Add("2026-10-21", s)
	}
	groups := map[string]bool{"login": true, "app_api": true}
	f.Fuzz(func(t *testing.T, date, key string) {
		g, start, ok := parseDeniedWindowKey(date, key, groups)
		if !ok {
			return
		}
		if !groups[g] || !strings.HasPrefix(key, g+"|") {
			t.Fatalf("束が設定に無いか key と違う: %q → %q", key, g)
		}
		if start.Format(record.DateLayout) != date || start.Format("15:04") != key[len(g)+1:] || start.Second() != 0 {
			t.Fatalf("窓の始まりが日と key に合わない: %q %q → %s", date, key, start)
		}
	})
}

// 0 で上書きした窓 (口の設定を変えた後に、前の数え方の値を消した物。ADR 0155) は、値の無い窓と同じ。本物の急増はそのまま high。
func TestEndpointDeniedSpikeZeroedWindows(t *testing.T) {
	day := "2026-10-21"
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	m.win(day, "login", "02:00", 50, 30, 3) // 前の番号で数えた誤った値
	m.put(day, cwlogs.MetricDeniedDay, "login", 600)
	m.put(day, cwlogs.MetricDeniedStatus, "login|401", 600)
	if got, _ := spikeObs(t, deniedSpikeCheck(), m); got["web:login|"+day].Severity != High {
		t.Fatalf("誤った値で high にならない (再現していない): %v", keysOf(got))
	}
	m.win(day, "login", "02:00", 0, 0, 0)
	m.put(day, cwlogs.MetricDeniedDay, "login", 0)
	m.put(day, cwlogs.MetricDeniedStatus, "login|401", 0)
	m.win(day, "app_api", "02:00", 50, 30, 3)
	m.put(day, cwlogs.MetricDeniedStatus, "app_api|401", 50)
	m.put(day, cwlogs.MetricDeniedStatus, "app_api|422", 0)
	got, _ := spikeObs(t, deniedSpikeCheck(), m)
	o := got["web:app_api|"+day]
	if keysOf(got) != "web:app_api|"+day || o.Severity != High || fmt.Sprint(o.Data["statuses"]) != "map[401:50]" {
		t.Fatalf("%v %+v", keysOf(got), o.Data)
	}
}

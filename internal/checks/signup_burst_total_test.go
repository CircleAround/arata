package checks

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// signup_burst.total_surge (登録の全体の急な増え。ADR 0176) の判定。値はすべて架空。2026-10-21 は水曜。

func totalCheck(window string) SignupBurst {
	c := SignupBurst{Config: signupConfig()}
	c.Config.Sources, c.Config.TotalSources = []string{"app"}, []string{"app"}
	c.Config.TotalSurge = &config.SignupSurge{Window: window, Factor: 3, MinCount: 30}
	return c
}

// totalMem は部品の値を持つ偽のストア。
type totalMem struct{ suspensionQuery }

// Metrics は本物のストアと同じく、日の範囲で絞る。
func (m *totalMem) Metrics(ctx context.Context, f store.MetricFilter) ([]record.Metric, error) {
	l, err := m.suspensionQuery.Metrics(ctx, f)
	var out []record.Metric
	for _, x := range l {
		if (f.From == "" || x.Date >= f.From) && (f.To == "" || x.Date <= f.To) {
			out = append(out, x)
		}
	}
	return out, err
}

func newTotalMem() *totalMem {
	return &totalMem{suspensionQuery{metrics: map[string][]record.Metric{}}}
}

func (m *totalMem) put(name, date, key string, v float64) {
	m.metrics[name] = append(m.metrics[name], record.Metric{Date: date, Source: "app", Key: key, Value: v})
}

var totalDay = time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)

// part は、day 日目 (21 が評価する日。0 以下は前の月) の hh 時 mm 分からの部品に n 件。
func (m *totalMem) part(day, hh, mm, length int, n float64, via ...any) {
	date := totalDay.AddDate(0, 0, day-21).Format("2006-01-02")
	key := func(w string) string { return fmt.Sprintf("%s|%02d:%02d|%d", w, hh, mm, length) }
	m.put(cwlogs.MetricSignupOKPart, date, key("*"), n)
	for i := 0; i+1 < len(via); i += 2 {
		m.put(cwlogs.MetricSignupOKPart, date, key(via[i].(string)), float64(via[i+1].(int)))
	}
}

func (m *totalMem) spread(day, hh, mm, length int, ips, top float64) {
	date := totalDay.AddDate(0, 0, day-21).Format("2006-01-02")
	m.put(cwlogs.MetricSignupOKSpread, date, fmt.Sprintf("ips|%02d:%02d|%d", hh, mm, length), ips)
	m.put(cwlogs.MetricSignupOKSpread, date, fmt.Sprintf("top|%02d:%02d|%d", hh, mm, length), top)
}

// history は、days 日前からの全部の時に n(日, 時) 件。
func (m *totalMem) history(days int, n func(day, hh int) float64) {
	for d := 21 - days; d < 21; d++ {
		for h := 0; h < 24; h++ {
			m.part(d, h, 0, 60, n(d, h))
		}
	}
}

func flat(v float64) func(int, int) float64 { return func(int, int) float64 { return v } }

func totalEval(t testing.TB, c SignupBurst, m *totalMem, hours int) (map[string]Observation, string) {
	t.Helper()
	to := totalDay.Add(time.Duration(hours) * time.Hour)
	obs, notes, err := c.EvaluateWithNotes(t.Context(), m, collect.Window{From: to.Add(-time.Hour), To: to}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Observation{}
	for _, o := range obs {
		out[o.Key] = o
	}
	return out, strings.Join(notes, "\n")
}

const totalKey = "total=app|2026-10-21"

func TestSignupTotalSurge(t *testing.T) {
	m := newTotalMem()
	m.history(28, flat(20))
	m.part(21, 0, 0, 60, 60)                             // ちょうど 3 倍 (超えない)
	m.part(21, 1, 0, 60, 61, "form", 40, "-", 21)        // 超える
	m.part(21, 2, 0, 60, 90, "form", 50, "password", 40) // 同じ日の、もっと多い時
	m.part(21, 3, 0, 60, 20)
	m.spread(21, 2, 0, 60, 70, 5)
	obs, notes := totalEval(t, totalCheck("1h"), m, 4)
	o := obs[totalKey]
	if len(obs) != 1 || o.Severity != Medium || notes != "" {
		t.Fatalf("%v\n%s", keysOf(obs), notes)
	}
	d := o.Data
	if fmt.Sprint(d["hours"]) != "[01 02]" || d["count"] != 90.0 || d["baseline"] != 20.0 || d["threshold"] != 60.0 || d["decided_by"] != "factor" || d["window_start"] != "2026-10-21T02:00:00Z" ||
		d["sources_min"] != 70.0 || d["sources_max"] != 70.0 || d["top_source_min"] != 5.0 || fmt.Sprint(d["via"]) != "map[form:{50 0} password:{40 0}]" {
		t.Errorf("%v", d)
	}
	if h := d["by_hour"].(map[string]totalHour)["01"]; h.Days != 14 || h.Weeks != 4 || h.SourcesMax != 0 || h.Via["-"].Count != 21 {
		t.Errorf("%+v", h)
	}
	for _, want := range []string{"平常 20 件の 3 倍", "正規の増えのこともある", "異なる送り元は 70〜70"} {
		if !strings.Contains(o.Summary, want) {
			t.Errorf("要約に %q が無い: %s", want, o.Summary)
		}
	}
	if e := EvidenceOf(o); fmt.Sprint(e.Sets["hours"]) != "[01 02]" || len(e.Levels) != 0 {
		t.Errorf("証拠: %s", e.String())
	}
}

// 平常が 0 に近いソースは、下限だけで決まった事を読めるようにする。
func TestSignupTotalSurgeSmallBaseline(t *testing.T) {
	m := newTotalMem()
	m.history(28, flat(1))
	m.part(21, 0, 0, 60, 29)
	m.part(21, 1, 0, 60, 30)
	obs, _ := totalEval(t, totalCheck("1h"), m, 2)
	o := obs[totalKey]
	if fmt.Sprint(o.Data["hours"]) != "[01]" || o.Data["decided_by"] != "min_count" || o.Data["threshold"] != 30.0 || !strings.Contains(o.Summary, "倍率でなく下限 30 件だけで決まった") {
		t.Errorf("%s\n%v", o.Summary, o.Data)
	}
}

// 15 分の部品では、正時をまたぐ窓も数える。異なる送り元の数は、部品ごとの最大 (少なくとも) と和 (多くても)。
func TestSignupTotalSurgeSlidesAndSpread(t *testing.T) {
	m := newTotalMem()
	m.history(28, flat(8)) // 前は 1 時間の部品だった日
	for q := 0; q < 16; q++ {
		n := 2.0
		if q == 6 || q == 7 || q == 8 { // 01:30〜02:15 に 45 件
			n = 15
		}
		m.part(21, q/4, q%4*15, 15, n)
		m.spread(21, q/4, q%4*15, 15, n, 1)
	}
	obs, notes := totalEval(t, totalCheck("1h"), m, 4)
	// 部品を 15 分に変えたばかりの時は、正時に始まる窓だけを比べられる
	if fmt.Sprint(obs[totalKey].Data["window_start"]) != "2026-10-21T01:00:00Z" || !strings.Contains(notes, "平常に使える日が 7 日に満たない窓 9 個") {
		t.Errorf("%v\n%s", obs[totalKey].Data, notes)
	}
	m = newTotalMem()
	for d := -7; d < 21; d++ {
		for q := 0; q < 96; q++ {
			m.part(d, q/4, q%4*15, 15, 2)
		}
	}
	for q := 0; q < 16; q++ {
		n := 2.0
		if q == 6 || q == 7 || q == 8 {
			n = 15
		}
		m.part(21, q/4, q%4*15, 15, n)
		m.spread(21, q/4, q%4*15, 15, n, 1)
	}
	obs, notes = totalEval(t, totalCheck("1h"), m, 4)
	d := obs[totalKey].Data
	if fmt.Sprint(d["hours"]) != "[01]" || d["count"] != 34.0 || d["window_start"] != "2026-10-21T01:00:00Z" || d["sources_min"] != 15.0 || d["sources_max"] != 34.0 || d["top_source_min"] != 1.0 || notes != "" {
		t.Errorf("%v\n%s", d, notes)
	}
}

// 週末だけ多いサービスの週末では鳴らない (同じ曜日の中央値のほうが大きい)。2 週に満たない間は、同じ曜日の平常を使わない。
func TestSignupTotalSurgeWeekday(t *testing.T) {
	wed := func(day, _ int) float64 { // 評価する日と同じ曜日だけ多い
		if (21-day)%7 == 0 {
			return 100
		}
		return 10
	}
	for _, x := range []struct {
		days  int
		rings bool
	}{{28, false}, {14, false}, {13, true}} {
		m := newTotalMem()
		m.history(x.days, wed)
		m.part(21, 0, 0, 60, 110)
		obs, _ := totalEval(t, totalCheck("1h"), m, 1)
		if _, ok := obs[totalKey]; ok != x.rings {
			t.Errorf("%d 日の記録: %v", x.days, ok)
		}
	}
}

// 引き受ける事 (ADR 0176): 同じ大きさの増えが毎日続くと、8 日目から鳴らない (記録が 7 日しか無くても同じ)。大きさは関係しない。
func TestSignupTotalSurgeAbsorbs(t *testing.T) {
	for _, x := range []struct{ history, rings int }{{28, 7}, {7, 7}} {
		for _, size := range []float64{70, 2000} {
			got := 0
			for day := 1; day <= 12; day++ {
				m := newTotalMem()
				m.history(x.history+day-1, func(d, _ int) float64 {
					if 21-d < day {
						return size
					}
					return 20
				})
				m.part(21, 0, 0, 60, size)
				if obs, _ := totalEval(t, totalCheck("1h"), m, 1); obs[totalKey].Key == "" {
					break
				}
				got = day
			}
			if got != x.rings {
				t.Errorf("記録 %d 日・%v 件: %d 日目まで鳴った, want %d", x.history, size, got, x.rings)
			}
		}
	}
}

// 読んでいない・切れた・日の足りない時は「分からない」と出す。切れた窓は、超えていれば知らせ、平常には使わない。
func TestSignupTotalSurgeGaps(t *testing.T) {
	c := totalCheck("2h")
	m := newTotalMem()
	if _, notes := totalEval(t, c, m, 3); !strings.Contains(notes, "読んだ部品が無い") {
		t.Errorf("%s", notes)
	}
	m.history(6, flat(1))
	for h := 0; h < 8; h++ {
		if h != 3 {
			m.part(21, h, 0, 60, 100)
		}
	}
	obs, notes := totalEval(t, c, m, 8)
	if len(obs) != 0 || !strings.Contains(notes, "の 03 時 (UTC) に読んでいない部品がある") || !strings.Contains(notes, "満たない窓 5 個を判定していない (いちばん少ない窓で 6 日。あと 1 日)") {
		t.Errorf("%v\n%s", keysOf(obs), notes)
	}
	m = newTotalMem()
	m.history(28, flat(1))
	for d := 7; d < 20; d++ { // 切れた日の大きな数は、平常に使わない
		m.part(d, 0, 0, 60, 900)
		m.part(d, 0, 0, 60, 900, "!", 1)
	}
	m.part(21, 0, 0, 60, 90, "!", 1)
	m.part(21, 1, 0, 60, 1)
	c = totalCheck("1h")
	if obs, notes = totalEval(t, c, m, 2); len(obs) != 0 || !strings.Contains(notes, "いちばん少ない窓で 1 日") {
		t.Errorf("%v\n%s", keysOf(obs), notes)
	}
	m = newTotalMem()
	m.history(28, flat(1))
	m.part(21, 0, 0, 60, 90, "!", 1)
	if obs, _ = totalEval(t, c, m, 1); obs[totalKey].Data["truncated"] != true || !strings.Contains(obs[totalKey].Summary, "少なくとも") {
		t.Errorf("%v", obs[totalKey])
	}
}

// 前の日の終わりの窓は、次の日の部品を読んだ回で決まり、始まりの日の Key に入る。
func TestSignupTotalSurgeAcrossMidnight(t *testing.T) {
	m := newTotalMem()
	m.history(29, func(d, h int) float64 {
		if d == 20 && h == 23 {
			return 40
		}
		return 1
	})
	c := totalCheck("2h")
	c.Config.TotalSurge.MinCount = 70
	m.part(21, 0, 0, 60, 40)
	obs, _ := totalEval(t, c, m, 1)
	if keysOf(obs) != "total=app|2026-10-20" || fmt.Sprint(obs["total=app|2026-10-20"].Data["hours"]) != "[23]" {
		t.Errorf("%v", keysOf(obs))
	}
	// 後から前の日だけを評価し直しても、次の日の部品まで読む
	if obs, _ = totalEval(t, c, m, 0); keysOf(obs) != "total=app|2026-10-20" {
		t.Errorf("前の日だけ: %v", keysOf(obs))
	}
}

// 読む単位を変えた日: 同じ時に 1 時間と 15 分の部品があっても、2 度数えない。散り具合の欠けた部品のある窓は、送り元の数を出さない。
// 注記は、この回の日の分だけ (前の日の分をくり返さない)。
func TestSignupTotalSurgeMixedParts(t *testing.T) {
	m := newTotalMem()
	m.history(28, flat(1))
	m.part(21, 0, 0, 60, 20)
	for q := 0; q < 4; q++ {
		m.part(21, 0, q*15, 15, 5)
	}
	m.part(21, 1, 0, 60, 45)
	m.part(21, 2, 0, 60, 45)
	m.spread(21, 1, 0, 60, 40, 2)
	obs, notes := totalEval(t, totalCheck("1h"), m, 3)
	if fmt.Sprint(obs[totalKey].Data["hours"]) != "[01 02]" || notes != "" {
		t.Errorf("%v\n%s", obs[totalKey].Data, notes)
	}
	c := totalCheck("2h")
	c.Config.TotalSurge.MinCount = 90
	obs, _ = totalEval(t, c, m, 3)
	if d := obs[totalKey].Data; d["count"] != 90.0 || d["sources_max"] != nil || strings.Contains(obs[totalKey].Summary, "異なる送り元") {
		t.Errorf("散り具合の欠けた部品: %v", d)
	}
	if _, notes = totalEval(t, totalCheck("1h"), newTotalMem(), 3); strings.Count(notes, "読んだ部品が無い") != 1 || !strings.Contains(notes, "2026-10-21") {
		t.Errorf("注記: %s", notes)
	}
}

// 方法の偏りと同じ日に出た時は、2 件のまま、互いに Key で指す。時を足しても残る。
func TestSignupTotalSurgeRelated(t *testing.T) {
	m := newTotalMem()
	m.history(28, flat(1))
	for d := 7; d <= 21; d++ {
		m.put(cwlogs.MetricSignupHours, fmt.Sprintf("2026-10-%02d", d), "", 24)
	}
	m.put(cwlogs.MetricSignupViaHour, "2026-10-21", "form|00", 90)
	m.part(21, 0, 0, 60, 90, "form", 90)
	obs, _ := totalEval(t, totalCheck("1h"), m, 1)
	const via = "via=form|2026-10-21"
	if keysOf(obs) != totalKey+","+via || fmt.Sprint(obs[totalKey].Data["related_findings"]) != "["+via+"]" || fmt.Sprint(obs[via].Data["related_findings"]) != "["+totalKey+"]" {
		t.Errorf("%v %v", keysOf(obs), obs[totalKey].Data)
	}
}

// 守る規則: 乱数の日の値 (壊れた key も混ぜる) で、全体の増えの指摘は、Key が `total=<ソース>|<日>`、どの時も数が下限以上で平常の倍率を超え、
// 送り元の「少なくとも」は「多くても」以下。国外の数は、数か理由のどちらか 1 つで、足せば窓の数以上、割合は 0〜1。部品が後から増えても、前に超えた時は消えない。
func checkTotalRules(t *testing.T, seed int64, key string, value float64, window uint8) {
	r := rand.New(rand.NewSource(seed))
	c := surgeOriginCheck(t, fmt.Sprintf("%dh", 1+window%5))
	m := newTotalMem()
	for d := -7; d < 21; d++ {
		for h := 0; h < 24; h++ {
			if r.Intn(20) > 0 {
				m.part(d, h, 0, 60, float64(r.Intn(12)))
			}
		}
	}
	for _, name := range []string{cwlogs.MetricSignupOKPart, cwlogs.MetricSignupOKSpread, cwlogs.MetricSignupIDs, cwlogs.MetricSignupIDsDropped} {
		m.put(name, "2026-10-21", key, value)
	}
	before := map[string]bool{}
	for h := 0; h < 12; h++ {
		n := float64(r.Intn(60))
		m.part(21, h, 0, 60, n, "form", int(n))
		m.ids(signupAt(21, h, r.Intn(60)), r.Intn(int(n)+1), []string{"192.0.2.9", "198.51.100.9", "10.64.0.9"}[r.Intn(3)])
		if n > 0 {
			m.spread(21, h, 0, 60, 1+float64(r.Intn(int(n))), 1)
		}
		obs, _ := totalEval(t, c, m, h+1)
		now := map[string]bool{}
		for k, o := range obs {
			if !strings.HasPrefix(k, "total=app|2026-10-2") || o.Severity != Medium {
				t.Fatalf("%s %s", k, o.Severity)
			}
			for hh, x := range o.Data["by_hour"].(map[string]totalHour) {
				if !validHour(hh) || !validTotalHour(x) || x.Count < 30 || !(x.Count > x.Baseline*3) || x.SourcesMin > x.SourcesMax || x.Days < 7 || x.Weeks == 1 {
					t.Fatalf("%s %s: %+v", k, hh, x)
				}
				if (x.Origin == nil) == (x.OriginUnknown == "") {
					t.Fatalf("%s %s: 国外の数と理由のどちらか 1 つ: %+v", k, hh, x)
				}
				if g := x.Origin; g != nil && !(g.Foreign >= 0 && g.Domestic >= 0 && g.Unknown >= 0 && g.Foreign+g.Domestic > 0 && g.Foreign+g.Domestic+g.Unknown >= x.Count && g.Share >= 0 && g.Share <= 1) {
					t.Fatalf("%s %s: %+v", k, hh, g)
				}
				now[k+hh] = true
			}
		}
		if key == "" {
			for k := range before {
				if !now[k] {
					t.Fatalf("%d 時: 前に超えた %s が消えた", h, k)
				}
			}
		}
		before = now
	}
}

func TestSignupTotalRules(t *testing.T) {
	for seed := int64(1); seed <= 40; seed++ {
		checkTotalRules(t, seed, "", 0, uint8(seed))
	}
}

func FuzzSignupTotalRules(f *testing.F) {
	f.Add(int64(1), "", 0.0, uint8(0))
	f.Add(int64(2), "x|y|03:00|60", 1e300, uint8(1))
	f.Add(int64(3), "ips|03:00|60", math.Inf(1), uint8(2))
	f.Add(int64(5), "user:42|192.0.2.9", 1792548000.0, uint8(0))
	f.Add(int64(4), "*|03:00|15", -5.0, uint8(3))
	f.Fuzz(func(t *testing.T, seed int64, key string, value float64, window uint8) {
		checkTotalRules(t, seed, key, value, window)
	})
}

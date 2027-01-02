package checks

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// action_surge (ADR 0170) の判定。値はすべて架空。

// surgeAt は 2026-10-<day> hh:mm:ss.mmm (UTC) のミリ秒。
func surgeAt(day, hh, mm, ss, ms int) int64 {
	return time.Date(2026, 10, day, hh, mm, ss, ms*int(time.Millisecond), time.UTC).UnixMilli()
}

func surgeDate(day int) string {
	return time.Date(2026, 10, day, 0, 0, 0, 0, time.UTC).Format(record.DateLayout)
}

// surgePoint は、時刻のちょうど分かる 1 件。
func surgePoint(user int, at int64) cwlogs.SurgeCell {
	p := cwlogs.SurgeSpan{From: at, To: at}
	return cwlogs.SurgeCell{User: fmt.Sprintf("user:%d", user), Sure: []cwlogs.SurgeSpan{p}, Possible: p, N: 1}
}

// surgeCrowd は、利用者 from〜to が at から step ミリ秒おきに 1 回ずつ。
func surgeCrowd(from, to int, at, step int64) (out []cwlogs.SurgeCell) {
	for u := from; u <= to; u++ {
		out = append(out, surgePoint(u, at+int64(u-from)*step))
	}
	return out
}

func surgeJoin(l ...[]cwlogs.SurgeCell) (out []cwlogs.SurgeCell) {
	for _, x := range l {
		out = append(out, x...)
	}
	return out
}

// surgeDays は、日 1〜31 のそれぞれを判定して、出た Key の日を並べる。
func surgeDays(cells []cwlogs.SurgeCell, w time.Duration, line func(string) int) (out []string, hits map[string]*surgeHit) {
	hits = map[string]*surgeHit{}
	for d := 1; d <= 31; d++ {
		if h, _ := judgeSurge(cells, w, surgeDate(d), line); h != nil {
			out = append(out, fmt.Sprint(d))
			hits[fmt.Sprint(d)] = h
		}
	}
	return out, hits
}

func flatLine(n int) func(string) int { return func(string) int { return n } }

const surgeMin = int64(60_000)

func TestJudgeSurge(t *testing.T) {
	at := surgeAt(21, 5, 0, 0, 0)
	for _, x := range []struct {
		name  string
		cells []cwlogs.SurgeCell
		w     time.Duration
		want  string
	}{
		{"線に届く", surgeCrowd(1, 5, at, surgeMin), time.Hour, "21"},
		{"1 人足りない", surgeCrowd(1, 4, at, surgeMin), time.Hour, ""},
		{"同じ人が何度も", surgeJoin(surgeCrowd(1, 4, at, surgeMin), surgeCrowd(1, 4, at+9, surgeMin), surgeCrowd(1, 4, at+99, surgeMin)), time.Hour, ""},
		{"窓の境のちょうど外", append(surgeCrowd(1, 4, at, 0), surgePoint(5, at+60*surgeMin)), time.Hour, ""},
		{"窓の境の 1 ミリ秒内", append(surgeCrowd(1, 4, at, 0), surgePoint(5, at+60*surgeMin-1)), time.Hour, "21"},
		{"日をまたぐ窓は、届いた日の Key", append(surgeCrowd(1, 4, surgeAt(20, 23, 50, 0, 0), 0), surgePoint(5, surgeAt(21, 0, 0, 0, 0))), time.Hour, "21"},
		{"24 時間の窓", surgeCrowd(1, 5, at, 300*surgeMin), 24 * time.Hour, "22"},
		{"次の日にまだ居るだけ", surgeJoin(surgeCrowd(1, 9, at, surgeMin), surgeCrowd(1, 9, at+12*60*surgeMin, surgeMin), surgeCrowd(1, 9, at+24*60*surgeMin, surgeMin)), 24 * time.Hour, "21"},
		{"次の日に新しい人が線に届く", surgeJoin(surgeCrowd(1, 9, at, surgeMin), surgeCrowd(11, 15, at+20*60*surgeMin, surgeMin)), 24 * time.Hour, "21 22"},
		{"次の日の新しい人が 1 人足りない", surgeJoin(surgeCrowd(1, 9, at, surgeMin), surgeCrowd(11, 14, at+20*60*surgeMin, surgeMin)), 24 * time.Hour, "21"},
		{"静かになった後の、同じ人の新しい山", surgeJoin(surgeCrowd(1, 9, at, surgeMin), surgeCrowd(1, 9, at+24*60*surgeMin, surgeMin)), time.Hour, "21 22"},
	} {
		got, hits := surgeDays(x.cells, x.w, flatLine(5))
		if strings.Join(got, " ") != x.want {
			t.Errorf("%s: Key の日 %v, want %s", x.name, got, x.want)
		}
		for d, h := range hits {
			if len(h.users) != h.peak || h.peak < 5 || h.possible != h.peak || len(h.crossed) == 0 {
				t.Errorf("%s: %s の中身 %+v", x.name, d, h)
			}
		}
	}
}

// 見つけた形 1: 24 時間の窓で、前の日の 10 人から 1 人が出て 9 人になり、次の日に 1 人来てまた 10 人に戻っても、2 件目は出さない。
func TestJudgeSurgeDipAndReturn(t *testing.T) {
	at := surgeAt(21, 20, 0, 0, 0)
	cells := append(surgeCrowd(1, 9, at, 0), surgePoint(10, at-10*60*surgeMin), surgePoint(11, at+18*60*surgeMin))
	if got, _ := surgeDays(cells, 24*time.Hour, flatLine(10)); strings.Join(got, " ") != "21" {
		t.Errorf("Key の日 %v (前の日の 9 人が窓に残っているだけ)", got)
	}
}

// 見つけた形 2: 日が替わって線だけが下がっても、00 時過ぎの 1 人では出さない。その日の人だけで、その日の線に届けば出す。
func TestJudgeSurgeLineDropsAtMidnight(t *testing.T) {
	line := func(d string) int {
		if d <= surgeDate(20) {
			return 15
		}
		return 10
	}
	night := surgeCrowd(1, 12, surgeAt(20, 23, 40, 0, 0), 1000)
	if got, _ := surgeDays(append(night, surgePoint(1, surgeAt(21, 0, 5, 0, 0))), time.Hour, line); len(got) != 0 {
		t.Errorf("線が下がっただけで出た: %v", got)
	}
	got, hits := surgeDays(append(night, surgeCrowd(21, 30, surgeAt(21, 0, 5, 0, 0), 1000)...), time.Hour, line)
	if strings.Join(got, " ") != "21" || hits["21"].line != 15 || hits["21"].crossed[0] != surgeAt(21, 0, 5, 2, 0) {
		t.Errorf("両方の日の人で高いほうの線に届いた時: %v %+v", got, hits["21"])
	}
	// 始まった続きの線は、次の日に平常帯が下がっても動かさない。同じ人のままなら、線の間の人数に減っても 2 件目にならない
	day := surgeJoin(surgeCrowd(1, 16, surgeAt(20, 22, 0, 0, 0), 0), surgeCrowd(1, 12, surgeAt(21, 10, 0, 0, 0), 1000), surgeCrowd(1, 12, surgeAt(21, 23, 30, 0, 0), 1000))
	if got, _ := surgeDays(day, 24*time.Hour, line); strings.Join(got, " ") != "20" {
		t.Errorf("線だけが下がった日に、同じ人で 2 件目: %v", got)
	}
}

// 見つけた形 3: 7 日より長く続いても、D の答えは D の 7 日前からの要求だけで決まり (どの回が、どれだけ前から読んでも同じ)、続きの 2 件目も止まらない。
func TestJudgeSurgeLongRun(t *testing.T) {
	var cells []cwlogs.SurgeCell
	for d := 1; d <= 20; d++ {
		for h := 0; h < 24; h += 6 {
			cells = append(cells, surgeCrowd(1, 6, surgeAt(d, h, 0, 0, 0), 1000)...) // 同じ 6 人が続ける
		}
		cells = append(cells, surgeCrowd(100+3*d, 102+3*d, surgeAt(d, 9, 0, 0, 0)-int64(d)*surgeMin, 1000)...) // 毎日 3 人ずつ新しい人 (前の日の人がまだ窓に居る)
	}
	for d := 1; d <= 20; d++ {
		want, _ := judgeSurge(cells, 24*time.Hour, surgeDate(d), flatLine(5))
		var near []cwlogs.SurgeCell
		for _, c := range cells {
			if c.Possible.From >= surgeAt(d-7, 0, 0, 0, 0) {
				near = append(near, c)
			}
		}
		got, _ := judgeSurge(near, 24*time.Hour, surgeDate(d), flatLine(5))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%d 日: 読む範囲で答えが変わった\n%+v\n%+v", d, got, want)
		}
	}
	// 2 日分の新しい人 (3 人 + 3 人) が積み上がって線に届けば、2 件目になる
	got, _ := surgeDays(cells, 24*time.Hour, flatLine(5))
	last := 1
	for _, x := range got {
		d := 0
		fmt.Sscan(x, &d)
		if d-last > 3 {
			t.Errorf("続きの 2 件目が %d 日から %d 日まで出ない: %v", last, d, got)
		}
		last = d
	}
	if last < 18 || len(got) > 14 {
		t.Errorf("Key の日: %v", got)
	}
	// 7 日より前に居た人は、新しい人に数えることがある: 1 日だけ来た 5 人が、9 日後にまた来る
	old := surgeJoin(surgeCrowd(51, 55, surgeAt(3, 9, 0, 0, 0), 1000), surgeCrowd(51, 55, surgeAt(12, 9, 0, 0, 0), 1000))
	for d := 1; d <= 14; d++ {
		for h := 0; h < 24; h += 6 {
			old = append(old, surgeCrowd(1, 6, surgeAt(d, h, 0, 0, 0), 1000)...)
		}
	}
	if h, _ := judgeSurge(old, 24*time.Hour, surgeDate(12), flatLine(5)); h == nil || !h.continuation || h.peak != 5 {
		t.Errorf("9 日ぶりの人: %+v", h)
	}
}

// 前の日の部品が遅れて届いた時: 前の日と次の日を作り直す。同じ Key は 2 度出ない。次の日の Key は、前の日の続きだったと分かれば観測されなくなる。
func TestJudgeSurgeLatePart(t *testing.T) {
	today := surgeCrowd(1, 6, surgeAt(21, 8, 0, 0, 0), 1000)
	late := surgeCrowd(1, 6, surgeAt(20, 15, 0, 0, 0), 1000)
	before, _ := surgeDays(today, 24*time.Hour, flatLine(5))
	after, _ := surgeDays(append(late, today...), 24*time.Hour, flatLine(5))
	if fmt.Sprint(before, after) != "[21] [20]" {
		t.Errorf("届く前 %v、届いた後 %v", before, after)
	}
}

// 同じ日に下回ってまた届いた分は、同じ Key の届いた時刻に足す。同じ人だけがくり返す間は、2 件目が出ない。
func TestJudgeSurgeCrossings(t *testing.T) {
	cells := surgeJoin(surgeCrowd(1, 5, surgeAt(21, 5, 0, 0, 0), 0), surgeCrowd(11, 15, surgeAt(21, 9, 0, 0, 0), 0))
	_, hits := surgeDays(cells, time.Hour, flatLine(5))
	if h := hits["21"]; h == nil || !reflect.DeepEqual(h.crossed, []int64{surgeAt(21, 5, 0, 0, 0), surgeAt(21, 9, 0, 0, 0)}) {
		t.Errorf("%+v", h)
	}
	var same []cwlogs.SurgeCell
	for d := 20; d <= 24; d++ {
		for h := 0; h < 24; h++ {
			same = append(same, surgeCrowd(1, 8, surgeAt(d, h, 0, 0, 0), 1000)...)
		}
	}
	got, hits := surgeDays(same, 2*time.Hour, flatLine(5))
	if strings.Join(got, " ") != "20" || hits["20"].repeat != 8 {
		t.Errorf("同じ人だけ: %v %+v", got, hits["20"])
	}
}

// 幅しか分からない行: 窓に全部入る幅だけを数え、届いたかもしれないだけなら「分からない」。
func TestJudgeSurgeUnknown(t *testing.T) {
	wide := func(u int, sure bool) cwlogs.SurgeCell {
		p := cwlogs.SurgeSpan{From: surgeAt(21, 5, 0, 0, 0), To: surgeAt(21, 5, 50, 0, 0)}
		c := cwlogs.SurgeCell{User: fmt.Sprintf("user:%d", u), Possible: p}
		if sure {
			c.Sure, c.N = []cwlogs.SurgeSpan{p}, 1
		}
		return c
	}
	var sure, maybe []cwlogs.SurgeCell
	for u := 1; u <= 5; u++ {
		sure, maybe = append(sure, wide(u, true)), append(maybe, wide(u, u != 5))
	}
	if h, unknown := judgeSurge(sure, time.Hour, surgeDate(21), flatLine(5)); h == nil || unknown || h.repeat != 0 {
		t.Errorf("窓に全部入る幅: %+v %v", h, unknown)
	}
	if h, unknown := judgeSurge(sure, 30*time.Minute, surgeDate(21), flatLine(5)); h != nil || !unknown {
		t.Errorf("窓より長い幅: %+v %v", h, unknown)
	}
	if h, unknown := judgeSurge(maybe, time.Hour, surgeDate(21), flatLine(5)); h != nil || !unknown {
		t.Errorf("通ったか分からない人: %+v %v", h, unknown)
	}
}

func surgeConfig(window time.Duration) config.ActionSurge {
	return config.ActionSurge{Sources: []string{"web"}, BaselineDays: 6, MinBaselineDays: 3,
		Rows: []config.ActionSurgeLine{{Name: "close", Window: window, MinUsers: 5, Factor: 2, Severity: "high", Sig: "ab12"}}}
}

// 平常帯: 届くまでは min_users だけ。線を超えた日は外し、半分以上なら新しいふだん。半分の決まりも、日数が届いてから。
func TestSurgeBand(t *testing.T) {
	c := surgeConfig(time.Hour)
	for _, x := range []struct {
		name  string
		peaks []float64 // 20 日から前へ。-1 は読んでいない日
		want  int
	}{
		{"無い", nil, 5},
		{"2 日だけ (まだ使わない)", []float64{30, 30}, 5},
		{"ふだんの多い操作", []float64{30, 30, 30, 30}, 61},
		{"少ない操作は min_users", []float64{1, 0, 2, 1}, 5},
		{"1 日だけの山は外す", []float64{2, 40, 3, 2, 3, 3}, 7},
		{"読んでいない日は数えない", []float64{30, -1, -1, 30}, 5},
		{"0 の日も読んだ日", []float64{0, 0, 0}, 5},
	} {
		peaks := map[string]float64{}
		for i, v := range x.peaks {
			if v >= 0 {
				peaks[surgeDate(20-i)] = v
			}
		}
		if got := surgeLine(c, c.Rows[0], bandOf(c, c.Rows[0], peaks, surgeDate(21))); got != x.want {
			t.Errorf("%s: 線 %d, want %d", x.name, got, x.want)
		}
	}
}

// memSurge は、日の値だけを返すストア。
type memSurge struct{ onlyMetrics }

// put は値を 1 つ足す。
func (m *memSurge) put(date, metric, key string, v float64) {
	m.ms = append(m.ms, record.Metric{Date: date, Source: "web", From: record.KindHTTPUserActivity, Metric: metric, Key: key, Value: v})
}

// person は、利用者 user の、時 hh の部品の分 mm ちょうどの 1 件。
func (m *memSurge) person(date string, user, hh, mm int) {
	ms := mm * 60_000
	m.put(date, cwlogs.MetricActionSurgeOp, fmt.Sprintf("close|ab12|user:%d|%02d:00|60|%d-%d||%d-%d", user, hh, ms, ms, ms, ms), 1)
}

func (m *memSurge) read(date string, cut ...int) {
	for h := 0; h < 24; h++ {
		v := 0.0
		for _, c := range cut {
			if c == h {
				v = 1
			}
		}
		m.put(date, cwlogs.MetricActionSurgeRead, fmt.Sprintf("%02d:00|60", h), v)
	}
}

func surgeWindow(day, hh int) collect.Window {
	to := time.Date(2026, 10, day, hh, 0, 0, 0, time.UTC)
	return collect.Window{From: to.Add(-time.Hour), To: to}
}

func TestActionSurgeEvaluate(t *testing.T) {
	c := ActionSurge{Config: surgeConfig(time.Hour)}
	c.Config.ExemptUsers = []config.UserExempt{{User: "user:99", Reason: "batch", Expires: "2026-10-21"}}
	q := &memSurge{}
	for d := 14; d <= 20; d++ {
		q.put(surgeDate(d), cwlogs.MetricActionSurgePeak, "close|60m|ab12", 2)
		q.put(surgeDate(d), cwlogs.MetricActionSurgePeak, "close|30m|ab12", 50) // 窓の違う値
		q.put(surgeDate(d), cwlogs.MetricActionSurgePeak, "close|60m|ffff", 50) // 口の中身の違う値
		q.read(surgeDate(d))
	}
	q.read(surgeDate(21), 7)
	for u := 1; u <= 6; u++ {
		q.person(surgeDate(21), u, 5, 10+u)
	}
	q.person(surgeDate(21), 99, 5, 3)
	eval := func(w collect.Window) ([]Observation, string) {
		t.Helper()
		obs, notes, err := c.EvaluateWithNotes(context.Background(), q, w, nil)
		if err != nil {
			t.Fatal(err)
		}
		return obs, strings.Join(notes, "\n")
	}
	obs, notes := eval(surgeWindow(21, 6))
	if len(obs) != 1 || obs[0].Key != "web|close|2026-10-21" || obs[0].Severity != High {
		t.Fatalf("%+v", obs)
	}
	d := obs[0].Data
	if d["users_min"] != 6 || d["users_max"] != 6 || d["line"] != 5 || d["exempt_users"] != 1 || d["repeat_users"] != 0 || d["lower_bound"] != true ||
		!reflect.DeepEqual(d["crossed_at"], []string{"2026-10-21T05:15:00Z"}) || !reflect.DeepEqual(d["baseline"], map[string]any{"days": 6, "max_users": 2.0, "over_days": 0}) {
		t.Errorf("data: %+v", d)
	}
	for _, want := range []string{"exempt_users の 1 人", "07:00 からの部品は行の上限で切れた"} {
		if !strings.Contains(notes, want) {
			t.Errorf("注記に %q が無い:\n%s", want, notes)
		}
	}
	// 次の日の回でも、前の日の同じ Key が同じ中身で出る
	q.read(surgeDate(22))
	if again, _ := eval(surgeWindow(22, 3)); len(again) != 1 || !reflect.DeepEqual(again[0].Data, d) || obs[0].Fingerprint != again[0].Fingerprint {
		t.Errorf("次の日の回: %+v", again)
	}
	// 平常帯が無ければ min_users だけで出し、残りの日数を data に出す。上限で落とした数も注記する
	q.ms = append([]record.Metric(nil), q.ms[len(q.ms)-24-7-24:]...)
	q.put(surgeDate(21), cwlogs.MetricActionSurgeCut, "close|ab12", 7)
	obs, notes = eval(surgeWindow(21, 6))
	if len(obs) != 1 || !reflect.DeepEqual(obs[0].Data["baseline"], map[string]any{"days": 0, "none": true, "days_left": 3}) || !strings.Contains(obs[0].Summary, "平常帯なし (あと 3 日)") {
		t.Errorf("平常帯の無い日: %+v", obs)
	}
	if !strings.Contains(notes, "遅いほうの 7 組を残していない") {
		t.Errorf("落とした数の注記が無い: %s", notes)
	}
	// 読んだ部品が無い: 0 件と言わない
	q.ms = nil
	if obs, notes = eval(surgeWindow(21, 6)); len(obs) != 0 || !strings.Contains(notes, "読んだ部品が無い") {
		t.Errorf("材料が無い: %+v %s", obs, notes)
	}
	// 設定に無い・窓が空
	if obs, notes, err := (ActionSurge{}).EvaluateWithNotes(context.Background(), q, surgeWindow(21, 6), nil); obs != nil || notes != nil || err != nil || (ActionSurge{}).Disabled() == "" {
		t.Error("sources が無いのに判定した")
	}
}

// 線に届いた時刻は、最初の 1 個と、新しいほうの 19 個を残す。21 回目からも、片付けた後の新しい証拠になる。
func TestActionSurgeManyCrossings(t *testing.T) {
	c := ActionSurge{Config: surgeConfig(15 * time.Minute)}
	row := c.Config.Rows[0]
	var cells []cwlogs.SurgeCell
	var last *Evidence
	for n := 1; n <= 30; n++ {
		at := surgeAt(21, 0, 0, 0, 0) + int64(n)*40*surgeMin
		cells = append(cells, surgeCrowd(1, 5, at, 0)...)
		h, _ := judgeSurge(cells, row.Window, surgeDate(21), flatLine(5))
		o := c.observe(surgeKey{"web", "close"}, row, surgeDate(21), h, surgeBand{}, 0, surgeCut{})
		l := o.Data["crossed_at"].([]string)
		rfc := func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano) }
		if len(l) != min(n, maxSurgeCrossed) || l[0] != rfc(surgeAt(21, 0, 40, 0, 0)) || l[len(l)-1] != rfc(at) || !strings.Contains(o.Summary, l[0]+" に線へ届いた") {
			t.Fatalf("%d 回目: %v %s", n, l, o.Summary)
		}
		e := EvidenceOf(o)
		if last != nil && e.CoveredBy(last) {
			t.Errorf("%d 回目が、片付けた後の新しい証拠にならない", n)
		}
		if !e.CoveredBy(&e) {
			t.Errorf("%d 回目: 同じ証拠が覆われない", n)
		}
		last = &e
	}
}

// 上限で切れた日: 人ごとの時刻から届いたと言えなくても、落とす前の行から数えた人数が線以上なら、その日の Key で知らせる。
func TestActionSurgeCutDay(t *testing.T) {
	c := ActionSurge{Config: surgeConfig(time.Hour)}
	run := func(peaks map[int]float64, cuts ...int) (keys []string, obs []Observation, notes string) {
		t.Helper()
		q := &memSurge{}
		for d := 20; d <= 21; d++ {
			q.read(surgeDate(d))
			q.person(surgeDate(d), 1, 5, 1)
			q.put(surgeDate(d), cwlogs.MetricActionSurgePeak, "close|60m|ab12", peaks[d])
		}
		for _, d := range cuts {
			q.put(surgeDate(d), cwlogs.MetricActionSurgeCut, "close|ab12", 9)
		}
		obs, l, err := c.EvaluateWithNotes(context.Background(), q, surgeWindow(21, 23), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			keys = append(keys, o.Key)
		}
		return keys, obs, strings.Join(l, "\n")
	}
	keys, obs, notes := run(map[int]float64{20: 1, 21: 8}, 21)
	if fmt.Sprint(keys) != "[web|close|2026-10-21]" || obs[0].Severity != High {
		t.Fatalf("切れた日に知らせない: %v %s", keys, notes)
	}
	d := obs[0].Data
	if d["users_min"] != 8 || d["details_unknown"] != true || d["lower_bound"] != true || len(d["crossed_at"].([]string)) != 0 || d["users_max"] != nil || !strings.Contains(obs[0].Summary, "届いた時刻と利用者は分からない") {
		t.Errorf("%+v\n%s", d, obs[0].Summary)
	}
	for _, x := range []struct {
		name  string
		peaks map[int]float64
		cuts  []int
		want  string
	}{
		{"切れていない日は、人ごとの時刻で決める", map[int]float64{20: 1, 21: 8}, nil, "[]"},
		{"切れた日でも、線に届かない", map[int]float64{20: 1, 21: 4}, []int{21}, "[]"},
		{"前の日が切れていて、日をまたぐ山の半分が落ちたかもしれない", map[int]float64{20: 4, 21: 8}, []int{20}, "[web|close|2026-10-21]"},
		{"前の日をもう知らせた: 窓に残る人だけで次の日を出さない", map[int]float64{20: 8, 21: 8}, []int{20}, "[web|close|2026-10-20]"},
		{"両方の日が切れた: 見落とすより余分に出す", map[int]float64{20: 8, 21: 8}, []int{20, 21}, "[web|close|2026-10-20 web|close|2026-10-21]"},
	} {
		if keys, _, _ := run(x.peaks, x.cuts...); fmt.Sprint(keys) != x.want {
			t.Errorf("%s: %v, want %s", x.name, keys, x.want)
		}
	}
}

// checkSurgeCut は、少ない人が 1 日中くり返して上限を使い切り、その後に大勢が 1 回ずつする形の規則を確かめる。
// 切れた日に、落とす前の行の確かな人数が線以上なら、必ず Key が在る。後の要求が増えても、前に出た Key は消えない。
func checkSurgeCut(t *testing.T, seed int64, hours, top uint8) {
	r := rand.New(rand.NewSource(seed))
	c := ActionSurge{Config: surgeConfig(time.Duration(1+int(hours)%24) * time.Hour)}
	row := c.Config.Rows[0]
	w, limit, hour := row.Window.Milliseconds(), 1+int(top)%60, int64(time.Hour/time.Millisecond)
	start := surgeAt(18, 0, 0, 0, 0)
	const days = 4
	var events []surgeEvent
	for u := 0; u < r.Intn(4); u++ { // くり返す人 (線より少ない)
		for at := start + r.Int63n(40*hour); at < start+days*24*hour; at += hour/2 + r.Int63n(hour) {
			events = append(events, surgeEvent{u, at})
		}
	}
	for n := r.Intn(4); n > 0; n-- { // 1 回ずつの山
		at := start + r.Int63n(days*24*hour)
		for u, to := 10*n, 10*n+r.Intn(9); u < to; u++ {
			events = append(events, surgeEvent{u, min(at+r.Int63n(hour), start+days*24*hour-1)})
		}
	}
	told := map[string]bool{}
	for cut := start + hour; cut <= start+days*24*hour; cut += (1 + r.Int63n(9)) * hour {
		var l []surgeEvent
		for _, e := range events {
			if e.at < cut {
				l = append(l, e)
			}
		}
		cells := surgeCellsOf(l, func(int) int { return 0 })
		sort.SliceStable(cells, func(i, j int) bool {
			a, b := cells[i], cells[j]
			if x, y := a.Possible.From/hour, b.Possible.From/hour; x != y {
				return x < y
			}
			return a.Possible.From < b.Possible.From || a.Possible.From == b.Possible.From && a.User < b.User
		})
		q, peaks, dropped := &memSurge{}, map[string]float64{}, map[string]bool{}
		for d := 18; surgeAt(d, 0, 0, 0, 0) < cut; d++ {
			from, date, n := surgeAt(d, 0, 0, 0, 0), surgeDate(d), 0
			q.read(date)
			for _, x := range cells {
				if x.Possible.From < from || x.Possible.From >= from+24*hour {
					continue
				}
				if n++; n > limit {
					continue
				}
				part := x.Possible.From / hour * hour
				text := func(s cwlogs.SurgeSpan) string { return fmt.Sprintf("%d-%d", s.From-part, s.To-part) }
				second := ""
				if len(x.Sure) > 1 {
					second = text(x.Sure[1])
				}
				q.put(date, cwlogs.MetricActionSurgeOp, strings.Join([]string{"close|ab12", x.User, fmt.Sprintf("%02d:00|60", (part-from)/hour), text(x.Sure[0]), second, text(x.Possible)}, "|"), x.N)
			}
			if dropped[date] = n > limit; n > limit {
				q.put(date, cwlogs.MetricActionSurgeCut, "close|ab12", float64(n-limit))
			}
			peaks[date] = float64(cwlogs.SurgePeak(cells, w, from, from+24*hour))
			q.put(date, cwlogs.MetricActionSurgePeak, "close|60m|ab12", 0) // 窓の違う値は読まない
			q.put(date, cwlogs.MetricActionSurgePeak, "close|"+row.WindowKey()+"|ab12", peaks[date])
		}
		to := time.UnixMilli(cut).UTC()
		got := map[string]bool{}
		win := collect.Window{From: time.UnixMilli(start).UTC(), To: to}
		obs, err := c.Evaluate(context.Background(), q, win, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			got[o.Data["date"].(string)] = true
		}
		for d := range told {
			if !got[d] {
				t.Fatalf("%s の Key が、後の要求で消えた (%s まで)", d, to)
			}
		}
		for d, was := range dropped {
			if line := surgeLine(c.Config, row, bandOf(c.Config, row, peaks, d)); was && peaks[d] >= float64(line) && !got[d] {
				t.Fatalf("%s: 切れた日に %v 人 (線 %d) なのに、知らせない", d, peaks[d], line)
			}
		}
		told = got
	}
}

func TestActionSurgeCutRules(t *testing.T) {
	for seed := int64(1); seed <= 300; seed++ {
		checkSurgeCut(t, seed, uint8(seed*5), uint8(seed*11))
	}
}

// surgeEvent は 1 件の本当の要求。
type surgeEvent struct {
	user int
	at   int64
}

// surgeCellsOf は、要求を 1 時間の部品ごとに束ねる。kind: 0 はちょうどの時刻、1 は「通ったのがどれか分からない」幅、2 は通ったか分からない 1 人分の幅も足す。
func surgeCellsOf(events []surgeEvent, kind func(user int) int) []cwlogs.SurgeCell {
	type key struct {
		user int
		part int64
	}
	hour := int64(time.Hour / time.Millisecond)
	got, order := map[key][2]int64{}, []key{}
	n := map[key]float64{}
	for _, e := range events {
		k := key{e.user, e.at / hour}
		v, ok := got[k]
		if !ok {
			order, v = append(order, k), [2]int64{e.at, e.at}
		}
		got[k] = [2]int64{min(v[0], e.at), max(v[1], e.at)}
		n[k]++
	}
	var out []cwlogs.SurgeCell
	for _, k := range order {
		v := got[k]
		c := cwlogs.SurgeCell{User: fmt.Sprintf("user:%d", k.user), Possible: cwlogs.SurgeSpan{From: v[0], To: v[1]}, N: n[k]}
		if kind(k.user) == 0 {
			c.Sure = []cwlogs.SurgeSpan{{From: v[0], To: v[0]}}
			if v[1] != v[0] {
				c.Sure = append(c.Sure, cwlogs.SurgeSpan{From: v[1], To: v[1]})
			}
		} else {
			// 断られた要求が混ざった行: 幅は部品の中で広がる
			c.Possible = cwlogs.SurgeSpan{From: max(v[0]-5*surgeMin, k.part*hour), To: min(v[1]+5*surgeMin, (k.part+1)*hour-1)}
			c.Sure = []cwlogs.SurgeSpan{c.Possible}
		}
		out = append(out, c)
	}
	return out
}

func surgeUsersAt(events []surgeEvent, w, at int64, skip map[string]bool) int {
	in := map[int]bool{}
	for _, e := range events {
		if e.at > at-w && e.at <= at && !skip[fmt.Sprintf("user:%d", e.user)] {
			in[e.user] = true
		}
	}
	return len(in)
}

// checkSurgeRules は、乱数の要求の列で、ADR 0170 の規則を確かめる。
func checkSurgeRules(t *testing.T, seed int64, hours uint8, minUsers, people uint8) {
	r := rand.New(rand.NewSource(seed))
	cfg := surgeConfig(time.Duration(1+int(hours)%24) * time.Hour)
	row := &cfg.Rows[0]
	row.MinUsers = 2 + int(minUsers)%5
	w := row.Window.Milliseconds()
	users := 2 + int(people)%12
	const days = 12 // 10 日〜21 日
	start, hour := surgeAt(10, 0, 0, 0, 0), int64(time.Hour/time.Millisecond)
	var events []surgeEvent
	for i := r.Intn(90); i >= 0; i-- {
		e := surgeEvent{r.Intn(users), start + r.Int63n(days*24*hour)}
		if r.Intn(3) == 0 { // 日の境の近く
			e.at = start + (1+r.Int63n(days-1))*24*hour + r.Int63n(2*hour) - hour
		}
		for n := 1 + r.Intn(4); n > 0; n-- {
			events = append(events, e)
			e = surgeEvent{r.Intn(users), min(e.at+r.Int63n(40*surgeMin), start+days*24*hour-1)}
		}
	}
	kind := func(u int) int { return u % 3 / 2 }
	// judge は、cut より前の要求だけを読んだ回が出す、日 d の答え。
	judge := func(events []surgeEvent, cut int64, day int) (*surgeHit, func(string) int) {
		var l []surgeEvent
		for _, e := range events {
			if e.at < cut {
				l = append(l, e)
			}
		}
		cells := surgeCellsOf(l, kind)
		peaks := map[string]float64{}
		for d := 10; d <= day; d++ {
			if from := surgeAt(d, 0, 0, 0, 0); from < cut {
				peaks[surgeDate(d)] = float64(cwlogs.SurgePeak(cells, w, from, from+24*hour))
			}
		}
		line := func(d string) int { return surgeLine(cfg, *row, bandOf(cfg, *row, peaks, d)) }
		h, _ := judgeSurge(cells, row.Window, surgeDate(day), line)
		return h, line
	}
	end := start + days*24*hour
	final := map[int]*surgeHit{}
	for day := 10; day < 10+days; day++ {
		h, line := judge(events, end, day)
		final[day] = h
		if h == nil {
			continue
		}
		// 規則 1: 下限 <= 本当の人数 <= 上限。線は続きの間に動かず、届いた時刻の本当の人数は線以上
		real := surgeUsersAt(events, w, h.peakAt, h.before)
		if h.peak > real || real > h.possible || len(h.users) != h.peak || h.peak < h.line || h.repeat > h.peak {
			t.Fatalf("%d 日: 下限 %d、本当 %d、上限 %d、線 %d: %+v", day, h.peak, real, h.possible, h.line, h)
		}
		for _, at := range h.crossed {
			if got := surgeUsersAt(events, w, at, h.before); got < h.line || at < surgeAt(day, 0, 0, 0, 0) || at >= surgeAt(day+1, 0, 0, 0, 0) {
				t.Fatalf("%d 日: 届いた時刻の本当の人数 %d < 線 %d", day, got, h.line)
			}
		}
		if want := line(surgeDate(day)); h.line < want {
			t.Fatalf("%d 日: 線 %d が、その日の線 %d より低い", day, h.line, want)
		}
	}
	// 規則 2: 同じ人の要求を足しても、窓の人数は増えない (同じ部品・同じ時刻の重ね)
	double := append(append([]surgeEvent(nil), events...), events...)
	for day := range final {
		if h, _ := judge(double, end, day); (h == nil) != (final[day] == nil) || h != nil && (h.peak != final[day].peak || !reflect.DeepEqual(h.crossed, final[day].crossed)) {
			t.Fatalf("%d 日: 同じ要求を重ねたら変わった\n%+v\n%+v", day, h, final[day])
		}
	}
	// 規則 3・4: 回をどう切っても、前に出た Key は消えず、届いた最初の時刻・線は変わらず、最後に出た Key と人数は同じ
	for _, step := range []int64{1, 1 + r.Int63n(40), 24} {
		told := map[int]*surgeHit{}
		for cut := start + step*hour; ; cut += step * hour {
			cut = min(cut, end)
			today := int((cut - 1 - start) / (24 * hour))
			back := int((step+23)/24) + 1
			for day := 10 + max(0, today-back); day <= 10+today; day++ {
				h, _ := judge(events, cut, day)
				if was := told[day]; was != nil && (h == nil || h.crossed[0] != was.crossed[0] || h.line != was.line || h.peak < was.peak || len(h.crossed) < len(was.crossed)) {
					t.Fatalf("%d 日: 後の要求で Key が変わった (%d 時間ごと)\n%+v\n%+v", day, step, was, h)
				}
				if h != nil {
					told[day] = h
				}
			}
			if cut == end {
				break
			}
		}
		for day, h := range final {
			if !reflect.DeepEqual(told[day], h) {
				t.Fatalf("%d 日: 回の切り方 (%d 時間ごと) で変わった\n%+v\n%+v", day, step, told[day], h)
			}
		}
	}
}

func TestActionSurgeRules(t *testing.T) {
	for seed := int64(1); seed <= 20; seed++ {
		checkSurgeRules(t, seed, uint8(seed*7), uint8(seed), uint8(seed/3))
	}
}

func FuzzActionSurgeRules(f *testing.F) {
	f.Add(int64(1), uint8(0), uint8(3), uint8(8))
	f.Add(int64(7), uint8(23), uint8(1), uint8(11))
	f.Fuzz(func(t *testing.T, seed int64, hours, minUsers, people uint8) {
		checkSurgeRules(t, seed, hours, minUsers, people)
		checkSurgeCut(t, seed, hours, people)
	})
}

package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// long_activity (ADR 0152)。値はすべて架空。窓は appWindow (10-20 09:00 〜 10-21 09:00。評価する日は 10-19〜10-21)。

func longActivityCheck() LongActivity {
	return LongActivity{Config: config.LongActivity{Sources: []string{"web"}, ActiveWrites: 20, MinHours: 6}}
}

func laHour(day, hour int) time.Time { return time.Date(2026, 10, day, hour, 0, 0, 0, time.UTC) }

// laRead は [from, to) の時を「読んだ時」にする。
func (m metricSeed) laRead(from, to time.Time) {
	for h := from; h.Before(to); h = h.Add(time.Hour) {
		m.put(h.Format(record.DateLayout), "web", cwlogs.MetricLongActivityHoursRead, h.Format("15"), 0)
	}
}

// laActive は start から n 時間、利用者 user の稼働した時 (書き込み writes 回) を入れる。
func (m metricSeed) laActive(user string, start time.Time, n int, writes float64) {
	for i := 0; i < n; i++ {
		h := start.Add(time.Duration(i) * time.Hour)
		m.put(h.Format(record.DateLayout), "web", cwlogs.MetricLongActivityHour, user+"|"+h.Format("15"), writes)
	}
}

func laSeed(t *testing.T) metricSeed {
	m := metricSeed{newStore(t), t}
	m.laRead(laHour(14, 0), laHour(21, 9)) // 1 週間ぶんを読んである
	return m
}

func runLongActivity(t *testing.T, m metricSeed, c LongActivity) (map[string]Observation, string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		if _, dup := got[o.Key]; dup {
			t.Fatalf("同じ Key が 2 つ: %s", o.Key)
		}
		if o.Check != "long_activity" || o.Severity != High {
			t.Fatalf("%s %s", o.Check, o.Severity)
		}
		got[o.Key] = o
	}
	return got, strings.Join(notes, "\n")
}

func laKey(user string, start time.Time) string {
	return "web|" + user + "|" + start.Format("2006-01-02T15")
}

func TestLongActivityDisabled(t *testing.T) {
	c := longActivityCheck()
	if c.Disabled() != "" || c.Name() != "long_activity" || c.Cadence() != Hourly || c.Mode() != ModeEvent {
		t.Fatalf("%q %s %v %v", c.Disabled(), c.Name(), c.Cadence(), c.Mode())
	}
	c.Config.Sources = nil
	if !strings.Contains(c.Disabled(), "sources") {
		t.Fatalf("sources が無いのに動く: %q", c.Disabled())
	}
	m := laSeed(t)
	m.laActive("user:300", laHour(21, 0), 8, 30)
	if got, notes := runLongActivity(t, m, c); len(got) != 0 || notes != "" {
		t.Fatalf("sources が無いのに知らせた: %v %q", got, notes)
	}
}

// 稼働した時 (1 時間に 20 回以上の書き込み) が、連続 6 時間以上で high。medium の段は無い。
func TestLongActivityRuns(t *testing.T) {
	for name, tc := range map[string]struct {
		seed func(m metricSeed)
		mod  func(*config.LongActivity)
		want string // Key (無ければ知らせない)
		n    int
	}{
		"6 時間で high": {func(m metricSeed) { m.laActive("user:300", laHour(21, 1), 6, 20) }, nil, laKey("user:300", laHour(21, 1)), 6},
		"5 時間は出ない":   {func(m metricSeed) { m.laActive("user:300", laHour(21, 1), 5, 500) }, nil, "", 0},
		"19 回の時が 1 つ挟まると途切れる": {func(m metricSeed) {
			m.laActive("user:300", laHour(21, 0), 4, 40)
			m.laActive("user:300", laHour(21, 4), 1, 19) // 収集は線に届かない時を残さないが、残っていても数えない
			m.laActive("user:300", laHour(21, 5), 4, 40)
		}, nil, "", 0},
		"線に届かない時を残していない (ふつうの形)": {func(m metricSeed) {
			m.laActive("user:300", laHour(21, 0), 4, 40)
			m.laActive("user:300", laHour(21, 5), 4, 40)
		}, nil, "", 0},
		"日をまたぐ 6 時間":           {func(m metricSeed) { m.laActive("user:300", laHour(20, 21), 6, 25) }, nil, laKey("user:300", laHour(20, 21)), 6},
		"前の日の終わりまでの連続":         {func(m metricSeed) { m.laActive("user:300", laHour(19, 10), 14, 25) }, nil, laKey("user:300", laHour(19, 10)), 14},
		"評価する日より前に終わった連続は出さない": {func(m metricSeed) { m.laActive("user:300", laHour(18, 10), 8, 25) }, nil, "", 0},
		"何日も続く連続は、始まりまでさかのぼる":  {func(m metricSeed) { m.laActive("user:300", laHour(15, 3), 24*6, 25) }, nil, laKey("user:300", laHour(15, 3)), 24 * 6},
		"時の数を変える (4)": {func(m metricSeed) { m.laActive("user:300", laHour(21, 1), 4, 20) },
			func(l *config.LongActivity) { l.MinHours = 4 }, laKey("user:300", laHour(21, 1)), 4},
		"線を上げる (30)": {func(m metricSeed) { m.laActive("user:300", laHour(21, 1), 6, 29) },
			func(l *config.LongActivity) { l.ActiveWrites = 30 }, "", 0},
		"ほかのソースの値は読まない": {func(m metricSeed) {
			for h := 1; h < 9; h++ {
				m.put("2026-10-21", "api", cwlogs.MetricLongActivityHour, fmt.Sprintf("user:300|%02d", h), 50)
			}
		}, nil, "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			m := laSeed(t)
			tc.seed(m)
			c := longActivityCheck()
			if tc.mod != nil {
				tc.mod(&c.Config)
			}
			got, _ := runLongActivity(t, m, c)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("知らせた: %v", got)
				}
				return
			}
			o, ok := got[tc.want]
			if !ok || len(got) != 1 || o.Data["hours"] != tc.n {
				t.Fatalf("%v, want %s (%d 時間)", got, tc.want, tc.n)
			}
		})
	}
}

// 続きが伸びても Key は同じ (同じ連続が、毎時に新しい finding にならない)。別の連続は別の Key。根拠に、始まり・長さ・時ごとの書き込みの数を出す。
func TestLongActivityKeyAndEvidence(t *testing.T) {
	m := laSeed(t)
	m.laActive("user:300", laHour(20, 22), 6, 25)
	first, _ := runLongActivity(t, m, longActivityCheck())
	m.laActive("user:300", laHour(21, 4), 3, 31) // 3 時間伸びた
	m.laActive("user:301", laHour(20, 22), 7, 20)
	m.laActive("user:300", laHour(19, 1), 6, 20) // 同じ利用者の、別の連続
	got, _ := runLongActivity(t, m, longActivityCheck())
	key := laKey("user:300", laHour(20, 22))
	if len(first) != 1 || first[key].Data["hours"] != 6 || len(got) != 3 || got[key].Data["hours"] != 9 {
		t.Fatalf("first %v\ngot %v", first, got)
	}
	if got[laKey("user:301", laHour(20, 22))].Data["hours"] != 7 || got[laKey("user:300", laHour(19, 1))].Data["hours"] != 6 {
		t.Fatalf("%v", got)
	}
	b, _ := json.Marshal(got[key].Data)
	want := `{"active_writes":20,"by_hour":[{"hour":"2026-10-20T22","writes":25},{"hour":"2026-10-20T23","writes":25},{"hour":"2026-10-21T00","writes":25},{"hour":"2026-10-21T01","writes":25},` +
		`{"hour":"2026-10-21T02","writes":25},{"hour":"2026-10-21T03","writes":25},{"hour":"2026-10-21T04","writes":31},{"hour":"2026-10-21T05","writes":31},{"hour":"2026-10-21T06","writes":31}],` +
		`"first_time":"2026-10-20T22:00:00Z","hours":9,"last_time":"2026-10-21T06:59:59Z","min_hours":6,"source":"web","total_writes":243,"user":"user:300"}`
	if string(b) != want {
		t.Fatalf("data:\n%s\nwant\n%s", b, want)
	}
	if s := got[key].Summary; !strings.Contains(s, "user:300") || !strings.Contains(s, "9 時間") || !strings.Contains(s, "2026-10-20T22") {
		t.Fatal(s)
	}
	// 証拠 (finding の一生): 片付けの後に伸びた連続は、新しい証拠 (through) で出直せる。伸びていなければ覆われる
	before, after := EvidenceOf(first[key]), EvidenceOf(got[key])
	if after.CoveredBy(&before) || !before.CoveredBy(&after) || !after.CoveredBy(&after) {
		t.Fatalf("before %+v after %+v", before, after)
	}
}

// 多い口: 連続の間の内訳を足して、多い順に 3 つまで出す。連続の外の時・形の違う口・稼働していない時の内訳は使わない。
// Key・重大度・Fingerprint・証拠は、内訳の有無で変わらない (版を上げた後に、同じ連続が新しい指摘にならない)。
func TestLongActivityTopEndpoints(t *testing.T) {
	m := laSeed(t)
	start := laHour(20, 22)
	m.laActive("user:300", start, 7, 30)
	plain, _ := runLongActivity(t, m, longActivityCheck())
	key := laKey("user:300", start)
	if _, ok := plain[key].Data["top_endpoints"]; ok || strings.Contains(plain[key].Summary, "多い口") {
		t.Fatalf("内訳が無いのに出した: %v", plain[key])
	}
	top := func(user string, h time.Time, ep string, n float64) {
		m.put(h.Format(record.DateLayout), "web", cwlogs.MetricLongActivityTop, user+"|"+h.Format("15")+"|"+ep, n)
	}
	for i := 0; i < 7; i++ {
		h := start.Add(time.Duration(i) * time.Hour)
		top("user:300", h, "POST /messages", 12)
		top("user:300", h, "PUT /items/:id", 8)
	}
	top("user:300", start, "POST /a", 9)
	top("user:300", start, "POST /b", 9)
	top("user:300", start.Add(-time.Hour), "POST /before", 999) // 連続の外 (稼働していない)
	top("user:300", start, "GET /x", 999)                       // 口の形でない
	top("user:300", start, "POST /198.51.100.7", 999)
	top("user:301", start, "POST /other", 999)
	got, _ := runLongActivity(t, m, longActivityCheck())
	b, _ := json.Marshal(got[key].Data["top_endpoints"])
	if string(b) != `[{"endpoint":"POST /messages","writes":84},{"endpoint":"PUT /items/:id","writes":56},{"endpoint":"POST /a","writes":9}]` {
		t.Fatal(string(b))
	}
	if s := got[key].Summary; !strings.Contains(s, "多い口: POST /messages 84 回、PUT /items/:id 56 回、POST /a 9 回") {
		t.Fatal(s)
	}
	before, after := EvidenceOf(plain[key]), EvidenceOf(got[key])
	if len(got) != 1 || got[key].Severity != plain[key].Severity || got[key].Fingerprint != plain[key].Fingerprint || !after.CoveredBy(&before) || !before.CoveredBy(&after) {
		t.Fatalf("内訳で判定が変わった: %+v / %+v", before, after)
	}
}

// 何日も続く連続: さかのぼるのは LongActivityLookbackDays (31 日) まで。それより長い連続は、始まりをその日の頭で切り、切ったことを根拠に出す。
func TestLongActivityLookback(t *testing.T) {
	m := metricSeed{newStore(t), t}
	start := laHour(21, 8).AddDate(0, 0, -40)
	m.laRead(start, laHour(21, 9))
	m.laActive("user:300", start, 40*24+1, 25)
	got, _ := runLongActivity(t, m, longActivityCheck())
	// 評価する日の初め (10-19) の 31 日前の頭
	cut := laHour(19, 0).AddDate(0, 0, -config.LongActivityLookbackDays)
	o, ok := got[laKey("user:300", cut)]
	if !ok || len(got) != 1 || o.Data["start_truncated"] != true || o.Data["hours"] != int(laHour(21, 9).Sub(cut)/time.Hour) {
		t.Fatalf("%v", got)
	}
	if by := o.Data["by_hour"].([]longHour); len(by) != maxLongHours {
		t.Fatalf("by_hour は最後の %d 時間だけ: %d", maxLongHours, len(by))
	}
}

// 読んでいない時・行の上限で切れた時は、黙って途切れにしない: 連続はそこで切るが、挟めば線に届く利用者の数を注記に出す。
func TestLongActivityUnknownHours(t *testing.T) {
	seed := func(cutHour bool) metricSeed {
		m := metricSeed{newStore(t), t}
		m.laRead(laHour(14, 0), laHour(21, 3))
		m.laRead(laHour(21, 4), laHour(21, 9)) // 10-21 の 03 時を読んでいない
		if cutHour {
			m.put("2026-10-21", "web", cwlogs.MetricLongActivityHoursRead, "03", 1) // 読んだが、行の上限で切れた
		}
		m.laActive("user:300", laHour(21, 0), 3, 25)
		m.laActive("user:300", laHour(21, 4), 4, 25)
		m.laActive("user:301", laHour(21, 0), 2, 25) // 挟んでも 6 に届かない
		return m
	}
	got, notes := runLongActivity(t, seed(false), longActivityCheck())
	if len(got) != 0 || !strings.Contains(notes, "2026-10-21 の web の 03 時を読んでいない") || !strings.Contains(notes, "1 人") {
		t.Fatalf("%v\n%s", got, notes)
	}
	got, notes = runLongActivity(t, seed(true), longActivityCheck())
	if len(got) != 0 || !strings.Contains(notes, "2026-10-21 の web の 03 時はクエリ A が行の上限で切れた") || !strings.Contains(notes, "1 人") {
		t.Fatalf("%v\n%s", got, notes)
	}
	// 切れた時でも、残っている数が線以上なら稼働した時 (下限でも線を超えている)。根拠に下限と出す
	m := seed(true)
	m.laActive("user:300", laHour(21, 3), 1, 22)
	got, _ = runLongActivity(t, m, longActivityCheck())
	o := got[laKey("user:300", laHour(21, 0))]
	if b, _ := json.Marshal(o.Data); o.Data["hours"] != 8 || !strings.Contains(string(b), `{"hour":"2026-10-21T03","writes":22,"lower_bound":true}`) {
		t.Fatalf("%v %s", got, b)
	}
	// 残さなかった組のある日も注記する
	m = seed(false)
	m.put("2026-10-21", "web", cwlogs.MetricLongActivityDropped, cwlogs.LongActivityHourOf, 3)
	if _, notes := runLongActivity(t, m, longActivityCheck()); !strings.Contains(notes, "残していない") {
		t.Fatalf("落とした組の注記が無い: %s", notes)
	}
	// まだ読んでいない先の時 (窓の後) は注記しない
	m = laSeed(t)
	if _, notes := runLongActivity(t, m, longActivityCheck()); notes != "" {
		t.Fatalf("欠けが無いのに注記した: %s", notes)
	}
}

// 日の値はストアの値 (ログ由来)。どんな key と値からも: 落ちない、重大度は high だけ、Key は <ソース>|<種類>:<ID>|<日T時>、
// 長さは min_hours 以上、時ごとの書き込みの数は線以上の有限の数で、data は JSON にできる。
func FuzzLongActivityEvaluate(f *testing.F) {
	f.Add("user:300|", 25.0, "user:300|07", 1e308, "08", 1.0)
	f.Add("User|", -1.0, "x", 0.0, "24", 2.0)
	f.Add("user:3|00|", 20.0, "", 19.0, "", -1.0)
	f.Fuzz(func(t *testing.T, prefix string, v float64, k2 string, v2 float64, readKey string, readV float64) {
		m := laSeed(t)
		for h := 1; h <= 6; h++ {
			m.put("2026-10-21", "web", cwlogs.MetricLongActivityHour, fmt.Sprintf("%s%02d", prefix, h), v)
		}
		m.put("2026-10-21", "web", cwlogs.MetricLongActivityHour, k2, v2)
		m.put("2026-10-21", "web", cwlogs.MetricLongActivityHoursRead, readKey, readV)
		obs, _, err := longActivityCheck().EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			parts := strings.Split(o.Key, "|")
			if o.Severity != High || len(parts) != 3 || parts[0] != "web" || !validOperator(parts[1]) || len(parts[2]) != 13 {
				t.Fatalf("%s %q", o.Severity, o.Key)
			}
			b, err := json.Marshal(o.Data)
			if err != nil || o.Data["hours"].(int) < 6 {
				t.Fatalf("data: %v %s", err, b)
			}
			for _, h := range o.Data["by_hour"].([]longHour) {
				if !(h.Writes >= 20) || h.Writes > 1e15 {
					t.Fatalf("時の値 %v", h)
				}
			}
		}
	})
}

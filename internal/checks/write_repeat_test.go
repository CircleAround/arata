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

// write_repeat (ADR 0151)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。平常帯は各日の前の日から 14 日。

const (
	wrDay  = "2026-10-21"
	wrPay  = "POST /orders/:id/pay"
	wrCard = "PUT /cards/:id"
)

func writeRepeatCheck() WriteRepeat {
	hf, sc := config.DefaultWriteRepeatHighFactor, config.DefaultWriteRepeatScatterRatio
	return WriteRepeat{Config: config.WriteRepeat{Sources: []string{"web"}, SubjectMin: 20, StoreMin: 10, BaselineDays: 14, MinBaselineDays: 7,
		MinCount: 100, HighCount: 300, Factor: 3, HighFactor: &hf, ScatterRatio: &sc, MinSubjects: 3}}
}

func wrDate(day int) string {
	return time.Date(2026, 10, day, 0, 0, 0, 0, time.UTC).Format(record.DateLayout)
}

// read は、口を読んだ日の印 (無い口をみなす値) を入れる。
func (m metricSeed) wrRead(days ...int) {
	for _, d := range days {
		m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatPeakOf, 10)
		m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatSubjOf, 0)
	}
}

// wrHistory は 10-06〜10-20 の 15 日を読んだ日にし、10-06〜10-19 の口 ep の最大を v にする (0 なら口を残さない)。
func (m metricSeed) wrHistory(ep string, v float64) {
	for d := 6; d <= 21; d++ {
		m.wrRead(d)
		if v > 0 && d <= 19 {
			m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatPeak, ep, v)
		}
	}
}

// wrHour は 10-21 の 06 時の (利用者, 口) の件数と異なる実パスの数を入れる。
func (m metricSeed) wrHour(user, ep string, n, paths float64) {
	m.wrHourAt(wrDay, "06", user, ep, n, paths)
}

func (m metricSeed) wrHourAt(date, hh, user, ep string, n, paths float64) {
	m.put(date, "web", cwlogs.MetricWriteRepeatHour, user+"|"+hh+"|"+cwlogs.WriteRepeatN+"|"+ep, n)
	m.put(date, "web", cwlogs.MetricWriteRepeatHour, user+"|"+hh+"|"+cwlogs.WriteRepeatPaths+"|"+ep, paths)
	m.put(date, "web", cwlogs.MetricWriteRepeatHoursRead, hh, 0)
}

func runWriteRepeat(t *testing.T, m metricSeed, c WriteRepeat) (map[string]Observation, string) {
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
		if o.Check != writeRepeatName {
			t.Fatalf("check %q", o.Check)
		}
		b, err := json.Marshal(o.Data)
		if err != nil || strings.Contains(string(b), "198.51.100.") {
			t.Fatalf("data: %v %s", err, b)
		}
		got[o.Key] = o
	}
	return got, strings.Join(notes, "\n")
}

func wrOne(user, ep string) string  { return "one_subject|web|" + user + "|" + wrDay + "|" + ep }
func wrMany(ep string) string       { return "many_subjects|web|" + wrDay + "|" + ep }
func wrJSON(o Observation) string   { b, _ := json.Marshal(o.Data); return string(b) }
func wrBandOf(o Observation) string { b, _ := json.Marshal(o.Data["baseline"]); return string(b) }

func TestWriteRepeatDisabled(t *testing.T) {
	c := writeRepeatCheck()
	if c.Disabled() != "" || c.Name() != "write_repeat" || c.Cadence() != Hourly || c.Mode() != ModeEvent {
		t.Fatalf("%q %s %v %v", c.Disabled(), c.Name(), c.Cadence(), c.Mode())
	}
	c.Config.Sources = nil
	if !strings.Contains(c.Disabled(), "sources") {
		t.Fatalf("sources が無いのに動く: %q", c.Disabled())
	}
	m := metricSeed{newStore(t), t}
	m.wrHistory(wrPay, 30)
	m.wrHour("user:300", wrPay, 500, 1)
	if got, notes := runWriteRepeat(t, m, c); len(got) != 0 || notes != "" {
		t.Fatalf("sources が無いのに知らせた: %v %q", got, notes)
	}
}

// one_subject: 1 人が 1 つの口を 1 時間にくり返した。件数の線と、口ごとの平常帯 (過去の日の、1 利用者・1 時間の件数の最大) の両方で見る。
func TestWriteRepeatOneSubject(t *testing.T) {
	for name, tc := range map[string]struct {
		band, n float64
		mod     func(*config.WriteRepeat)
		want    Severity
	}{
		"件数が線に届かない":                   {30, 99, nil, ""},
		"線を超え、平常帯の 3 倍も超えた":           {30, 120, nil, Medium},
		"平常帯の 3 倍ちょうどは超えていない":         {40, 120, nil, ""},
		"ふだんから多い口は鳴らない":               {240, 240, nil, ""},
		"300 以上で high":                {30, 300, nil, High},
		"300 以上でも平常帯の 3 倍に届かなければ鳴らない": {150, 320, nil, ""},
		"100 以上かつ平常帯の 10 倍以上で high":   {12, 120, nil, High},
		"10 倍の線を切ると medium":           {12, 120, func(w *config.WriteRepeat) { z := 0.0; w.HighFactor = &z }, Medium},
		"残っていない口は下限 (10) とみなす":        {0, 120, nil, High}, // 10 の 10 倍以上
		"残っていない口でも 3 倍を超えなければ鳴らない":    {0, 25, func(w *config.WriteRepeat) { w.MinCount = 20 }, ""},
		"上書きで線を上げた口は鳴らない":             {30, 120, func(w *config.WriteRepeat) { w.Overrides = wrOverride(500, 900) }, ""},
		"上書きの線を超えれば鳴る":                {100, 600, func(w *config.WriteRepeat) { w.Overrides = wrOverride(500, 900) }, Medium},
		"上書きの high の線":                {30, 900, func(w *config.WriteRepeat) { w.Overrides = wrOverride(500, 900) }, High},
		"除外した口は鳴らない": {30, 900, func(w *config.WriteRepeat) {
			w.Overrides = []config.WriteRepeatOverride{{Path: "/orders/**", Exclude: true}}
		}, ""},
		"メソッドの違う上書きは当てない": {30, 120, func(w *config.WriteRepeat) {
			w.Overrides = []config.WriteRepeatOverride{{Path: "/orders/:id/pay", Methods: []string{"DELETE"}, Exclude: true}}
		}, Medium},
	} {
		t.Run(name, func(t *testing.T) {
			m := metricSeed{newStore(t), t}
			m.wrHistory(wrPay, tc.band)
			m.wrHour("user:300", wrPay, tc.n, 1)
			c := writeRepeatCheck()
			if tc.mod != nil {
				tc.mod(&c.Config)
			}
			got, _ := runWriteRepeat(t, m, c)
			o, ok := got[wrOne("user:300", wrPay)]
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("知らせた: %v", got)
				}
				return
			}
			if !ok || o.Severity != tc.want || len(got) != 1 {
				t.Fatalf("%v, want %s", got, tc.want)
			}
			if o.Data["reason"] != "one_subject" || o.Data["user"] != "user:300" || o.Data["endpoint"] != wrPay || !strings.Contains(o.Summary, wrPay) {
				t.Fatalf("data %s / %s", wrJSON(o), o.Summary)
			}
		})
	}
}

func wrOverride(minCount, high float64) []config.WriteRepeatOverride {
	// 導入の日から使うので、10 個以上書ける。最初に当たったものを使う
	var out []config.WriteRepeatOverride
	for i := 0; i < 11; i++ {
		lo, hi := 5000.0, 9000.0
		out = append(out, config.WriteRepeatOverride{Path: fmt.Sprintf("/other/%c/**", 'a'+i), MinCount: &lo, HighCount: &hi})
	}
	return append(out, config.WriteRepeatOverride{Path: "/orders/:id/pay", Methods: []string{"POST"}, MinCount: &minCount, HighCount: &high})
}

// 根拠: 件数・異なる実パスの数・その比・ステータスの内訳・平常帯を添える。
func TestWriteRepeatEvidence(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.wrHistory(wrPay, 30)
	m.wrHour("user:300", wrPay, 120, 2)
	m.put(wrDay, "web", cwlogs.MetricWriteRepeatHour, "user:300|06|"+cwlogs.WriteRepeat4xx+"|"+wrPay, 100)
	m.put(wrDay, "web", cwlogs.MetricWriteRepeatHour, "user:300|06|"+cwlogs.WriteRepeat5xx+"|"+wrPay, 5)
	m.wrHourAt(wrDay, "07", "user:300", wrPay, 400, 1)
	m.put(wrDay, "web", cwlogs.MetricWriteRepeatHoursRead, "07", 1) // 行の上限で切れた時 (数は下限)
	got, notes := runWriteRepeat(t, m, writeRepeatCheck())
	o := got[wrOne("user:300", wrPay)]
	if o.Severity != High { // 同じ日の時は 1 つにまとめ、重いほうの重大度
		t.Fatalf("%v", got)
	}
	want := `{"baseline":{"days":14,"max":30,"over_days":0},"by_hour":{"06":{"count":120,"distinct_paths":2,"per_path":60,"status_4xx":100,"status_5xx":5,"status_other":15,"severity":"medium"},` +
		`"07":{"count":400,"distinct_paths":1,"per_path":400,"status_4xx":0,"status_5xx":0,"status_other":400,"severity":"high","lower_bound":true}},` +
		`"date":"2026-10-21","endpoint":"POST /orders/:id/pay","factor":3,"high_count":300,"high_factor":10,"hours":["06","07"],"min_count":100,"reason":"one_subject","source":"web","user":"user:300"}`
	if got := wrJSON(o); got != want {
		t.Fatalf("data:\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(notes, "行の上限") {
		t.Fatalf("切れた時の注記が無い: %q", notes)
	}
	// 根拠の集合 (finding の一生) は時と理由
	ev := EvidenceOf(o)
	if fmt.Sprint(ev.Sets["hours"]) != "[06 07]" || fmt.Sprint(ev.Sets["reasons"]) != "[one_subject]" {
		t.Fatalf("evidence %+v", ev)
	}
}

// 対象の散った一括作業 (件数 ÷ 異なる実パスの数が 2 未満) は、one_subject を low にする。下げるのは one_subject だけ。
func TestWriteRepeatScattered(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.wrHistory(wrPay, 30)
	m.wrHour("user:300", wrPay, 320, 300) // 300 の別々の対象に 1 回ずつ
	m.wrHour("user:301", wrPay, 320, 160) // 1 つの対象に 2 回ずつは、散っていない
	got, _ := runWriteRepeat(t, m, writeRepeatCheck())
	if o := got[wrOne("user:300", wrPay)]; o.Severity != Low || !strings.Contains(wrJSON(o), `"scattered":true`) {
		t.Fatalf("散った形が low でない: %v", got)
	}
	if o := got[wrOne("user:301", wrPay)]; o.Severity != High {
		t.Fatalf("散っていない形を下げた: %v", got)
	}
	// 線を切れば下げない
	c := writeRepeatCheck()
	off := 0.0
	c.Config.ScatterRatio = &off
	if got, _ := runWriteRepeat(t, m, c); got[wrOne("user:300", wrPay)].Severity != High {
		t.Fatalf("scatter_ratio 0 で下げた: %v", got)
	}
}

// 本物を見落とさない: 対象が散っていても、many_subjects の条件を満たせば high のまま (ID を替えながら、多くのアカウントで同じ口を叩く相手)。
func TestWriteRepeatManySubjects(t *testing.T) {
	seed := func(t *testing.T, bandSubjects float64, users int, n, paths float64) metricSeed {
		m := metricSeed{newStore(t), t}
		m.wrHistory(wrCard, 30)
		for d := 6; d <= 19; d++ {
			if bandSubjects > 0 {
				m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatSubjects, wrCard, bandSubjects)
			}
		}
		for u := 0; u < users; u++ {
			m.wrHour(fmt.Sprintf("user:%d", 400+u), wrCard, n, paths)
		}
		return m
	}
	for name, tc := range map[string]struct {
		band     float64
		users    int
		n, paths float64
		want     Severity
	}{
		"4 人がそれぞれ 25 回 (ふだんは 1 人)": {1, 4, 25, 1, High},
		"対象が散っていても high のまま":       {1, 4, 25, 25, High},
		"ふだんの 3 倍を超えない":            {2, 4, 25, 1, ""},
		"3 人に届かない":                 {0, 2, 25, 1, ""},
		"足切り (20) に届かない利用者は数えない":   {0, 5, 19, 1, ""},
		"ふだん 0 の口に 3 人":            {0, 3, 20, 1, High},
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := runWriteRepeat(t, seed(t, tc.band, tc.users, tc.n, tc.paths), writeRepeatCheck())
			o, ok := got[wrMany(wrCard)]
			if tc.want == "" {
				if ok {
					t.Fatalf("知らせた: %s", wrJSON(o))
				}
				return
			}
			if !ok || o.Severity != tc.want || o.Data["reason"] != "many_subjects" {
				t.Fatalf("%v", got)
			}
			if !strings.Contains(wrJSON(o), fmt.Sprintf(`"subjects":%d`, tc.users)) || !strings.Contains(wrJSON(o), `"user:400"`) {
				t.Fatalf("data %s", wrJSON(o))
			}
		})
	}
	// one_subject の線にも届く利用者は、one_subject でも知らせる (散っていれば low)。many_subjects は high のまま
	m := seed(t, 1, 4, 120, 120)
	got, _ := runWriteRepeat(t, m, writeRepeatCheck())
	if got[wrMany(wrCard)].Severity != High || got[wrOne("user:400", wrCard)].Severity != Low {
		t.Fatalf("%v", got)
	}
	// 上書きで利用者の数の線を上げられる。除外した口は見ない
	c := writeRepeatCheck()
	five := 5
	c.Config.Overrides = []config.WriteRepeatOverride{{Path: "/cards/*", Methods: []string{"PUT"}, MinSubjects: &five}}
	if got, _ := runWriteRepeat(t, seed(t, 1, 4, 25, 1), c); len(got) != 0 {
		t.Fatalf("上書きの線 (5 人) に届かないのに知らせた: %v", got)
	}
	if got, _ := runWriteRepeat(t, seed(t, 1, 5, 25, 1), c); got[wrMany(wrCard)].Severity != High {
		t.Fatalf("上書きの線 (5 人) に届いたのに知らせない: %v", got)
	}
	c.Config.Overrides = []config.WriteRepeatOverride{{Path: "/cards/*", Exclude: true}}
	if got, _ := runWriteRepeat(t, seed(t, 1, 5, 25, 1), c); len(got) != 0 {
		t.Fatalf("除外した口を知らせた: %v", got)
	}
}

// 平常帯が貯まる前 (読んだ日が min_baseline_days に満たない): one_subject は件数の線だけで判定し、根拠に「平常帯なし」と出す。
// many_subjects は、上書きに min_subjects を書いた口だけ判定し、判定していない間は残りの日数を注記に出す (0 件を「平常」と読ませない)。
func TestWriteRepeatBeforeBaseline(t *testing.T) {
	seed := func(t *testing.T) metricSeed {
		m := metricSeed{newStore(t), t}
		m.wrRead(18, 19, 20, 21) // 10-21 より前に読んだ日は 3 日
		for d := 18; d <= 20; d++ {
			m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatPeak, wrPay, 240) // ふだんから多い口でも、平常帯が無い間は件数の線で鳴る
		}
		m.wrHour("user:300", wrPay, 240, 1)
		m.wrHour("user:301", wrPay, 320, 1)
		for u := 0; u < 4; u++ {
			m.wrHour(fmt.Sprintf("user:%d", 400+u), wrCard, 25, 1)
		}
		return m
	}
	got, notes := runWriteRepeat(t, seed(t), writeRepeatCheck())
	a, b := got[wrOne("user:300", wrPay)], got[wrOne("user:301", wrPay)]
	if a.Severity != Medium || b.Severity != High || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	if wrBandOf(a) != `{"days":3,"none":true}` || !strings.Contains(a.Summary, "平常帯なし") {
		t.Fatalf("平常帯なしと出ていない: %s / %s", wrJSON(a), a.Summary)
	}
	if !strings.Contains(notes, "many_subjects") || !strings.Contains(notes, "あと 4 日") {
		t.Fatalf("残りの日数の注記が無い: %q", notes)
	}
	c := writeRepeatCheck()
	three := 3
	c.Config.Overrides = []config.WriteRepeatOverride{{Path: "/cards/:id", MinSubjects: &three}}
	got, _ = runWriteRepeat(t, seed(t), c)
	if o := got[wrMany(wrCard)]; o.Severity != High || wrBandOf(o) != `{"days":3,"none":true}` {
		t.Fatalf("上書きを書いた口の many_subjects を判定していない: %v", got)
	}
}

// 線を超えた日は平常帯から外す (攻撃が帯を上げない)。半分以上の日が超えた口は、新しいふだんとみなして入れる (毎日大量に使う正規の口が、鳴り続けない)。
func TestWriteRepeatBandMarks(t *testing.T) {
	seed := func(t *testing.T, peaks map[int]float64, today float64) metricSeed {
		m := metricSeed{newStore(t), t}
		m.wrHistory(wrPay, 0)
		m.wrHistory(wrCard, 30)
		for d, v := range peaks {
			m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatPeak, wrPay, v)
		}
		m.wrHour("user:300", wrPay, today, 1)
		return m
	}
	days := func(from, to int, v float64, rest float64) map[int]float64 {
		out := map[int]float64{}
		for d := 6; d <= 20; d++ {
			out[d] = rest
			if d >= from && d <= to {
				out[d] = v
			}
		}
		return out
	}
	for name, tc := range map[string]struct {
		peaks map[int]float64
		today float64
		want  Severity
		band  string
	}{
		"毎日 240 件の口は鳴らない":                  {days(6, 20, 240, 0), 240, "", ""},
		"240 件が半分の日 (7 日) 貯まった後は鳴らない":      {days(14, 20, 240, 30), 240, "", ""},
		"240 件がまだ 6 日なら鳴る (帯は超えた日を外した 30)": {days(15, 20, 240, 30), 240, Medium, `{"days":14,"max":30,"over_days":6}`},
		"1 日だけの攻撃 (500) は帯を上げない":           {days(12, 12, 500, 30), 120, Medium, `{"days":14,"max":30,"over_days":1}`},
		"線に届かない多い日 (90) は帯に入る":             {days(12, 12, 90, 30), 120, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := seed(t, tc.peaks, tc.today)
			// その状態でも、別の口の攻撃は鳴る
			m.wrHour("user:301", wrCard, 300, 1)
			got, _ := runWriteRepeat(t, m, writeRepeatCheck())
			if got[wrOne("user:301", wrCard)].Severity != High {
				t.Fatalf("別の口の攻撃が鳴らない: %v", got)
			}
			o, ok := got[wrOne("user:300", wrPay)]
			if tc.want == "" {
				if ok {
					t.Fatalf("知らせた: %s", wrJSON(o))
				}
				return
			}
			if !ok || o.Severity != tc.want || wrBandOf(o) != tc.band {
				t.Fatalf("%s %s, want %s %s", o.Severity, wrBandOf(o), tc.want, tc.band)
			}
		})
	}
}

// 日の値に無い口は 0 でなく下限とみなす。上位の数で切った日は、その日の「無い口の値」(残した口の最小) を使う (落ちた口が、ふだんより低く見えて鳴らない)。
func TestWriteRepeatFloor(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.wrHistory(wrPay, 0)
	m.wrHour("user:300", wrPay, 120, 1)
	if got, _ := runWriteRepeat(t, m, writeRepeatCheck()); got[wrOne("user:300", wrPay)].Severity != High {
		t.Fatalf("下限 (10) の 10 倍以上なのに high でない: %v", got)
	}
	for d := 6; d <= 19; d++ {
		m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatPeakOf, 45) // 切った日: 残した口の最小が 45
	}
	if got, _ := runWriteRepeat(t, m, writeRepeatCheck()); len(got) != 0 {
		t.Fatalf("切った日の値 (45) の 3 倍を超えないのに鳴った: %v", got)
	}
	m.wrHour("user:300", wrPay, 140, 1)
	got, _ := runWriteRepeat(t, m, writeRepeatCheck())
	if o := got[wrOne("user:300", wrPay)]; o.Severity != Medium || wrBandOf(o) != `{"days":14,"max":45,"over_days":0}` {
		t.Fatalf("%v", got)
	}
}

// hourly は前の日も評価する (ADR 0147)。ほかのソースの値・形の違う key・ありえない値は読まない。
func TestWriteRepeatInputs(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.wrHistory(wrPay, 30)
	m.wrHourAt("2026-10-20", "23", "user:300", wrPay, 150, 1)
	m.put(wrDay, "api", cwlogs.MetricWriteRepeatHour, "user:301|06|n|"+wrPay, 500) // sources に無いソース
	for _, key := range []string{"user:302|06|n|GET /orders", "user:302|24|n|" + wrPay, "User|06|n|" + wrPay, "user:302|06|n", "user:302|06|x|" + wrPay} {
		m.put(wrDay, "web", cwlogs.MetricWriteRepeatHour, key, 500)
	}
	m.put(wrDay, "web", cwlogs.MetricWriteRepeatHour, "user:303|06|n|"+wrPay, -5)
	got, _ := runWriteRepeat(t, m, writeRepeatCheck())
	if len(got) != 1 || got["one_subject|web|user:300|2026-10-20|"+wrPay].Severity != Medium {
		t.Fatalf("%v", got)
	}
}

// 日の値はストアの値 (ログ由来)。どんな値からも: 落ちない、重大度は low・medium・high だけ、Key は理由で始まり、data は JSON にできる。
// 件数が線に届かない組は知らせない。
func FuzzWriteRepeatEvaluate(f *testing.F) {
	f.Add("user:300|06|n|POST /orders/:id/pay", 120.0, "user:300|06|paths|POST /orders/:id/pay", 1.0, "POST /orders/:id/pay", 30.0, 10.0)
	f.Add("user:300|06|n|POST /a", 1e308, "user:300|06|paths|POST /a", -1.0, "POST /a", 1e308, 1e308)
	f.Add("x", 0.0, "|||", 5.0, "", 0.0, 0.0)
	f.Fuzz(func(t *testing.T, k1 string, v1 float64, k2 string, v2 float64, ep string, peak, floor float64) {
		m := metricSeed{newStore(t), t}
		m.wrRead(10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21)
		for d := 10; d <= 19; d++ {
			m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatPeak, ep, peak)
			m.put(wrDate(d), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatPeakOf, floor)
		}
		m.put(wrDay, "web", cwlogs.MetricWriteRepeatHour, k1, v1)
		m.put(wrDay, "web", cwlogs.MetricWriteRepeatHour, k2, v2)
		obs, _, err := writeRepeatCheck().EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			if o.Severity != Low && o.Severity != Medium && o.Severity != High {
				t.Fatalf("重大度 %q", o.Severity)
			}
			if !strings.HasPrefix(o.Key, "one_subject|web|") && !strings.HasPrefix(o.Key, "many_subjects|web|") {
				t.Fatalf("key %q", o.Key)
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatalf("data: %v", err)
			}
			if !(v1 >= 100) && !(v2 >= 100) {
				t.Fatalf("線に届かないのに知らせた: %s", o.Key)
			}
		}
	})
}

package checks

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// page_harvest (ADR 0183) の判定。値はすべて架空。

func harvestCheck() PageHarvest {
	return PageHarvest{Trusted: []string{"203.0.113.0/24"}, Config: config.PageHarvest{Sources: []string{"web"}, Window: "60m", MinCount: 600, Factor: 5, BaselineDays: 14, MaxLookups: 6, Paths: []string{"/items"}}}
}

type memHarvest struct {
	memSurge
	sig string
}

func newHarvest(c PageHarvest) *memHarvest { return &memHarvest{sig: c.Config.Sig(c.Trusted)} }

// hours は日の全部の時を静かにし、states の時だけを置き換える。
func (m *memHarvest) hours(date string, n int, states map[int]float64) {
	for h := 0; h < n; h++ {
		v := float64(cwlogs.HarvestQuiet)
		if s, ok := states[h]; ok {
			v = s
		}
		m.put(date, cwlogs.MetricHarvestHour, fmt.Sprintf("%02d|%s", h, m.sig), v)
	}
}

func (m *memHarvest) window(date, ip string, end int, n float64) {
	day, _ := time.Parse("2006-01-02", date)
	m.put(date, cwlogs.MetricHarvestWindow, fmt.Sprintf("%s|%02d|%s", ip, end, m.sig), n)
	m.put(date, cwlogs.MetricHarvestAt, fmt.Sprintf("%s|%02d|%s", ip, end, m.sig), float64(day.Add(time.Duration(end)*time.Hour-30*time.Minute).Unix()))
}

func (m *memHarvest) past(days int) {
	for d := 1; d <= days; d++ {
		m.hours(time.Date(2026, 10, 21-d, 0, 0, 0, 0, time.UTC).Format("2006-01-02"), 24, nil)
	}
}

func harvestEval(t testing.TB, c PageHarvest, m *memHarvest, hh int, al *allowlist.List) (string, []Observation, string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(t.Context(), m, surgeWindow(21, hh), al)
	if err != nil {
		t.Fatal(err)
	}
	var l []string
	for _, o := range obs {
		l = append(l, o.Key+" "+string(o.Severity))
	}
	return strings.Join(l, "\n"), obs, strings.Join(notes, "\n")
}

const harvestDayKey = "2026-10-21"

// 線は max(min_count, 自分の過去の最大 × factor)。
func TestPageHarvestLine(t *testing.T) {
	c := harvestCheck()
	m := newHarvest(c)
	m.past(14)
	m.hours(harvestDayKey, 10, map[int]float64{5: cwlogs.HarvestLooked})
	m.window(harvestDayKey, "198.51.100.1", 5, 600) // 初めて。ちょうど線
	m.window(harvestDayKey, "198.51.100.2", 5, 599)
	m.window(harvestDayKey, "198.51.100.3", 5, 999) // 過去 200 → 線 1,000
	m.window("2026-10-15", "198.51.100.3", 5, 200)
	m.window(harvestDayKey, "198.51.100.4", 5, 1000)
	m.window(harvestDayKey, "198.51.100.4", 6, 1500)
	m.window("2026-10-15", "198.51.100.4", 5, 200)
	m.window(harvestDayKey, "198.51.100.5", 5, 700) // baseline_days より前の多さは見ない
	m.window("2026-10-06", "198.51.100.5", 5, 5000)
	m.put(harvestDayKey, cwlogs.MetricHarvestJA4, "198.51.100.4|06|"+m.sig+"|t13d311100_eeeeeeeeeeee_ffffffffffff", 2)
	keys, obs, notes := harvestEval(t, c, m, 10, nil)
	if want := "web|198.51.100.4|2026-10-21 medium\nweb|198.51.100.5|2026-10-21 medium\nweb|198.51.100.1|2026-10-21 medium"; keys != want || notes != "" {
		t.Fatalf("%s\n注記 %s", keys, notes)
	}
	wantTrial(t, obs[0], map[string]float64{"count": 1500, "line": 1000, "usual_max": 200, "baseline_days_read": 14})
	wantTrial(t, obs[1], map[string]float64{"count": 700, "line": 600, "usual_max": 0, "baseline_days_read": 14})
	d := obs[0].Data
	if d["count"] != 1500.0 || d["line"] != 1000.0 || d["usual_max"] != 200.0 || d["window_from"] != "2026-10-21T05:30:00Z" || d["window_to"] != "2026-10-21T06:30:00Z" ||
		d["last_ja4"] != "t13d311100_eeeeeeeeeeee_ffffffffffff" || d["ja4_kinds"] != 2.0 || d["baseline_days_read"] != 14 {
		t.Fatalf("%v", d)
	}
	if !strings.Contains(obs[0].Summary, "過去の日の最大は 200 件") || !strings.Contains(obs[1].Summary, "過去にこの多さの記録は無い") {
		t.Fatalf("%s\n%s", obs[0].Summary, obs[1].Summary)
	}
}

// 全部の時を読めた過去の日が半分に満たない間は low。上限を超えた日・読めない時間のある日・欠けた日は数えない。
func TestPageHarvestBaselineDays(t *testing.T) {
	c := harvestCheck()
	for _, x := range []struct {
		name  string
		days  int
		extra map[int]float64 // 7 日目だけを置き換える
		want  Severity
	}{
		{"半分ちょうど", 7, nil, Medium},
		{"引いた時間も読めた", 7, map[int]float64{3: cwlogs.HarvestLooked}, Medium},
		{"1 日足りない", 6, nil, Low},
		{"上限を超えた日", 7, map[int]float64{3: cwlogs.HarvestOver}, Low},
		{"読めない時間のある日", 7, map[int]float64{3: cwlogs.HarvestUnread}, Low},
	} {
		m := newHarvest(c)
		m.past(x.days)
		if x.extra != nil {
			m = newHarvest(c)
			m.past(6)
			m.hours("2026-10-14", 24, x.extra)
		}
		m.hours(harvestDayKey, 10, nil)
		m.window(harvestDayKey, "198.51.100.1", 5, 600)
		_, obs, notes := harvestEval(t, c, m, 10, nil)
		if len(obs) != 1 || obs[0].Severity != x.want || strings.Contains(notes, "平常が分からない") != (x.want == Low) {
			t.Errorf("%s: %v\n%s", x.name, obs, notes)
		}
	}
}

// 分からない事は注記に出す。0 件と言わない。
func TestPageHarvestNotes(t *testing.T) {
	c := harvestCheck()
	m := newHarvest(c)
	m.past(14)
	m.hours(harvestDayKey, 10, map[int]float64{1: cwlogs.HarvestOver, 2: cwlogs.HarvestOver, 3: cwlogs.HarvestUnread, 4: cwlogs.HarvestLooked, 5: cwlogs.HarvestLooked})
	hour := func(name string, h int, v float64) { m.put(harvestDayKey, name, fmt.Sprintf("%02d|%s", h, m.sig), v) }
	hour(cwlogs.MetricHarvestCut, 4, 300)
	hour(cwlogs.MetricHarvestCut, 5, 299)
	hour(cwlogs.MetricHarvestBots, 4, 1200)
	m.put(harvestDayKey, cwlogs.MetricHarvestUpper, "198.51.100.8|04|"+m.sig, 650)
	m.put(harvestDayKey, cwlogs.MetricHarvestUpper, "198.51.100.9|04|"+m.sig, 590) // 線に届かない
	m.put(harvestDayKey, cwlogs.MetricHarvestUpper, "198.51.100.1|04|"+m.sig, 900) // 知らせた人は数えない
	m.window(harvestDayKey, "198.51.100.1", 4, 700)
	_, obs, notes := harvestEval(t, c, m, 10, nil)
	for _, want := range []string{"ほかに 2 つある", "1 時間は、ふるいの材料", "1 時間は送り元が多く", "1200 件を外している", "1 個の送り元は、線に届いたかもしれない"} {
		if !strings.Contains(notes, want) {
			t.Errorf("注記に %q が無い:\n%s", want, notes)
		}
	}
	if len(obs) != 1 || obs[0].Data["excluded_requests_in_source"] != 1200.0 {
		t.Fatalf("%v", obs)
	}
	empty := newHarvest(c)
	if _, obs, notes := harvestEval(t, c, empty, 10, nil); len(obs) != 0 || !strings.Contains(notes, "読んだ時間が無い") || strings.Contains(notes, "2026-10-20") {
		t.Fatalf("%v %s", obs, notes)
	}
	// 数え方を変える前の値は読まない (同じ日に、変えた後の値が混ざっていても)
	c.Config.Window = "30m"
	mixed := newHarvest(c)
	mixed.hours(harvestDayKey, 10, nil)
	mixed.ms = append(mixed.ms, m.ms...)
	if keys, _, _ := harvestEval(t, c, mixed, 10, nil); keys != "" {
		t.Fatalf("前の数え方の値で知らせた: %s", keys)
	}
	if _, obs, notes := harvestEval(t, c, m, 10, nil); len(obs) != 0 || !strings.Contains(notes, "読んだ時間が無い") {
		t.Fatalf("%v %s", obs, notes)
	}
}

// 1 日に 20 件まで。先に線へ届いた順に残すので、後の時間に多い送り元が増えても、知らせた顔ぶれは変わらない。
func TestPageHarvestTop(t *testing.T) {
	c := harvestCheck()
	m := newHarvest(c)
	m.past(14)
	m.hours(harvestDayKey, 5, nil)
	for i := 1; i <= 21; i++ {
		m.window(harvestDayKey, fmt.Sprintf("198.51.100.%d", i), 4, 600+float64(i))
	}
	before, _, notes := harvestEval(t, c, m, 5, nil)
	if strings.Count(before, "\n") != 19 || strings.Contains(before, "198.51.100.1|") || !strings.Contains(notes, "線に届いた送り元が 21 個あり、先に届いた 20 個だけを知らせている (ほかに 1 個)") {
		t.Fatalf("%s\n%s", before, notes)
	}
	m.hours(harvestDayKey, 6, nil)
	m.window(harvestDayKey, "198.51.100.99", 5, 9000)
	m.window(harvestDayKey, "198.51.100.1", 5, 9000)
	after, _, notes := harvestEval(t, c, m, 6, nil)
	if after != before || !strings.Contains(notes, "ほかに 2 個") {
		t.Fatalf("%s\n%s", after, notes)
	}
}

// allowlist の source_ips は外し、shared_sources は線を上げる。夜中をまたぐ窓は 1 度だけ。
func TestPageHarvestAllowlistAndMidnight(t *testing.T) {
	al, err := allowlist.Parse([]byte("shared_sources:\n  - { cidr: 198.51.100.0/28, note: school }\nsource_ips:\n  - { cidr: 192.0.2.1/32, note: office }\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := harvestCheck()
	m := newHarvest(c)
	m.past(14)
	m.hours(harvestDayKey, 2, nil)
	m.window(harvestDayKey, "192.0.2.1", 1, 99999)
	m.window(harvestDayKey, "198.51.100.1", 1, 2999)
	m.window(harvestDayKey, "198.51.100.2", 1, 3000)
	m.put(harvestDayKey, cwlogs.MetricHarvestUpper, "192.0.2.1|01|"+m.sig, 99999.5)
	m.window("2026-10-20", "198.51.100.50", 24, 700)
	m.put("2026-10-20", cwlogs.MetricHarvestAfter, "198.51.100.50|24|"+m.sig, 599)
	m.window("2026-10-20", "198.51.100.51", 24, 700)
	m.put("2026-10-20", cwlogs.MetricHarvestAfter, "198.51.100.51|24|"+m.sig, 600) // 次の日の分だけで届く
	keys, obs, notes := harvestEval(t, c, m, 2, al)
	if keys != "web|198.51.100.50|2026-10-20 medium\nweb|198.51.100.2|2026-10-21 medium" || notes != "" {
		t.Fatalf("%s\n%s", keys, notes)
	}
	if obs[1].Data["shared"] != true || obs[1].Data["line"] != 3000.0 || !strings.Contains(obs[1].Summary, "shared_sources") {
		t.Fatalf("%v", obs[1])
	}
	c.Config.SharedMinCount = 2999
	if keys, _, _ := harvestEval(t, c, m, 2, al); !strings.Contains(keys, "198.51.100.1|") {
		t.Fatal(keys)
	}
}

func TestPageHarvestDisabled(t *testing.T) {
	if c := (PageHarvest{}); !strings.Contains(c.Disabled(), "checks.page_harvest.sources is empty") {
		t.Fatal(c.Disabled())
	}
	if harvestCheck().Disabled() != "" {
		t.Fatal("disabled")
	}
}

// 守る規則: 壊れた key・値でもパニックしない。指摘は正規の送り元にだけ出て、数は線以上、重大度は medium まで。
func FuzzPageHarvestKeys(f *testing.F) {
	f.Add("198.51.100.1", "05", "", 700.0, 1.7e9)
	f.Add("fe80::1%x", "24", "|x", -1.0, 1e300)
	f.Add("198.51.100.1|05", "99", "", 1e300, -5.0)
	f.Fuzz(func(t *testing.T, ip, end, tail string, n, at float64) {
		c := harvestCheck()
		m := newHarvest(c)
		m.hours(harvestDayKey, 10, nil)
		for _, name := range []string{cwlogs.MetricHarvestWindow, cwlogs.MetricHarvestUpper, cwlogs.MetricHarvestAfter, cwlogs.MetricHarvestJA4, cwlogs.MetricHarvestHour} {
			m.put(harvestDayKey, name, ip+"|"+end+"|"+m.sig+tail, n)
		}
		m.put(harvestDayKey, cwlogs.MetricHarvestAt, ip+"|"+end+"|"+m.sig, at)
		_, obs, _ := harvestEval(t, c, m, 10, nil)
		for _, o := range obs {
			if _, ok := harvestEnd(end, 24); !ok || o.Data["count"].(float64) < o.Data["line"].(float64) || o.Severity.Rank() > Medium.Rank() || o.Key != "web|"+ip+"|"+harvestDayKey {
				t.Fatalf("%+v", o)
			}
		}
	})
}

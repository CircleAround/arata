package checks

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// source_volume_drop (ソースの日の量の急落。ADR 0109)。値はすべて架空。
//
// 評価する日は 2026-12-06 (日曜日)。daily の窓 [12-06 09:00, 12-07 09:00) の日は 12-06 と 12-07 で、12-07 は読み終えていない。

var volDay = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

const volEval = "2026-12-06"

type volFixture struct {
	t  *testing.T
	st *store.Dir
}

func newVolFixture(t *testing.T) *volFixture {
	return &volFixture{t: t, st: newStore(t)}
}

// day は volDay から back 日前の日に、行の数 lines (負なら lines_total を置かない。0 行の日と同じ) と読み終えた時の数 hours を置く。
func (f *volFixture) day(source string, back int, lines float64, hours float64) {
	f.t.Helper()
	date := volDay.AddDate(0, 0, -back).Format(record.DateLayout)
	put := func(metric string, v float64) {
		if err := f.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: source, From: record.KindHTTPAccess, Metric: metric, Value: v}); err != nil {
			f.t.Fatal(err)
		}
	}
	if lines >= 0 {
		put(cwlogs.MetricLinesTotal, lines)
	}
	if hours >= 0 {
		put(cwlogs.MetricLinesHours, hours)
	}
}

// history は back = 1..n の日を、毎日 lines 行・24 時で置く (weekday が 0 より大きければ、評価する日と同じ曜日だけ weekday 行)。
func (f *volFixture) history(source string, n int, lines, weekday float64) {
	for back := 1; back <= n; back++ {
		v := lines
		if weekday > 0 && back%7 == 0 {
			v = weekday
		}
		f.day(source, back, v, 24)
	}
}

func (f *volFixture) eval() ([]Observation, []string) {
	f.t.Helper()
	cfg := config.DefaultChecks().SourceVolumeDrop
	cfg.Sources = []string{"web"}
	obs, notes, err := SourceVolumeDrop{Config: cfg}.EvaluateWithNotes(context.Background(), f.st,
		collect.Window{From: volDay.Add(9 * time.Hour), To: volDay.Add(33 * time.Hour)}, &allowlist.List{})
	if err != nil {
		f.t.Fatal(err)
	}
	return obs, notes
}

func TestSourceVolumeDropStopAndDrop(t *testing.T) {
	for _, c := range []struct {
		name  string
		lines float64
		want  Severity
	}{
		{"行が無い (lines_total が残らない日)", -1, High},
		{"5% 以下", 500, High},
		{"30% 以下", 2500, Medium},
		{"30% を超える", 3500, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newVolFixture(t)
			f.history("web", 28, 10000, 0)
			f.day("web", 0, c.lines, 24)
			f.day("web", -1, 100, 9) // 12-07 は読み終えていない
			obs, _ := f.eval()
			if c.want == "" {
				if len(obs) != 0 {
					t.Fatalf("鳴らない: %+v", obs)
				}
				return
			}
			if len(obs) != 1 || obs[0].Key != "web" || obs[0].Severity != c.want {
				t.Fatalf("obs: %+v", obs)
			}
			o := obs[0]
			lines := max(c.lines, 0)
			for k, want := range map[string]any{"source": "web", "date": volEval, "lines": lines, "baseline_14d": 10000.0, "baseline_weekday": 10000.0, "weekday": true, "collected_days": 14} {
				if o.Data[k] != want {
					t.Errorf("data.%s = %v (%T), want %v", k, o.Data[k], o.Data[k], want)
				}
			}
			if !strings.Contains(o.Summary, "web") || !strings.Contains(o.Summary, volEval) || !strings.Contains(o.Summary, "10,000") {
				t.Errorf("summary: %s", o.Summary)
			}
			// state のチェックなので、Fingerprint に日・行の数を入れない (同じ重大度のまま続く間は still_open で、毎日は鳴らさない)
			if o.Fingerprint != fingerprint(c.want, nil) {
				t.Errorf("fingerprint: %q", o.Fingerprint)
			}
		})
	}
}

// 週末に少ないアプリ: 同じ曜日の中央値 (MW) と直近 14 日の中央値 (M14) の小さいほうと比べるので、週末の少なさでは鳴らない。
func TestSourceVolumeDropWeekday(t *testing.T) {
	f := newVolFixture(t)
	f.history("web", 28, 10000, 2000) // 日曜日だけ 2,000 行
	f.day("web", 0, 1900, 24)
	if obs, _ := f.eval(); len(obs) != 0 {
		t.Fatalf("週末の少なさで鳴った: %+v", obs)
	}
	// 日曜日がふだんの 2,000 行から 400 行に減れば、medium (400 ≤ 0.3 × 2,000)
	f.day("web", 0, 400, 24)
	obs, _ := f.eval()
	if len(obs) != 1 || obs[0].Severity != Medium || obs[0].Data["baseline_weekday"] != 2000.0 {
		t.Fatalf("obs: %+v", obs)
	}
}

// 読み終えていない日 (lines_hours が 24 でない・無い) は判定しない。開いている finding は観測し直して保つ (読めなかったことを「戻った」と誤らない。posture と同じ)。
func TestSourceVolumeDropIncompleteDayKeepsFinding(t *testing.T) {
	f := newVolFixture(t)
	f.history("web", 28, 10000, 0)
	f.day("web", 0, 3000, 23)
	if obs, _ := f.eval(); len(obs) != 0 {
		t.Fatalf("読み終えていない日を判定した: %+v", obs)
	}
	prev := store.Finding{ID: "f1", Check: "source_volume_drop", Key: "web", Status: store.FindingOpen, Severity: string(High), Summary: "前の観測",
		Fingerprint: fingerprint(High, nil), Data: map[string]any{"source": "web"}, FirstSeen: volDay, LastSeen: volDay}
	if err := f.st.UpsertFinding(context.Background(), prev); err != nil {
		t.Fatal(err)
	}
	obs, _ := f.eval()
	if len(obs) != 1 || obs[0].Key != "web" || obs[0].Severity != High || obs[0].Summary != "前の観測" {
		t.Fatalf("前の finding を保つ: %+v", obs)
	}
	// 平常帯の行の数が少なすぎて判定しない日も同じ (止まったまま 1 週を過ぎ、中央値が 0 に下がったときに resolved にしない)
	f2 := newVolFixture(t)
	f2.history("web", 8, 0, 0)
	f2.day("web", 0, 0, 24)
	if err := f2.st.UpsertFinding(context.Background(), prev); err != nil {
		t.Fatal(err)
	}
	if obs, _ := f2.eval(); len(obs) != 1 || obs[0].Summary != "前の観測" {
		t.Fatalf("判定しない日も保つ: %+v", obs)
	}
}

// 初めの日 (ADR 0109 の 4 節): 読み終えた日が 3 日未満は判定しない。3〜6 日は止まった (high) だけ。7 日からは medium も。
// 同じ曜日の点が min_weekday_points 未満の間は、直近の中央値だけと比べ、data.weekday は false。
func TestSourceVolumeDropEarlyDays(t *testing.T) {
	for _, c := range []struct {
		days  int
		lines float64
		want  Severity
		note  string
	}{
		{2, -1, "", "あと 1 日"},
		{3, -1, High, ""},
		{3, 2500, "", ""},
		{6, 2500, "", ""},
		{7, 2500, Medium, ""},
	} {
		f := newVolFixture(t)
		f.history("web", c.days, 10000, 0)
		f.day("web", 0, c.lines, 24)
		obs, notes := f.eval()
		got := Severity("")
		if len(obs) == 1 {
			got = obs[0].Severity
			if obs[0].Data["weekday"] != false || obs[0].Data["baseline_weekday"] != nil {
				t.Errorf("%d 日: 同じ曜日の点が足りない: %v", c.days, obs[0].Data)
			}
		}
		if len(obs) > 1 || got != c.want {
			t.Errorf("%d 日・%v 行: got %v (%+v), want %v", c.days, c.lines, got, obs, c.want)
		}
		if c.note != "" && !strings.Contains(strings.Join(notes, "\n"), c.note) {
			t.Errorf("%d 日: notes %v, want %q", c.days, notes, c.note)
		}
	}
}

// 平常帯は読み終えた日だけで取る (ADR 0090 と同じ考え)。収集していない日 (lines_hours が無い) は母数から外し、0 と数えない。
// 平常の行の数が min_lines 未満のソースは判定しない (notes に出す)。設定に無いソースは見ない。
func TestSourceVolumeDropBaselineDays(t *testing.T) {
	f := newVolFixture(t)
	for back := 1; back <= 28; back++ {
		if back%2 == 0 {
			f.day("web", back, -1, -1) // 収集していない日
			continue
		}
		f.day("web", back, 10000, 24)
	}
	f.day("web", 0, 6000, 24)
	obs, _ := f.eval()
	if len(obs) != 0 {
		t.Fatalf("収集していない日を 0 と数えた: %+v", obs)
	}
	f.day("web", 0, 2000, 24)
	obs, _ = f.eval()
	if len(obs) != 1 || obs[0].Data["collected_days"] != 7 {
		t.Fatalf("obs: %+v", obs)
	}

	small := newVolFixture(t)
	small.history("web", 28, 500, 0)
	small.day("web", 0, -1, 24)
	small.history("other", 28, 10000, 0)
	small.day("other", 0, -1, 24)
	obs, notes := small.eval()
	if len(obs) != 0 || !strings.Contains(strings.Join(notes, "\n"), "min_lines") {
		t.Fatalf("少ないソース・設定に無いソース: %+v %v", obs, notes)
	}
}

// volumeObs は 28 日の平常 (10,000 行) の後の評価する日に lines 行 (負なら行の無い日) を置いて評価する (片付けの表の上がる余地の確かめ)。
func volumeObs(t *testing.T, lines float64) map[string]Observation {
	t.Helper()
	f := newVolFixture(t)
	f.history("web", 28, 10000, 0)
	f.day("web", 0, lines, 24)
	obs, _ := f.eval()
	by := map[string]Observation{}
	for _, o := range obs {
		by[o.Key] = o
	}
	return by
}

// incoming は volDay から back 日前の日に、ロググループに届いた行の数 (incoming_events。engine が IncomingLogEvents から書く) を置く。
func (f *volFixture) incoming(source string, back int, v float64) {
	f.t.Helper()
	date := volDay.AddDate(0, 0, -back).Format(record.DateLayout)
	if err := f.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: source, Metric: cwmetrics.MetricIncomingEvents, Value: v}); err != nil {
		f.t.Fatal(err)
	}
}

// 日の行の数が残らないソース (週次の log_hygiene だけが読む・形式 text) は、届いた行の数 (incoming_events) で同じ判定をする (ADR 0136)。
// 止まれば high、大きく減れば medium、平常なら鳴らない。data の basis で見分ける。
func TestSourceVolumeDropIncoming(t *testing.T) {
	for _, c := range []struct {
		name string
		v    float64
		want Severity
	}{
		{"止まった (0)", 0, High},
		{"30% 以下", 2500, Medium},
		{"平常", 9000, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newVolFixture(t)
			for back := 1; back <= 28; back++ {
				f.incoming("web", back, 10000)
			}
			f.incoming("web", 0, c.v)
			obs, _ := f.eval()
			if c.want == "" {
				if len(obs) != 0 {
					t.Fatalf("鳴らない: %+v", obs)
				}
				return
			}
			if len(obs) != 1 || obs[0].Severity != c.want || obs[0].Data["basis"] != "incoming_events" || obs[0].Data["date"] != volEval {
				t.Fatalf("obs: %+v", obs)
			}
			if c.v > 0 && !strings.Contains(obs[0].Summary, "届いた行の数") {
				t.Fatalf("summary: %s", obs[0].Summary)
			}
		})
	}
	// 日の行の数があるソースは、そちらで判定する (incoming_events が止まっていても使わない)
	f := newVolFixture(t)
	f.history("web", 28, 10000, 0)
	f.day("web", 0, 9000, 24)
	for back := 0; back <= 28; back++ {
		f.incoming("web", back, 0)
	}
	if obs, _ := f.eval(); len(obs) != 0 {
		t.Fatalf("lines を先に使う: %+v", obs)
	}
	// どちらも無い日は判定せず、開いている指摘を保つ (notes に出す)
	f2 := newVolFixture(t)
	if obs, notes := f2.eval(); len(obs) != 0 || len(notes) != 1 {
		t.Fatalf("%v %v", obs, notes)
	}
}

func (f *volFixture) evalRise(ratio float64) ([]Observation, []string) {
	f.t.Helper()
	cfg := config.DefaultChecks().SourceVolumeDrop
	cfg.Sources = []string{"web"}
	cfg.RiseRatio = ratio
	obs, notes, err := SourceVolumeDrop{Config: cfg}.EvaluateWithNotes(context.Background(), f.st,
		collect.Window{From: volDay.Add(9 * time.Hour), To: volDay.Add(33 * time.Hour)}, &allowlist.List{})
	if err != nil {
		f.t.Fatal(err)
	}
	return obs, notes
}

// 急増 (ADR 0136 の追記・段 3): rise_ratio を書いたときだけ、平常帯の大きいほうの rise_ratio 倍以上で medium。Key は rise:<ソース>。
func TestSourceVolumeDropRise(t *testing.T) {
	f := newVolFixture(t)
	f.history("web", 28, 10000, 0)
	f.day("web", 0, 50000, 24)
	if obs, _ := f.evalRise(0); len(obs) != 0 {
		t.Fatalf("rise_ratio を書かなければ見ない: %+v", obs)
	}
	obs, _ := f.evalRise(5)
	if len(obs) != 1 || obs[0].Key != RiseKeyPrefix+"web" || obs[0].Severity != Medium {
		t.Fatalf("5 倍で medium: %+v", obs)
	}
	d := obs[0].Data
	if d["direction"] != "rise" || d["ratio"] != 5.0 || d["baseline"] != 10000.0 || d["basis"] != "lines" {
		t.Fatalf("data: %+v", d)
	}
	if !strings.Contains(obs[0].Summary, "5.0 倍") || !strings.Contains(obs[0].Summary, "50,000") {
		t.Fatalf("summary: %s", obs[0].Summary)
	}
	f.day("web", 0, 49999, 24)
	if obs, _ := f.evalRise(5); len(obs) != 0 {
		t.Fatalf("5 倍未満で鳴った: %+v", obs)
	}
}

// 増える方は、直近と同じ曜日の中央値の大きいほうと比べる (ふだん多い曜日で鳴らさない)。
func TestSourceVolumeDropRiseWeekday(t *testing.T) {
	f := newVolFixture(t)
	f.history("web", 28, 10000, 30000) // 日曜日だけ 30,000 行
	f.day("web", 0, 60000, 24)
	if obs, _ := f.evalRise(5); len(obs) != 0 {
		t.Fatalf("ふだん多い曜日で鳴った: %+v", obs)
	}
	f.day("web", 0, 150000, 24)
	obs, _ := f.evalRise(5)
	if len(obs) != 1 || obs[0].Data["baseline"] != 30000.0 || obs[0].Data["baseline_weekday"] != 30000.0 {
		t.Fatalf("obs: %+v", obs)
	}
}

// 平常帯が 7 日に満たない間と、平常帯が min_lines 未満のソースは、増える方を見ない。止まった (high) は今までどおり。
func TestSourceVolumeDropRiseGates(t *testing.T) {
	f := newVolFixture(t)
	f.history("web", 5, 10000, 0)
	f.day("web", 0, 100000, 24)
	if obs, _ := f.evalRise(5); len(obs) != 0 {
		t.Fatalf("初めの日に急増で鳴った: %+v", obs)
	}
	f2 := newVolFixture(t)
	f2.history("web", 28, 100, 0)
	f2.day("web", 0, 100000, 24)
	if obs, _ := f2.evalRise(5); len(obs) != 0 {
		t.Fatalf("min_lines 未満で鳴った: %+v", obs)
	}
	// 止まった日は rise を書いても high のまま (Key は今までどおりソースの名前)
	f3 := newVolFixture(t)
	f3.history("web", 28, 10000, 0)
	f3.day("web", 0, 0, 24)
	if obs, _ := f3.evalRise(5); len(obs) != 1 || obs[0].Key != "web" || obs[0].Severity != High {
		t.Fatalf("止まった: %+v", obs)
	}
}

// 開いている急増の finding は、読み終えた日が無い run でも保つ (止まったの finding と同じ)。
func TestSourceVolumeDropRiseKeepsFinding(t *testing.T) {
	f := newVolFixture(t)
	f.history("web", 28, 10000, 0)
	f.day("web", 0, 90000, 20)
	prev := store.Finding{ID: "f1", Check: "source_volume_drop", Key: RiseKeyPrefix + "web", Status: store.FindingOpen, Severity: string(Medium), Summary: "前の急増",
		Fingerprint: fingerprint(Medium, nil), Data: map[string]any{"source": "web"}, FirstSeen: volDay, LastSeen: volDay}
	if err := f.st.UpsertFinding(context.Background(), prev); err != nil {
		t.Fatal(err)
	}
	obs, _ := f.evalRise(5)
	if len(obs) != 1 || obs[0].Key != RiseKeyPrefix+"web" || obs[0].Summary != "前の急増" {
		t.Fatalf("前の急増を保つ: %+v", obs)
	}
}

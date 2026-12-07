package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// account_suspension・account_suspension_open (ADR 0106 の 2 節)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

func suspensionCfg() config.AccountSuspension {
	c := config.DefaultChecks().AccountSuspension
	c.Sources = []string{"web"}
	return c
}

// seedSuspension は表の始まりの日 since と、lines_total のある日 [from, 10-21] を作る。
func seedSuspension(t *testing.T, st *store.Dir, since string, from int) metricSeed {
	t.Helper()
	if _, err := st.ApplySuspensions(context.Background(), "web", since, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	m := metricSeed{st, t}
	for d := from; d <= 21; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "web", cwlogs.MetricLinesTotal, "", 1000)
	}
	return m
}

func TestAccountSuspensionSpike(t *testing.T) {
	st := newStore(t)
	m := seedSuspension(t, st, "2026-10-01", 6)
	for d := 7; d <= 20; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "web", cwlogs.MetricSuspensionEventsHour, "lock|admin|01", 2)
	}
	day := "2026-10-21"
	m.put(day, "web", cwlogs.MetricSuspensionEventsHour, "lock|admin|01", 7)    // 中央値 2 × 3 = 6 を超える
	m.put(day, "web", cwlogs.MetricSuspensionEventsHour, "lock|admin|02", 5)    // 平常の無い時は min_count 5。超えない
	m.put(day, "web", cwlogs.MetricSuspensionEventsHour, "release|admin|03", 9) // release は数えない
	m.put(day, "web", cwlogs.MetricSuspensionEventsHour, "lock|system|03", 6)
	m.put(day, "web", cwlogs.MetricSuspensionEventsHour, "lock|other|03", 60) // other は見ない
	m.put(day, "other", cwlogs.MetricSuspensionEventsHour, "lock|api_key|03", 60)
	m.put(day, "web", cwlogs.MetricSuspensionByOperator, "admin:7", 12)
	m.put(day, "web", cwlogs.MetricSuspensionByOperator, "system:fake_admin", 6)
	m.put(day, "web", cwlogs.MetricTrapIPHits, "198.51.100.7|lock|fake_admin|path", 6)
	if _, err := st.ApplySuspensions(context.Background(), "web", day, []store.SuspensionEvent{{ID: "42", ByKind: "admin", LockFirst: trapAt(21, 1, 0), LockLast: trapAt(21, 1, 0)}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	obs, notes, err := AccountSuspension{Config: suspensionCfg()}.EvaluateWithNotes(context.Background(), st, appWindow, nil)
	if err != nil || len(notes) != 0 {
		t.Fatalf("%v %v", notes, err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if keysOf(got) != "spike|admin|2026-10-21,spike|system|2026-10-21" {
		t.Fatalf("obs: %v", keysOf(got))
	}
	a := got["spike|admin|2026-10-21"]
	if a.Severity != Medium || fmt.Sprint(a.Data["hours"]) != "[01]" || a.Data["count"] != 12.0 || fmt.Sprint(a.Data["operators"]) != "map[7:12]" ||
		fmt.Sprint(a.Data["open_ids"]) != "[42]" || a.Data["related"] != nil {
		t.Fatalf("%+v", a.Data)
	}
	if b := a.Data["by_hour"].(map[string]hourBand)["01"]; b.Count != 7 || b.Median != 2 || b.Threshold != 6 {
		t.Fatalf("%+v", b)
	}
	s := got["spike|system|2026-10-21"]
	if fmt.Sprint(s.Data["related"]) != "[trap_hit]" || !strings.Contains(s.Summary, "trap_hit") {
		t.Fatalf("system の急増は罠の当たりを related に: %+v", s.Data)
	}
	if strings.Contains(a.Fingerprint, "7") || strings.Contains(a.Fingerprint, "12") {
		t.Fatalf("数を fingerprint に入れない: %q", a.Fingerprint)
	}
}

// 凍結の行を読んだ日 (表の始まりの日以後で lines_total のある日) が min_baseline_days に満たない間は、急増を判定せず注記を出す。
// API の鍵の、平常の無い鍵の判定は続ける。
func TestAccountSuspensionWarmup(t *testing.T) {
	st := newStore(t)
	m := seedSuspension(t, st, "2026-10-18", 1)
	day := "2026-10-21"
	m.put(day, "web", cwlogs.MetricSuspensionEventsHour, "lock|admin|01", 70)
	m.put(day, "web", cwlogs.MetricSuspensionByOperator, "api_key:9", 20)
	obs, notes, err := AccountSuspension{Config: suspensionCfg()}.EvaluateWithNotes(context.Background(), st, appWindow, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Key != "api_key|9|2026-10-21" || len(notes) != 1 || !strings.Contains(notes[0], "あと 4 日") {
		t.Fatalf("%v %v", obs, notes)
	}
}

func TestAccountSuspensionAPIKey(t *testing.T) {
	st := newStore(t)
	m := seedSuspension(t, st, "2026-10-01", 6)
	for d := 7; d <= 20; d++ {
		date := fmt.Sprintf("2026-10-%02d", d)
		for _, k := range []string{"api_key:3", "api_key:4", "api_key:5"} {
			m.put(date, "web", cwlogs.MetricSuspensionByOperator, k, 10)
			m.put(date, "web", cwlogs.MetricSuspensionByOperatorH, k+"|05", 10)
		}
	}
	day := "2026-10-21"
	put := func(op string, hours map[string]float64) {
		var n float64
		for h, v := range hours {
			m.put(day, "web", cwlogs.MetricSuspensionByOperatorH, op+"|"+h, v)
			n += v
		}
		m.put(day, "web", cwlogs.MetricSuspensionByOperator, op, n)
	}
	put("api_key:3", map[string]float64{"05": 12}) // 平常 (日 10・時 05 に 10) の内
	put("api_key:4", map[string]float64{"02": 10}) // 日は平常の内。平常の無い時 02 に min_count 5 を超える
	put("api_key:5", map[string]float64{"05": 31}) // 日の平常 (中央値 10 × 3 = 30) を超える
	put("api_key:9", map[string]float64{"01": 20}) // 平常の無い鍵が api_key_min_count 20 以上
	put("api_key:8", map[string]float64{"01": 19}) // 平常の無い鍵で 20 未満
	put("admin:7", map[string]float64{"01": 500})  // 担当の操作はここでは見ない
	obs := evaluate(t, AccountSuspension{Config: suspensionCfg()}, st, appAllowlist(t))
	if keysOf(obs) != "api_key|4|2026-10-21,api_key|5|2026-10-21,api_key|9|2026-10-21" {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	for k, want := range map[string]string{"api_key|4|2026-10-21": reasonAPIKeyHour, "api_key|5|2026-10-21": reasonAPIKeyDay, "api_key|9|2026-10-21": reasonAPIKeyNew} {
		if o := obs[k]; o.Severity != High || o.Data["reason"] != want {
			t.Errorf("%s: %s %v", k, o.Severity, o.Data["reason"])
		}
	}
	if o := obs["api_key|4|2026-10-21"]; fmt.Sprint(o.Data["over_hours"]) != "[02]" || fmt.Sprint(o.Data["hours"]) != "[02]" || o.Data["count_steps"] != int64(1) {
		t.Fatalf("%+v", o.Data)
	}
	if o := obs["api_key|9|2026-10-21"]; o.Data["threshold"] != 20.0 || o.Data["by_id"] != "9" {
		t.Fatalf("%+v", o.Data)
	}
	// 証拠: 凍結のあった時と、しきい値の何段目か (ADR 0106 の 6 節)。数そのものは入れない
	e := EvidenceOf(obs["api_key|5|2026-10-21"])
	if fmt.Sprint(e.Sets["hours"]) != "[05]" || e.Levels["count"] != 1 {
		t.Fatalf("%s", e.String())
	}
}

func TestAccountSuspensionOpen(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	at := func(m time.Month, d int) time.Time { return time.Date(2026, m, d, 3, 0, 0, 0, time.UTC) }
	lock := func(date string, evs ...store.SuspensionEvent) {
		if _, err := st.ApplySuspensions(ctx, "web", date, evs, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	ev := func(id, kind string, t time.Time) store.SuspensionEvent {
		return store.SuspensionEvent{ID: id, ByKind: kind, LockFirst: t, LockLast: t}
	}
	lock("2026-09-01", ev("s1", "system", at(9, 1)), ev("s2", "system", at(9, 1)), ev("a1", "admin", at(9, 1)))
	lock("2026-09-10", ev("s3", "system", at(9, 10)))
	lock("2026-10-20", ev("s4", "system", at(10, 20))) // open_days (30) を過ぎていない
	cfg := suspensionCfg()
	cfg.MaxOpen.System = 2
	c := AccountSuspensionOpen{Config: cfg}
	if c.Mode() != ModeState || c.Cadence() != Daily {
		t.Fatal("state 型・daily")
	}
	obs := evaluate(t, c, st, appAllowlist(t))
	if keysOf(obs) != "open|system" {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	o := obs["open|system"]
	if o.Severity != Medium || o.Data["count"] != 3 || fmt.Sprint(o.Data["ids"]) != "[s1 s2 s3]" || o.Data["since"] != "2026-09-01" ||
		o.Data["oldest_locked_at"] != "2026-09-01T03:00:00Z" {
		t.Fatalf("%+v", o.Data)
	}
	// 種類の重大度: system 以外は low
	cfg.MaxOpen.Admin = 0
	obs = evaluate(t, AccountSuspensionOpen{Config: cfg}, st, appAllowlist(t))
	if obs["open|admin"].Severity != Low {
		t.Fatalf("%v", obs)
	}
	// 解除すれば数から外れる
	lock("2026-10-21", store.SuspensionEvent{ID: "s1", ByKind: "system", ReleaseLast: at(10, 21)})
	if obs := evaluate(t, AccountSuspensionOpen{Config: cfg}, st, appAllowlist(t)); obs["open|system"].Severity != "" {
		t.Fatalf("%v", obs["open|system"].Data)
	}
}

func TestAccountSuspensionDisabled(t *testing.T) {
	c := config.DefaultChecks().AccountSuspension
	if (AccountSuspension{Config: c}).Disabled() == "" || (AccountSuspensionOpen{Config: c}).Disabled() == "" {
		t.Fatal("sources が空なら判定しない (ADR 0014)")
	}
	reg := NewRegistryFor(config.DefaultChecks())
	for _, n := range []string{"account_suspension", "account_suspension_open"} {
		if _, ok := reg.Get(n); !ok {
			t.Errorf("%s が登録されていない", n)
		}
	}
}

// 罠で凍結した (by=system) 利用者の S には suspended_by と trap_hit の related を添える (ADR 0106 の 2 節「ほかのチェックとの関係」)。
// 重大度は変えない。担当が凍結した利用者・凍結の表の無いソースには添えない。
func TestUserInactiveSuspendedBySystem(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := func(d, h int) time.Time { return time.Date(2026, 10, d, h, 0, 0, 0, time.UTC) }
	putInactive(m, "2026-10-21", "app", "user:70", "locked", "198.51.100.7", 3, 0, at(21, 2))
	putInactive(m, "2026-10-21", "app", "user:71", "locked", "198.51.100.8", 3, 0, at(21, 2))
	putInactive(m, "2026-10-21", "app", "user:72", "locked", "198.51.100.9", 3, 0, at(21, 2))
	if _, err := st.ApplySuspensions(context.Background(), "app", "2026-10-21", []store.SuspensionEvent{
		{ID: "70", ByKind: "system", LockFirst: at(21, 1), LockLast: at(21, 1)},
		{ID: "71", ByKind: "admin", LockFirst: at(21, 1), LockLast: at(21, 1)},
	}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	obs := evaluate(t, UserInactiveAccess{Config: inactiveConfig("app")}, st, appAllowlist(t))
	o := obs["user:70|2026-10-21"]
	if o.Severity != Medium || o.Data["suspended_by"] != "system" || fmt.Sprint(o.Data["related"]) != "[trap_hit]" || o.Data["suspended_at"] != "2026-10-21T01:00:00Z" {
		t.Fatalf("%+v", o.Data)
	}
	for _, k := range []string{"user:71|2026-10-21", "user:72|2026-10-21"} {
		if obs[k].Data["suspended_by"] != nil || obs[k].Data["related"] != nil {
			t.Errorf("%s: %+v", k, obs[k].Data)
		}
	}
}

// suspensionQuery は日の値と開いている凍結だけを返す Query (ファズ用。ストアを作らない)。
type suspensionQuery struct {
	store.Query
	metrics map[string][]record.Metric
	open    []store.SuspensionOpen
}

func (q suspensionQuery) Metrics(_ context.Context, f store.MetricFilter) ([]record.Metric, error) {
	return q.metrics[f.Metric], nil
}

func (q suspensionQuery) OpenSuspensions(context.Context, string) ([]store.SuspensionOpen, string, error) {
	return q.open, "2026-10-01", nil
}

// 日の値の key はログ由来 (収集で形を確かめているが、ストアの値は信用しない。ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `spike|<admin・api_key・system>|<日>` か `api_key|<ID の形>|<日>` で、日は窓の日
//   - 急増は medium、API の鍵は high。data の時 (hours・over_hours) は 00〜23 の 2 桁だけ
//   - 証拠の段 count は 1 以上
func FuzzAccountSuspension(f *testing.F) {
	f.Add("lock|admin|01", "api_key:3", "api_key:3|05", 7.0, 20.0)
	f.Add("lock|system|99", "api_key:a|b", "api_key:x|ab", 1e308, math.NaN())
	f.Add("lock|api_key|", "api_key:", "api_key:|", -1.0, math.Inf(1))
	f.Add("lock|admin|0１", "api_key:3:4", "api_key:3|0", 6.5, 21.0)
	dateOK := map[string]bool{"2026-10-20": true, "2026-10-21": true}
	hourOK := func(h string) bool { return len(h) == 2 && h >= "00" && h <= "23" }
	f.Fuzz(func(t *testing.T, hourKey, opKey, opHourKey string, v, w float64) {
		m := func(metric, key string, val float64, date string) record.Metric {
			return record.Metric{Date: date, Source: "web", Metric: metric, Key: key, Value: val}
		}
		q := suspensionQuery{metrics: map[string][]record.Metric{
			cwlogs.MetricLinesTotal:            {m(cwlogs.MetricLinesTotal, "", 1, "2026-10-21")},
			cwlogs.MetricSuspensionEventsHour:  {m("", hourKey, v, "2026-10-21"), m("", hourKey, w, "2026-10-20")},
			cwlogs.MetricSuspensionByOperator:  {m("", opKey, w, "2026-10-21"), m("", opKey, v, "2026-10-20")},
			cwlogs.MetricSuspensionByOperatorH: {m("", opHourKey, v, "2026-10-21")},
		}}
		cfg := suspensionCfg()
		cfg.Baseline.MinBaselineDays = 0
		obs, _, err := AccountSuspension{Config: cfg}.EvaluateWithNotes(context.Background(), q, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			p := strings.Split(o.Key, "|")
			if len(p) != 3 || !dateOK[p[2]] {
				t.Fatalf("Key %q", o.Key)
			}
			switch p[0] {
			case "spike":
				if o.Severity != Medium || !slices.Contains(suspensionKinds, p[1]) {
					t.Fatalf("%q %s", o.Key, o.Severity)
				}
			case "api_key":
				if o.Severity != High || !cwlogs.ValidUserID(p[1]) {
					t.Fatalf("%q %s", o.Key, o.Severity)
				}
			default:
				t.Fatalf("Key %q", o.Key)
			}
			for _, k := range []string{"hours", "over_hours"} {
				for _, h := range evStrings(o.Data[k]) {
					if !hourOK(h) {
						t.Fatalf("%s の時 %q", k, h)
					}
				}
			}
			if e := EvidenceOf(o); p[0] == "api_key" && e.Levels["count"] < 1 {
				t.Fatalf("段 %s", e.String())
			}
		}
	})
}

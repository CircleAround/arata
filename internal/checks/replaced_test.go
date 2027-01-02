package checks

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// 未対応・片付けた指摘の数を、同じ日の新しい数に直す (ADR 0185)。値はすべて架空。

const replacedDay = "2026-10-21"

// replacedCase は 1 つの種類。obs(n, hour) は、最も重い窓が hour 時で n 件の日の観測 (重大度と理由は同じ)。
type replacedCase struct {
	name  string
	obs   func(n float64, hour int) Observation
	field string // data の数の項目
}

func replacedCases() []replacedCase {
	at := func(h int) time.Time { return time.Date(2026, 10, 21, h, 0, 0, 0, time.UTC) }
	unix := func(h int) float64 { return float64(at(h).Unix()) }
	hits := func(n float64, h int) []spikeHit {
		return []spikeHit{{group: "login", start: at(h), v: spikeWin{n: n, s: 9, per: 3}, band: spikeBand{n: 1, s: 1, days: 7}, sev: High, volume: true}}
	}
	in := &spikeInput{series: map[string]*spikeSeries{"app:login": {}, "app:home": {}}}
	sb := SignupBurst{Config: config.SignupBurst{Window: "10m"}}
	sus := AccountSuspension{Config: config.AccountSuspension{Baseline: config.Baseline{Factor: 3, MinCount: 5, BaselineDays: 7}, APIKeyMinCount: 5}}
	hh := func(h int) string { return at(h).Format("15") }
	return []replacedCase{
		{"endpoint_denied_spike", func(n float64, h int) Observation {
			return spikeObserve(endpointDeniedSpikeName, "拒否の急増", "app", "login", replacedDay, hits(n, h), spikeDayTotal{}, spikeParams{}, in)
		}, "count"},
		{"endpoint_error_spike", func(n float64, h int) Observation {
			return EndpointErrorSpike{}.observe("app", "login", replacedDay, hits(n, h), spikeDayTotal{}, in)
		}, "count"},
		{"endpoint_error_spike のまとめ", func(n float64, h int) Observation {
			hs := hits(n, h)
			b := hs[0]
			b.group = "home"
			return EndpointErrorSpike{Config: config.EndpointErrorSpike{MergeMinGroups: 2}}.observeMerged("app", replacedDay, append(hs, b), nil, in)
		}, "count"},
		{"user_multi_source", func(n float64, h int) Observation {
			v := &multiUser{source: "app", hour: unix(h), wide: n, ips: n, first: map[string]float64{"203.0.113." + hh(h)[1:]: unix(h)}}
			o, _ := UserMultiSource{Config: config.UserMultiSource{HighWide: 3}}.observe("user:42", replacedDay, v, int(n), nil, multiMark{}, nil, nil, nil)
			return o
		}, "wide_sources"},
		{"dest_fanout の送り元", func(n float64, h int) Observation {
			o, _ := DestFanout{Config: config.DestFanout{MinDests: 2, HighDests: 1e6}}.observeIP("203.0.113.7", replacedDay, destValue{max: n, at: unix(h), requests: n}, nil, false, false)
			return o
		}, "max_dests"},
		{"dest_fanout のまとまり", func(n float64, h int) Observation {
			return DestFanout{Config: config.DestFanout{GroupMinDests: 2}}.observeGroup("203.0.113.0/24", replacedDay, destValue{max: n, at: unix(h), ips: 2})
		}, "max_dests"},
		{"signup_burst の送り元", func(n float64, h int) Observation {
			return sb.observe("203.0.113.7", replacedDay, signupValue{max: n, count: n, at: unix(h)}, 2, nil)
		}, "max_count"},
		{"signup_burst の束", func(n float64, h int) Observation {
			return sb.observePrefix("203.0.113.0/24", replacedDay, prefixValue{max: n, count: n, at: unix(h), ips: 2}, 2, nil, nil, nil, nil)
		}, "max_count"},
		{"signup_burst の指紋", func(n float64, h int) Observation {
			return sb.observeJA4("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", replacedDay, ja4Value{max: n, count: n, at: unix(h), ips: 2}, 0.1, 100, nil)
		}, "max_count"},
		{"account_suspension の急増", func(n float64, h int) Observation {
			o, _ := sus.spike(&suspensionInput{hours: map[string]map[string]float64{replacedDay: {"admin|" + hh(h): n}}}, replacedDay, "admin", nil)
			return o
		}, "count"},
		{"account_suspension の API の鍵", func(n float64, h int) Observation {
			return sus.apiKeys(&suspensionInput{ops: map[string]map[string]float64{replacedDay: {"api_key:7": n}},
				opHours: map[string]map[string]float64{replacedDay: {"api_key:7|" + hh(h): n}}}, replacedDay, nil)[0]
		}, "count"},
		{"long_activity", func(n float64, h int) Observation {
			run, hours, read := longRun{at(0), at(h)}, map[time.Time]float64{}, map[time.Time]bool{}
			for i := 0; i <= h; i++ {
				hours[at(i)], read[at(i)] = n, false
			}
			return LongActivity{}.observe(longUnits[WriteSubjectUser], "app", "42", run, run.start, run.end, hours, read, nil, false)
		}, "total_writes"},
	}
}

func replacedNumber(t *testing.T, o map[string]any, field string) float64 {
	t.Helper()
	b, _ := json.Marshal(o[field])
	var v float64
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%s: %v", field, o[field])
	}
	return v
}

// 後の窓が重くなったら、見出しと data を新しい数にする。分類は still_open のまま、last_changed は動かない。
func TestReplacedOpen(t *testing.T) {
	for _, c := range replacedCases() {
		t.Run(c.name, func(t *testing.T) {
			st := newStore(t)
			a, b := c.obs(10, 8), c.obs(40, 10)
			if a.Key != b.Key || a.Severity != b.Severity || a.Fingerprint != b.Fingerprint || a.Summary == b.Summary {
				t.Fatalf("材料が違う: %+v\n%+v", a, b)
			}
			growStep(t, st, now, a)
			before := openFinding(t, st, a.Check)
			for i := range 3 { // 何度回しても同じ
				if r := growStep(t, st, now.Add(time.Duration(i+1)*time.Hour), b); r.Class != ClassStillOpen {
					t.Fatal(r.Class)
				}
				f := openFinding(t, st, a.Check)
				if replacedNumber(t, f.Data, c.field) != replacedNumber(t, b.Data, c.field) || !strings.HasPrefix(f.Summary, b.Summary) ||
					f.Severity != before.Severity || !f.LastChanged.Equal(before.LastChanged) {
					t.Fatalf("%+v", f)
				}
			}
		})
	}
}

// 片付けた指摘と前の版の行: 知らせは出直さず (settled)、状態も片付けた証拠も変えずに、数だけを直す。証拠の時が増えない、同じ窓の数の増え。
func TestReplacedSettled(t *testing.T) {
	for _, c := range replacedCases() {
		t.Run(c.name, func(t *testing.T) {
			st := newStore(t)
			a, b := c.obs(10, 8), c.obs(11, 8) // 段 (下限の何倍か) は同じ。段が上がれば、今までどおり出直す (ADR 0098・0117)
			growStep(t, st, now, a)
			f := openFinding(t, st, a.Check)
			f.Status, f.SettledEvidence, f.SettledAt = store.FindingResolved, f.Evidence, now
			if err := st.UpsertFinding(t.Context(), f); err != nil {
				t.Fatal(err)
			}
			r := growStep(t, st, now.Add(time.Hour), b)
			got := openFinding(t, st, a.Check)
			if r.Class != ClassSettled || got.Status != store.FindingResolved || got.Severity != f.Severity || got.Evidence != f.Evidence ||
				got.SettledEvidence != f.SettledEvidence || !got.SettledAt.Equal(f.SettledAt) || !got.LastChanged.Equal(f.LastChanged) {
				t.Fatalf("%s %+v", r.Class, got)
			}
			if replacedNumber(t, got.Data, c.field) != replacedNumber(t, b.Data, c.field) || !strings.HasPrefix(got.Summary, b.Summary) {
				t.Fatalf("数が古い: %s %v", got.Summary, got.Data)
			}
		})
	}
}

// 軽い観測・別の日の観測では置き換えない。long_activity は短くなった連続で置き換えない。
func TestReplacedKeepsHeavier(t *testing.T) {
	for _, c := range replacedCases() {
		st := newStore(t)
		a, b := c.obs(10, 8), c.obs(40, 10)
		a.Severity = Critical
		growStep(t, st, now, a)
		growStep(t, st, now.Add(time.Hour), b)
		if f := openFinding(t, st, a.Check); f.Severity != "critical" || f.Summary != a.Summary {
			t.Errorf("%s: 軽い観測で置き換えた: %+v", c.name, f)
		}
	}
	long := replacedCases()[len(replacedCases())-1]
	st := newStore(t)
	growStep(t, st, now, long.obs(10, 10))
	growStep(t, st, now.Add(time.Hour), long.obs(40, 8))
	if f := openFinding(t, st, longActivityName); replacedNumber(t, f.Data, "hours") != 11 {
		t.Errorf("短い連続で置き換えた: %v", f.Data)
	}
}

// 後の窓に無い印・ID・送り元は earlier_values に残り、次の置き換えでも消えない。戻ってきた値は外す。
func TestReplacedKeepsEarlierValues(t *testing.T) {
	c := UserMultiSource{Config: config.UserMultiSource{CriticalWide: 3, HighWide: 3}}
	obs := func(n int, ip string, m multiMark) Observation {
		v := &multiUser{source: "app", hour: float64(now.Unix()), wide: float64(n), first: map[string]float64{ip: 1}}
		o, _ := c.observe("user:42", replacedDay, v, n, nil, m, nil, nil, nil)
		return o
	}
	strong := multiMark{reasons: []string{"state", "takeover_mark"}, signals: []string{"R", "N"}, overlaps: []string{"R", "state"}}
	weak := multiMark{reasons: []string{"new_id"}, signals: []string{"N"}}
	st := newStore(t)
	growStep(t, st, now, obs(4, "203.0.113.1", strong))
	check := func(step string, n float64, want map[string][]string) {
		t.Helper()
		f := openFinding(t, st, userMultiSourceName)
		got, _ := f.Data[earlierValuesKey].(map[string]any)
		if f.Severity != "critical" || replacedNumber(t, f.Data, "wide_sources") != n || len(got) != len(want) || strings.Contains(f.Summary, earlierValuesKey) != (len(want) > 0) {
			t.Fatalf("%s: %s %v", step, f.Summary, f.Data)
		}
		for k, vs := range want {
			if !slices.Equal(evStrings(got[k]), vs) {
				t.Fatalf("%s: %s %v", step, k, got)
			}
		}
	}
	lost := map[string][]string{"reasons": {"state", "takeover_mark"}, "signals": {"R"}, "corroboration": {"R", "state"}, "sources": {"203.0.113.1"}}
	growStep(t, st, now.Add(time.Hour), obs(9, "198.51.100.1", weak))
	check("弱い印", 9, lost)
	growStep(t, st, now.Add(2*time.Hour), obs(10, "198.51.100.1", weak))
	check("もう一度", 10, lost)
	growStep(t, st, now.Add(3*time.Hour), obs(11, "203.0.113.1", strong))
	check("戻った", 11, map[string][]string{"reasons": {"new_id"}, "sources": {"198.51.100.1"}})

	// 確認済み (acked) の書き直しと、片付けた後の書き直しでも残る
	for _, status := range []string{store.FindingAcked, store.FindingResolved} {
		st = newStore(t)
		growStep(t, st, now, obs(4, "203.0.113.1", strong))
		f := openFinding(t, st, userMultiSourceName)
		if err := st.SetFindingStatus(t.Context(), f.ID, status, time.Time{}, now, store.Action{Name: store.ActionAck}); err != nil {
			t.Fatal(err)
		}
		growStep(t, st, now.Add(time.Hour), obs(9, "198.51.100.1", weak))
		check(status, 9, lost)
	}

	sb := SignupBurst{Config: config.SignupBurst{Window: "10m"}}
	st = newStore(t)
	growStep(t, st, now, sb.observe("203.0.113.7", replacedDay, signupValue{max: 5, ids: map[string]float64{"user:1": 1, "user:2": 2}, related: []string{"user:1"}}, 2, nil))
	growStep(t, st, now.Add(time.Hour), sb.observe("203.0.113.7", replacedDay, signupValue{max: 9, ids: map[string]float64{"user:3": 1}}, 2, nil))
	got, _ := openFinding(t, st, signupBurstName).Data[earlierValuesKey].(map[string]any)
	if !slices.Equal(evStrings(got["created_ids"]), []string{"user:1", "user:2"}) || !slices.Equal(evStrings(got["related_users"]), []string{"user:1"}) {
		t.Fatalf("%v", got)
	}
}

// 残す値は項目ごとに上限まで。元の観測の data は変えない。
func TestEarlierValuesLimit(t *testing.T) {
	var ids []string
	for i := range maxEarlierValues + 20 {
		ids = append(ids, fmt.Sprintf("user:%d", i))
	}
	o := Observation{Data: map[string]any{}, keep: []string{"created_ids"}}
	g := keepEarlier(store.Finding{Data: map[string]any{"created_ids": ids}}, o)
	if kept := g.Data[earlierValuesKey].(map[string][]string)["created_ids"]; len(kept) != maxEarlierValues || len(o.Data) != 0 {
		t.Fatalf("%d %v", len(kept), o.Data)
	}
}

// FuzzEarlierValues の性質: ストアの data がどんな形でも、残すのは決まった項目の、決まった形の文字だけで、数は上限まで。見出しにストアの文字を出さない。
func FuzzEarlierValues(f *testing.F) {
	for _, s := range []string{`{"signals":["R"]}`, `{"signals":"R","earlier_values":{"signals":["<b>","N"],"x":["y"]}}`, `{"sources":[{"ip":"203.0.113.1"},{"ip":7},null]}`, `{"earlier_values":[1]}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		var d map[string]any
		if json.Unmarshal([]byte(raw), &d) != nil {
			return
		}
		if d == nil {
			d = map[string]any{}
		}
		d["date"] = replacedDay
		o := Observation{Severity: High, Summary: "見出し", Data: map[string]any{"date": replacedDay, "signals": []string{"N"}}}
		o.keep = []string{"signals", "sources"}
		g := keepEarlier(store.Finding{Severity: "high", Data: d}, o)
		if g.Summary != "見出し" && g.Summary != "見出し"+earlierValuesText || o.Data[earlierValuesKey] != nil {
			t.Fatalf("%+v", g)
		}
		kept, _ := g.Data[earlierValuesKey].(map[string][]string)
		for k, vs := range kept {
			if k != "signals" && k != "sources" || len(vs) == 0 || len(vs) > maxEarlierValues || !slices.IsSorted(vs) {
				t.Fatalf("%v", kept)
			}
			for _, v := range vs {
				if !earlierValueShape.MatchString(v) || k == "signals" && v == "N" {
					t.Fatalf("%q", v)
				}
			}
		}
	})
}

package checks

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// 時ごとの数を持つチェックの全部で、未対応のまま同じ日に別の時が鳴ったら、data にその時を足す (ADR 0161)。値はすべて架空。

// grownCase は 1 つのチェックの種類。obs は、時 → 数 から観測を作る。
type grownCase struct {
	name string
	obs  func(hours map[string]float64) Observation
	// count は by_hour の 1 つから数を読む項目の名前。
	count string
	// more は、時 03 (100) と 05 (200) がそろった後の見出しに要る文。
	more []string
}

func mapHours[T any](part map[string]hourPart, in map[string]float64, f func(n float64) T) map[string]T {
	out := map[string]T{}
	for h, n := range in {
		x := f(n)
		if v := reflect.ValueOf(&x).Elem().FieldByName("Partial"); v.IsValid() { // 途中の印のある種類だけ
			v.SetBool(part[h].Partial)
			reflect.ValueOf(&x).Elem().FieldByName("Minutes").SetFloat(part[h].Minutes)
		}
		out[h] = x
	}
	return out
}

func grownCases() []grownCase { return grownCasesPart(nil) }

// grownCasesPart は、時 part に途中の印を付けた観測を作る。
func grownCasesPart(part map[string]hourPart) []grownCase {
	fifty := 50
	uw := UserWatch{Config: config.UserWatch{Severity: "medium", ForeignSeverity: "high", Countries: []string{"JP"}}}
	wu := config.UserWatchUser{User: "101", MaxRequests: 50, MaxWrites: &fifty, MaxActions: map[string]*int{"login": &fifty}}
	band := func(n float64) hourBand { return hourBand{Count: n, Median: 1, Threshold: 50} }
	wr := WriteRepeat{Config: config.WriteRepeat{SubjectMin: 20, Factor: 3}}
	rule := WriteRule{MinCount: 50, HighCount: 300, MinSubjects: 3}
	one := func(subject, who string) func(map[string]float64) Observation {
		return func(in map[string]float64) Observation {
			return wr.observeOne(subject, "app", shiftDay, who, "POST /orders", mapHours(part, in, func(n float64) writeHour {
				return writeHour{Count: n, Paths: 1, PerPath: n, Status4xx: 1, StatusOther: n - 1, Severity: "medium"}
			}), writeBand{max: 10, days: 7}, true, rule, nil)
		}
	}
	many := func(subject string) func(map[string]float64) Observation {
		return func(in map[string]float64) Observation {
			return wr.observeMany(subject, "app", shiftDay, "POST /orders", mapHours(part, in, func(n float64) writeManyHour {
				return writeManyHour{Subjects: int(n / 20), Count: n, Paths: 1}
			}), writeBand{max: 1, days: 7}, true, rule)
		}
	}
	return []grownCase{
		{"waf_rule_shift", func(in map[string]float64) Observation {
			return WAFRuleShift{}.observe(config.WAFRuleShiftRule{Rule: "block-example", Severity: "high"}, config.WAFRuleRise, shiftDay, mapHours(part, in, func(n float64) ruleHour {
				return ruleHour{Count: n, Median: 1, Threshold: 50, Actions: map[string]float64{"BLOCK": n}, Lines: 1000}
			}))
		}, "count", []string{"時 03・05", "計 300"}},
		{"waf_rule_expect", func(in map[string]float64) Observation {
			return WAFRuleExpect{Config: config.WAFRuleExpect{Window: "1h"}}.observe(expectTarget{prefix: expectRulePrefix, name: "block-example", severity: "high", min: 5}, shiftDay, mapHours(part, in, func(n float64) expectHour {
				return expectHour{Count: n, Expected: 1, Actions: map[string]float64{"BLOCK": n}}
			}))
		}, "count", []string{"時 03・05", "最大 200 件"}},
		{"waf_label_spike", func(in map[string]float64) Observation {
			return WAFLabelSpike{}.observe("awswaf:example", "", shiftDay, "2026-01-01", mapHours(part, in, band), true)
		}, "count", []string{"時 03・05", "計 300", "登録の集中"}},
		{"signup_burst の方法", func(in map[string]float64) Observation {
			return SignupBurst{}.observeVia("password", shiftDay, viaFinding{hours: slices.Sorted(maps.Keys(in)), byHour: mapHours(part, in, band)}, nil)
		}, "count", []string{"時 03・05"}},
		{"signup_burst の全体", func(in map[string]float64) Observation {
			c := SignupBurst{Config: config.SignupBurst{TotalSurge: &config.SignupSurge{Window: "1h", Factor: 3, MinCount: 30}}}
			return c.observeTotal(totalFinding{"app", shiftDay, mapHours(part, in, func(n float64) totalHour {
				return totalHour{Count: n, Baseline: 1, Threshold: 30, Start: shiftDay + "T03:00:00Z", DecidedBy: totalByMinCount, Days: 14, Via: map[string]totalVia{"form": {n, 1}}}
			})}, nil)
		}, "count", []string{"200 件の登録"}},
		{"user_watch の要求", func(in map[string]float64) Observation {
			return uw.observe(wu, shiftDay, "requests", mapHours(part, in, func(n float64) watchHour { return watchHour{Requests: n, Sources: 1} }))
		}, "requests", []string{"時 03・05", "最も多い時 200 件、閾値 50"}},
		{"user_watch の書き込み", func(in map[string]float64) Observation {
			return uw.observe(wu, shiftDay, "writes", mapHours(part, in, func(n float64) watchHour { return watchHour{Requests: n, Writes: &n, Sources: 1} }))
		}, "writes", []string{"時 03・05", "最も多い時 200 件、閾値 50"}},
		{"user_watch の国外", func(in map[string]float64) Observation {
			return uw.observe(wu, shiftDay, watchForeign, mapHours(part, in, func(n float64) watchHour {
				cc := "US"
				if n > 150 {
					cc = "FR"
				}
				return watchHour{Requests: n, Sources: 2, Countries: map[string]float64{"JP": 1, cc: 1}}
			}))
		}, "requests", []string{"時 03・05", "国 FR・US"}},
		{"user_watch の操作", func(in map[string]float64) Observation {
			return uw.observeAction(wu, shiftDay, "login", mapHours(part, in, func(n float64) watchAction {
				if n < 150 {
					return watchAction{Count: n, SharedSource: sharedYes, OtherUsers: 4}
				}
				return watchAction{Count: n, SharedSource: sharedNo}
			}))
		}, "count", []string{"時 03・05", "最も多い時 200 件、閾値 50", "最大 4 人"}},
		{"user_watch の全体", func(in map[string]float64) Observation {
			return uw.observeTotal(shiftDay, config.UserWatchWAFAction{Name: "login", MaxTotal: &fifty}, mapHours(part, in, func(n float64) watchTotal { return watchTotal{Count: n} }))
		}, "count", []string{"時 03・05", "最も多い時 200 件、閾値 50"}},
		{"write_repeat の 1 人", one("", "101"), "count", []string{"時 03・05", "最も多い時 200 件", "ふだんの最大 10 件"}},
		{"write_repeat の 1 つの送り元", one(WriteSubjectIP, "198.51.100.90"), "count", []string{"1 つの送り元が", "時 03・05", "最も多い時 200 件"}},
		{"write_repeat の多くの人", many(""), "count", []string{"時 03・05", "最も多い時 10 人", "合わせて 200 件"}},
		{"write_repeat の多くの送り元", many(WriteSubjectIP), "count", []string{"時 03・05", "最も多い時 10 個", "合わせて 200 件"}},
	}
}

func openFinding(t *testing.T, st store.Store, check string) store.Finding {
	t.Helper()
	fs, err := st.Findings(t.Context(), check, nil)
	if err != nil || len(fs) != 1 {
		t.Fatal(fs, err)
	}
	return fs[0]
}

// hourCounts は data の by_hour を、時 → 数 で読む。
func hourCounts(t *testing.T, data map[string]any, field string) map[string]float64 {
	t.Helper()
	b, err := json.Marshal(data["by_hour"])
	if err != nil {
		t.Fatal(err)
	}
	var by map[string]map[string]any
	if err := json.Unmarshal(b, &by); err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for h, x := range by {
		out[h], _ = x[field].(float64)
	}
	return out
}

func TestGrownHours(t *testing.T) {
	for _, c := range grownCases() {
		t.Run(c.name, func(t *testing.T) {
			st := newStore(t)
			first := c.obs(map[string]float64{"03": 100})
			if r := growStep(t, st, now, first); r.Class != ClassNew {
				t.Fatal(r.Class)
			}
			before := openFinding(t, st, first.Check)

			// 同じ時だけなら、数が変わっていても書き直さない
			if r := growStep(t, st, now.Add(time.Hour), c.obs(map[string]float64{"03": 120})); r.Class != ClassStillOpen || r.Grown {
				t.Fatal(r.Class, r.Grown)
			}
			if f := openFinding(t, st, first.Check); f.Summary != before.Summary || hourCounts(t, f.Data, c.count)["03"] != 100 {
				t.Fatalf("同じ時を書き直した: %s %v", f.Summary, f.Data)
			}

			// 別の時が増えた: その時だけを足す。分類・重大度・last_changed は変えない
			r := growStep(t, st, now.Add(2*time.Hour), c.obs(map[string]float64{"03": 120, "05": 200}))
			f := openFinding(t, st, first.Check)
			if r.Class != ClassStillOpen || !r.Grown || f.Severity != before.Severity || !f.LastChanged.Equal(before.LastChanged) {
				t.Fatalf("%s %v %+v", r.Class, r.Grown, f)
			}
			if got := hourCounts(t, f.Data, c.count); !maps.Equal(got, map[string]float64{"03": 100, "05": 200}) {
				t.Fatalf("by_hour: %v", got)
			}
			for _, s := range c.more {
				if !strings.Contains(f.Summary, s) {
					t.Fatalf("見出しに %q が無い: %s", s, f.Summary)
				}
			}
			// 前から同じ 2 つの時で知らせたときと、見出しと data が同じ (作り方が分かれていない)
			whole := c.obs(map[string]float64{"03": 100, "05": 200})
			if f.Summary != whole.Summary || asJSON(t, f.Data) != asJSON(t, whole.Data) {
				t.Fatalf("まとめて知らせたときと違う:\n%s\n%s\n%s\n%s", f.Summary, whole.Summary, asJSON(t, f.Data), asJSON(t, whole.Data))
			}

			// 今回の観測に無い時は消さない。証拠の時と data の時が同じ
			growStep(t, st, now.Add(3*time.Hour), c.obs(map[string]float64{"06": 90}))
			f = openFinding(t, st, first.Check)
			ev, _ := ParseEvidence(f.Evidence)
			want := []string{"03", "05", "06"}
			if !slices.Equal(evStrings(f.Data["hours"]), want) || !slices.Equal(ev.Sets["hours"], want) || len(hourCounts(t, f.Data, c.count)) != 3 {
				t.Fatalf("時が食い違う: %v %s", f.Data, f.Evidence)
			}
			if cs, ok := f.Data["foreign_countries"]; ok && !slices.Equal(evStrings(cs), ev.Sets["countries"]) {
				t.Fatalf("国が食い違う: %v %s", cs, f.Evidence)
			}
		})
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	var x any
	if err == nil && json.Unmarshal(b, &x) == nil { // 項目の並びをそろえる
		b, err = json.Marshal(x)
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// 足した時で重大度が上がるときは、足すのではなく、今までどおり changed で知らせ直す (data は観測のまま)。
func TestGrownSeverityRiseIsChanged(t *testing.T) {
	signed := map[string]any{"signed_in": map[string]any{"absent": "lower"}}
	low := collHour{Count: 12, IPs: 12, NoUser: 12, BelowLine: true}
	wr := func(by map[string]writeHour) Observation {
		return WriteRepeat{}.observeOne("", "app", shiftDay, "101", "POST /orders", by, writeBand{}, false, WriteRule{MinCount: 50, HighCount: 300}, nil)
	}
	for _, c := range []struct {
		name          string
		first, second Observation
	}{
		{"waf_collateral", WAFCollateral{}.observe("session", "other", "medium", shiftDay, map[string]collHour{"03": low}, signed),
			WAFCollateral{}.observe("session", "other", "high", shiftDay, map[string]collHour{"03": low, "05": {Count: 11, IPs: 11, SignedIn: 11}}, signed)},
		{"write_repeat", wr(map[string]writeHour{"03": {Count: 100, Paths: 1, Severity: "medium"}}),
			wr(map[string]writeHour{"03": {Count: 100, Paths: 1, Severity: "medium"}, "05": {Count: 400, Paths: 1, Severity: "high"}})},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := newStore(t)
			growStep(t, st, now, c.first)
			r := growStep(t, st, now.Add(time.Hour), c.second)
			f := openFinding(t, st, c.first.Check)
			if r.Class != ClassChanged || f.Severity != "high" || !slices.Equal(evStrings(f.Data["hours"]), []string{"03", "05"}) {
				t.Fatalf("%s %s %v", r.Class, f.Severity, f.Data)
			}
		})
	}
}

// 軽い時 (散っている) が足されても、見出しと重大度は重い側のまま。
func TestGrownWriteRepeatKeepsSeverity(t *testing.T) {
	wr := func(by map[string]writeHour) Observation {
		return WriteRepeat{}.observeOne("", "app", shiftDay, "101", "POST /orders", by, writeBand{}, false, WriteRule{MinCount: 50, HighCount: 300}, nil)
	}
	st := newStore(t)
	growStep(t, st, now, wr(map[string]writeHour{"03": {Count: 400, Paths: 1, Severity: "high"}}))
	r := growStep(t, st, now.Add(time.Hour), wr(map[string]writeHour{"05": {Count: 60, Paths: 60, Severity: "low", Scattered: true}}))
	f := openFinding(t, st, writeRepeatName)
	if r.Class != ClassStillOpen || f.Severity != "high" || strings.Contains(f.Summary, "散っている") || !strings.Contains(f.Summary, "最も多い時 400 件") {
		t.Fatalf("%s %s %s", r.Class, f.Severity, f.Summary)
	}
}

// ストアの by_hour がどんな形でも、今回の観測の時は data に必ず在り、data の時と数は正しい範囲だけで、見出しにストアの文字をそのまま出さない。重大度は変えない。
func FuzzGrownHours(f *testing.F) {
	for _, s := range []string{`{"03":{"count":12,"requests":12}}`, `{"05":{"count":1}}`, `{"99":{"count":1}}`, `{"03":{"count":-1}}`, `{"03":{"count":1e308},"04":{"count":1e308}}`,
		`{"03":{"countries":{"<b>":1}}}`, `{"03":{"severity":"critical"}}`, `{"03":{"shared_source":"?"}}`, `{"03":{"count":"x"}}`, `{"05":{"count":1,"requests":1,"partial":true,"minutes":15}}`, `{"05":{"count":1,"partial":true,"minutes":1e9}}`, `{"05":{"count":1,"minutes":15}}`, `{"03":null}`, `{"03":{"writes":null}}`, `null`, `[1]`} {
		f.Add(s)
	}
	cases := grownCases()
	f.Fuzz(func(t *testing.T, raw string) {
		var v any
		if json.Unmarshal([]byte(raw), &v) != nil {
			return
		}
		for _, c := range cases {
			o := c.obs(map[string]float64{"05": 200})
			got := growData(store.Finding{Summary: "s", Severity: "high", Data: map[string]any{"by_hour": v}}, o)
			if got.Severity != "high" {
				t.Fatal(c.name, got.Severity)
			}
			by := hourCounts(t, got.Data, c.count)
			if _, in := by["05"]; !in {
				t.Fatalf("%s: 今回の時が無い: %v", c.name, got.Data)
			}
			for h, n := range by {
				if !validHour(h) || !(n >= 0) || n > maxGrownNumber {
					t.Fatalf("%s: %s %v", c.name, h, n)
				}
			}
			// 途中の時は 60 分未満だけ。今回の時 (終わっている) は、途中のまま残らない
			for h, m := range hourCounts(t, got.Data, "minutes") {
				if partialName(c.name) && (!(m >= 0 && m < fullHour) || h == "05" && m != 0) {
					t.Fatalf("%s: %s %v 分", c.name, h, m)
				}
			}
			if strings.Contains(got.Summary, "05 時は途中") {
				t.Fatalf("%s: %s", c.name, got.Summary)
			}
			if strings.Contains(got.Summary, "<") {
				t.Fatalf("%s: %s", c.name, got.Summary)
			}
		}
	})
}

package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/store"
)

// 未対応のまま同じ日に別の時が鳴ったとき、data にその時を足す (ADR 0159)。値はすべて架空。

func collObs(over map[string]collHour, extra map[string]any) Observation {
	return WAFCollateral{}.observe("session", "other", "high", shiftDay, over, extra)
}

// growStep は観測を 1 回流し、報告済みにして残す。
func growStep(t *testing.T, st store.Store, at time.Time, o Observation) Result {
	t.Helper()
	res, err := Diff(t.Context(), st, DiffParams{Check: o.Check, Mode: ModeEvent, Window: collect.Window{From: at.Add(-time.Hour), To: at}, Now: at,
		NewID: func() string { return "f-1" }}, []Observation{o})
	if err != nil || len(res) != 1 {
		t.Fatal(res, err)
	}
	f := res[0].Finding
	f.ReportedAt = at
	if err := st.UpsertFinding(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	return res[0]
}

func storedFinding(t *testing.T, st store.Store) (store.Finding, map[string]collHour) {
	t.Helper()
	fs, err := st.Findings(t.Context(), wafCollateralName, nil)
	if err != nil || len(fs) != 1 {
		t.Fatal(fs, err)
	}
	by, ok := collHours(fs[0].Data["by_hour"])
	if !ok {
		t.Fatalf("by_hour: %#v", fs[0].Data["by_hour"])
	}
	return fs[0], by
}

// sameHours は data の hours・by_hour・証拠の hours が同じ時か。
func sameHours(t *testing.T, f store.Finding, by map[string]collHour, want ...string) {
	t.Helper()
	ev, ok := ParseEvidence(f.Evidence)
	hours := evStrings(f.Data["hours"])
	if !ok || !slices.Equal(hours, want) || !slices.Equal(ev.Sets["hours"], want) || !slices.Equal(slices.Sorted(maps.Keys(by)), want) {
		t.Fatalf("時が食い違う: hours=%v by_hour=%v evidence=%s want=%v", hours, by, f.Evidence, want)
	}
}

func TestWAFCollateralGrownHours(t *testing.T) {
	signed := map[string]any{"signed_in": map[string]any{"sources": []string{"app"}, "lookback_days": 1, "absent": "keep"}, "min_ips": 10}
	first := collHour{Count: 12, IPs: 12, UnknownIPs: 12, Excluded: 1, Rules: []string{"block-example"}, Actions: map[string]float64{"BLOCK": 12}}
	st := newStore(t)
	if r := growStep(t, st, now, collObs(map[string]collHour{"03": first}, signed)); r.Class != ClassNew {
		t.Fatal(r.Class)
	}
	before, _ := storedFinding(t, st)

	// 同じ時だけなら、数が変わっていても書き直さない
	late := first
	late.UnknownIPs, late.NoUser = 0, 12
	if r := growStep(t, st, now.Add(time.Hour), collObs(map[string]collHour{"03": late}, signed)); r.Class != ClassStillOpen || r.Grown {
		t.Fatal(r.Class, r.Grown)
	}
	if f, by := storedFinding(t, st); by["03"].UnknownIPs != 12 || f.Summary != before.Summary {
		t.Fatalf("同じ時を書き直した: %+v %s", by, f.Summary)
	}

	// 別の時が増えた: その時の数を足し、前の時の数は変えない。分類は still_open のまま (知らせない)
	second := collHour{Count: 11, IPs: 11, SignedIn: 2, NoUser: 9, Excluded: 2}
	r := growStep(t, st, now.Add(2*time.Hour), collObs(map[string]collHour{"03": late, "05": second}, signed))
	f, by := storedFinding(t, st)
	if r.Class != ClassStillOpen || !r.Grown || f.Severity != "high" || !f.LastChanged.Equal(before.LastChanged) {
		t.Fatalf("%s %v %+v", r.Class, r.Grown, f)
	}
	sameHours(t, f, by, "03", "05")
	if fmt.Sprint(by["03"]) != fmt.Sprint(first) || fmt.Sprint(by["05"]) != fmt.Sprint(second) {
		t.Fatalf("by_hour: %+v", by)
	}
	if f.Data["excluded"] != 3.0 || fmt.Sprint(f.Data["min_ips"]) != "10" {
		t.Fatalf("data: %v", f.Data)
	}
	for _, s := range []string{"時 03・05、計 23", "いたのは 2、いなかったのは 9、分からないのは 12"} {
		if !strings.Contains(f.Summary, s) {
			t.Fatalf("見出しに %q が無い: %s", s, f.Summary)
		}
	}

	// 前に鳴った時が今回の観測に無くても、消さない
	growStep(t, st, now.Add(3*time.Hour), collObs(map[string]collHour{"06": {Count: 10, IPs: 10}}, signed))
	f, by = storedFinding(t, st)
	sameHours(t, f, by, "03", "05", "06")
}

// 前の版が証拠にだけ時を足した行は、次の観測で data を直す (証拠は増えていないので Grown にしない)。
func TestWAFCollateralGrownRepairsOldRow(t *testing.T) {
	st := newStore(t)
	a, b := collHour{Count: 12, IPs: 12}, collHour{Count: 11, IPs: 11}
	both := collObs(map[string]collHour{"03": a, "05": b}, nil)
	old := collObs(map[string]collHour{"03": a}, nil)
	old.Data["reopened"] = true
	ev := EvidenceOf(both)
	if err := st.UpsertFinding(t.Context(), store.Finding{ID: "f-1", Check: wafCollateralName, Key: old.Key, Severity: "high", Status: store.FindingOpen, Summary: old.Summary,
		FirstSeen: now, LastSeen: now, LastChanged: now, ReportedAt: now, Fingerprint: old.Fingerprint, Data: old.Data, Evidence: ev.String()}); err != nil {
		t.Fatal(err)
	}
	r := growStep(t, st, now.Add(time.Hour), both)
	f, by := storedFinding(t, st)
	if r.Class != ClassStillOpen || r.Grown || f.Data["reopened"] != true {
		t.Fatalf("%s %v %v", r.Class, r.Grown, f.Data)
	}
	sameHours(t, f, by, "03", "05")
}

// 線の下げ方 (absent: lower) で今回の観測が軽くても、重大度は重い側のまま、時だけを足す。
func TestWAFCollateralGrownKeepsSeverity(t *testing.T) {
	st := newStore(t)
	signed := map[string]any{"signed_in": map[string]any{"absent": "lower"}}
	growStep(t, st, now, collObs(map[string]collHour{"03": {Count: 12, IPs: 12, SignedIn: 12}}, signed))
	o := WAFCollateral{}.observe("session", "other", "medium", shiftDay, map[string]collHour{"05": {Count: 11, IPs: 11, NoUser: 11, BelowLine: true}}, signed)
	r := growStep(t, st, now.Add(time.Hour), o)
	f, by := storedFinding(t, st)
	if r.Class != ClassStillOpen || f.Severity != "high" || strings.Contains(f.Summary, "1 段下げた") {
		t.Fatalf("%s %s %s", r.Class, f.Severity, f.Summary)
	}
	sameHours(t, f, by, "03", "05")
}

// ストアの by_hour がどんな形でも、今回の観測の時は data に必ず在り、読める前の時の数は変わらず、data は JSON に書ける。
func FuzzWAFCollateralGrown(f *testing.F) {
	f.Add(`{"03":{"count":12,"ips":12}}`)
	f.Add(`{"05":{"count":1,"actions":{"BLOCK":1},"rules":["block-example"]}}`)
	f.Add(`{"99":{"count":1}}`)
	f.Add(`{"03":{"count":1e308},"04":{"count":1e308}}`)
	f.Add(`{"03":{"count":1,"rules":["<script>"]}}`)
	f.Add(`{"03":{"count":"x"}}`)
	f.Add(`{"05":{"count":3,"partial":true,"minutes":15}}`)
	f.Add(`{"03":{"count":3,"partial":true,"minutes":75}}`)
	f.Add(`null`)
	f.Add(`[1]`)
	f.Fuzz(func(t *testing.T, raw string) {
		var v any
		if json.Unmarshal([]byte(raw), &v) != nil {
			return
		}
		old := store.Finding{Summary: "s", Severity: "high", Data: map[string]any{"by_hour": v}}
		prior, readable := collHours(v)
		got := growData(old, collObs(map[string]collHour{"05": {Count: 11, IPs: 11}}, nil))
		if got.Severity != "high" {
			t.Fatal(got.Severity)
		}
		by, ok := collHours(got.Data["by_hour"])
		if !ok || by["05"].Count == 0 && prior["05"].Count != 0 {
			t.Fatalf("%s: %v", raw, got.Data)
		}
		if _, in := by["05"]; !in {
			t.Fatalf("今回の時が無い: %v", got.Data)
		}
		if readable {
			for h, x := range prior {
				if h == "05" && x.Partial { // 途中だった時だけ、今回の数にする (ADR 0187)
					if by[h].Partial || by[h].Count != 11 {
						t.Fatalf("途中のまま残った: %+v", by[h])
					}
				} else if fmt.Sprint(by[h]) != fmt.Sprint(x) {
					t.Fatalf("前の時が変わった: %s %+v %+v", h, by[h], x)
				}
			}
		}
		if _, err := json.Marshal(got.Data); err != nil {
			t.Fatal(err)
		}
	})
}

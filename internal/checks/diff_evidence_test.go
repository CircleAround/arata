package checks

import (
	"context"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/store"
)

// 日の値を評価し直すチェックの観測 (user_multi_source の形。値は架空)。
func multiObs(sev Severity, hour string, wides ...string) Observation {
	var srcs []any
	for _, w := range wides {
		srcs = append(srcs, map[string]any{"wide": w})
	}
	return Observation{Check: "user_multi_source", Key: "u-1|2026-10-21", Severity: sev, Summary: "s",
		Fingerprint: fingerprint(sev, nil, ""), Data: map[string]any{"date": "2026-10-21", "hour": hour, "sources": srcs}}
}

type diffRun struct {
	t    *testing.T
	st   *store.Dir
	mode Mode
	ids  func() string
}

func newDiffRun(t *testing.T, mode Mode) *diffRun {
	return &diffRun{t: t, st: newStore(t), mode: mode, ids: seqID()}
}

// run は at に終わる 1 時間の窓で差分判定し、key の結果を返す (無ければ "")。
func (r *diffRun) run(at time.Time, obs ...Observation) (Class, Result) {
	r.t.Helper()
	w := collect.Window{From: at.Add(-time.Hour), To: at}
	check := "user_multi_source"
	if len(obs) > 0 {
		check = obs[0].Check
	}
	res, err := Diff(context.Background(), r.st, DiffParams{Check: check, Mode: r.mode, Window: w, Now: at, NewID: r.ids}, obs)
	if err != nil {
		r.t.Fatal(err)
	}
	if len(res) == 0 {
		return "", Result{}
	}
	// 報告済みの印 (ADR 0038)
	if res[0].Class == ClassNew || res[0].Class == ClassChanged || res[0].Class == ClassRecurred {
		if err := r.st.MarkReported(context.Background(), []string{res[0].Finding.ID}, at); err != nil {
			r.t.Fatal(err)
		}
	}
	return res[0].Class, res[0]
}

func (r *diffRun) set(id, status string, at time.Time) {
	r.t.Helper()
	until := time.Time{}
	if status == store.FindingSnoozed {
		until = at.Add(24 * time.Hour)
	}
	if err := r.st.SetFindingStatus(context.Background(), id, status, until, at, store.Action{}); err != nil {
		r.t.Fatal(err)
	}
}

func day(h int) time.Time { return time.Date(2026, 10, 21, h, 5, 0, 0, time.UTC) }

// 実例 1 の形 (ADR 0103): 日の途中で resolve した後、同じ時・同じ送り元のまま同じ日を評価し直しても、新規に戻さない。
// 別の時に新しい広い送り元で超えたら、1 回だけ開き直す。
func TestDiffResolvedSameEvidenceStaysSettled(t *testing.T) {
	r := newDiffRun(t, ModeEvent)
	o := multiObs(High, "2026-10-21T03:00:00Z", "198.51.100.0/24", "203.0.113.0/24")
	if c, _ := r.run(day(4), o); c != ClassNew {
		t.Fatalf("first: %s", c)
	}
	_, res := r.run(day(5), o)
	r.set(res.Finding.ID, store.FindingResolved, day(5).Add(10*time.Minute))
	for h := 6; h < 10; h++ {
		if c, _ := r.run(day(h), o); c != ClassSettled {
			t.Fatalf("hour %d: %s (同じ証拠は片付け済みのまま)", h, c)
		}
	}
	f, _ := r.st.Finding(context.Background(), res.Finding.ID)
	if f.Status != store.FindingResolved {
		t.Fatalf("status %s", f.Status)
	}
	o2 := multiObs(High, "2026-10-21T09:00:00Z", "192.0.2.0/24")
	c, res2 := r.run(day(10), o2)
	if c != ClassNew || res2.Finding.ID != res.Finding.ID || res2.Finding.Data["reopened"] != true {
		t.Fatalf("new evidence: %s %+v", c, res2.Finding)
	}
	ne, _ := res2.Finding.Data["new_evidence"].(map[string]any)
	if sets, _ := ne["sets"].(map[string][]string); len(sets["sources"]) != 1 || sets["sources"][0] != "192.0.2.0/24" || len(sets["hours"]) != 1 {
		t.Fatalf("new_evidence: %#v", ne)
	}
	// 開き直した後の同じ観測は still_open
	if c, _ := r.run(day(11), o2); c != ClassStillOpen {
		t.Fatalf("after reopen: %s", c)
	}
}

// 開いている間に同じ重大度で証拠が増えても通知しない (still_open に evidence_grown)。重大度が上がれば changed。
func TestDiffOpenGrowthIsNotChanged(t *testing.T) {
	r := newDiffRun(t, ModeEvent)
	r.run(day(4), multiObs(High, "2026-10-21T03:00:00Z", "198.51.100.0/24"))
	c, res := r.run(day(5), multiObs(High, "2026-10-21T04:00:00Z", "198.51.100.0/24", "203.0.113.0/24"))
	if c != ClassStillOpen || !res.Grown {
		t.Fatalf("growth: %s grown=%v", c, res.Grown)
	}
	if c, res := r.run(day(6), multiObs(High, "2026-10-21T04:00:00Z", "198.51.100.0/24")); c != ClassStillOpen || res.Grown {
		t.Fatalf("covered: %s grown=%v", c, res.Grown)
	}
	if c, _ := r.run(day(7), multiObs(Critical, "2026-10-21T04:00:00Z", "198.51.100.0/24")); c != ClassChanged {
		t.Fatalf("severity up: %s", c)
	}
	f, _ := r.st.Finding(context.Background(), res.Finding.ID)
	e, ok := ParseEvidence(f.Evidence)
	if !ok || e.Sev != "critical" || len(e.Sets["sources"]) != 2 || len(e.Sets["hours"]) != 2 {
		t.Fatalf("evidence union: %s", f.Evidence)
	}
}

// snooze: 期日の前は重大度の上昇だけで戻る。期日の後は resolve と同じ (覆われていない証拠だけで new)。
func TestDiffSnoozeSettles(t *testing.T) {
	r := newDiffRun(t, ModeEvent)
	o := multiObs(High, "2026-10-21T03:00:00Z", "198.51.100.0/24")
	_, res := r.run(day(4), o)
	r.set(res.Finding.ID, store.FindingSnoozed, day(4).Add(time.Minute)) // 期日は翌日の 04:06
	if c, _ := r.run(day(5), multiObs(High, "2026-10-21T04:00:00Z", "203.0.113.0/24")); c != ClassSuppressed {
		t.Fatalf("before until: %s", c)
	}
	// 期日の後: 片付け済みの証拠 (snooze の時点) に覆われていれば戻らない
	after := day(4).Add(25 * time.Hour)
	if c, _ := r.run(after, o); c != ClassSettled {
		t.Fatalf("after until, covered: %s", c)
	}
	// snooze の後に増えた送り元は、片付け済みの証拠に無いので戻る
	if c, _ := r.run(after.Add(time.Hour), multiObs(High, "2026-10-21T04:00:00Z", "203.0.113.0/24")); c != ClassNew {
		t.Fatalf("after until, new evidence: %s", c)
	}
}

// recurred は記録の日で決める (前の日に観測の無い日に再び来た)。実行の間隔 (窓の長さ) には依らない。
func TestDiffRecurredByDates(t *testing.T) {
	r := newDiffRun(t, ModeEvent)
	at := func(d, h int) time.Time { return time.Date(2026, 10, d, h, 5, 0, 0, time.UTC) }
	obs := func(lastTime string) Observation {
		return Observation{Check: "root_usage", Key: "root", Severity: Critical, Summary: "s", Fingerprint: fingerprint(Critical, nil, true),
			Data: map[string]any{"first_time": lastTime, "last_time": lastTime}}
	}
	if c, _ := r.run(at(21, 2), obs("2026-10-21T01:30:00Z")); c != ClassNew {
		t.Fatalf("first: %s", c)
	}
	// 同じ日の数時間後: hourly では前の窓より前だが、同じ日なので再発ではない
	if c, res := r.run(at(21, 7), obs("2026-10-21T06:30:00Z")); c != ClassStillOpen || !res.Grown {
		t.Fatalf("same day: %s grown=%v", c, res.Grown)
	}
	// 次の日に続けて: 再発ではない
	if c, _ := r.run(at(22, 7), obs("2026-10-22T06:30:00Z")); c != ClassStillOpen {
		t.Fatalf("next day: %s", c)
	}
	// 1 日あいて: 再発
	if c, _ := r.run(at(24, 7), obs("2026-10-24T06:30:00Z")); c != ClassRecurred {
		t.Fatalf("after a gap day: %s", c)
	}
}

// 片付け済みの証拠が無い (schema 12 より前に resolve した、古い版で resolve した) resolved は、今までどおり new で開き直す。
func TestDiffResolvedWithoutSettledReopens(t *testing.T) {
	r := newDiffRun(t, ModeEvent)
	o := multiObs(High, "2026-10-21T03:00:00Z", "198.51.100.0/24")
	_, res := r.run(day(4), o)
	f, _ := r.st.Finding(context.Background(), res.Finding.ID)
	f.Status = store.FindingResolved
	if err := r.st.UpsertFinding(context.Background(), *f); err != nil {
		t.Fatal(err)
	}
	if c, _ := r.run(day(5), o); c != ClassNew {
		t.Fatalf("no settled evidence: %s", c)
	}
}

// state 型は今までどおり (未観測で resolved、resolved の再観測は new)。resolved にした時点の証拠は覚える。
func TestDiffStateUnchanged(t *testing.T) {
	r := newDiffRun(t, ModeState)
	o := Observation{Check: "posture", Key: "k", Severity: High, Summary: "s", Fingerprint: "high||x"}
	r.run(day(4), o)
	if c, res := r.run(day(5)); c != "" || res.Finding.ID != "" {
		// Diff の obs が空のときの check は user_multi_source になるので、posture の finding は解消されない
		t.Fatalf("unexpected: %s", c)
	}
	res, err := Diff(context.Background(), r.st, DiffParams{Check: "posture", Mode: ModeState, Window: collect.Window{From: day(5), To: day(6)}, Now: day(6), NewID: r.ids}, nil)
	if err != nil || len(res) != 1 || res[0].Class != ClassResolved {
		t.Fatalf("%+v %v", res, err)
	}
	f, _ := r.st.Finding(context.Background(), res[0].Finding.ID)
	if f.SettledEvidence == "" || !f.SettledAt.Equal(day(6)) {
		t.Fatalf("settled: %+v", f)
	}
	if c, _ := r.run(day(7), o); c != ClassNew {
		t.Fatalf("state reobserved: %s", c)
	}
}

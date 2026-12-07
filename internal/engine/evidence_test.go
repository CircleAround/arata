package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/store"
)

// schema 12 への移行 (ADR 0103 の 9 節): 証拠の無い行は data と重大度から作る。resolved・snoozed で片付け済みの証拠の無い行は、
// その証拠を片付け済みの証拠にする (data は片付けた時点のまま残っている)。古い版で片付けた (最後の resolve / snooze の記録が
// settled_at より後) 行は、片付け済みの証拠を空 (何も覆わない) にする。変わらない行は書かない。
func TestReconcileEvidence(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	e := h.open(t)
	st := e.Store()
	at := h.now.Add(-48 * time.Hour)
	data := map[string]any{"date": "2026-10-19", "hour": "2026-10-19T03:00:00Z", "sources": []any{map[string]any{"wide": "198.51.100.0/24"}}}
	rows := []store.Finding{
		{ID: "open", Check: "user_multi_source", Key: "a|2026-10-19", Severity: "high", Status: store.FindingOpen, FirstSeen: at, LastSeen: at, LastChanged: at, Data: data},
		{ID: "resolved", Check: "user_multi_source", Key: "b|2026-10-19", Severity: "high", Status: store.FindingResolved, FirstSeen: at, LastSeen: at, LastChanged: at.Add(time.Hour), Data: data},
		{ID: "downgraded", Check: "user_multi_source", Key: "c|2026-10-19", Severity: "high", Status: store.FindingResolved, FirstSeen: at, LastSeen: at, LastChanged: at,
			Data: data, Evidence: `{"sev":"high"}`, SettledEvidence: `{"sev":"high"}`, SettledAt: at},
	}
	for _, f := range rows {
		if err := st.UpsertFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	// 古い版の resolve: 状態は変えず、記録だけが settled_at より後にある
	if err := st.SetFindingStatus(ctx, "downgraded", store.FindingResolved, time.Time{}, at.Add(2*time.Hour), store.Action{Name: store.ActionResolve, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFindingEvidence(ctx, []store.EvidenceUpdate{{ID: "downgraded", Evidence: `{"sev":"high"}`, SettledEvidence: `{"sev":"high"}`, SettledAt: at}}); err != nil {
		t.Fatal(err)
	}
	if err := e.reconcileEvidence(ctx); err != nil {
		t.Fatal(err)
	}
	want := checks.EvidenceOf(checks.Observation{Check: "user_multi_source", Severity: checks.High, Data: data}, nil).String()
	get := func(id string) *store.Finding {
		f, err := st.Finding(ctx, id)
		if err != nil || f == nil {
			t.Fatal(id, err)
		}
		return f
	}
	if f := get("open"); f.Evidence != want || f.SettledEvidence != "" {
		t.Fatalf("open: %+v", f)
	}
	if f := get("resolved"); f.Evidence != want || f.SettledEvidence != want || !f.SettledAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("resolved: %+v", f)
	}
	if f := get("downgraded"); f.SettledEvidence != "" || !f.SettledAt.Equal(at.Add(2*time.Hour)) {
		t.Fatalf("downgraded: %+v", f)
	}
	if !strings.Contains(h.stderr.String(), `"msg":"finding evidence migrated"`) || !strings.Contains(h.stderr.String(), `"stale_settled":1`) {
		t.Fatalf("移行の件数を INFO で出す: %s", h.stderr.String())
	}
	// 2 回目は何も変えない (書かない)
	before := h.stderr.Len()
	if err := e.reconcileEvidence(ctx); err != nil {
		t.Fatal(err)
	}
	if h.stderr.Len() != before {
		t.Fatalf("2 回目は静か: %s", h.stderr.String()[before:])
	}
}

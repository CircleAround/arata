package store

import (
	"context"
	"testing"
	"time"
)

// 証拠の和は upsert で書き、resolve / snooze はその時点の証拠を片付け済みの証拠として覚える (ADR 0103 の 2・3・9 節)。
// ack と open に戻す操作は片付け済みの証拠を空にする。操作の記録にもその時点の証拠を残す。
func TestFindingEvidenceAndSettled(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	f := Finding{ID: "f1", Check: "user_multi_source", Key: "u|d", Severity: "high", FirstSeen: ts, LastSeen: ts, LastChanged: ts, Status: FindingOpen, Evidence: `{"sev":"high"}`}
	if err := st.UpsertFinding(ctx, f); err != nil {
		t.Fatal(err)
	}
	got, _ := st.Finding(ctx, "f1")
	if got.Evidence != `{"sev":"high"}` || got.SettledEvidence != "" || !got.SettledAt.IsZero() {
		t.Fatalf("upsert: %+v", got)
	}
	at := ts.Add(time.Hour)
	if err := st.SetFindingStatus(ctx, "f1", FindingResolved, time.Time{}, at, Action{Name: ActionResolve, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	got, _ = st.Finding(ctx, "f1")
	if got.SettledEvidence != `{"sev":"high"}` || !got.SettledAt.Equal(at) {
		t.Fatalf("resolve: %+v", got)
	}
	as, _ := st.FindingActions(ctx, "f1")
	if len(as) != 1 || as[0].Evidence != `{"sev":"high"}` {
		t.Fatalf("actions: %+v", as)
	}
	// upsert は片付け済みの証拠を書いた値で置き換える (差分判定が持ち回る)
	got.Evidence = `{"sev":"critical"}`
	if err := st.UpsertFinding(ctx, *got); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.Finding(ctx, "f1"); g.Evidence != `{"sev":"critical"}` || g.SettledEvidence != `{"sev":"high"}` || !g.SettledAt.Equal(at) {
		t.Fatalf("upsert keeps settled: %+v", g)
	}
	// ack は片付け済みの証拠を空にする
	if err := st.SetFindingStatus(ctx, "f1", FindingAcked, time.Time{}, at, Action{}); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.Finding(ctx, "f1"); g.SettledEvidence != "" || !g.SettledAt.IsZero() {
		t.Fatalf("ack: %+v", g)
	}
	// snooze はその時点の証拠を覚える
	if err := st.SetFindingStatus(ctx, "f1", FindingSnoozed, at.Add(72*time.Hour), at, Action{}); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.Finding(ctx, "f1"); g.SettledEvidence != `{"sev":"critical"}` || !g.SettledAt.Equal(at) {
		t.Fatalf("snooze: %+v", g)
	}
	// 証拠を書き直す (engine の移行)
	if err := st.SetFindingEvidence(ctx, []EvidenceUpdate{{ID: "f1", Evidence: `{"sev":"low"}`, SettledEvidence: "", SettledAt: at.Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.Finding(ctx, "f1"); g.Evidence != `{"sev":"low"}` || g.SettledEvidence != "" || !g.SettledAt.Equal(at.Add(time.Minute)) {
		t.Fatalf("set evidence: %+v", g)
	}
}

// schema 11 のストア (証拠の列が無い) は、列を足して開ける。中身は engine が data から作る (ADR 0103 の 9 節)。
func TestMigrateAddsEvidenceColumns(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ table, col string }{{"findings", "evidence"}, {"findings", "settled_evidence"}, {"findings", "settled_at"}, {"finding_actions", "evidence"}} {
		if _, err := st.db.Exec(`ALTER TABLE ` + c.table + ` DROP COLUMN ` + c.col); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`UPDATE schema_version SET version=11`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO findings(id, "check", key, severity, first_seen, last_seen, last_changed, status) VALUES ('r', 'user_multi_source', 'k', 'high', ?, ?, ?, 'resolved')`,
		fmtTime(ts), fmtTime(ts), fmtTime(ts)); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var v int
	if err := st.db.QueryRow(`SELECT version FROM schema_version`).Scan(&v); err != nil || v != schemaVersion || schemaVersion < 12 {
		t.Fatalf("version %d (%v)", v, err)
	}
	f, err := st.Finding(context.Background(), "r")
	if err != nil || f == nil || f.Evidence != "" || f.SettledEvidence != "" || !f.SettledAt.IsZero() {
		t.Fatalf("%+v %v", f, err)
	}
}

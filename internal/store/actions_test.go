package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// 人の操作は finding_actions に 1 回 1 行で追記され、最後の操作を finding ごとに引ける (ADR 0068)。
func TestFindingActions(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	for _, f := range []Finding{
		{ID: "f1", Check: "secret_access", Key: "arn:a", Severity: "high", FirstSeen: ts, LastSeen: ts, LastChanged: ts, Status: FindingOpen},
		{ID: "f2", Check: "posture", Key: "k", Severity: "low", FirstSeen: ts, LastSeen: ts, LastChanged: ts, Status: FindingOpen},
	} {
		if err := st.UpsertFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	until := ts.Add(72 * time.Hour)
	if err := st.SetFindingStatus(ctx, "f1", FindingAcked, time.Time{}, ts, Action{Name: ActionAck, By: "alice", Reason: "migration", Forced: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFindingStatus(ctx, "f1", FindingSnoozed, until, ts.Add(time.Hour), Action{Name: ActionSnooze, By: "bob", Reason: "until baseline"}); err != nil {
		t.Fatal(err)
	}
	// 記録の無い操作 (Name が空) は表に残さない
	if err := st.SetFindingStatus(ctx, "f2", FindingAcked, time.Time{}, ts, Action{}); err != nil {
		t.Fatal(err)
	}

	hist, err := st.FindingActions(ctx, "f1")
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 2 {
		t.Fatalf("history: %+v", hist)
	}
	a := hist[0]
	if a.Action != ActionAck || a.By != "alice" || a.Reason != "migration" || !a.Forced || a.Severity != "high" ||
		a.StatusBefore != FindingOpen || !a.At.Equal(ts) || !a.SnoozeUntil.IsZero() || a.Check != "secret_access" || a.Key != "arn:a" {
		t.Fatalf("first: %+v", a)
	}
	b := hist[1]
	if b.Action != ActionSnooze || b.StatusBefore != FindingAcked || !b.SnoozeUntil.Equal(until) || b.Forced || b.Seq <= a.Seq {
		t.Fatalf("second: %+v", b)
	}

	last, err := st.LastFindingActions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(last) != 1 || last["f1"].Action != ActionSnooze || last["f1"].By != "bob" {
		t.Fatalf("last: %+v", last)
	}
	if _, ok := last["f2"]; ok {
		t.Fatal("f2 has no record")
	}

	// 状態の変更に失敗したら、記録も残らない (同じトランザクション)
	if err := st.SetFindingStatus(ctx, "nope", FindingAcked, time.Time{}, ts, Action{Name: ActionAck}); err == nil {
		t.Fatal("unknown id must fail")
	}
	if hist, _ := st.FindingActions(ctx, "nope"); len(hist) != 0 {
		t.Fatalf("no record for a failed change: %+v", hist)
	}
}

// schema 7 のストア (finding_actions が無い) は、開くと表が足され、schema 8 になる。既存の acked には記録が無い。
func TestMigrateAddsFindingActions(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DROP TABLE finding_actions`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE schema_version SET version=7`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO findings(id, "check", key, severity, first_seen, last_seen, last_changed, status, suppressed_severity) VALUES ('a', 'secret_access', 'k', 'high', ?, ?, ?, 'acked', 'high')`,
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
	if err := st.db.QueryRow(`SELECT version FROM schema_version`).Scan(&v); err != nil || v != schemaVersion || schemaVersion < 8 {
		t.Fatalf("version %d (%v)", v, err)
	}
	ctx := context.Background()
	if last, err := st.LastFindingActions(ctx); err != nil || len(last) != 0 {
		t.Fatalf("no records before schema 8: %+v %v", last, err)
	}
	if err := st.SetFindingStatus(ctx, "a", FindingSnoozed, ts.Add(48*time.Hour), ts, Action{Name: ActionSnooze, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	if last, _ := st.LastFindingActions(ctx); last["a"].Action != ActionSnooze {
		t.Fatalf("after migration: %+v", last)
	}
}

// 複数の finding の状態は 1 つのトランザクションで変える (ack / snooze / resolve に複数の ID。全部か無しか)。
// 途中の 1 件が失敗したら、先の分の状態も記録も残らない。
func TestSetFindingStatusesIsAllOrNothing(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	for _, id := range []string{"f1", "f2", "f3"} {
		if err := st.UpsertFinding(ctx, Finding{ID: id, Check: "posture", Key: id, Severity: "low", FirstSeen: ts, LastSeen: ts, LastChanged: ts, Status: FindingOpen}); err != nil {
			t.Fatal(err)
		}
	}
	act := Action{Name: ActionResolve, By: "alice", Reason: "fixed"}
	if err := st.SetFindingStatuses(ctx, []StatusUpdate{
		{ID: "f1", Status: FindingResolved, At: ts, Action: act},
		{ID: "nope", Status: FindingResolved, At: ts, Action: act},
		{ID: "f2", Status: FindingResolved, At: ts, Action: act},
	}); err == nil {
		t.Fatal("unknown id must fail")
	}
	for _, id := range []string{"f1", "f2"} {
		f, err := st.Finding(ctx, id)
		if err != nil || f.Status != FindingOpen {
			t.Fatalf("%s must stay open: %+v %v", id, f, err)
		}
		if hist, _ := st.FindingActions(ctx, id); len(hist) != 0 {
			t.Fatalf("%s: no record for a failed batch: %+v", id, hist)
		}
	}
	until := ts.Add(48 * time.Hour)
	if err := st.SetFindingStatuses(ctx, []StatusUpdate{
		{ID: "f1", Status: FindingSnoozed, SnoozeUntil: until, At: ts, Action: Action{Name: ActionSnooze, By: "alice"}},
		{ID: "f3", Status: FindingSnoozed, SnoozeUntil: until, At: ts, Action: Action{Name: ActionSnooze, By: "alice"}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"f1", "f3"} {
		f, _ := st.Finding(ctx, id)
		if f.Status != FindingSnoozed || !f.SnoozeUntil.Equal(until) {
			t.Fatalf("%s: %+v", id, f)
		}
		if hist, _ := st.FindingActions(ctx, id); len(hist) != 1 || hist[0].Action != ActionSnooze {
			t.Fatalf("%s: %+v", id, hist)
		}
	}
	if f, _ := st.Finding(ctx, "f2"); f.Status != FindingOpen {
		t.Fatalf("f2 is not in the batch: %+v", f)
	}
}

func actionSummaryStore(t *testing.T) (*Dir, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := Finding{ID: "f1", Check: "access_denied", Key: "arn:a", Severity: "medium", Summary: "拒否 10 件", FirstSeen: ts, LastSeen: ts, LastChanged: ts, Status: FindingOpen}
	if err := st.UpsertFinding(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	return st, dir
}

func lastSummary(t *testing.T, st *Dir) string {
	t.Helper()
	last, err := st.LastFindingActions(context.Background())
	if err != nil || len(last) != 1 {
		t.Fatalf("%+v %v", last, err)
	}
	return last["f1"].Summary
}

// 片付けた時の見出しは、後で見出しが変わっても、rebuild しても、記録に残る。片付け直すと、その時の見出しになる (#435)。
func TestFindingActionKeepsSummary(t *testing.T) {
	ctx := context.Background()
	st, dir := actionSummaryStore(t)
	act := func(status, name string, at time.Time) {
		t.Helper()
		if err := st.SetFindingStatus(ctx, "f1", status, at.Add(time.Hour), at, Action{Name: name, By: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	act(FindingAcked, ActionAck, ts)
	f, err := st.Finding(ctx, "f1")
	if err != nil {
		t.Fatal(err)
	}
	f.Summary = "拒否 40 件"
	if err := st.UpsertFinding(ctx, *f); err != nil {
		t.Fatal(err)
	}
	if got := lastSummary(t, st); got != "拒否 10 件" {
		t.Fatalf("片付けた時の見出し: %q", got)
	}
	st.Close()
	if _, err := Rebuild(ctx, dir, RebuildOptions{}); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := lastSummary(t, st); got != "拒否 10 件" {
		t.Fatalf("rebuild の後: %q", got)
	}
	act(FindingResolved, ActionResolve, ts.Add(time.Hour))
	if got := lastSummary(t, st); got != "拒否 40 件" {
		t.Fatalf("片付け直した時: %q", got)
	}
	if hist, err := st.FindingActions(ctx, "f1"); err != nil || len(hist) != 2 || hist[0].Summary != "拒否 10 件" {
		t.Fatalf("%+v %v", hist, err)
	}
}

// schema 19 のストア (見出しの列が無い) は、列を足して開ける。古い記録の見出しは空のまま。
// 移行の途中で失敗したら、版の番号は上がらず、次に開いた時に続きから直る (#435)。
func TestMigrateAddsActionSummary(t *testing.T) {
	st, dir := actionSummaryStore(t)
	if err := st.SetFindingStatus(context.Background(), "f1", FindingAcked, time.Time{}, ts, Action{Name: ActionAck, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	// 版の番号を書く所で失敗させる (列を足した後、番号を上げる前に止まった時と同じ)
	for _, q := range []string{`ALTER TABLE finding_actions DROP COLUMN summary`, `UPDATE schema_version SET version=19`,
		`CREATE TRIGGER stop BEFORE UPDATE ON schema_version BEGIN SELECT RAISE(ABORT, 'stopped'); END`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	if st, err := Open(dir); err == nil {
		st.Close()
		t.Fatal("移行の失敗を黙って通した")
	}
	raw := func(q string, out any) {
		t.Helper()
		db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "audit.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if out == nil {
			_, err = db.Exec(q)
		} else {
			err = db.QueryRow(q).Scan(out)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	var v int
	if raw(`SELECT version FROM schema_version`, &v); v != 19 {
		t.Fatalf("失敗したのに版の番号が %d", v)
	}
	raw(`DROP TRIGGER stop`, nil)
	for range 2 { // 2 回目は移行が要らない
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := lastSummary(t, st); got != "" {
			t.Fatalf("古い記録の見出し: %q", got)
		}
		st.Close()
		if raw(`SELECT version FROM schema_version`, &v); v != schemaVersion || v < 20 {
			t.Fatalf("version %d", v)
		}
	}
}

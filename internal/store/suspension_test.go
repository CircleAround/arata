package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// 解除されていない凍結 (suspension_open。ADR 0106 の 2 節)。値はすべて架空。
// 日の材料 (ID ごとの最初と最後の lock と、最後の release) を当てる。同じ日を何度当てても、前の日を後から当てても、結果は同じ。

func at(d, h int) time.Time { return time.Date(2026, 10, d, h, 0, 0, 0, time.UTC) }

func TestSuspensionOpen(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	apply := func(src, date string, keep time.Time, evs ...SuspensionEvent) int {
		t.Helper()
		n, err := st.ApplySuspensions(ctx, src, date, evs, keep)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	openOf := func(src string) ([]SuspensionOpen, string) {
		t.Helper()
		rows, since, err := st.OpenSuspensions(ctx, src)
		if err != nil {
			t.Fatal(err)
		}
		return rows, since
	}
	o := func(id, kind string, lockedAt time.Time) SuspensionOpen {
		return SuspensionOpen{Source: "web", ID: id, ByKind: kind, LockedAt: lockedAt}
	}
	day20 := []SuspensionEvent{
		{ID: "42", ByKind: "admin", LockFirst: at(20, 1), LockLast: at(20, 1)},
		{ID: "43", ByKind: "system", LockFirst: at(20, 2), LockLast: at(20, 2)},
		{ID: "44", ByKind: "admin", LockFirst: at(20, 3), LockLast: at(20, 3), ReleaseLast: at(20, 4)}, // 同じ日に解除
		{ID: "45", ByKind: "admin", ReleaseLast: at(20, 5)},                                            // 表を作る前の凍結の解除 (行は開かない)
		{ID: "a@b", ByKind: "admin", LockFirst: at(20, 6), LockLast: at(20, 6)},                        // 形に合わない ID は書かない
		{ID: "46", ByKind: "robot", LockFirst: at(20, 6), LockLast: at(20, 6)},                         // 知らない種類は書かない (Go の側で other に寄せてから渡す)
	}
	apply("web", "2026-10-20", time.Time{}, day20...)
	apply("web", "2026-10-20", time.Time{}, day20...) // 同じ日の作り直し
	apply("api", "2026-10-21", time.Time{}, SuspensionEvent{ID: "42", ByKind: "api_key", LockFirst: at(21, 1), LockLast: at(21, 1)})
	got, since := openOf("web")
	if want := []SuspensionOpen{o("42", "admin", at(20, 1)), o("43", "system", at(20, 2))}; !reflect.DeepEqual(got, want) || since != "2026-10-20" {
		t.Fatalf("open = %v (since %s)", got, since)
	}
	// 次の日: 42 を解除し、43 をもう一度凍結 (始まりの時刻は変えない)、44 をもう一度凍結 (新しい始まり)
	day21 := []SuspensionEvent{
		{ID: "42", ByKind: "admin", ReleaseLast: at(21, 1)},
		{ID: "43", ByKind: "admin", LockFirst: at(21, 2), LockLast: at(21, 2)},
		{ID: "44", ByKind: "api_key", LockFirst: at(21, 1), LockLast: at(21, 5), ReleaseLast: at(21, 3)}, // lock → release → lock
	}
	apply("web", "2026-10-21", time.Time{}, day21...)
	// 前の日を後から当て直しても戻らない
	apply("web", "2026-10-20", time.Time{}, day20...)
	got, _ = openOf("web")
	if want := []SuspensionOpen{o("43", "system", at(20, 2)), o("44", "api_key", at(21, 5))}; !reflect.DeepEqual(got, want) {
		t.Fatalf("open = %v", got)
	}
	if got, since := openOf("api"); len(got) != 1 || got[0].ByKind != "api_key" || since != "2026-10-21" {
		t.Fatalf("api = %v (%s)", got, since)
	}
	// 保持: keepFrom より前に最後の動きのある行を消し、消した開いている凍結の数を返す (43 は開いたまま古い。42 は閉じている)
	if n := apply("web", "2026-10-22", at(21, 3)); n != 1 {
		t.Fatalf("dropped = %d", n)
	}
	if got, _ = openOf("web"); !reflect.DeepEqual(got, []SuspensionOpen{o("44", "api_key", at(21, 5))}) {
		t.Fatalf("after prune = %v", got)
	}
}

// schema 13 のストア (suspension_open が無い) は、開くと表が足され、今の版になる。
func TestMigrateAddsSuspensionOpen(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DROP TABLE suspension_open`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE schema_version SET version=13`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var v int
	if err := st.db.QueryRow(`SELECT version FROM schema_version`).Scan(&v); err != nil || v != schemaVersion || schemaVersion < 14 {
		t.Fatalf("version %d (%v)", v, err)
	}
	if rows, _, err := st.OpenSuspensions(context.Background(), "web"); err != nil || len(rows) != 0 {
		t.Fatalf("rows %v (%v)", rows, err)
	}
}

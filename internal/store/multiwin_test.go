package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// 利用者ごとの、60 分の窓と窓ごとの IP (multi_source_windows。ADR 0129 の 3 節)。値はすべて架空。

func mwUser(user string, cut bool, starts []time.Time, ips ...MultiWindowIP) MultiWindowUser {
	return MultiWindowUser{User: user, Starts: starts, IPs: ips, Cut: cut}
}

func TestMultiWindows(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	at := func(d, h int) time.Time { return time.Date(2026, 10, d, h, 0, 0, 0, time.UTC) }
	put := func(src, date, keep string, us ...MultiWindowUser) {
		t.Helper()
		if err := st.ReplaceMultiWindows(ctx, src, date, us, keep); err != nil {
			t.Fatal(err)
		}
	}
	a := mwUser("user:1", false, []time.Time{at(20, 1), at(20, 3)}, MultiWindowIP{"192.0.2.1", 1}, MultiWindowIP{"2001:db8::1", 3})
	put("app", "2026-10-20", "", mwUser("user:9", true, []time.Time{at(20, 5)}, MultiWindowIP{"192.0.2.9", 1}))
	put("app", "2026-10-20", "", a, // 置き換える (user:9 は消える)
		mwUser("user:bad", false, []time.Time{at(20, 1)}, MultiWindowIP{"192.0.2.01", 1})) // 形に合わない IP: 全部は残っていない印を付ける
	put("app", "2026-10-21", "", mwUser("user:1", true, []time.Time{at(21, 2)}, MultiWindowIP{"192.0.2.2", 1}))
	got, err := st.MultiWindows(ctx, "2026-10-20", "2026-10-20")
	if err != nil {
		t.Fatal(err)
	}
	a.Date, a.Source = "2026-10-20", "app"
	bad := MultiWindowUser{Date: "2026-10-20", Source: "app", User: "user:bad", Starts: []time.Time{at(20, 1)}, Cut: true}
	if want := []MultiWindowUser{a, bad}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	// keepFrom より前の日は、書くときに消す (どのソースも)
	put("web", "2026-10-22", "2026-10-21", mwUser("user:2", false, []time.Time{at(22, 2)}, MultiWindowIP{"192.0.2.2", 1}))
	if got, _ = st.MultiWindows(ctx, "", ""); len(got) != 2 || got[0].Date != "2026-10-21" || !got[0].Cut || got[1].Source != "web" {
		t.Fatalf("%+v", got)
	}
	// 使わない設定になったら全部消す
	if err := st.ClearMultiWindows(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tb := range []string{"multi_source_windows", "multi_source_window_ips"} {
		var n int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM ` + tb).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d (%v)", tb, n, err)
		}
	}
}

// schema 14 のストア (表が無い) は、開くと表が足され、schema 15 になる。
func TestMigrateAddsMultiWindows(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE multi_source_windows`, `DROP TABLE multi_source_window_ips`, `UPDATE schema_version SET version=14`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var v int
	if err := st.db.QueryRow(`SELECT version FROM schema_version`).Scan(&v); err != nil || v != schemaVersion || schemaVersion < 15 {
		t.Fatalf("version %d (%v)", v, err)
	}
	if rows, err := st.MultiWindows(context.Background(), "", ""); err != nil || len(rows) != 0 {
		t.Fatalf("rows %v (%v)", rows, err)
	}
}

package store

import (
	"context"
	"reflect"
	"testing"
)

// IP ごとの、通った要求をした異なる利用者の数 (ip_user_days。ADR 0099 の 7 節)。値はすべて架空。
// 持つのは IP と数だけ (利用者と IP の組は持たない)。(date, source) で丸ごと置き換え、keepFrom より前の日は書くときに消す。
func TestIPUserDays(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	r := func(date, src, ip string, n int) IPUserRow {
		return IPUserRow{Date: date, Source: src, IP: ip, Users: n}
	}
	put := func(src, date, keep string, rows ...IPUserRow) {
		t.Helper()
		if err := st.ReplaceIPUserDay(ctx, src, date, rows, keep); err != nil {
			t.Fatal(err)
		}
	}
	put("web", "2026-10-20", "", r("2026-10-20", "web", "198.51.100.7", 3))
	put("api", "2026-10-20", "", r("2026-10-20", "api", "198.51.100.7", 1))
	put("web", "2026-10-21", "", r("2026-10-21", "web", "2001:db8::1", 2), r("2026-10-21", "web", "198.51.100.7", 4))
	// 同じ日の作り直しは置き換え (足し込まない)。ほかのソースの同じ日はそのまま
	put("web", "2026-10-21", "", r("2026-10-21", "web", "198.51.100.7", 5))
	got, err := st.IPUserDays(ctx, "2026-10-20", "2026-10-21")
	if err != nil {
		t.Fatal(err)
	}
	want := []IPUserRow{r("2026-10-20", "api", "198.51.100.7", 1), r("2026-10-20", "web", "198.51.100.7", 3), r("2026-10-21", "web", "198.51.100.7", 5)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rows =\n%v\nwant\n%v", got, want)
	}
	// 形に合わない IP・負の数は書かない (ログ由来の値。ストアでも確かめ直す)
	put("web", "2026-10-22", "", r("2026-10-22", "web", "not-an-ip", 3), r("2026-10-22", "web", "::ffff:198.51.100.9", 2), r("2026-10-22", "web", "203.0.113.4", -1), r("2026-10-22", "web", "203.0.113.5", 1))
	if got, _ := st.IPUserDays(ctx, "2026-10-22", "2026-10-22"); len(got) != 1 || got[0].IP != "203.0.113.5" {
		t.Errorf("valid rows only: %v", got)
	}
	// keepFrom より前の日は、どのソースの行も消える
	put("web", "2026-10-23", "2026-10-21", r("2026-10-23", "web", "203.0.113.10", 3))
	if got, _ := st.IPUserDays(ctx, "", ""); len(got) != 3 || got[0].Date != "2026-10-21" {
		t.Errorf("after prune = %v", got)
	}
}

// schema 10 のストア (ip_user_days が無い) は、開くと表が足され、schema 11 になる。
func TestMigrateAddsIPUserDays(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DROP TABLE ip_user_days`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE schema_version SET version=10`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var v int
	if err := st.db.QueryRow(`SELECT version FROM schema_version`).Scan(&v); err != nil || v != schemaVersion || schemaVersion < 11 {
		t.Fatalf("version %d (%v)", v, err)
	}
	if rows, err := st.IPUserDays(context.Background(), "", ""); err != nil || len(rows) != 0 {
		t.Fatalf("rows %v (%v)", rows, err)
	}
}

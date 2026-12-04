package store

import (
	"context"
	"reflect"
	"testing"
)

// 利用者の最後の活動の日 (user_last_seen。ADR 0098 の 4 節)。値はすべて架空。
// TouchUsers は、その日より前の最後の活動の日を返してから、最後の活動の日を進める。同じ日に何度呼んでも同じ値を返す (時ごとに呼ぶ)。
func TestTouchUsers(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	touch := func(date string, users ...string) (map[string]string, string) {
		t.Helper()
		prev, since, err := st.TouchUsers(ctx, "web", date, users, "")
		if err != nil {
			t.Fatal(err)
		}
		return prev, since
	}
	// 始まりの日は最初に呼んだ日。記録の無い利用者は ""
	if prev, since := touch("2026-07-01", "user:1", "user:2"); since != "2026-07-01" || !reflect.DeepEqual(prev, map[string]string{"user:1": "", "user:2": ""}) {
		t.Fatalf("first: %v %s", prev, since)
	}
	// 同じ日のもう 1 つの時: まだその日より前の記録は無い
	if prev, _ := touch("2026-07-01", "user:1"); prev["user:1"] != "" {
		t.Fatalf("same day: %v", prev)
	}
	if prev, since := touch("2026-10-01", "user:1", "user:3"); since != "2026-07-01" || !reflect.DeepEqual(prev, map[string]string{"user:1": "2026-07-01", "user:3": ""}) {
		t.Fatalf("later: %v %s", prev, since)
	}
	// 同じ日に 2 度目: 進めた後でも、その日より前の日を返す
	if prev, _ := touch("2026-10-01", "user:1"); prev["user:1"] != "2026-07-01" {
		t.Fatalf("again: %v", prev)
	}
	// 読み残した前の日を後で読んだ: 最後の日を戻さず、その日より前の日が分からなければ "?"
	if prev, _ := touch("2026-09-01", "user:1"); prev["user:1"] != "2026-07-01" {
		t.Fatalf("earlier day with prev known: %v", prev)
	}
	if prev, _ := touch("2026-06-01", "user:3"); prev["user:3"] != "?" {
		t.Fatalf("earlier day unknown: %v", prev)
	}
	if prev, _ := touch("2026-10-02", "user:1"); prev["user:1"] != "2026-10-01" {
		t.Fatalf("next day: %v", prev)
	}
	// ソースごとに別。始まりの日もソースごと
	if prev, since, err := st.TouchUsers(ctx, "api", "2026-10-02", []string{"user:1"}, ""); err != nil || since != "2026-10-02" || prev["user:1"] != "" {
		t.Fatalf("other source: %v %s %v", prev, since, err)
	}
	// 形に合わない key は数えない (呼ぶ側で確かめているが、ストアでも捨てる)
	if prev, _ := touch("2026-10-02", "nokind", "user:a|b"); len(prev) != 0 {
		t.Fatalf("invalid keys: %v", prev)
	}
	// 保持: keepFrom より前に最後の活動の日がある行は消す (消えた利用者は「記録なし」)
	if _, _, err := st.TouchUsers(ctx, "web", "2026-10-03", nil, "2026-10-02"); err != nil {
		t.Fatal(err)
	}
	if prev, _ := touch("2026-10-04", "user:2", "user:1"); prev["user:2"] != "" || prev["user:1"] != "2026-10-02" {
		t.Fatalf("after prune: %v", prev)
	}
}

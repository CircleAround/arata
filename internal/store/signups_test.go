package store

import (
	"context"
	"reflect"
	"testing"
)

// 登録の日 (user_signups。ADR 0163 の決定の直し、#406)。値はすべて架空。
func TestTouchSignups(t *testing.T) {
	st, _ := open(t)
	touch := func(source, date, keep string, created, lookup []string) (map[string]string, string) {
		t.Helper()
		got, since, err := st.TouchSignups(context.Background(), source, date, created, lookup, keep)
		if err != nil {
			t.Fatal(err)
		}
		return got, since
	}
	all := []string{"user:1", "user:2", "user:3", "nokind", "user:a|b"}
	for _, x := range []struct {
		name, source, date, keep string
		created                  []string
		want                     map[string]string
		since                    string
	}{
		{"登録の無い時も始まりの日を置く", "web", "2026-09-01", "2026-07-25", nil, map[string]string{}, "2026-09-01"},
		{"同じ時の登録を、すぐ引ける。形に合わない ID は捨てる", "web", "2026-09-03", "2026-07-27", []string{"user:1", "user:a|b"}, map[string]string{"user:1": "2026-09-03"}, "2026-09-01"},
		{"もう一度読んでも、後の日に同じ ID の行があっても、最初の日", "web", "2026-09-10", "2026-08-03", []string{"user:1", "user:2"}, map[string]string{"user:1": "2026-09-03", "user:2": "2026-09-10"}, "2026-09-01"},
		{"読み残した前の日を後で読めば、早いほうの日になる", "web", "2026-09-08", "2026-08-01", []string{"user:2"}, map[string]string{"user:1": "2026-09-03", "user:2": "2026-09-08"}, "2026-09-01"},
		{"ソースごとに別", "api", "2026-09-10", "", nil, map[string]string{}, "2026-09-10"},
		{"古い行を消したら、始まりの日も消した所まで進める (残す日数を後で延ばしても、消した分を「登録が無い」と言わない)", "web", "2026-10-11", "2026-09-04", nil, map[string]string{"user:2": "2026-09-08"}, "2026-09-04"},
	} {
		if got, since := touch(x.source, x.date, x.keep, x.created, all); since != x.since || !reflect.DeepEqual(got, x.want) {
			t.Errorf("%s: %v %s, want %v %s", x.name, got, since, x.want, x.since)
		}
	}
}

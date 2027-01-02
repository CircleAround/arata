package store

import (
	"context"
	"path/filepath"
	"testing"
)

// いつもの送り元の表 (user_sources。ADR 0163 の 2 節)。値はすべて架空 (利用者は user:42、会社は as64500)。

const day = int64(86400)

func sourcesOf(t *testing.T, st *Dir, users ...string) map[string]UserSource {
	t.Helper()
	rows, _, err := st.UserSources(context.Background(), "app", users)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]UserSource{}
	for _, r := range rows {
		out[r.User+"|"+r.Org+"|"+r.Device] = r
	}
	return out
}

func touch(t *testing.T, st *Dir, o UserSourceOptions, seen ...UserSourceSeen) {
	t.Helper()
	if err := st.TouchUserSources(context.Background(), "app", seen, o); err != nil {
		t.Fatal(err)
	}
}

func TestTouchUserSources(t *testing.T) {
	st, _ := open(t)
	t0 := int64(1_800_000_000)
	o := UserSourceOptions{Now: t0 + day, Retention: 90 * day, MaxPerUser: 8}
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0 + 100, t0 + 200})
	if r := sourcesOf(t, st, "user:42")["user:42|as64500|"]; r.FirstSeen != t0+100 || r.LastSeen != t0+200 || r.CleanFrom != 0 {
		t.Fatalf("first touch: %+v", r)
	}
	if _, since, _ := st.UserSources(context.Background(), "app", nil); since != t0+100 {
		t.Fatalf("since: %d", since)
	}
	// 同じ時を読み直しても、後の時を読んでも、最初に見た時刻は動かない。早い時を後から読めば早くなる
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0 + 100, t0 + 200})
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0 + 5000, t0 + 6000})
	if r := sourcesOf(t, st, "user:42")["user:42|as64500|"]; r.FirstSeen != t0+100 || r.LastSeen != t0+6000 {
		t.Fatalf("again: %+v", r)
	}
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0 + 50, t0 + 60})
	if r := sourcesOf(t, st, "user:42")["user:42|as64500|"]; r.FirstSeen != t0+50 || r.LastSeen != t0+6000 {
		t.Fatalf("earlier part read later: %+v", r)
	}
	// 表の始まりは最初に書いた時のまま
	if _, since, _ := st.UserSources(context.Background(), "app", nil); since != t0+100 {
		t.Fatalf("since moved: %d", since)
	}
	// 形に合わない値は書かない
	touch(t, st, o, UserSourceSeen{"nokind", "as64500", t0, t0}, UserSourceSeen{"user:1", "as 1", t0, t0}, UserSourceSeen{"user:1", "as1", t0 + 9, t0}, UserSourceSeen{"user:1", "as1", -1, t0})
	if got := sourcesOf(t, st, "user:1", "nokind"); len(got) != 0 {
		t.Fatalf("invalid: %v", got)
	}
}

// 止めた行 (この検査が指摘にしたログインの会社) は、ログイン中の要求では作られない。外した後は、外した時刻より前へ戻らない。
func TestTouchUserSourcesHeld(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	t0 := int64(1_800_000_000)
	o := UserSourceOptions{Now: t0 + day, Retention: 90 * day, MaxPerUser: 8}
	if err := st.PutUserSources(ctx, []UserSource{{Source: "app", User: "user:42", Org: "as64500", LastSeen: t0, CleanFrom: UserSourceHeld}}, o); err != nil {
		t.Fatal(err)
	}
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0 + 300, t0 + 900})
	if r := sourcesOf(t, st, "user:42")["user:42|as64500|"]; r.FirstSeen != 0 || r.CleanFrom != UserSourceHeld || r.LastSeen != t0+900 {
		t.Fatalf("held: %+v", r)
	}
	// 指摘にならないログインが外した (チェックが行を置き換える)
	if err := st.PutUserSources(ctx, []UserSource{{Source: "app", User: "user:42", Org: "as64500", FirstSeen: t0 + 7200, LastSeen: t0 + 7200, CleanFrom: t0 + 7200}}, o); err != nil {
		t.Fatal(err)
	}
	// 外す前の要求を含む部品を読み直しても、外した時刻より前へ戻らない
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0 + 300, t0 + 9000})
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0 + 300, t0 + 900})
	if r := sourcesOf(t, st, "user:42")["user:42|as64500|"]; r.FirstSeen != t0+7200 || r.LastSeen != t0+9000 || r.CleanFrom != t0+7200 {
		t.Fatalf("after release: %+v", r)
	}
}

// 最後に見てから期限を過ぎた行は、次に見た時から数え直す。期限の掃除は全部のソースの行を消す。
func TestUserSourcesRetention(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	t0 := int64(1_800_000_000)
	o := UserSourceOptions{Now: t0, Retention: 90 * day, MaxPerUser: 8}
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0, t0 + 10}, UserSourceSeen{"user:7", "as64501", t0, t0 + 10})
	if err := st.TouchUserSources(ctx, "old", []UserSourceSeen{{"user:9", "as64500", t0, t0}}, o); err != nil {
		t.Fatal(err)
	}
	// 100 日後。まだ掃除していなくても、期限を過ぎた行は数え直す
	later := t0 + 100*day
	touch(t, st, UserSourceOptions{Now: t0 + 50*day, Retention: 90 * day, MaxPerUser: 8}, UserSourceSeen{"user:42", "as64500", later, later + 5})
	if r := sourcesOf(t, st, "user:42")["user:42|as64500|"]; r.FirstSeen != later {
		t.Fatalf("restart: %+v", r)
	}
	touch(t, st, UserSourceOptions{Now: later, Retention: 90 * day, MaxPerUser: 8})
	if got := sourcesOf(t, st, "user:7"); len(got) != 0 {
		t.Fatalf("expired row stays: %v", got)
	}
	if rows, _, _ := st.UserSources(ctx, "old", []string{"user:9"}); len(rows) != 0 {
		t.Fatalf("other source not purged: %v", rows)
	}
}

// 利用者ごとの行の上限: 最後に見たのが古い行から消し、消した印 (会社 "*") を残す。
func TestUserSourcesCap(t *testing.T) {
	st, _ := open(t)
	t0 := int64(1_800_000_000)
	o := UserSourceOptions{Now: t0 + 10, Retention: 90 * day, MaxPerUser: 2}
	touch(t, st, o, UserSourceSeen{"user:42", "as1", t0, t0 + 1}, UserSourceSeen{"user:42", "as2", t0, t0 + 2})
	if got := sourcesOf(t, st, "user:42"); len(got) != 2 {
		t.Fatalf("under cap: %v", got)
	}
	touch(t, st, o, UserSourceSeen{"user:42", "as3", t0, t0 + 3})
	got := sourcesOf(t, st, "user:42")
	if _, gone := got["user:42|as1|"]; gone || len(got) != 3 || got["user:42|"+UserSourceEvicted+"|"].LastSeen != t0+10 {
		t.Fatalf("cap: %v", got)
	}
	// 印は上限に数えない。ほかの利用者には及ばない
	touch(t, st, o, UserSourceSeen{"user:7", "as1", t0, t0 + 1})
	if got := sourcesOf(t, st, "user:7"); len(got) != 1 {
		t.Fatalf("other user: %v", got)
	}
}

// rebuild は表と始まりを今の SQLite から引き継ぐ (raw からは作れない)。
func TestRebuildCarriesUserSources(t *testing.T) {
	st, dir := open(t)
	ctx := context.Background()
	t0 := int64(1_800_000_000)
	o := UserSourceOptions{Now: t0, Retention: 90 * day, MaxPerUser: 8}
	touch(t, st, o, UserSourceSeen{"user:42", "as64500", t0, t0 + 10})
	if err := st.PutUserSources(ctx, []UserSource{{Source: "app", User: "user:42", Org: "as64500", Device: "0123456789abcdef", FirstSeen: t0, LastSeen: t0}}, o); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := Rebuild(ctx, dir, RebuildOptions{}); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	rows, since, err := st2.UserSources(ctx, "app", []string{"user:42"})
	if err != nil || len(rows) != 2 || since != t0 {
		t.Fatalf("carried: %v %d %v (%s)", rows, since, err, filepath.Base(dir))
	}
}

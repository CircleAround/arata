package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// 部分の行 (ADR 0065): Logs Insights のクエリの行を (ソース, クエリ, 時) ごとに丸ごと置き換えて残し、時の範囲で読む。
// 確定した日から retention の日数を過ぎた行は、書くときに消す。
func TestMetricParts(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	h := func(d, hh int) time.Time { return time.Date(2026, 10, d, hh, 0, 0, 0, time.UTC) }
	row := func(v string) map[string]string { return map[string]string{"day": v, "n": "1"} }
	for _, p := range []struct {
		hour time.Time
		rows []map[string]string
	}{
		{h(20, 23), []map[string]string{row("a")}},
		{h(21, 0), []map[string]string{row("b"), row("c")}},
		{h(21, 1), nil}, // 行の無い時も、置き換えとして書く
		{h(21, 0), []map[string]string{row("d")}}, // 置き換え
	} {
		if err := st.PutParts(ctx, "waf", "waf_actions", p.hour, p.rows, 3); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutParts(ctx, "waf", "lines_total", h(21, 0), []map[string]string{row("x")}, 3); err != nil {
		t.Fatal(err)
	}
	got, hours, err := st.Parts(ctx, "waf", "waf_actions", h(21, 0), h(22, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []map[string]string{row("d")}) || hours != 2 {
		t.Fatalf("parts = %v (hours %d)", got, hours)
	}
	got, hours, _ = st.Parts(ctx, "waf", "waf_actions", h(20, 0), h(22, 0))
	if len(got) != 2 || got[0]["day"] != "a" || hours != 3 {
		t.Fatalf("parts over two days = %v (hours %d)", got, hours)
	}
	// 25 日に書くと、retention (3 日) より前の日 (21 日まで) の行は消える
	if err := st.PutParts(ctx, "waf", "waf_actions", h(25, 5), nil, 3); err != nil {
		t.Fatal(err)
	}
	if got, hours, _ := st.Parts(ctx, "waf", "waf_actions", h(20, 0), h(22, 0)); len(got) != 0 || hours != 0 {
		t.Fatalf("old parts should be pruned: %v (hours %d)", got, hours)
	}
}

// 部品の長さ (ADR 0101 の 1 節): 1 時間と 15 分の部品を置ける。始まりの順に、長さ付きで読む。
// 同じ時間の範囲には 1 つの形しか置けない (1 時間の部品と 15 分の部品が重なると二重に数えるため)。
func TestPartSpans(t *testing.T) {
	st, _ := open(t)
	ctx := t.Context()
	at := func(hh, mm int) time.Time { return time.Date(2026, 10, 21, hh, mm, 0, 0, time.UTC) }
	row := func(v string) map[string]string { return map[string]string{"v": v} }
	// 10 時は 1 時間の部品、11 時は 15 分の部品 4 つ (切り替えた後)
	if err := st.PutParts(ctx, "web", "user_activity", at(10, 0), []map[string]string{row("h10")}, 3); err != nil {
		t.Fatal(err)
	}
	for i, m := range []int{0, 15, 30, 45} {
		var rows []map[string]string
		if i != 2 {
			rows = []map[string]string{row(fmt.Sprintf("q11:%02d", m))}
		}
		if err := st.PutPart(ctx, "web", "user_activity", at(11, m), 15*time.Minute, rows, 3); err != nil {
			t.Fatal(err)
		}
	}
	spans, err := st.PartSpans(ctx, "web", "user_activity", at(10, 0), at(12, 0))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range spans {
		got = append(got, fmt.Sprintf("%s/%s/%d", s.Start.Format("15:04"), s.Length, len(s.Rows)))
	}
	want := []string{"10:00/1h0m0s/1", "11:00/15m0s/1", "11:15/15m0s/1", "11:30/15m0s/0", "11:45/15m0s/1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("spans = %v, want %v", got, want)
	}
	// 範囲の端は部品の始まりで切る (11:15 から 11:45 の前まで)
	spans, _ = st.PartSpans(ctx, "web", "user_activity", at(11, 15), at(11, 45))
	if len(spans) != 2 || !spans[0].Start.Equal(at(11, 15)) || !spans[1].Start.Equal(at(11, 30)) {
		t.Fatalf("spans in [11:15, 11:45) = %+v", spans)
	}
	// 10:15 から読むと 10 時の 1 時間の部品 (始まりが 10:00) は入らない
	spans, _ = st.PartSpans(ctx, "web", "user_activity", at(10, 15), at(11, 0))
	if len(spans) != 0 {
		t.Fatalf("spans in [10:15, 11:00) = %+v", spans)
	}
	// 1 時間の部品で読む Parts は、15 分の部品の行もつなぐ (数は部品のある時の数)
	rows, n, err := st.Parts(ctx, "web", "user_activity", at(10, 0), at(12, 0))
	if err != nil || len(rows) != 4 || n != 2 {
		t.Fatalf("Parts = %v %d %v", rows, n, err)
	}
	// 15 分の部品は置き換えられる
	if err := st.PutPart(ctx, "web", "user_activity", at(11, 30), 15*time.Minute, []map[string]string{row("again")}, 3); err != nil {
		t.Fatal(err)
	}
	if spans, _ := st.PartSpans(ctx, "web", "user_activity", at(11, 30), at(11, 45)); len(spans) != 1 || spans[0].Rows[0]["v"] != "again" {
		t.Fatalf("replace: %+v", spans)
	}
	// 重なる形は置けない: 1 時間の部品のある 10 時に 15 分の部品、15 分の部品のある 11 時に 1 時間の部品
	if err := st.PutPart(ctx, "web", "user_activity", at(10, 15), 15*time.Minute, nil, 3); !errors.Is(err, ErrPartOverlap) {
		t.Fatalf("15m over 1h: %v", err)
	}
	if err := st.PutParts(ctx, "web", "user_activity", at(11, 0), nil, 3); !errors.Is(err, ErrPartOverlap) {
		t.Fatalf("1h over 15m: %v", err)
	}
	// 別のクエリ・別のソースとは重ならない
	if err := st.PutPart(ctx, "web", "signup_paths", at(10, 15), 15*time.Minute, nil, 3); err != nil {
		t.Fatal(err)
	}
	// 長さは 15 分と 1 時間だけ、始まりは長さの切れ目だけ
	for _, c := range []struct {
		start  time.Time
		length time.Duration
	}{{at(12, 0), 30 * time.Minute}, {at(12, 5), 15 * time.Minute}, {at(12, 15), time.Hour}, {at(12, 0), 0}} {
		if err := st.PutPart(ctx, "web", "user_activity", c.start, c.length, nil, 3); err == nil {
			t.Fatalf("PutPart(%s, %s) should fail", c.start.Format("15:04"), c.length)
		}
	}
}

// schema 12 のストア (metric_parts に minutes が無い) は、開くと列が足され、今ある部品は 1 時間として読める。
func TestMigratePartsMinutes(t *testing.T) {
	st, dir := open(t)
	ctx := t.Context()
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	if err := st.PutParts(ctx, "web", "user_activity", at, []map[string]string{{"v": "old"}}, 0); err != nil {
		t.Fatal(err)
	}
	// 列を消して古い形にする (SQLite の DROP COLUMN)
	if _, err := st.db.Exec(`ALTER TABLE metric_parts DROP COLUMN minutes`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE schema_version SET version=12`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	var v int
	if err := st2.db.QueryRow(`SELECT version FROM schema_version`).Scan(&v); err != nil || v != schemaVersion || schemaVersion < 13 {
		t.Fatalf("version = %d (%v)", v, err)
	}
	spans, err := st2.PartSpans(ctx, "web", "user_activity", at, at.Add(time.Hour))
	if err != nil || len(spans) != 1 || spans[0].Length != time.Hour || spans[0].Rows[0]["v"] != "old" {
		t.Fatalf("spans = %+v (%v)", spans, err)
	}
}

// Parts は範囲の始まりを時に切り捨てて読む (10:20 から読んでも 10 時の部品が入る)。終わりは部品の始まりと比べる (11:00 の部品は 11:20 の前に始まる)。
func TestPartsTruncatesFromToHour(t *testing.T) {
	st, _ := open(t)
	ctx := t.Context()
	at := func(hh, mm int) time.Time { return time.Date(2026, 10, 21, hh, mm, 0, 0, time.UTC) }
	for _, h := range []int{10, 11} {
		if err := st.PutParts(ctx, "web", "q", at(h, 0), []map[string]string{{"h": fmt.Sprint(h)}}, 0); err != nil {
			t.Fatal(err)
		}
	}
	rows, n, err := st.Parts(ctx, "web", "q", at(10, 20), at(11, 0))
	if err != nil || n != 1 || rows[0]["h"] != "10" {
		t.Fatalf("Parts = %v %d %v", rows, n, err)
	}
	rows, n, err = st.Parts(ctx, "web", "q", at(10, 20), at(11, 20))
	if err != nil || n != 2 || rows[1]["h"] != "11" {
		t.Fatalf("Parts = %v %d %v", rows, n, err)
	}
}

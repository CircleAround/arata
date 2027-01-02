package store

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReadFileBesideDir(t *testing.T) {
	ctx := context.Background()
	dir, out := t.TempDir(), t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ReadFile(ctx, "watchlist.yaml", 100); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("無いファイル: %v", err)
	}
	put := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(dir, "watchlist.yaml"), "version: 1\n")
	b, v, err := st.ReadFile(ctx, "watchlist.yaml", 100)
	if err != nil || string(b) != "version: 1\n" || len(v) != 12 {
		t.Fatalf("%q %q %v", b, v, err)
	}
	put(filepath.Join(dir, "watchlist.yaml"), "version: 1 \n")
	if _, w, _ := st.ReadFile(ctx, "watchlist.yaml", 100); w == v {
		t.Error("中身が変わったのに版が同じ")
	}
	if _, _, err := st.ReadFile(ctx, "watchlist.yaml", 5); !errors.Is(err, ErrObjectTooLarge) {
		t.Errorf("大きすぎる: %v", err)
	}
	// ストアの外へ出るリンク・ディレクトリは読まない
	put(filepath.Join(out, "other.yaml"), "outside")
	if err := os.Symlink(filepath.Join(out, "other.yaml"), filepath.Join(dir, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"link.yaml", "../" + filepath.Base(out) + "/other.yaml", "."} {
		if b, _, err := st.ReadFile(ctx, rel, 100); err == nil {
			t.Errorf("%s を読んだ: %q", rel, b)
		}
	}
	st.Close()
	// 試しの実行の複製は、元のストアの隣を読む
	sc, err := OpenScratch(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if b, _, err := sc.ReadFile(ctx, "watchlist.yaml", 100); err != nil || string(b) != "version: 1 \n" {
		t.Errorf("複製: %q %v", b, err)
	}
}

func TestWatchRows(t *testing.T) {
	ctx := context.Background()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, _, ok, err := st.WatchRows(ctx); ok || err != nil {
		t.Fatalf("読む前: %v %v", ok, err)
	}
	at := func(h int) time.Time { return time.Date(2026, 10, 21, h, 0, 0, 0, time.UTC) }
	rows := []WatchRow{{"w-1", `{"a":1}`, at(5)}, {"w-2", `{}`, at(9)}}
	if err := st.PutWatchRows(ctx, rows, "v1"); err != nil {
		t.Fatal(err)
	}
	if got, v, ok, err := st.WatchRows(ctx); err != nil || !ok || v != "v1" || !reflect.DeepEqual(got, rows) {
		t.Fatalf("%v %q %v %v", got, v, ok, err)
	}
	if err := st.ExpireWatchRows(ctx, at(5)); err != nil {
		t.Fatal(err)
	}
	if got, _, _, _ := st.WatchRows(ctx); !reflect.DeepEqual(got, rows[1:]) {
		t.Fatalf("期限: %v", got)
	}
	// 読めた一覧が空なのは、1 度も読めていないのとは違う
	if err := st.PutWatchRows(ctx, nil, "v2"); err != nil {
		t.Fatal(err)
	}
	if got, v, ok, err := st.WatchRows(ctx); err != nil || !ok || v != "v2" || len(got) != 0 {
		t.Fatalf("空: %v %q %v %v", got, v, ok, err)
	}
}

// schema 17 のストア (watchlist_rows が無い) は、開くと表が足され、今の版になる。
func TestMigrateAddsWatchlistRows(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE watchlist_rows`, `UPDATE schema_version SET version=17`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	if st, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var v int
	if err := st.db.QueryRow(`SELECT version FROM schema_version`).Scan(&v); err != nil || v != schemaVersion || schemaVersion < 18 {
		t.Fatalf("version %d (%v)", v, err)
	}
	if _, _, ok, err := st.WatchRows(context.Background()); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
}

// 新しい版が書いたストア (版が今より大きく、知らない表がある) は、止めずに開き、版を下げず、知らない表に触らない。
// 利用側が arata を前の版に戻した時の動き。戻した後に読んだ部品には見張りの材料が無い (新しい版に上げ直した回が「見えていない」と出す)。
func TestOlderBinaryOpensNewerStore(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`CREATE TABLE from_the_future (id TEXT)`, `INSERT INTO from_the_future VALUES ('kept')`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`UPDATE schema_version SET version=?`, schemaVersion+1); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err = Open(dir); err != nil {
		t.Fatalf("新しい版のストアで止まった: %v", err)
	}
	defer st.Close()
	var v int
	var id string
	if err := st.db.QueryRow(`SELECT version, (SELECT id FROM from_the_future) FROM schema_version`).Scan(&v, &id); err != nil || v != schemaVersion+1 || id != "kept" {
		t.Fatalf("version %d, %q (%v)", v, id, err)
	}
	if err := st.BeginRun(context.Background(), Run{ID: "r1", Profile: "daily", Status: "running"}); err != nil {
		t.Fatalf("書けない: %v", err)
	}
}

// 誤りの文に、ファイルの中身を入れない。
func TestReadFileErrorHasNoContent(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := os.WriteFile(filepath.Join(dir, "w.yaml"), []byte("user:9137 user:9137"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ReadFile(context.Background(), "w.yaml", 3); err == nil || strings.Contains(err.Error(), "9137") {
		t.Fatalf("%v", err)
	}
}

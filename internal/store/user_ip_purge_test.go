package store

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store/storetest"
)

// 前の版が書いた組を消すコマンド (ADR 0131 の 7 節)。値はすべて架空。

const purgeKey = "user:42|198.51.100.7"

var purgeNow = time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC)

func same(context.Context, string, string) (bool, error) { return true, nil }

func purgeOpts(apply bool) UserIPPurgeOptions {
	return UserIPPurgeOptions{Apply: apply, Keep: UserIPKeep{From: "2026-10-06"}, Now: purgeNow, BackupDays: 15, Compare: same}
}

// oldStore は前の版のストア: 期限より前 (10-05) と期限内 (10-06) の組、組でない値、書き込みの途中で切れた行がある。
func oldStore(t *testing.T) string {
	t.Helper()
	st, dir := open(t)
	if err := st.AppendRaw(context.Background(), "app", record.TrailEvent{EventID: "e1", Time: ts, Source: "app", Name: "ConsoleLogin"}); err != nil {
		t.Fatal(err)
	}
	toSchema15(t, st)
	for _, d := range []string{"2026-10-05", "2026-10-06"} {
		oldMetric(t, st, pairMetric(d, "app", "signup_ids", purgeKey, 1))
		oldMetric(t, st, pairMetric(d, "app", "trap_ip_ids", "198.51.100.7|42", 1))
		oldMetric(t, st, pairMetric(d, "app", "activity_hours", "", 24))
	}
	st.Close()
	f, err := os.OpenFile(filepath.Join(dir, "raw", "app", "2026-10-06.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("{\"broken\n" + `{"kind":"metric","data":{"date":"2026-10-06","metric":"signup_ids","key":"` + purgeKey); err != nil {
		t.Fatal(err)
	}
	return dir
}

// tree は dir の下の全ファイルの中身 (ロックのファイルは除く)。
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[rel] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func noPairBytes(t *testing.T, files map[string]string, skip string) {
	t.Helper()
	for name, b := range files {
		if skip != "" && strings.HasPrefix(name, skip) {
			continue
		}
		if strings.HasPrefix(name, "raw/") && strings.Contains(b, "198.51.100.7") {
			t.Errorf("%s に組が残っている", name)
		}
	}
}

func wantCounts(t *testing.T, label string, p UserIPPlace, want ...UserIPCount) {
	t.Helper()
	if len(p.Counts) != len(want) || len(want) > 0 && !reflect.DeepEqual(p.Counts, want) {
		t.Errorf("%s: got %+v want %+v", label, p.Counts, want)
	}
}

// 既定は数えて比べるだけで、ストアのファイルを 1 バイトも変えない (新しいファイルも作らない)。
func TestPurgeUserIPsCountsOnly(t *testing.T) {
	dir := oldStore(t)
	if err := linkOrCopy(filepath.Join(dir, dbFile), filepath.Join(dir, dbFile+".bak")); err != nil {
		t.Fatal(err)
	}
	before := tree(t, dir)
	compared := 0
	o := purgeOpts(false)
	o.Compare = func(_ context.Context, b, a string) (bool, error) {
		compared++
		for label, c := range map[string]struct {
			dir  string
			want int
		}{"消す前": {b, 4}, "消した後": {a, 0}} {
			st, err := Open(c.dir)
			if err != nil {
				t.Fatal(err)
			}
			if n := count(t, st, `SELECT COUNT(*) FROM metrics WHERE metric IN `+userIPNames); n != c.want {
				t.Errorf("%s: metrics に組が %d 行 (want %d)", label, n, c.want)
			}
			wantPairs(t, st, "signup_ids", map[string]float64{"2026-10-06|app|" + purgeKey: 1})
			if n := count(t, st, `SELECT COUNT(*) FROM metrics WHERE metric = 'activity_hours'`); n != 2 {
				t.Errorf("%s: 組でない値が %d 行", label, n)
			}
			st.Close()
		}
		return false, nil
	}
	r, err := PurgeUserIPs(context.Background(), dir, o)
	if err != nil {
		t.Fatal(err)
	}
	two := []UserIPCount{{"signup_ids", 2, "2026-10-05"}, {"trap_ip_ids", 2, "2026-10-05"}}
	wantCounts(t, "metrics", r.Metrics, two...)
	wantCounts(t, "raw", r.Raw, UserIPCount{"signup_ids", 3, "2026-10-05"}, UserIPCount{"trap_ip_ids", 2, "2026-10-05"})
	wantCounts(t, ".bak", r.RebuildBackup, two...)
	if r.Raw.Files != 2 || compared != 1 || !r.Compared || r.Same || r.Applied || !r.Found() || r.Backup != nil {
		t.Fatalf("%+v (比べた回数 %d)", r, compared)
	}
	if after := tree(t, dir); !reflect.DeepEqual(after, before) {
		t.Fatal("数えるだけでストアが変わった")
	}
}

func TestPurgeUserIPsApply(t *testing.T) {
	ctx := context.Background()
	dir := oldStore(t)
	dbPath := filepath.Join(dir, dbFile)
	if err := linkOrCopy(dbPath, dbPath+".bak"); err != nil {
		t.Fatal(err)
	}
	before := tree(t, dir)
	r, err := PurgeUserIPs(ctx, dir, purgeOpts(true))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Applied || !r.RemovedRebuildBackup || r.Backup == nil || r.Backup.DeleteAfter != "2026-11-05" || r.Backup.Files != 2 {
		t.Fatalf("%+v %+v", r, r.Backup)
	}
	after := tree(t, dir)
	if _, ok := after["audit.sqlite.bak"]; ok {
		t.Error("組のある audit.sqlite.bak が残った")
	}
	noPairBytes(t, after, userIPBackupRoot)
	for name := range after {
		if strings.Contains(name, purgeSuffix) || strings.Contains(name, incompleteSuffix) {
			t.Errorf("一時ファイルが残った: %s", name)
		}
	}
	// 残す行は 1 バイトも変わらない (読めない行も)
	for _, name := range []string{"raw/app/2026-10-05.jsonl", "raw/app/2026-10-06.jsonl", "raw/app/2026-10-21.jsonl"} {
		var want strings.Builder
		for _, l := range strings.SplitAfter(before[name], "\n") {
			if !strings.Contains(l, "198.51.100.7") {
				want.WriteString(l)
			}
		}
		if after[name] != want.String() || want.Len() == 0 {
			t.Errorf("%s:\n got %q\nwant %q", name, after[name], want.String())
		}
	}
	// 控えは消す前のまま。持ち主だけが読める
	rel, _ := filepath.Rel(dir, r.Backup.Path)
	for _, name := range []string{dbFile, "raw/app/2026-10-05.jsonl", "raw/app/2026-10-06.jsonl"} {
		if after[filepath.Join(rel, name)] != before[name] {
			t.Errorf("控えの %s が消す前と違う", name)
		}
		if fi, err := os.Stat(filepath.Join(r.Backup.Path, name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("控えの %s の権限: %v %v", name, fi.Mode(), err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, userIPBackupRoot)); fi.Mode().Perm() != 0o700 {
		t.Errorf("控えのディレクトリの権限: %v", fi.Mode())
	}

	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantPairs(t, st, "signup_ids", map[string]float64{"2026-10-06|app|" + purgeKey: 1})
	if n := count(t, st, `SELECT COUNT(*) FROM metrics`); n != 2 {
		t.Errorf("metrics が %d 行", n)
	}
	// 移行の目印が残らず、期限を延ばしても、組の無い日を「0 件」にしない
	prepare(t, st, "2026-10-01")
	wantPairs(t, st, record.MetricUserIPRecorded, map[string]float64{"2026-10-06|app|": 1})
	if n := count(t, st, `SELECT COUNT(*) FROM meta WHERE key = ?`, metaUserIPLegacyTo); n != 0 {
		t.Error("移行の目印が残った")
	}
	st.Close()

	// もう一度流しても、消すものが無い (控えも増えない)
	r, err = PurgeUserIPs(ctx, dir, purgeOpts(true))
	if err != nil || r.Found() || r.Applied || r.Compared {
		t.Fatalf("%+v %v", r, err)
	}
	if bs, err := UserIPBackups(dir); err != nil || len(bs) != 1 || bs[0].Incomplete || bs[0].Overdue(purgeNow.AddDate(0, 0, 15)) || !bs[0].Overdue(purgeNow.AddDate(0, 0, 16)) {
		t.Fatalf("%+v %v", bs, err)
	}
}

// 期限を過ぎた組は、消した後の SQLite のファイルの空いた所にも残らない。
func TestPurgeUserIPsLeavesNoBytes(t *testing.T) {
	st, dir := open(t)
	toSchema15(t, st)
	for i := range 300 {
		oldMetric(t, st, pairMetric("2026-10-05", "app", "signup_ids", "user:secret-"+strings.Repeat("x", 40)+string(rune('a'+i%26))+time.Duration(i).String()+"|198.51.100.7", 1))
	}
	st.Close()
	if _, err := PurgeUserIPs(context.Background(), dir, purgeOpts(true)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, dbFile))
	if err != nil || bytes.Contains(b, []byte("user:secret-")) {
		t.Fatal("消した組が SQLite のファイルに残っている", err)
	}
}

// 判定が違えば、何も消さず、控えも作らない。
func TestPurgeUserIPsStopsWhenJudgementDiffers(t *testing.T) {
	dir := oldStore(t)
	before := tree(t, dir)
	o := purgeOpts(true)
	o.Compare = func(context.Context, string, string) (bool, error) { return false, nil }
	r, err := PurgeUserIPs(context.Background(), dir, o)
	if !errors.Is(err, ErrUserIPJudgement) || r == nil || r.Applied || r.Same {
		t.Fatalf("%+v %v", r, err)
	}
	if after := tree(t, dir); !reflect.DeepEqual(after, before) {
		t.Fatal("止まったのにストアが変わった")
	}
}

// 途中で失敗しても、どのファイルも元のままか消し終えたもので、もう一度流せば終わる。最初の控えから全部戻せる。
func TestPurgeUserIPsInterrupted(t *testing.T) {
	ctx := context.Background()
	dir := oldStore(t)
	before := tree(t, dir)
	// 2 つ目のファイルの入れ替えを失敗させる (一時ファイルの場所にディレクトリがある)
	block := filepath.Join(dir, "raw", "app", "2026-10-06.jsonl"+purgeSuffix)
	if err := os.MkdirAll(filepath.Join(block, "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	r, err := PurgeUserIPs(ctx, dir, purgeOpts(true))
	if err == nil || r == nil || r.Applied || r.Backup == nil || !strings.Contains(err.Error(), r.Backup.Path) {
		t.Fatalf("%+v %v", r, err)
	}
	first := filepath.Base(r.Backup.Path)
	mid := tree(t, dir)
	if strings.Contains(mid["raw/app/2026-10-05.jsonl"], "198.51.100.7") || mid["raw/app/2026-10-06.jsonl"] != before["raw/app/2026-10-06.jsonl"] || mid[dbFile] != before[dbFile] {
		t.Fatal("途中で止まったファイルが、元のままでも消し終えたものでもない")
	}
	if err := os.RemoveAll(block); err != nil {
		t.Fatal(err)
	}
	if r, err = PurgeUserIPs(ctx, dir, purgeOpts(true)); err != nil || !r.Applied || filepath.Base(r.Backup.Path) == first {
		t.Fatalf("%+v %v", r, err)
	}
	noPairBytes(t, tree(t, dir), userIPBackupRoot)
	if _, err := RestoreUserIPs(ctx, dir, first, true, purgeNow); err != nil {
		t.Fatal(err)
	}
	for name, b := range tree(t, dir) {
		if want, ok := before[name]; ok && b != want {
			t.Errorf("%s が最初の控えから戻らない", name)
		}
	}
}

// 戻す: 消した後に追記された行は失わない。戻す直前の SQLite は audit.sqlite.bak に残る。apply でなければ何も変えない。
func TestRestoreUserIPs(t *testing.T) {
	ctx := context.Background()
	dir := oldStore(t)
	before := tree(t, dir)
	r, err := PurgeUserIPs(ctx, dir, purgeOpts(true))
	if err != nil {
		t.Fatal(err)
	}
	tail := `{"kind":"later"}` + "\n"
	for _, day := range []string{"2026-10-05", "2026-10-06"} {
		f, err := os.OpenFile(filepath.Join(dir, "raw", "app", day+".jsonl"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(tail); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	purged := tree(t, dir)
	got, err := RestoreUserIPs(ctx, dir, r.Backup.Path, false, purgeNow)
	if err != nil || got.Files != 2 || got.Applied {
		t.Fatalf("%+v %v", got, err)
	}
	if !reflect.DeepEqual(tree(t, dir), purged) {
		t.Fatal("確かめるだけでストアが変わった")
	}
	later := purgeNow.Add(48 * time.Hour)
	if got, err = RestoreUserIPs(ctx, dir, filepath.Base(r.Backup.Path), true, later); err != nil || !got.Applied || got.Files != 2 || got.Replaced == "" {
		t.Fatalf("%+v %v", got, err)
	}
	after := tree(t, dir)
	if after[dbFile] != before[dbFile] || after[dbFile+".bak"] != purged[dbFile] {
		t.Error("SQLite が控えのものに戻っていない・直前のものが残っていない")
	}
	if fi, err := os.Stat(got.Replaced); err != nil || !fi.ModTime().Equal(later) {
		t.Errorf("audit.sqlite.bak の時刻: %v %v", fi, err)
	}
	if after["raw/app/2026-10-05.jsonl"] != before["raw/app/2026-10-05.jsonl"]+tail {
		t.Error("10-05 の原本が「控え + 追記」でない")
	}
	if after["raw/app/2026-10-06.jsonl"] != before["raw/app/2026-10-06.jsonl"]+"\n"+tail { // 控えの最後の行は改行で終わっていない
		t.Error("10-06 の原本が「控え + 追記」でない")
	}
	// もう一度流しても、追記を重ねない
	if got, err = RestoreUserIPs(ctx, dir, r.Backup.Path, true, later); err != nil || got.Files != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	if again := tree(t, dir); again["raw/app/2026-10-05.jsonl"] != after["raw/app/2026-10-05.jsonl"] {
		t.Error("二度戻すと原本が変わる")
	}
}

// 戻せない控え: 無い・途中のもの・壊れたもの・控えの後に書き換わった原本。どれも何も変えない。
func TestRestoreUserIPsRefuses(t *testing.T) {
	ctx := context.Background()
	for label, damage := range map[string]func(t *testing.T, dir, backup string) string{
		"無い":     func(_ *testing.T, _, _ string) string { return "20260101T000000Z" },
		"外を指す":   func(_ *testing.T, _, _ string) string { return ".." },
		"一覧が壊れた": func(t *testing.T, _, b string) string { write(t, filepath.Join(b, userIPManifestFile), "{"); return b },
		"外へ書く一覧": func(t *testing.T, _, b string) string {
			write(t, filepath.Join(b, userIPManifestFile), `{"delete_after":"2026-11-05","raw":[{"path":"raw/../../x"}]}`)
			return b
		},
		"SQLite が壊れた": func(t *testing.T, _, b string) string { write(t, filepath.Join(b, dbFile), "x"); return b },
		"原本が書き換わった": func(t *testing.T, dir, b string) string {
			write(t, filepath.Join(dir, "raw", "app", "2026-10-05.jsonl"), "{}\n")
			return b
		},
	} {
		t.Run(label, func(t *testing.T) {
			dir := oldStore(t)
			r, err := PurgeUserIPs(ctx, dir, purgeOpts(true))
			if err != nil {
				t.Fatal(err)
			}
			name := damage(t, dir, r.Backup.Path)
			before := tree(t, dir)
			if _, err := RestoreUserIPs(ctx, dir, name, true, purgeNow); !errors.Is(err, ErrUserIPBackup) {
				t.Fatalf("%v", err)
			}
			if !reflect.DeepEqual(tree(t, dir), before) {
				t.Fatal("戻せないのにストアが変わった")
			}
		})
	}
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// 途中で止まった控えは、いつでも「消す」側に出る。ロック中は STORE_LOCKED になる error を返す。
func TestUserIPBackupsIncompleteAndLocked(t *testing.T) {
	dir := oldStore(t)
	if err := os.MkdirAll(filepath.Join(dir, userIPBackupRoot, "20261021T030000Z"+incompleteSuffix), 0o700); err != nil {
		t.Fatal(err)
	}
	bs, err := UserIPBackups(dir)
	if err != nil || len(bs) != 1 || !bs[0].Incomplete || !bs[0].Overdue(purgeNow) {
		t.Fatalf("%+v %v", bs, err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, apply := range []bool{false, true} {
		if _, err := PurgeUserIPs(context.Background(), dir, purgeOpts(apply)); !errors.Is(err, ErrLocked) {
			t.Fatalf("apply=%v: %v", apply, err)
		}
	}
}

// audit.sqlite.bak: 壊れていれば「読めない」と出し、Apply で消す。組が無ければ残す。
func TestPurgeRebuildBackup(t *testing.T) {
	ctx := context.Background()
	dir := oldStore(t)
	bak := filepath.Join(dir, dbFile+".bak")
	write(t, bak, strings.Repeat("not a database ", 100))
	r, err := PurgeUserIPs(ctx, dir, purgeOpts(false))
	if err != nil || !r.RebuildBackup.Exists || !r.RebuildBackup.Unreadable {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err = PurgeUserIPs(ctx, dir, purgeOpts(true)); err != nil || !r.RemovedRebuildBackup {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Rebuild(ctx, dir, RebuildOptions{UserIPKeepFrom: "2026-10-06", Now: purgeNow}); err != nil {
		t.Fatal(err)
	}
	if r, err = PurgeUserIPs(ctx, dir, purgeOpts(true)); err != nil || r.Found() || r.RemovedRebuildBackup || !r.RebuildBackup.Exists {
		t.Fatalf("%+v %v", r, err)
	}
	// 期限: 残した時刻から数える
	if p, err := ExpireRebuildBackup(dir, purgeNow); err != nil || p != "" {
		t.Fatalf("期限の前に消した: %q %v", p, err)
	}
	if p, err := ExpireRebuildBackup(dir, purgeNow.Add(time.Second)); err != nil || p != bak {
		t.Fatalf("%q %v", p, err)
	}
	if _, err := os.Stat(bak); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("audit.sqlite.bak が残った", err)
	}
}

// 消した後に rebuild しても、消さずに rebuild したときと、組でない値も期限内の組も同じ。
func TestPurgeThenRebuildIsTheSame(t *testing.T) {
	ctx := context.Background()
	var dumps []map[string][]string
	for _, purge := range []bool{false, true} {
		dir := oldStore(t)
		if purge {
			if _, err := PurgeUserIPs(ctx, dir, purgeOpts(true)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Rebuild(ctx, dir, RebuildOptions{UserIPKeepFrom: "2026-10-06"}); err != nil {
			t.Fatal(err)
		}
		d, err := storetest.Dump(dir)
		if err != nil {
			t.Fatal(err)
		}
		dumps = append(dumps, d)
	}
	if !reflect.DeepEqual(dumps[0], dumps[1]) {
		t.Fatalf("rebuild の結果が違う:\n%v\n%v", dumps[0], dumps[1])
	}
}

// s3Seed は dir のストアを偽の S3 に置く。
func s3Seed(t *testing.T, f *storetest.FakeS3, dir string) {
	t.Helper()
	gz := filepath.Join(t.TempDir(), "db.gz")
	if err := gzipFile(filepath.Join(dir, dbFile), gz); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(gz)
	if err != nil {
		t.Fatal(err)
	}
	f.Put("acme/"+S3DatabaseObject, b)
	for name, b := range tree(t, dir) {
		if strings.HasPrefix(name, "raw/") {
			f.Put("acme/"+name, []byte(b))
		}
	}
}

func TestPurgeUserIPsS3(t *testing.T) {
	ctx := context.Background()
	loc := S3Location{Bucket: "example-arata-store", Prefix: "acme"}
	setup := func(t *testing.T) (*storetest.FakeS3, S3API, map[string]string) {
		f, api := storetest.NewFakeS3(t, loc.Bucket)
		f.Versioning = "Enabled"
		s3Seed(t, f, oldStore(t))
		return f, api, f.Snapshot()
	}
	t.Run("数えるだけなら何も送らない", func(t *testing.T) {
		f, api, before := setup(t)
		r, err := PurgeUserIPsS3(ctx, api, loc, purgeOpts(false))
		if err != nil || r.Metrics.Rows() != 4 || r.Raw.Rows() != 5 || r.RebuildBackup.Exists || r.Applied {
			t.Fatalf("%+v %v", r, err)
		}
		if len(f.Requests("PUT")) != 0 || !reflect.DeepEqual(f.Snapshot(), before) {
			t.Fatal("S3 に書いた")
		}
	})
	t.Run("消すと、上書きの前の版を返す", func(t *testing.T) {
		f, api, before := setup(t)
		r, err := PurgeUserIPsS3(ctx, api, loc, purgeOpts(true))
		if err != nil || !r.Applied || len(r.Versions) != 3 {
			t.Fatalf("%+v %v", r, err)
		}
		for _, v := range r.Versions {
			key := strings.TrimPrefix(v.URL, "s3://"+loc.Bucket+"/")
			if storetest.ETagOf(f.Version(key, v.VersionID)) != before[key] {
				t.Errorf("%s の版 %q が上書きの前の中身でない", key, v.VersionID)
			}
		}
		puts := f.Requests("PUT")
		if puts[len(puts)-1].Key != "acme/"+S3DatabaseObject {
			t.Error("SQLite を最後に書いていない")
		}
		for _, p := range puts {
			if p.IfMatch != before[p.Key] {
				t.Errorf("%s を条件なしで書いた", p.Key)
			}
		}
		if bytes.Contains(f.Get("acme/raw/app/2026-10-05.jsonl"), []byte("198.51.100.7")) {
			t.Error("原本に組が残った")
		}
		if r, err = PurgeUserIPsS3(ctx, api, loc, purgeOpts(false)); err != nil || r.Found() {
			t.Fatalf("%+v %v", r, err)
		}
	})
	t.Run("バージョニングを確かめられなければ断る", func(t *testing.T) {
		for _, denied := range []bool{false, true} {
			f, api, before := setup(t)
			f.Versioning = "Suspended"
			f.Denied["VERSIONING"] = denied
			if _, err := PurgeUserIPsS3(ctx, api, loc, purgeOpts(true)); !errors.Is(err, ErrVersioningRequired) {
				t.Fatalf("%v", err)
			}
			if !reflect.DeepEqual(f.Snapshot(), before) {
				t.Fatal("S3 に書いた")
			}
		}
	})
	t.Run("ほかの実行と重なれば止まり、もう一度流せば終わる", func(t *testing.T) {
		f, api, _ := setup(t)
		hit := false
		f.BeforePut = func(key string) int {
			if key == "acme/raw/app/2026-10-06.jsonl" && !hit {
				hit = true
				f.Put(key, append(append([]byte(nil), f.Get(key)...), []byte("\n{\"kind\":\"later\"}\n")...))
			}
			return 0
		}
		db := f.Snapshot()["acme/"+S3DatabaseObject]
		r, err := PurgeUserIPsS3(ctx, api, loc, purgeOpts(true))
		if !errors.Is(err, ErrConflict) || r == nil || r.Applied || f.Snapshot()["acme/"+S3DatabaseObject] != db {
			t.Fatalf("%+v %v", r, err)
		}
		if r, err = PurgeUserIPsS3(ctx, api, loc, purgeOpts(true)); err != nil || !r.Applied {
			t.Fatalf("%+v %v", r, err)
		}
		got := f.Get("acme/raw/app/2026-10-06.jsonl")
		if !bytes.Contains(got, []byte(`{"kind":"later"}`)) || bytes.Contains(got, []byte("198.51.100.7")) {
			t.Fatalf("割り込んだ行を失った・組が残った: %s", got)
		}
	})
}

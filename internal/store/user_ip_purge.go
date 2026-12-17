package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/CircleAround/arata/internal/record"
)

// 前の版が metrics と原本に書いた、利用者の ID と IP の組を消す (ADR 0131 の 7 節)。
//
// 決定: 既定は複製の上で数えて比べるだけで、ストアを 1 バイトも変えない。Apply のときだけ、判定が変わらないことを確かめ、控えを作ってから消す。
// どのファイルも、一時ファイルに作ってから rename で入れ替える (どの時点で止まっても、元のままか、消し終えたもの)。もう一度流せば続きになる。

// ErrUserIPJudgement は、消した後の判定が消す前と違ったとき (何も消していない)。
var ErrUserIPJudgement = errors.New("store: the findings change when the old user ID x IP pairs are deleted; nothing was deleted")

// ErrVersioningRequired は、S3 のバケットのバージョニングが有効だと確かめられないとき (上書きの前の版を控えに使えない。何も消していない)。
var ErrVersioningRequired = errors.New("store: the bucket's versioning must be enabled (the overwritten versions are the only backup); nothing was deleted")

// ErrUserIPBackup は、控えが無い・壊れている・控えの後にファイルが書き換わっていて戻せないとき (何も戻していない)。
var ErrUserIPBackup = errors.New("store: cannot restore the backup")

// userIPBackupRoot はストアの下の、控えのディレクトリ。
const userIPBackupRoot = "user-ip-backup"

const (
	purgeSuffix        = ".purge-tmp"
	userIPManifestFile = "manifest.json"
	userIPBackupLayout = "20060102T150405Z"
	incompleteSuffix   = ".incomplete"
)

// UserIPPurgeOptions は PurgeUserIPs の指定。
type UserIPPurgeOptions struct {
	// Apply が false なら数えて比べるだけ。
	Apply bool
	// Keep は、消す前に必ず済ませる移行の指定 (期限内の組を user_ip_metrics に写す)。From は空にできない。
	Keep UserIPKeep
	Now  time.Time
	// BackupDays は控えを消す日 (作った日 + 日数)。
	BackupDays int
	// Compare は、消す前 (before。移行だけ) と消した後 (after) のストアの複製で判定を比べ、同じなら true を返す。複製は書き換えてよい。
	Compare func(ctx context.Context, before, after string) (bool, error)
}

// UserIPCount は値の名前ごとの行の数と、最も古い日。
type UserIPCount struct {
	Metric string
	Rows   int
	Oldest string // YYYY-MM-DD
}

// UserIPPlace は場所ごとの件数。
type UserIPPlace struct {
	// Exists は場所があるか (audit.sqlite.bak が無ければ false)。Unreadable は開けなかった (壊れている)。
	Exists, Unreadable bool
	// Files は組のある原本のファイルの数 (raw だけ)。
	Files  int
	Counts []UserIPCount
}

// Rows は行の合計。
func (p UserIPPlace) Rows() int {
	n := 0
	for _, c := range p.Counts {
		n += c.Rows
	}
	return n
}

// S3Version は上書きした S3 のオブジェクトの、上書きの前の版。
type S3Version struct{ URL, VersionID string }

// UserIPPurge は PurgeUserIPs の結果。
type UserIPPurge struct {
	// Metrics は SQLite、Raw は原本、RebuildBackup は rebuild の残した audit.sqlite.bak。
	Metrics, Raw, RebuildBackup UserIPPlace
	// Compared は判定を比べたか、Same は同じだったか。
	Compared, Same bool
	// Applied は消したか。
	Applied bool
	// RemovedRebuildBackup は audit.sqlite.bak を消したか。
	RemovedRebuildBackup bool
	// Backup は控え (dir:// のストアで消したとき)。
	Backup *UserIPBackup
	// Versions は上書きの前の版 (s3:// のストアで消したとき)。
	Versions []S3Version
}

// Found は消すものがあるか。
func (r *UserIPPurge) Found() bool {
	return r.Metrics.Rows() > 0 || r.Raw.Rows() > 0 || r.purgeRebuildBackup()
}

func (r *UserIPPurge) purgeRebuildBackup() bool {
	return r.RebuildBackup.Rows() > 0 || r.RebuildBackup.Unreadable
}

// fileID はファイルの長さと SHA-256。
type fileID struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// rawPurge は組のある原本のファイル 1 つ。
type rawPurge struct {
	Path   string `json:"path"` // ストアからの相対パス (/ 区切り)
	Before fileID `json:"before"`
	After  fileID `json:"after"` // 組を除いた後
}

// userIPManifest は控えの中身の一覧。
type userIPManifest struct {
	CreatedAt   time.Time  `json:"created_at"`
	DeleteAfter string     `json:"delete_after"` // この日を過ぎたら消す (YYYY-MM-DD)
	Database    fileID     `json:"database"`
	Raw         []rawPurge `json:"raw"`
}

// counter は名前ごとの件数を集める。
type counter map[string]*UserIPCount

func (c counter) add(metric, day string, n int) {
	u := c[metric]
	if u == nil {
		u = &UserIPCount{Metric: metric}
		c[metric] = u
	}
	u.Rows += n
	if day != "" && (u.Oldest == "" || day < u.Oldest) {
		u.Oldest = day
	}
}

func (c counter) list() []UserIPCount {
	out := make([]UserIPCount, 0, len(c))
	for _, u := range c {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Metric < out[j].Metric })
	return out
}

// userIPLine は原本の 1 行が組を持つ日の値か。そうなら値の名前と日を返す。
//
// 決定: 読める行は rebuild と同じ読み方 (record.Unmarshal) で決める。書き込みの途中で止まって読めない行は、組の値の名前が
// そのまま書いてあれば組とみなす (rebuild はどちらの行も読まないので、消しても作り直した結果は変わらない)。
func userIPLine(line []byte) (metric, day string, ok bool) {
	named := ""
	for _, n := range record.UserIPMetrics() {
		if bytes.Contains(line, []byte(`"`+n+`"`)) {
			named = n
			break
		}
	}
	// 名前がそのまま無くても、JSON のエスケープで書いてあるかもしれない
	if named == "" && !bytes.ContainsRune(line, '\\') {
		return "", "", false
	}
	rec, err := record.Unmarshal(bytes.TrimSpace(line))
	switch {
	case err == nil:
		m, isMetric := rec.(record.Metric)
		if !isMetric || !record.IsUserIPMetric(m.Metric) {
			return "", "", false
		}
		if _, err := time.Parse(record.DateLayout, m.Date); err != nil {
			return m.Metric, "", true
		}
		return m.Metric, m.Date, true
	case errors.Is(err, record.ErrUnknownKind):
		return "", "", false
	}
	if named != "" && bytes.Contains(line, []byte(`"metric":"`+named+`"`)) {
		return named, "", true
	}
	return "", "", false
}

// filterUserIPs は r から組の行を除いて w に書く。残す行は 1 バイトも変えない。found は除いた行ごとに呼ばれる。
func filterUserIPs(ctx context.Context, r io.Reader, w io.Writer, found func(metric, day string)) error {
	br := bufio.NewReaderSize(r, 1<<16)
	for n := 1; ; n++ {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if metric, day, ok := userIPLine(line); ok {
				found(metric, day)
			} else if _, werr := w.Write(line); werr != nil {
				return fmt.Errorf("store: %w", werr)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n%1000 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
	}
}

// meter は通ったバイトの長さと SHA-256 を量る。
type meter struct {
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	n int64
}

func newMeter() *meter { return &meter{h: sha256.New()} }

func (m *meter) Write(p []byte) (int, error) {
	m.n += int64(len(p))
	return m.h.Write(p)
}

func (m *meter) id() fileID { return fileID{Size: m.n, SHA256: hex.EncodeToString(m.h.Sum(nil))} }

// identify は path の先頭 n バイト (n < 0 なら全部) の fileID。
func identify(path string, n int64) (fileID, error) {
	f, err := os.Open(path)
	if err != nil {
		return fileID{}, fmt.Errorf("store: %w", err)
	}
	defer f.Close()
	var r io.Reader = f
	if n >= 0 {
		r = io.LimitReader(f, n)
	}
	m := newMeter()
	if _, err := io.Copy(m, r); err != nil {
		return fileID{}, fmt.Errorf("store: %w", err)
	}
	return m.id(), nil
}

// scanRaw は dir の原本を読み、組のあるファイルと件数を返す。何も書かない。
func scanRaw(ctx context.Context, dir string) ([]rawPurge, UserIPPlace, error) {
	place := UserIPPlace{Exists: true}
	sources, err := rawSources(filepath.Join(dir, "raw"), nil)
	if err != nil {
		return nil, place, err
	}
	counts := counter{}
	var out []rawPurge
	for _, src := range sources {
		files, err := filepath.Glob(filepath.Join(dir, "raw", src, "*.jsonl"))
		if err != nil {
			return nil, place, fmt.Errorf("store: %w", err)
		}
		sort.Strings(files)
		for _, path := range files {
			f, err := os.Open(path)
			if err != nil {
				return nil, place, fmt.Errorf("store: %w", err)
			}
			before, after, fileDay, hit := newMeter(), newMeter(), strings.TrimSuffix(filepath.Base(path), ".jsonl"), false
			err = filterUserIPs(ctx, io.TeeReader(f, before), after, func(metric, day string) {
				hit = true
				if day == "" {
					day = fileDay
				}
				counts.add(metric, day, 1)
			})
			f.Close()
			if err != nil {
				return nil, place, err
			}
			if hit {
				out = append(out, rawPurge{Path: "raw/" + src + "/" + filepath.Base(path), Before: before.id(), After: after.id()})
			}
		}
	}
	place.Files, place.Counts = len(out), counts.list()
	return out, place, nil
}

// countUserIPMetrics は SQLite の metrics にある組の件数。
func countUserIPMetrics(ctx context.Context, d *Dir) ([]UserIPCount, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT metric, COUNT(*), MIN(date) FROM metrics WHERE metric IN `+userIPNames+` GROUP BY metric`) // #nosec G202 -- 結合するのは定数だけ
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	c := counter{}
	for rows.Next() {
		var metric, day string
		var n int
		if err := rows.Scan(&metric, &n, &day); err != nil {
			return nil, wrap(err)
		}
		c.add(metric, day, n)
	}
	return c.list(), wrap(rows.Err())
}

// deleteUserIPMetrics は metrics から組を消し、空いたページを詰める。
// 移行の目印も消す: metrics に組が無いのに残すと、後で組の無い日が「0 件」になる (ADR 0131 の 5 節と同じ)。
func deleteUserIPMetrics(ctx context.Context, d *Dir) error {
	for _, q := range []string{`DELETE FROM metrics WHERE metric IN ` + userIPNames, `DELETE FROM meta WHERE key = '` + metaUserIPLegacyTo + `'`, `VACUUM`} {
		if _, err := d.db.ExecContext(ctx, q); err != nil {
			return wrap(err)
		}
	}
	var msg string
	if err := d.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&msg); err != nil {
		return wrap(err)
	}
	if msg != "ok" {
		return errors.New("store: integrity_check failed after deleting the pairs: " + msg)
	}
	return nil
}

// withCopy は dir の SQLite を開いて f を呼び、-wal を本体に書き戻して閉じる (dir は作業用の複製)。
func withCopy(ctx context.Context, dir string, f func(*Dir) error) error {
	d, err := openDir(dir, nil)
	if err != nil {
		return err
	}
	if err := f(d); err != nil {
		d.Close()
		return err
	}
	if _, err := d.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		d.Close()
		return wrap(err)
	}
	return d.Close()
}

// userIPPlan は、複製の上で消した結果。
type userIPPlan struct {
	res *UserIPPurge
	raw []rawPurge
	// purged は消し終えた SQLite (比較では書き換えない)。
	purged string
}

// planUserIPPurge は work の複製の上で、数え、移行し、消し、比べる。base は SQLite の複製のあるディレクトリ、rawDir は原本のあるストアのディレクトリ (読むだけ)。
// bak は rebuild の残した SQLite の複製のあるディレクトリ (無ければ空)。
func planUserIPPurge(ctx context.Context, base, bak, rawDir, work string, o UserIPPurgeOptions) (*userIPPlan, error) {
	if o.Keep.From == "" || o.Compare == nil {
		return nil, errors.New("store: the purge needs the retention and a comparison")
	}
	p := &userIPPlan{res: &UserIPPurge{}, purged: filepath.Join(work, "purged.sqlite")}
	after, before := filepath.Join(work, "after"), filepath.Join(work, "before")
	for _, d := range []string{after, before} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	for _, name := range []string{dbFile, dbFile + "-wal"} {
		if err := copyFile(filepath.Join(base, name), filepath.Join(after, name)); err != nil && (name == dbFile || !errors.Is(err, fs.ErrNotExist)) {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	p.res.Metrics.Exists = true
	// 決定: 先に必ず移行を済ませる。期限内の組は user_ip_metrics に残る
	if err := withCopy(ctx, after, func(d *Dir) (err error) {
		if err = d.PrepareUserIPs(ctx, o.Keep); err != nil {
			return err
		}
		p.res.Metrics.Counts, err = countUserIPMetrics(ctx, d)
		return err
	}); err != nil {
		return nil, err
	}
	if bak != "" {
		p.res.RebuildBackup.Exists = true
		counts, err := countRebuildBackup(ctx, bak)
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		p.res.RebuildBackup.Unreadable, p.res.RebuildBackup.Counts = err != nil, counts
	}
	var err error
	if p.raw, p.res.Raw, err = scanRaw(ctx, rawDir); err != nil {
		return nil, err
	}
	if p.res.Metrics.Rows() == 0 && len(p.raw) == 0 {
		return p, nil
	}
	if err := copyFile(filepath.Join(after, dbFile), filepath.Join(before, dbFile)); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := withCopy(ctx, after, func(d *Dir) error { return deleteUserIPMetrics(ctx, d) }); err != nil {
		return nil, err
	}
	if err := copyFile(filepath.Join(after, dbFile), p.purged); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if p.res.Same, err = o.Compare(ctx, before, after); err != nil {
		return nil, err
	}
	p.res.Compared = true
	return p, nil
}

// countRebuildBackup は audit.sqlite.bak の複製にある組の件数 (移行しない。古い schema のまま数える)。
func countRebuildBackup(ctx context.Context, dir string) ([]UserIPCount, error) {
	db, err := openDB(filepath.Join(dir, dbFile), "WAL")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return countUserIPMetrics(ctx, &Dir{dir: dir, db: db})
}

// PurgeUserIPs は dir:// のストアの、前の版が書いた組を消す (Apply でなければ数えて比べるだけ)。
//
// 決定: Apply ではロックを最後まで持つ (比べた後に、ほかの実行が書いた分を失わない)。Apply でなければ、複製する間だけ持つ。
func PurgeUserIPs(ctx context.Context, dir string, o UserIPPurgeOptions) (*UserIPPurge, error) {
	dbPath := filepath.Join(dir, dbFile)
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoDatabase
		}
		return nil, fmt.Errorf("store: %w", err)
	}
	work, err := os.MkdirTemp("", "arata-purge-")
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer os.RemoveAll(work)

	var release func()
	if o.Apply {
		lock, err := lockDir(dir)
		if err != nil {
			return nil, err
		}
		release = func() { _ = unlock(lock) }
		defer release()
		// -wal を本体に書き戻しておく (控えを 1 ファイルにし、入れ替えた SQLite に古い -wal が重ならないように)
		if err := checkpoint(ctx, dbPath); err != nil {
			return nil, err
		}
	} else if release, err = lockExisting(dir); err != nil {
		return nil, err
	}
	base, bak, err := copyForPurge(dir, work)
	if !o.Apply {
		release()
	}
	if err != nil {
		return nil, err
	}
	p, err := planUserIPPurge(ctx, base, bak, dir, work, o)
	if err != nil {
		return nil, err
	}
	if !o.Apply || !p.res.Found() {
		return p.res, nil
	}
	if p.res.Compared {
		if !p.res.Same {
			return p.res, ErrUserIPJudgement
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p.res.Backup, err = writeUserIPBackup(dir, p.raw, o); err != nil {
			return nil, err
		}
		// ここからは中断 (SIGINT) でも最後まで進める。失敗しても、どのファイルも元のままか消し終えたもの
		if err := p.swap(dir); err != nil {
			return p.res, fmt.Errorf("stopped halfway; run it again to finish, or restore the backup %s: %w", p.res.Backup.Path, err)
		}
	}
	p.res.Applied = true
	if p.res.purgeRebuildBackup() {
		if err := removeRebuildBackup(dir); err != nil {
			return p.res, err
		}
		p.res.RemovedRebuildBackup = true
	}
	return p.res, nil
}

// lockExisting は読むための排他ロックを取り、放す関数を返す。ロックのファイルは作らない (無ければロックしない。OpenScratch と同じ)。
func lockExisting(dir string) (func(), error) {
	lock, err := os.Open(filepath.Join(dir, "audit.lock"))
	if errors.Is(err, fs.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("store: lock: %w", err)
	}
	return func() { _ = unlock(lock) }, nil
}

// checkpoint は SQLite の -wal を本体に書き戻して消す。
func checkpoint(ctx context.Context, path string) error {
	db, err := openDB(path, "WAL")
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		db.Close()
		return wrap(err)
	}
	if err := db.Close(); err != nil {
		return wrap(err)
	}
	if fi, err := os.Stat(path + "-wal"); err == nil && fi.Size() > 0 {
		return fmt.Errorf("store: %s-wal remains (is another process reading the database?)", path)
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if err := os.Remove(path + suf); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// copyForPurge は dir の SQLite と、あれば audit.sqlite.bak を work へ写す。
func copyForPurge(dir, work string) (base, bak string, err error) {
	for _, c := range []struct {
		src string
		dst *string
		sub string
	}{{dbFile, &base, "base"}, {dbFile + ".bak", &bak, "bak"}} {
		if _, err := os.Stat(filepath.Join(dir, c.src)); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		d := filepath.Join(work, c.sub)
		if err := os.MkdirAll(d, 0o750); err != nil {
			return "", "", fmt.Errorf("store: %w", err)
		}
		for _, suf := range []string{"", "-wal"} {
			if err := copyFile(filepath.Join(dir, c.src+suf), filepath.Join(d, dbFile+suf)); err != nil && (suf == "" || !errors.Is(err, fs.ErrNotExist)) {
				return "", "", fmt.Errorf("store: %w", err)
			}
		}
		*c.dst = d
	}
	return base, bak, nil
}

// swap は原本と SQLite を、組の無いものに入れ替える (原本が先。SQLite が残っていれば、もう一度流したときに続きになる)。
func (p *userIPPlan) swap(dir string) error {
	for _, r := range p.raw {
		if err := rewriteRaw(filepath.Join(dir, filepath.FromSlash(r.Path)), r); err != nil {
			return err
		}
	}
	return replaceFile(filepath.Join(dir, dbFile), purgeSuffix, func(w io.Writer) error { return copyInto(w, p.purged) })
}

// rewriteRaw は原本のファイル 1 つから組の行を除く。数えたときと中身が違えば、入れ替えずに止める。
func rewriteRaw(path string, r rawPurge) error {
	return replaceFile(path, purgeSuffix, func(w io.Writer) error {
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		defer f.Close()
		m := newMeter()
		if err := filterUserIPs(context.Background(), f, io.MultiWriter(w, m), func(string, string) {}); err != nil {
			return err
		}
		if m.id() != r.After {
			return fmt.Errorf("store: %s changed while purging", r.Path)
		}
		return nil
	})
}

func copyInto(w io.Writer, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer f.Close()
	if _, err := io.Copy(w, f); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// replaceFile は write の書いた中身で path を入れ替える (同じディレクトリの一時ファイル → fsync → rename)。権限は元のまま (無ければ 0640)。
func replaceFile(path, suffix string, write func(io.Writer) error) error {
	mode := fs.FileMode(0o640)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := writeSynced(path+suffix, mode, write); err != nil {
		return err
	}
	if err := os.Rename(path+suffix, path); err != nil {
		os.Remove(path + suffix)
		return fmt.Errorf("store: %w", err)
	}
	syncDir(filepath.Dir(path))
	return nil
}

// writeSynced は path に書いて fsync する。失敗したら消す。
func writeSynced(path string, mode fs.FileMode, write func(io.Writer) error) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("store: %w", cerr)
		}
		if err != nil {
			os.Remove(path)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// --- 控え ---

// UserIPBackup は消すコマンドの控え (dir:// のストアの下)。
type UserIPBackup struct {
	Path string
	// DeleteAfter は、この日を過ぎたら消す日 (YYYY-MM-DD)。Incomplete なら空。
	DeleteAfter string
	// Files は控えにある原本のファイルの数。
	Files int
	// Incomplete は、作っている途中で止まった・一覧を読めない控え (戻せない。組は残っているので消す)。
	Incomplete bool
}

// Overdue は消す日を過ぎたか (途中のものは、いつでも過ぎている)。
func (b UserIPBackup) Overdue(now time.Time) bool {
	return b.Incomplete || now.UTC().Format(record.DateLayout) > b.DeleteAfter
}

// writeUserIPBackup は、消す前の SQLite と、書き換える原本のファイルを控えに写す。
// 決定: ハードリンクにしない。途中で止まった後に次の実行が元のファイルへ追記すると、控えの中身も変わるため。
func writeUserIPBackup(dir string, raw []rawPurge, o UserIPPurgeOptions) (*UserIPBackup, error) {
	root := filepath.Join(dir, userIPBackupRoot)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	name := o.Now.UTC().Format(userIPBackupLayout)
	final := filepath.Join(root, name)
	for i := 2; ; i++ {
		if _, err := os.Stat(final); errors.Is(err, fs.ErrNotExist) {
			break
		}
		final = filepath.Join(root, fmt.Sprintf("%s-%d", name, i))
	}
	tmp := final + incompleteSuffix
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	m := userIPManifest{CreatedAt: o.Now.UTC(), DeleteAfter: o.Now.UTC().AddDate(0, 0, o.BackupDays).Format(record.DateLayout), Raw: raw}
	save := func(rel string) (fileID, error) {
		dst, mt := filepath.Join(tmp, filepath.FromSlash(rel)), newMeter()
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return fileID{}, fmt.Errorf("store: %w", err)
		}
		err := writeSynced(dst, 0o600, func(w io.Writer) error {
			return copyInto(io.MultiWriter(w, mt), filepath.Join(dir, filepath.FromSlash(rel)))
		})
		return mt.id(), err
	}
	var err error
	if m.Database, err = save(dbFile); err != nil {
		return nil, err
	}
	for _, r := range raw {
		id, err := save(r.Path)
		if err != nil {
			return nil, err
		}
		if id != r.Before {
			return nil, fmt.Errorf("store: %s changed while purging", r.Path)
		}
		syncDir(filepath.Dir(filepath.Join(tmp, filepath.FromSlash(r.Path))))
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := writeSynced(filepath.Join(tmp, userIPManifestFile), 0o600, func(w io.Writer) error { _, err := w.Write(b); return err }); err != nil {
		return nil, err
	}
	syncDir(tmp)
	if err := os.Rename(tmp, final); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	ok = true
	syncDir(root)
	syncDir(dir)
	return &UserIPBackup{Path: final, DeleteAfter: m.DeleteAfter, Files: len(raw)}, nil
}

func readUserIPManifest(path string) (*userIPManifest, error) {
	b, err := os.ReadFile(filepath.Join(path, userIPManifestFile))
	if err != nil {
		return nil, err
	}
	var m userIPManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if _, err := time.Parse(record.DateLayout, m.DeleteAfter); err != nil {
		return nil, err
	}
	for _, r := range m.Raw {
		if !filepath.IsLocal(filepath.FromSlash(r.Path)) || !strings.HasPrefix(r.Path, "raw/") {
			return nil, fmt.Errorf("unexpected path %q", r.Path)
		}
	}
	return &m, nil
}

// UserIPBackups は dir:// のストアに残っている控え (名前の順)。読むだけで、ロックも取らない。
func UserIPBackups(dir string) ([]UserIPBackup, error) {
	root := filepath.Join(dir, userIPBackupRoot)
	ents, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	var out []UserIPBackup
	for _, e := range ents {
		b := UserIPBackup{Path: filepath.Join(root, e.Name())}
		if m, err := readUserIPManifest(b.Path); err != nil || strings.HasSuffix(e.Name(), incompleteSuffix) {
			b.Incomplete = true
		} else {
			b.DeleteAfter, b.Files = m.DeleteAfter, len(m.Raw)
		}
		out = append(out, b)
	}
	return out, nil
}

// UserIPRestore は RestoreUserIPs の結果。
type UserIPRestore struct {
	Backup UserIPBackup
	// Files は戻す原本のファイルの数 (既に戻っているものは数えない)。
	Files   int
	Applied bool
	// Replaced は、戻す直前の SQLite を残した場所 (audit.sqlite.bak)。
	Replaced string
}

// RestoreUserIPs は控え name (ディレクトリの名前か、そのパス) の中身を元の場所へ戻す。apply でなければ、戻せるかを確かめるだけ。
//
// 決定: 原本は、控えの中身に、消した後に追記された行を足したものにする (その後の収集の行を失わない)。SQLite は控えのものに置き換えるので、
// 消した後の run・片付け・承認の記録は戻る (直前の SQLite を audit.sqlite.bak に残す)。控えは消さない。
// 決定: 全部のファイルを確かめてから書き始める。途中で止まっても、もう一度流せば続きになる。
func RestoreUserIPs(ctx context.Context, dir, name string, apply bool, now time.Time) (*UserIPRestore, error) {
	root := filepath.Join(dir, userIPBackupRoot)
	path := filepath.Join(root, filepath.Base(filepath.Clean(name)))
	if base := filepath.Base(filepath.Clean(name)); name == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: no backup name", ErrUserIPBackup)
	}
	if strings.HasSuffix(path, incompleteSuffix) {
		return nil, fmt.Errorf("%w: %s is incomplete", ErrUserIPBackup, path)
	}
	m, err := readUserIPManifest(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUserIPBackup, path, err)
	}
	var release func()
	if apply {
		lock, err := lockDir(dir)
		if err != nil {
			return nil, err
		}
		release = func() { _ = unlock(lock) }
	} else if release, err = lockExisting(dir); err != nil {
		return nil, err
	}
	defer release()

	res := &UserIPRestore{Backup: UserIPBackup{Path: path, DeleteAfter: m.DeleteAfter, Files: len(m.Raw)}}
	if id, err := identify(filepath.Join(path, dbFile), -1); err != nil || id != m.Database {
		return nil, fmt.Errorf("%w: %s in the backup is damaged", ErrUserIPBackup, dbFile)
	}
	var todo []rawPurge
	for _, r := range m.Raw {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rel := filepath.FromSlash(r.Path)
		if id, err := identify(filepath.Join(path, rel), -1); err != nil || id != r.Before {
			return nil, fmt.Errorf("%w: %s in the backup is damaged", ErrUserIPBackup, r.Path)
		}
		cur := filepath.Join(dir, rel)
		if id, err := identify(cur, r.Before.Size); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUserIPBackup, err)
		} else if id == r.Before {
			continue // 消していない・既に戻した
		}
		if id, err := identify(cur, r.After.Size); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUserIPBackup, err)
		} else if id != r.After {
			return nil, fmt.Errorf("%w: %s was rewritten after the purge", ErrUserIPBackup, r.Path)
		}
		todo = append(todo, r)
	}
	res.Files = len(todo)
	if !apply {
		return res, nil
	}
	for _, r := range todo {
		if err := restoreRaw(filepath.Join(dir, filepath.FromSlash(r.Path)), filepath.Join(path, filepath.FromSlash(r.Path)), r); err != nil {
			return res, err
		}
	}
	dbPath := filepath.Join(dir, dbFile)
	if _, err := os.Stat(dbPath); err == nil {
		if err := checkpoint(context.Background(), dbPath); err != nil {
			return res, err
		}
		if err := keepRebuildBackup(dbPath, now); err != nil {
			return res, err
		}
		res.Replaced = dbPath + ".bak"
	}
	if err := replaceFile(dbPath, purgeSuffix, func(w io.Writer) error { return copyInto(w, filepath.Join(path, dbFile)) }); err != nil {
		return res, err
	}
	res.Applied = true
	return res, nil
}

// restoreRaw は cur を「控えの中身 + 消した後に追記された行」に入れ替える。
func restoreRaw(cur, backup string, r rawPurge) error {
	return replaceFile(cur, purgeSuffix, func(w io.Writer) error {
		last := &lastByte{}
		if err := copyInto(io.MultiWriter(w, last), backup); err != nil {
			return err
		}
		f, err := os.Open(cur)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if fi.Size() > r.After.Size && last.seen && last.b != '\n' {
			if _, err := w.Write([]byte{'\n'}); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		if _, err := f.Seek(r.After.Size, io.SeekStart); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if _, err := io.Copy(w, f); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
}

type lastByte struct {
	b    byte
	seen bool
}

func (l *lastByte) Write(p []byte) (int, error) {
	if len(p) > 0 {
		l.b, l.seen = p[len(p)-1], true
	}
	return len(p), nil
}

// --- rebuild の残した SQLite (audit.sqlite.bak) ---

// keepRebuildBackup は dbPath の SQLite を audit.sqlite.bak に残す (1 世代)。
// 決定 (ADR 0131): 更新時刻を残した時刻にする。期限 (ExpireRebuildBackup) をそこから数える。
func keepRebuildBackup(dbPath string, now time.Time) error {
	bak := dbPath + ".bak"
	removeDB(bak)
	if err := linkOrCopy(dbPath, bak); err != nil {
		return err
	}
	if err := os.Chtimes(bak, now, now); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// ExpireRebuildBackup は、before より前に残した audit.sqlite.bak を消し、消した場所を返す (消さなければ空)。組が期限より長く残らないように。
func ExpireRebuildBackup(dir string, before time.Time) (string, error) {
	bak := filepath.Join(dir, dbFile+".bak")
	fi, err := os.Stat(bak)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: %w", err)
	}
	if !fi.ModTime().Before(before) {
		return "", nil
	}
	return bak, removeRebuildBackup(dir)
}

func removeRebuildBackup(dir string) error {
	bak := filepath.Join(dir, dbFile+".bak")
	removeDB(bak)
	for _, suf := range []string{"", "-wal"} {
		if _, err := os.Stat(bak + suf); err == nil {
			return fmt.Errorf("store: cannot remove %s", bak+suf)
		}
	}
	syncDir(dir)
	return nil
}

// --- S3 ---

// PurgeUserIPsS3 は s3:// のストアの、前の版が書いた組を消す (Apply でなければ数えて比べるだけで、何も送らない)。
//
// 決定: 控えは、バージョニングの残す上書きの前の版。有効だと確かめられなければ Apply を断る。
// 決定: 原本 → SQLite の順に、読んだときのままであることを条件に書く。ほかの実行と重なれば ErrConflict で止まり、もう一度流せば続きになる。
func PurgeUserIPsS3(ctx context.Context, api S3API, loc S3Location, o UserIPPurgeOptions) (*UserIPPurge, error) {
	if o.Apply {
		out, err := api.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &loc.Bucket})
		if err != nil {
			if c := ctx.Err(); c != nil {
				return nil, c
			}
			return nil, fmt.Errorf("%w (s3:GetBucketVersioning: %v)", ErrVersioningRequired, err)
		}
		if out.Status != s3types.BucketVersioningStatusEnabled {
			return nil, ErrVersioningRequired
		}
	}
	work, err := os.MkdirTemp("", "arata-purge-")
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer os.RemoveAll(work)
	dir, base := filepath.Join(work, "store"), filepath.Join(work, "base")
	for _, d := range []string{dir, base} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	gz := filepath.Join(work, S3DatabaseObject)
	db, err := download(ctx, api, loc, S3DatabaseObject, gz)
	if err != nil {
		return nil, err
	}
	if db.etag == "" {
		return nil, ErrNoDatabase
	}
	if err := gunzipFile(gz, filepath.Join(base, dbFile), maxDatabaseBytes); err != nil {
		return nil, fmt.Errorf("store: %s: %w", loc.URL(S3DatabaseObject), err)
	}
	rels, err := listObjects(ctx, api, loc, "raw/")
	if err != nil {
		return nil, err
	}
	objects := map[string]s3Object{}
	for _, rel := range rels {
		if objects[rel], err = download(ctx, api, loc, rel, filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			return nil, err
		}
	}
	p, err := planUserIPPurge(ctx, base, "", dir, work, o)
	if err != nil {
		return nil, err
	}
	if !o.Apply || !p.res.Found() {
		return p.res, nil
	}
	if !p.res.Same {
		return p.res, ErrUserIPJudgement
	}
	for _, r := range p.raw {
		if err := rewriteRaw(filepath.Join(dir, filepath.FromSlash(r.Path)), r); err != nil {
			return nil, err
		}
	}
	if err := gzipFile(p.purged, gz); err != nil {
		return nil, err
	}
	// 負けが確かなときに、原本だけを進めない
	if err := (&S3{api: api, loc: loc, dbETag: db.etag}).checkUnchanged(ctx); err != nil {
		return nil, err
	}
	put := func(rel, path string, o s3Object) error {
		if err := upload(ctx, api, loc, rel, path, o.etag); err != nil {
			if n := len(p.res.Versions); n > 0 {
				return fmt.Errorf("stopped after rewriting %d objects (their previous versions remain in the bucket); run it again to finish: %w", n, err)
			}
			return err
		}
		p.res.Versions = append(p.res.Versions, S3Version{URL: loc.URL(rel), VersionID: o.version})
		return nil
	}
	for _, r := range p.raw {
		if err := put(r.Path, filepath.Join(dir, filepath.FromSlash(r.Path)), objects[r.Path]); err != nil {
			return p.res, err
		}
	}
	if err := put(S3DatabaseObject, gz, db); err != nil {
		return p.res, err
	}
	p.res.Applied = true
	return p.res, nil
}

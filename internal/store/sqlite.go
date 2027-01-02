package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"github.com/CircleAround/arata/internal/record"
)

//go:embed schema.sql
var schemaSQL string

const schemaVersion = 20

// Dir は dir:// バックエンド。<dir>/audit.sqlite と <dir>/raw/ を持つ。
type Dir struct {
	dir  string
	db   *sql.DB
	lock *os.File
	// beforeAppend は raw のファイル (ストアからの相対パス) へ追記する前に呼ばれる (S3 が取得に使う)。dir:// では nil。
	beforeAppend func(ctx context.Context, rel string) error
}

var _ Store = (*Dir)(nil)

// Open はディレクトリを作り、排他ロックを取り、SQLite を開いてマイグレーションを適用する。
func Open(dir string) (*Dir, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	s, err := openDir(dir, lock)
	if err != nil {
		unlock(lock)
		return nil, err
	}
	return s, nil
}

// lockDir は <dir>/audit.lock の排他ロックを取る。別プロセスが持っていれば ErrLocked。
func lockDir(dir string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "audit.lock"), os.O_CREATE|os.O_RDWR, 0o600)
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
	return lock, nil
}

func unlock(lock *os.File) error {
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return lock.Close()
}

// openDir はロック済みのディレクトリの audit.sqlite を開いてマイグレーションを適用する (失敗してもロックは呼び出し側が持つ)。
func openDir(dir string, lock *os.File) (*Dir, error) {
	db, err := openDB(filepath.Join(dir, dbFile), "WAL")
	if err != nil {
		return nil, err
	}
	s := &Dir{dir: dir, db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	s.lock = lock
	return s, nil
}

const dbFile = "audit.sqlite"

// openDB は SQLite のファイルを開く (接続は 1 本)。
// 決定 (ADR 0131): secure_delete を有効にする。既定では、消した行の中身が空いたページに残り、期限で消した利用者の ID と IP がファイルから読める。
func openDB(path, journal string) (*sql.DB, error) {
	if err := restrictDB(path); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=journal_mode(" + journal + ")&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// restrictDB は SQLite のファイルを 0640 で作る (あれば 0640 より緩い権限を狭める)。-wal と -shm は本体と同じ権限になる。
// 決定 (ADR 0037): SQLite は umask のまま作るので、store の dir を利用者が 0755 で作っていると監査の結果を他のユーザーに読ませてしまう。
func restrictDB(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o640)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if p := fi.Mode().Perm(); p&0o027 != 0 {
		if err := f.Chmod(p &^ 0o027); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

func (s *Dir) migrate() error {
	if _, err := s.db.Exec(schemaSQL); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	var n int
	err := s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&n)
	if err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	switch {
	case n == 0:
		_, err = s.db.Exec(`INSERT INTO schema_version(version) VALUES (?)`, schemaVersion)
	case n < schemaVersion:
		// 追加したテーブルは schema.sql の CREATE IF NOT EXISTS で作られている。追加した列はここで足す
		if err := s.addColumn("events", "collected_at", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		// schema 5: 既存の acked / snoozed は、今の重大度で ack / snooze したものとみなす (ADR 0022)
		if err := s.addColumn("findings", "suppressed_severity", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		if _, err := s.db.Exec(`UPDATE findings SET suppressed_severity=severity WHERE status IN (?, ?) AND suppressed_severity=''`, FindingAcked, FindingSnoozed); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		// schema 12: 証拠の列 (ADR 0103)。中身は engine が data から作る (checks に依る)
		for _, c := range []struct{ table, col, def string }{
			{"findings", "evidence", `TEXT NOT NULL DEFAULT ''`}, {"findings", "settled_evidence", `TEXT NOT NULL DEFAULT ''`},
			{"findings", "settled_at", `TEXT`}, {"finding_actions", "evidence", `TEXT NOT NULL DEFAULT ''`},
		} {
			if err := s.addColumn(c.table, c.col, c.def); err != nil {
				return fmt.Errorf("store: migrate: %w", err)
			}
		}
		// schema 13: 部品の長さ (ADR 0101 の 1 節)。今ある部品は 1 時間
		if err := s.addColumn("metric_parts", "minutes", `INTEGER NOT NULL DEFAULT 60`); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		// schema 16: 利用者の ID と IP の組の表 (ADR 0131)。中身は engine が期限内の分だけを metrics から写す (PrepareUserIPs)
		if n < 16 {
			if _, err := s.db.Exec(`INSERT OR IGNORE INTO meta(key, value) SELECT '` + metaUserIPLegacyTo + `', MAX(date) FROM metrics HAVING MAX(date) IS NOT NULL`); err != nil {
				return fmt.Errorf("store: migrate: %w", err)
			}
		}
		// schema 20: 片付けた時の見出し (#435)。前の記録は空のまま
		if err := s.addColumn("finding_actions", "summary", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		// 版の番号は最後に上げる。途中で止まっても、次に開いた時に足りない列から足し直す
		_, err = s.db.Exec(`UPDATE schema_version SET version=?`, schemaVersion)
	}
	return err
}

// addColumn は列が無ければ足す。
func (s *Dir) addColumn(table, column, def string) error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := s.db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + def)
	return err
}

// Close は DB とロックを解放する。
func (s *Dir) Close() error {
	var first error
	if s.db != nil {
		first = s.db.Close()
		s.db = nil
	}
	if s.lock != nil {
		if err := unlock(s.lock); err != nil && first == nil {
			first = err
		}
		s.lock = nil
	}
	return first
}

// Path はストアのディレクトリ。
func (s *Dir) Path() string { return s.dir }

// Commit は何もしない (dir:// の書き込みはその場で確定している)。
func (s *Dir) Commit(context.Context) error { return nil }

func fmtTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// fixedTimeLayout は文字列の大小で比べる列 (events.collected_at) の書式。RFC3339Nano は末尾の 0 を落とすので大小が崩れる。
const fixedTimeLayout = "2006-01-02T15:04:05.000000000Z"

func fmtFixedTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(fixedTimeLayout)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return fmtTime(t)
}

func toJSON(m map[string]any) string {
	if m == nil {
		return "{}"
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func fromJSON(s string) map[string]any {
	m := map[string]any{}
	if s == "" {
		return m
	}
	_ = json.Unmarshal([]byte(s), &m)
	return m
}

// --- runs ---

func (s *Dir) BeginRun(ctx context.Context, r Run) error {
	// 状態遷移の履歴 (finding_events) は schema 4 以降の最初の run から記録される
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO meta(key, value) VALUES ('history_since', ?)`, fmtTime(r.StartedAt)); err != nil {
		return wrap(err)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO runs(id, profile, window_from, window_to, started_at, status, stats) VALUES (?,?,?,?,?,?,?)`,
		r.ID, r.Profile, fmtTime(r.WindowFrom), fmtTime(r.WindowTo), fmtTime(r.StartedAt), r.Status, toJSON(r.Stats))
	return wrap(err)
}

func (s *Dir) FinishRun(ctx context.Context, id, status string, stats map[string]any) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET finished_at=?, status=?, stats=? WHERE id=?`, fmtTime(time.Now()), status, toJSON(stats), id)
	return wrap(err)
}

func (s *Dir) UpdateRun(ctx context.Context, id string, windowTo time.Time, stats map[string]any) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET window_to=?, stats=?, status='running', finished_at=NULL WHERE id=?`, fmtTime(windowTo), toJSON(stats), id)
	return wrap(err)
}

func (s *Dir) LastRun(ctx context.Context, profile string, statuses []string) (*Run, error) {
	q := `SELECT id, profile, window_from, window_to, started_at, COALESCE(finished_at,''), status, stats FROM runs WHERE profile=?`
	args := []any{profile}
	if len(statuses) > 0 {
		q += ` AND status IN (` + placeholders(len(statuses)) + `)` // #nosec G202 -- 結合するのは定数と placeholders() の ? だけ。値はすべて束縛する
		for _, st := range statuses {
			args = append(args, st)
		}
	}
	q += ` ORDER BY started_at DESC LIMIT 1`
	row := s.db.QueryRowContext(ctx, q, args...)
	var r Run
	var from, to, started, finished, stats string
	if err := row.Scan(&r.ID, &r.Profile, &from, &to, &started, &finished, &r.Status, &stats); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, wrap(err)
	}
	r.WindowFrom, r.WindowTo, r.StartedAt, r.FinishedAt = parseTime(from), parseTime(to), parseTime(started), parseTime(finished)
	r.Stats = fromJSON(stats)
	return &r, nil
}

// RecentRuns は finished_at のある run を started_at の新しい順に返す。
func (s *Dir) RecentRuns(ctx context.Context, limit int) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, profile, window_from, window_to, started_at, COALESCE(finished_at,''), status, stats FROM runs
		WHERE finished_at IS NOT NULL ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		var r Run
		var from, to, started, finished, stats string
		if err := rows.Scan(&r.ID, &r.Profile, &from, &to, &started, &finished, &r.Status, &stats); err != nil {
			return nil, wrap(err)
		}
		r.WindowFrom, r.WindowTo, r.StartedAt, r.FinishedAt = parseTime(from), parseTime(to), parseTime(started), parseTime(finished)
		r.Stats = fromJSON(stats)
		out = append(out, r)
	}
	return out, wrap(rows.Err())
}

// --- raw ---

func (s *Dir) AppendRaw(ctx context.Context, source string, rec record.Record) error {
	if m, ok := rec.(record.Metric); ok && record.IsUserIPMetric(m.Metric) {
		return fmt.Errorf("%w (%s)", ErrUserIPRaw, m.Metric)
	}
	line, err := record.Marshal(rec)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.dir, "raw", source)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	day := rec.RecordTime().UTC().Format("2006-01-02") + ".jsonl"
	if s.beforeAppend != nil {
		if err := s.beforeAppend(ctx, "raw/"+source+"/"+day); err != nil {
			return err
		}
	}
	name := filepath.Join(dir, day)
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// --- principals ---

func (s *Dir) UpsertPrincipalSeen(ctx context.Context, p record.PrincipalSeen, initialStatus string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	first, last := fmtTime(p.FirstTime), fmtTime(p.Time)
	if p.FirstTime.IsZero() {
		first = last
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO principals(arn, kind, first_seen, last_seen, status) VALUES (?,?,?,?,?)
		ON CONFLICT(arn) DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen), first_seen=MIN(first_seen, excluded.first_seen)`,
		p.ARN, string(p.Kind), first, last, initialStatus)
	if err != nil {
		return wrap(err)
	}
	if p.IP != "" {
		// 再走査の区間の件数は、行を初めて作るとき (前回までに一度も数えていない) だけ足す (ADR 0013)
		_, err = tx.ExecContext(ctx, `INSERT INTO principal_ips(arn, ip, first_seen, last_seen, count) VALUES (?,?,?,?,?)
			ON CONFLICT(arn, ip) DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen), first_seen=MIN(first_seen, excluded.first_seen), count=count+?`,
			p.ARN, p.IP, first, last, p.Count+p.RescanCount, p.Count)
		if err != nil {
			return wrap(err)
		}
	}
	return wrap(tx.Commit())
}

func (s *Dir) SetPrincipalStatus(ctx context.Context, arn, status string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE principals SET status=? WHERE arn=?`, status, arn)
	return wrap(err)
}

func (s *Dir) Principals(ctx context.Context, f PrincipalFilter) ([]Principal, error) {
	q := `SELECT arn, kind, first_seen, last_seen, status FROM principals`
	var args []any
	if len(f.Statuses) > 0 {
		q += ` WHERE status IN (` + placeholders(len(f.Statuses)) + `)` // #nosec G202 -- 結合するのは定数と placeholders() の ? だけ。値はすべて束縛する
		for _, st := range f.Statuses {
			args = append(args, st)
		}
	}
	q += ` ORDER BY first_seen, arn`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []Principal
	for rows.Next() {
		var p Principal
		var kind, first, last string
		if err := rows.Scan(&p.ARN, &kind, &first, &last, &p.Status); err != nil {
			return nil, wrap(err)
		}
		p.Kind, p.FirstSeen, p.LastSeen = record.PrincipalKind(kind), parseTime(first), parseTime(last)
		out = append(out, p)
	}
	return out, wrap(rows.Err())
}

func (s *Dir) PrincipalIPs(ctx context.Context, arn string) ([]PrincipalIP, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT arn, ip, country, first_seen, last_seen, count FROM principal_ips WHERE arn=? ORDER BY first_seen, ip`, arn)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []PrincipalIP
	for rows.Next() {
		var p PrincipalIP
		var first, last string
		if err := rows.Scan(&p.ARN, &p.IP, &p.Country, &first, &last, &p.Count); err != nil {
			return nil, wrap(err)
		}
		p.FirstSeen, p.LastSeen = parseTime(first), parseTime(last)
		out = append(out, p)
	}
	return out, wrap(rows.Err())
}

// --- events ---

func (s *Dir) InsertEvent(ctx context.Context, e record.TrailEvent) error {
	ro := 0
	if e.ReadOnly {
		ro = 1
	}
	// 再走査で同じイベントが来ても最初の行 (collected_at を含む) を残す
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO events(event_id, time, source, name, event_source, principal_arn, principal_kind, ip, region, resource, read_only, error_code, data, collected_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.EventID, fmtTime(e.Time), e.Source, e.Name, e.EventSource, e.PrincipalARN, string(e.PrincipalKind), e.IP, e.Region, e.Resource, ro, e.ErrorCode, toJSON(e.Data), fmtFixedTime(e.CollectedAt))
	return wrap(err)
}

func (s *Dir) Events(ctx context.Context, from, to time.Time, f EventFilter) ([]record.TrailEvent, error) {
	q := `SELECT event_id, time, source, name, event_source, principal_arn, principal_kind, ip, region, resource, read_only, error_code, data, collected_at FROM events WHERE `
	args := []any{fmtTime(from), fmtTime(to)}
	if !f.LateFrom.IsZero() && !f.CollectedSince.IsZero() && f.LateFrom.Before(from) {
		q += `((time >= ? AND time < ?) OR (time >= ? AND time < ? AND collected_at >= ?))`
		args = append(args, fmtTime(f.LateFrom), fmtTime(from), fmtFixedTime(f.CollectedSince))
	} else {
		q += `time >= ? AND time < ?`
	}
	if len(f.Names) > 0 || len(f.NamePrefixes) > 0 {
		var parts []string
		if len(f.Names) > 0 {
			parts = append(parts, `name IN (`+placeholders(len(f.Names))+`)`)
			for _, n := range f.Names {
				args = append(args, n)
			}
		}
		for _, p := range f.NamePrefixes {
			parts = append(parts, `name LIKE ?`)
			args = append(args, strings.ReplaceAll(strings.ReplaceAll(p, "%", `\%`), "_", `\_`)+"%")
		}
		q += ` AND (` + strings.Join(parts, " OR ") + `)`
	}
	if len(f.EventSources) > 0 {
		q += ` AND event_source IN (` + placeholders(len(f.EventSources)) + `)`
		for _, e := range f.EventSources {
			args = append(args, e)
		}
	}
	if len(f.Sources) > 0 {
		q += ` AND source IN (` + placeholders(len(f.Sources)) + `)`
		for _, x := range f.Sources {
			args = append(args, x)
		}
	}
	if len(f.ExcludeSources) > 0 {
		q += ` AND source NOT IN (` + placeholders(len(f.ExcludeSources)) + `)`
		for _, x := range f.ExcludeSources {
			args = append(args, x)
		}
	}
	if len(f.PrincipalKinds) > 0 {
		q += ` AND principal_kind IN (` + placeholders(len(f.PrincipalKinds)) + `)`
		for _, k := range f.PrincipalKinds {
			args = append(args, string(k))
		}
	}
	if f.WriteOnly {
		q += ` AND read_only = 0`
	}
	if len(f.ErrorCodes) > 0 {
		q += ` AND error_code IN (` + placeholders(len(f.ErrorCodes)) + `)` // #nosec G202 -- 結合するのは定数と placeholders() の ? だけ。値はすべて束縛する
		for _, c := range f.ErrorCodes {
			args = append(args, c)
		}
	}
	q += ` ORDER BY time, event_id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []record.TrailEvent
	for rows.Next() {
		var e record.TrailEvent
		var ts, kind, data, collected string
		var ro int
		if err := rows.Scan(&e.EventID, &ts, &e.Source, &e.Name, &e.EventSource, &e.PrincipalARN, &kind, &e.IP, &e.Region, &e.Resource, &ro, &e.ErrorCode, &data, &collected); err != nil {
			return nil, wrap(err)
		}
		e.Time, e.PrincipalKind, e.ReadOnly, e.Data, e.CollectedAt = parseTime(ts), record.PrincipalKind(kind), ro == 1, fromJSON(data), parseTime(collected)
		out = append(out, e)
	}
	return out, wrap(rows.Err())
}

// --- metrics ---

func (s *Dir) UpsertMetric(ctx context.Context, m record.Metric) error {
	return upsertMetric(ctx, s.db, m)
}

// upsertMetric は日の行 (metrics) か、Hour があれば時ごとの行 (metrics_hourly) を置き換える。
func upsertMetric(ctx context.Context, db execer, m record.Metric) error {
	if record.IsUserIPMetric(m.Metric) {
		return upsertUserIP(ctx, db, m)
	}
	if m.Hour != "" {
		date := m.Hour
		if len(date) >= len(record.DateLayout) {
			date = date[:len(record.DateLayout)]
		}
		_, err := db.ExecContext(ctx, `INSERT INTO metrics_hourly(hour, date, source, "from", metric, key, value) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(hour, source, metric, key) DO UPDATE SET value=excluded.value, "from"=excluded."from"`,
			m.Hour, date, m.Source, string(m.From), m.Metric, m.Key, m.Value)
		return wrap(err)
	}
	_, err := db.ExecContext(ctx, `INSERT INTO metrics(date, source, "from", metric, key, value) VALUES (?,?,?,?,?,?)
		ON CONFLICT(date, source, metric, key) DO UPDATE SET value=excluded.value, "from"=excluded."from"`,
		m.Date, m.Source, string(m.From), m.Metric, m.Key, m.Value)
	return wrap(err)
}

// PutParts は (source, query, hour) の 1 時間の部分の行を丸ごと置き換える (ADR 0065)。rows が空でも書く (その時に行が無かったことを残す)。
// 書いた時の日から retentionDays 日より前の、そのソースの部分の行は消す (0 なら消さない)。
func (s *Dir) PutParts(ctx context.Context, source, query string, hour time.Time, rows []map[string]string, retentionDays int) error {
	return s.PutPart(ctx, source, query, hour.UTC().Truncate(time.Hour), time.Hour, rows, retentionDays)
}

// 部品の長さ (ADR 0101 の 1 節)。
const (
	PartHour    = time.Hour
	PartQuarter = 15 * time.Minute
)

// ErrPartOverlap は、同じ (source, query) の同じ時間の範囲に、別の長さの部品が既にあること。
// 1 時間の部品と 15 分の部品が重なると、日の値を作るときに二重に数える。
var ErrPartOverlap = errors.New("store: metric_parts: overlaps a part of another length")

// PartSpan は部分の行の 1 つの部品。
type PartSpan struct {
	Start  time.Time
	Length time.Duration
	Rows   []map[string]string
}

// partKey は metric_parts の hour の列の値。1 時間の部品は今までどおり「2006-01-02T15」、15 分の部品は「2006-01-02T15:04」。
// 文字列の大小が始まりの順になる (「T10」<「T10:00」<「T10:15」<「T11」)。
func partKey(start time.Time, length time.Duration) string {
	if length == PartHour {
		return start.UTC().Format(record.HourLayout)
	}
	return start.UTC().Format(quarterLayout)
}

const quarterLayout = "2006-01-02T15:04"

// partBound は範囲の端の値。正時なら 1 時間の部品の書式にし、その時の 1 時間の部品も 15 分の部品も含める。
func partBound(t time.Time) string {
	t = t.UTC()
	if t.Truncate(time.Hour).Equal(t) {
		return t.Format(record.HourLayout)
	}
	return t.Format(quarterLayout)
}

// PutPart は (source, query, start) の部品を丸ごと置き換える。長さは PartHour か PartQuarter で、start は長さの切れ目 (UTC) だけ。
// 同じ時間の範囲に別の長さの部品があれば ErrPartOverlap。retentionDays は PutParts と同じ。
func (s *Dir) PutPart(ctx context.Context, source, query string, start time.Time, length time.Duration, rows []map[string]string, retentionDays int) error {
	start = start.UTC()
	if length != PartHour && length != PartQuarter {
		return fmt.Errorf("store: metric_parts: part length %s (must be 15m or 1h)", length)
	}
	if !start.Truncate(length).Equal(start) {
		return fmt.Errorf("store: metric_parts: part start %s is not on a %s boundary", start.Format(time.RFC3339), length)
	}
	if rows == nil {
		rows = []map[string]string{}
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	hour := start.Truncate(time.Hour)
	var n int
	if length == PartHour {
		// その時の 15 分の部品
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM metric_parts WHERE source = ? AND query = ? AND minutes <> 60 AND hour >= ? AND hour < ?`,
			source, query, partBound(hour), partBound(hour.Add(time.Hour))).Scan(&n)
	} else {
		// その時の 1 時間の部品
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM metric_parts WHERE source = ? AND query = ? AND hour = ?`,
			source, query, partKey(hour, PartHour)).Scan(&n)
	}
	if err != nil {
		return wrap(err)
	}
	if n > 0 {
		return fmt.Errorf("%w (%s %s %s)", ErrPartOverlap, source, query, start.Format(time.RFC3339))
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO metric_parts(source, query, hour, date, rows, minutes) VALUES (?,?,?,?,?,?)
		ON CONFLICT(source, query, hour) DO UPDATE SET rows=excluded.rows, minutes=excluded.minutes`,
		source, query, partKey(start, length), start.Format(record.DateLayout), string(b), int(length/time.Minute))
	if err != nil || retentionDays <= 0 {
		return wrap(err)
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM metric_parts WHERE source = ? AND date < ?`, source, start.AddDate(0, 0, -retentionDays).Format(record.DateLayout))
	return wrap(err)
}

// PartSpans は (source, query) の、始まりが [from, to) の部品を始まりの順に返す (行の無い部品も返す)。
func (s *Dir) PartSpans(ctx context.Context, source, query string, from, to time.Time) ([]PartSpan, error) {
	res, err := s.db.QueryContext(ctx, `SELECT hour, minutes, rows FROM metric_parts WHERE source = ? AND query = ? AND hour >= ? AND hour < ? ORDER BY hour`,
		source, query, partBound(from), partBound(to))
	if err != nil {
		return nil, wrap(err)
	}
	defer res.Close()
	var out []PartSpan
	for res.Next() {
		var key, b string
		var minutes int
		if err := res.Scan(&key, &minutes, &b); err != nil {
			return nil, wrap(err)
		}
		length := time.Duration(minutes) * time.Minute
		layout := quarterLayout
		if length == PartHour {
			layout = record.HourLayout
		}
		start, err := time.Parse(layout, key)
		if err != nil {
			return nil, fmt.Errorf("store: metric_parts: %w", err)
		}
		var rows []map[string]string
		if err := json.Unmarshal([]byte(b), &rows); err != nil {
			return nil, fmt.Errorf("store: metric_parts: %w", err)
		}
		// 範囲の端を部品の始まりで比べ直す (正時の端の書式は、その時の部品をまとめて含めるため)
		if start.Before(from) || !start.Before(to) {
			continue
		}
		out = append(out, PartSpan{Start: start, Length: length, Rows: rows})
	}
	return out, wrap(res.Err())
}

// Parts は (source, query) の、始まりが [from を時に切り捨てた時刻, to) の部品の行を始まりの順につないで返す
// (1 時間の部品だけなら今までの読み方と同じ。to が 15 分の切れ目なら、その前の 15 分の部品までを読む)。
// hours は部品の書いてあった時の数 (行の無い部品も数える。15 分の部品が 1 つでもある時は 1 と数える。日の値の「読んだ時の数」0〜24 のまま)。
func (s *Dir) Parts(ctx context.Context, source, query string, from, to time.Time) (rows []map[string]string, hours int, err error) {
	spans, err := s.PartSpans(ctx, source, query, from.UTC().Truncate(time.Hour), to.UTC())
	if err != nil {
		return nil, 0, err
	}
	seen := map[time.Time]bool{}
	for _, p := range spans {
		rows = append(rows, p.Rows...)
		if h := p.Start.Truncate(time.Hour); !seen[h] {
			seen[h] = true
			hours++
		}
	}
	return rows, hours, nil
}

// Metrics は日の行を返す。時ごとの集計 (metrics_hourly) は日ごとに足して日の行にし、時ごとの行がある (日, source, metric) では
// metrics の日の行 (前の版が書いたもの) を使わない (ADR 0064)。
// 利用者の ID と IP の組を持つ日の値 (record.IsUserIPMetric) は、名前を指定したときだけ user_ip_metrics から返す (ADR 0131)。
func (s *Dir) Metrics(ctx context.Context, f MetricFilter) ([]record.Metric, error) {
	if record.IsUserIPMetric(f.Metric) {
		return s.userIPMetrics(ctx, f)
	}
	where := func() (string, []any) {
		w := ` WHERE 1=1`
		var args []any
		if f.Metric != "" {
			w += ` AND metric = ?`
			args = append(args, f.Metric)
		} else {
			w += ` AND metric NOT IN ` + userIPNames // 前の版が metrics に書いた組は返さない (#nosec G202 -- 定数だけ)
		}
		if f.From != "" {
			w += ` AND date >= ?`
			args = append(args, f.From)
		}
		if f.To != "" {
			w += ` AND date <= ?`
			args = append(args, f.To)
		}
		if len(f.Sources) > 0 {
			w += ` AND source IN (` + placeholders(len(f.Sources)) + `)` // #nosec G202 -- 結合するのは定数と placeholders() の ? だけ。値はすべて束縛する
			for _, src := range f.Sources {
				args = append(args, src)
			}
		}
		return w, args
	}
	wd, args := where()
	wh, argsH := where()
	// #nosec G202 -- 結合するのは定数と where() が作る条件 (? の束縛) だけ
	q := `SELECT date, source, "from", metric, key, value FROM metrics AS m` + wd +
		` AND NOT EXISTS (SELECT 1 FROM metrics_hourly AS h WHERE h.metric = m.metric AND h.date = m.date AND h.source = m.source)` +
		` UNION ALL SELECT date, source, MAX("from"), metric, key, SUM(value) FROM metrics_hourly` + wh + ` GROUP BY date, source, metric, key` +
		` ORDER BY date, source, key`
	return s.scanMetrics(ctx, q, append(args, argsH...))
}

func (s *Dir) scanMetrics(ctx context.Context, q string, args []any) ([]record.Metric, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []record.Metric
	for rows.Next() {
		var m record.Metric
		var from string
		if err := rows.Scan(&m.Date, &m.Source, &from, &m.Metric, &m.Key, &m.Value); err != nil {
			return nil, wrap(err)
		}
		m.From = record.Kind(from)
		out = append(out, m)
	}
	return out, wrap(rows.Err())
}

// --- findings ---

func (s *Dir) UpsertFinding(ctx context.Context, f Finding) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO findings(id, "check", key, severity, summary, first_seen, last_seen, last_changed, status, reported_at, snooze_until, fingerprint, data, suppressed_severity, evidence, settled_evidence, settled_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT("check", key) DO UPDATE SET severity=excluded.severity, summary=excluded.summary, first_seen=excluded.first_seen, last_seen=excluded.last_seen,
		  last_changed=excluded.last_changed, status=excluded.status, reported_at=excluded.reported_at, snooze_until=excluded.snooze_until, fingerprint=excluded.fingerprint, data=excluded.data,
		  suppressed_severity=excluded.suppressed_severity, evidence=excluded.evidence, settled_evidence=excluded.settled_evidence, settled_at=excluded.settled_at`,
		f.ID, f.Check, f.Key, f.Severity, f.Summary, fmtTime(f.FirstSeen), fmtTime(f.LastSeen), fmtTime(f.LastChanged), f.Status, nullableTime(f.ReportedAt), nullableTime(f.SnoozeUntil), f.Fingerprint, toJSON(f.Data), f.SuppressedSeverity,
		f.Evidence, f.SettledEvidence, nullableTime(f.SettledAt))
	return wrap(err)
}

func (s *Dir) MarkReported(ctx context.Context, ids []string, at time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	args := []any{fmtTime(at)}
	for _, id := range ids {
		args = append(args, id)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE findings SET reported_at=? WHERE id IN (`+placeholders(len(ids))+`)`, args...) // #nosec G202 -- 結合するのは定数と placeholders() の ? だけ。値はすべて束縛する
	return wrap(err)
}

func (s *Dir) Finding(ctx context.Context, id string) (*Finding, error) {
	fs, err := s.queryFindings(ctx, ` AND id = ?`, []any{id})
	if err != nil || len(fs) == 0 {
		return nil, err
	}
	return &fs[0], nil
}

func (s *Dir) SetFindingStatus(ctx context.Context, id, status string, snoozeUntil, at time.Time, act Action) error {
	return s.SetFindingStatuses(ctx, []StatusUpdate{{ID: id, Status: status, SnoozeUntil: snoozeUntil, At: at, Action: act}})
}

// SetFindingEvidence は証拠と片付け済みの証拠を 1 つのトランザクションで書き直す (ADR 0103 の 9 節)。
func (s *Dir) SetFindingEvidence(ctx context.Context, ups []EvidenceUpdate) error {
	if len(ups) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	for _, u := range ups {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET evidence=?, settled_evidence=?, settled_at=? WHERE id=?`, u.Evidence, u.SettledEvidence, nullableTime(u.SettledAt), u.ID); err != nil {
			return wrap(err)
		}
	}
	return wrap(tx.Commit())
}

// SetFindingStatuses は複数の finding の状態を 1 つのトランザクションで変える。1 件でも失敗したら何も変えない。
// 同じ ID を 2 回含めない (操作の前の状態は、トランザクションの前に読んだもの)。
func (s *Dir) SetFindingStatuses(ctx context.Context, ups []StatusUpdate) error {
	before := make([]*Finding, len(ups))
	seen := map[string]bool{}
	for i, u := range ups {
		if seen[u.ID] {
			return fmt.Errorf("store: finding %q appears twice", u.ID)
		}
		seen[u.ID] = true
		f, err := s.Finding(ctx, u.ID)
		if err != nil {
			return err
		}
		if f == nil {
			return fmt.Errorf("store: finding %q not found", u.ID)
		}
		before[i] = f
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	for i, u := range ups {
		if err := setFindingStatus(ctx, tx, *before[i], u); err != nil {
			return err
		}
	}
	return wrap(tx.Commit())
}

func setFindingStatus(ctx context.Context, tx *sql.Tx, f Finding, u StatusUpdate) error {
	id, status, snoozeUntil, at, act := u.ID, u.Status, u.SnoozeUntil, u.At, u.Action
	if status != FindingSnoozed {
		snoozeUntil = time.Time{}
	}
	suppressed := ""
	if status == FindingAcked || status == FindingSnoozed {
		suppressed = f.Severity
	}
	// 決定 (ADR 0103 の 2・3 節): resolve / snooze はその時点の証拠の和を片付け済みの証拠として覚える。ほかは空にする
	settled, settledAt := "", time.Time{}
	if status == FindingResolved || status == FindingSnoozed {
		settled, settledAt = f.Evidence, at
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status=?, snooze_until=?, last_changed=?, suppressed_severity=?, settled_evidence=?, settled_at=? WHERE id=?`,
		status, nullableTime(snoozeUntil), fmtTime(at), suppressed, settled, nullableTime(settledAt), id); err != nil {
		return wrap(err)
	}
	if status == FindingResolved && f.Status != FindingResolved {
		if err := addFindingEvent(ctx, tx, FindingEvent{FindingID: f.ID, Check: f.Check, Key: f.Key, Class: FindingResolved, Severity: f.Severity, Summary: f.Summary, At: at, Data: f.Data}); err != nil {
			return err
		}
	}
	if act.Name != "" {
		forced := 0
		if act.Forced {
			forced = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_actions(finding_id, "check", key, action, "by", reason, forced, severity, status_before, snooze_until, at, evidence, summary) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			f.ID, f.Check, f.Key, act.Name, act.By, act.Reason, forced, f.Severity, f.Status, nullableTime(snoozeUntil), fmtTime(at), f.Evidence, f.Summary); err != nil {
			return wrap(err)
		}
	}
	return nil
}

const findingActionCols = `seq, finding_id, "check", key, action, "by", reason, forced, severity, status_before, snooze_until, at, evidence, summary`

// FindingActions は 1 つの finding の操作の記録を古い順に返す。
func (s *Dir) FindingActions(ctx context.Context, findingID string) ([]FindingAction, error) {
	return s.queryFindingActions(ctx, `SELECT `+findingActionCols+` FROM finding_actions WHERE finding_id = ? ORDER BY seq`, findingID)
}

// LastFindingActions は finding ごとの最後の操作を返す (記録の無い finding は含まない)。
func (s *Dir) LastFindingActions(ctx context.Context) (map[string]FindingAction, error) {
	as, err := s.queryFindingActions(ctx, `SELECT `+findingActionCols+` FROM finding_actions WHERE seq IN (SELECT MAX(seq) FROM finding_actions GROUP BY finding_id)`)
	if err != nil {
		return nil, err
	}
	out := make(map[string]FindingAction, len(as))
	for _, a := range as {
		out[a.FindingID] = a
	}
	return out, nil
}

func (s *Dir) queryFindingActions(ctx context.Context, q string, args ...any) ([]FindingAction, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []FindingAction
	for rows.Next() {
		var a FindingAction
		var forced int
		var until sql.NullString
		var at string
		if err := rows.Scan(&a.Seq, &a.FindingID, &a.Check, &a.Key, &a.Action, &a.By, &a.Reason, &forced, &a.Severity, &a.StatusBefore, &until, &at, &a.Evidence, &a.Summary); err != nil {
			return nil, wrap(err)
		}
		a.Forced, a.At = forced != 0, parseTime(at)
		if until.Valid {
			a.SnoozeUntil = parseTime(until.String)
		}
		out = append(out, a)
	}
	return out, wrap(rows.Err())
}

// --- snapshot ---

func (s *Dir) ReplaceSnapshot(ctx context.Context, kind record.Kind, source string, items []record.SnapshotItem, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM snapshot_items WHERE kind=? AND source=?`, string(kind), source); err != nil {
		return wrap(err)
	}
	for _, it := range items {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO snapshot_items(kind, source, key, data, collected_at) VALUES (?,?,?,?,?)`,
			string(kind), source, it.Key, toJSON(it.Data), fmtTime(at)); err != nil {
			return wrap(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return wrap(err)
	}
	// 置き換えたことを raw に残す (0 件の置き換えと、失敗した収集の項目を rebuild が見分ける。ADR 0033)
	return s.AppendRaw(ctx, source, record.SnapshotReplaced{SnapshotKind: kind, Source: source, Time: at, Count: len(items)})
}

func (s *Dir) Snapshot(ctx context.Context, kind record.Kind) ([]record.SnapshotItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, key, data, collected_at FROM snapshot_items WHERE kind=? ORDER BY source, key`, string(kind))
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []record.SnapshotItem
	for rows.Next() {
		it := record.SnapshotItem{Kind: kind}
		var data, at string
		if err := rows.Scan(&it.Source, &it.Key, &data, &at); err != nil {
			return nil, wrap(err)
		}
		it.Data, it.Time = fromJSON(data), parseTime(at)
		out = append(out, it)
	}
	return out, wrap(rows.Err())
}

// --- finding_events / 期間集計 ---

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func addFindingEvent(ctx context.Context, db execer, e FindingEvent) error {
	_, err := db.ExecContext(ctx, `INSERT INTO finding_events(finding_id, "check", key, class, severity, summary, at, run_id, profile, data) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		e.FindingID, e.Check, e.Key, e.Class, e.Severity, e.Summary, fmtTime(e.At), e.RunID, e.Profile, toJSON(e.Data))
	return wrap(err)
}

func (s *Dir) AddFindingEvents(ctx context.Context, evs []FindingEvent) error {
	if len(evs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	for _, e := range evs {
		if err := addFindingEvent(ctx, tx, e); err != nil {
			return err
		}
	}
	return wrap(tx.Commit())
}

func (s *Dir) FindingEvents(ctx context.Context, from, to time.Time) ([]FindingEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT finding_id, "check", key, class, severity, summary, at, run_id, profile, data FROM finding_events
		WHERE at >= ? AND at < ? ORDER BY at, seq`, fmtTime(from), fmtTime(to))
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []FindingEvent
	for rows.Next() {
		var e FindingEvent
		var at, data string
		if err := rows.Scan(&e.FindingID, &e.Check, &e.Key, &e.Class, &e.Severity, &e.Summary, &at, &e.RunID, &e.Profile, &data); err != nil {
			return nil, wrap(err)
		}
		e.At, e.Data = parseTime(at), fromJSON(data)
		out = append(out, e)
	}
	return out, wrap(rows.Err())
}

func (s *Dir) Runs(ctx context.Context, from, to time.Time) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, profile, window_from, window_to, started_at, COALESCE(finished_at,''), status, stats FROM runs
		WHERE started_at >= ? AND started_at < ? ORDER BY started_at, id`, fmtTime(from), fmtTime(to))
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		var r Run
		var wf, wt, started, finished, stats string
		if err := rows.Scan(&r.ID, &r.Profile, &wf, &wt, &started, &finished, &r.Status, &stats); err != nil {
			return nil, wrap(err)
		}
		r.WindowFrom, r.WindowTo, r.StartedAt, r.FinishedAt = parseTime(wf), parseTime(wt), parseTime(started), parseTime(finished)
		r.Stats = fromJSON(stats)
		out = append(out, r)
	}
	return out, wrap(rows.Err())
}

func (s *Dir) HistorySince(ctx context.Context) (time.Time, error) {
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key='history_since'`).Scan(&v); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, nil
		}
		return time.Time{}, wrap(err)
	}
	return parseTime(v), nil
}

func (s *Dir) Findings(ctx context.Context, check string, statuses []string) ([]Finding, error) {
	var where string
	var args []any
	if check != "" {
		where += ` AND "check" = ?`
		args = append(args, check)
	}
	if len(statuses) > 0 {
		where += ` AND status IN (` + placeholders(len(statuses)) + `)`
		for _, st := range statuses {
			args = append(args, st)
		}
	}
	return s.queryFindings(ctx, where, args)
}

func (s *Dir) queryFindings(ctx context.Context, where string, args []any) ([]Finding, error) {
	q := `SELECT id, "check", key, severity, summary, first_seen, last_seen, last_changed, status, COALESCE(reported_at,''), COALESCE(snooze_until,''), fingerprint, data, suppressed_severity, evidence, settled_evidence, COALESCE(settled_at,'') FROM findings WHERE 1=1` + where + ` ORDER BY "check", key` // #nosec G202 -- where は内部で組み立てた定数と ? だけ。値はすべて束縛する
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		var first, last, changed, reported, snooze, data, settledAt string
		if err := rows.Scan(&f.ID, &f.Check, &f.Key, &f.Severity, &f.Summary, &first, &last, &changed, &f.Status, &reported, &snooze, &f.Fingerprint, &data, &f.SuppressedSeverity,
			&f.Evidence, &f.SettledEvidence, &settledAt); err != nil {
			return nil, wrap(err)
		}
		f.SettledAt = parseTime(settledAt)
		f.FirstSeen, f.LastSeen, f.LastChanged, f.ReportedAt, f.SnoozeUntil = parseTime(first), parseTime(last), parseTime(changed), parseTime(reported), parseTime(snooze)
		f.Data = fromJSON(data)
		out = append(out, f)
	}
	return out, wrap(rows.Err())
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("store: %w", err)
}

// ReplaceIPListDay は (source, date) の一覧の行を rows で丸ごと置き換える (ADR 0069。作り直しで二重に数えない)。
// keepFrom (YYYY-MM-DD) が空でなければ、それより前の日の行を全部のソースについて消す (保持の期間)。
func (s *Dir) ReplaceIPListDay(ctx context.Context, source, date string, rows []IPListRow, keepFrom string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_list_days WHERE date = ? AND source = ?`, date, source); err != nil {
		return wrap(err)
	}
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ip_list_days(date, source, reason, ip, count) VALUES (?,?,?,?,?)
			ON CONFLICT(date, source, reason, ip) DO UPDATE SET count=excluded.count`, date, source, r.Reason, r.IP, r.Count); err != nil {
			return wrap(err)
		}
	}
	if keepFrom != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ip_list_days WHERE date < ?`, keepFrom); err != nil {
			return wrap(err)
		}
	}
	return wrap(tx.Commit())
}

// IPListDays は date が [from, to] の一覧の行を (date, source, reason, ip) の順に返す。空の from / to は条件にしない。
func (s *Dir) IPListDays(ctx context.Context, from, to string) ([]IPListRow, error) {
	q, args := `SELECT date, source, reason, ip, count FROM ip_list_days WHERE 1=1`, []any{}
	if from != "" {
		q += ` AND date >= ?`
		args = append(args, from)
	}
	if to != "" {
		q += ` AND date <= ?`
		args = append(args, to)
	}
	res, err := s.db.QueryContext(ctx, q+` ORDER BY date, source, reason, ip`, args...) // #nosec G202 -- 結合するのは定数だけ。値はすべて束縛する
	if err != nil {
		return nil, wrap(err)
	}
	defer res.Close()
	var out []IPListRow
	for res.Next() {
		var r IPListRow
		if err := res.Scan(&r.Date, &r.Source, &r.Reason, &r.IP, &r.Count); err != nil {
			return nil, wrap(err)
		}
		out = append(out, r)
	}
	return out, wrap(res.Err())
}

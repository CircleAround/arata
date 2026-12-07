package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"
)

// suspensionID は suspension_open に置く対象の ID の形 (ADR 0052 の値の規則)。ログ由来の値なので、ストアでも確かめ直す。
var suspensionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// suspensionByKinds は書く凍結の種類 (Go の側で other に寄せてから渡す)。
var suspensionByKinds = map[string]bool{"admin": true, "api_key": true, "system": true, "other": true}

// metaSuspensionSince は、ソースごとの suspension_open の始まりの日の meta の key の接頭辞。
const metaSuspensionSince = "suspension_open_since:"

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// ApplySuspensions は Store の説明のとおり。1 つのトランザクションで読み書きする。
//
// 決定 (ADR 0106 の 2 節の追記): 行は消さずに最後の lock と最後の release の時刻を持ち、開いているかは「最後の lock が最後の release より後」で決める。
// 時刻は大きい方を残すだけなので、同じ日の作り直し (時ごとの回) でも、読み残した前の日を後から当てても、結果は変わらない。
// 始まりの時刻 (locked_at) は、閉じていた (または無い) 行が開くときだけ決める: その日の最初の lock が最後の release より後ならそれ、
// でなければ最後の lock (同じ日に lock → release → lock)。開いたままの凍結の lock は始まりの時刻と種類を変えない。
func (s *Dir) ApplySuspensions(ctx context.Context, source, date string, evs []SuspensionEvent, keepFrom time.Time) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, wrap(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)`, metaSuspensionSince+source, date); err != nil {
		return 0, wrap(err)
	}
	for _, e := range evs {
		lockFirst, lockLast, rel := unixOrZero(e.LockFirst), unixOrZero(e.LockLast), unixOrZero(e.ReleaseLast)
		if !suspensionID.MatchString(e.ID) || !suspensionByKinds[e.ByKind] || lockLast == 0 && rel == 0 {
			continue
		}
		var kind string
		var lockedAt, oldLock, oldRel int64
		err := tx.QueryRowContext(ctx, `SELECT by_kind, locked_at, last_lock, last_release FROM suspension_open WHERE source = ? AND id = ?`, source, e.ID).
			Scan(&kind, &lockedAt, &oldLock, &oldRel)
		found := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, wrap(err)
		}
		newLock, newRel := max(oldLock, lockLast), max(oldRel, rel)
		wasOpen, nowOpen := found && oldLock > oldRel, newLock > newRel
		if !found && !nowOpen {
			continue // 表を作る前の凍結の解除 (開いていた記録が無い)
		}
		if nowOpen && !wasOpen {
			kind, lockedAt = e.ByKind, lockLast
			if lockFirst > newRel {
				lockedAt = lockFirst
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO suspension_open(source, id, by_kind, locked_at, last_lock, last_release) VALUES (?,?,?,?,?,?)
			ON CONFLICT(source, id) DO UPDATE SET by_kind = excluded.by_kind, locked_at = excluded.locked_at, last_lock = excluded.last_lock, last_release = excluded.last_release`,
			source, e.ID, kind, lockedAt, newLock, newRel); err != nil {
			return 0, wrap(err)
		}
	}
	dropped := 0
	if !keepFrom.IsZero() {
		k := keepFrom.Unix()
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM suspension_open WHERE source = ? AND MAX(last_lock, last_release) < ? AND last_lock > last_release`, source, k).Scan(&dropped); err != nil {
			return 0, wrap(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM suspension_open WHERE source = ? AND MAX(last_lock, last_release) < ?`, source, k); err != nil {
			return 0, wrap(err)
		}
	}
	return dropped, wrap(tx.Commit())
}

// OpenSuspensions は Store の説明のとおり。
func (s *Dir) OpenSuspensions(ctx context.Context, source string) ([]SuspensionOpen, string, error) {
	var since string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaSuspensionSince+source).Scan(&since)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", wrap(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, by_kind, locked_at FROM suspension_open WHERE source = ? AND last_lock > last_release ORDER BY id`, source)
	if err != nil {
		return nil, "", wrap(err)
	}
	defer rows.Close()
	var out []SuspensionOpen
	for rows.Next() {
		r := SuspensionOpen{Source: source}
		var lockedAt int64
		if err := rows.Scan(&r.ID, &r.ByKind, &lockedAt); err != nil {
			return nil, "", wrap(err)
		}
		r.LockedAt = time.Unix(lockedAt, 0).UTC()
		out = append(out, r)
	}
	return out, since, wrap(rows.Err())
}

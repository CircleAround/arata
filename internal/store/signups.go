package store

import (
	"context"
	"database/sql"
	"errors"
)

// metaSignupsSince は、ソースごとの user_signups の始まりの日の meta の key の接頭辞。
const metaSignupsSince = "user_signups_since:"

// TouchSignups は Store の説明のとおり。1 つのトランザクションで読み書きする。
//
// 決定 (ADR 0163 の決定の直し、#406): user_last_seen に登録の日を入れない。入れると、user_inactive_access の休眠 (D) だけでなく
// 認証の行なしの復帰 (N) と user_multi_source の重さも変わり、1 度も使われない ID の行が retention.user_last_seen の間残る。
func (s *Dir) TouchSignups(ctx context.Context, source, date string, created, lookup []string, keepFrom string) (map[string]string, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", wrap(err)
	}
	defer tx.Rollback()
	key := metaSignupsSince + source
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)`, key, date); err != nil {
		return nil, "", wrap(err)
	}
	for _, u := range created {
		if m := lastSeenKey.FindStringSubmatch(u); m != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_signups(source, kind, id, date) VALUES (?,?,?,?)
				ON CONFLICT(source, kind, id) DO UPDATE SET date = MIN(date, excluded.date)`, source, m[1], m[2], date); err != nil {
				return nil, "", wrap(err)
			}
		}
	}
	if keepFrom != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_signups WHERE source = ? AND date < ?`, source, keepFrom); err != nil {
			return nil, "", wrap(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE meta SET value = MAX(value, ?) WHERE key = ?`, keepFrom, key); err != nil {
			return nil, "", wrap(err)
		}
	}
	var since string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&since); err != nil {
		return nil, "", wrap(err)
	}
	out := map[string]string{}
	for _, u := range lookup {
		m := lastSeenKey.FindStringSubmatch(u)
		if m == nil {
			continue
		}
		var d string
		switch err := tx.QueryRowContext(ctx, `SELECT date FROM user_signups WHERE source = ? AND kind = ? AND id = ?`, source, m[1], m[2]).Scan(&d); {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return nil, "", wrap(err)
		default:
			out[u] = d
		}
	}
	return out, since, wrap(tx.Commit())
}

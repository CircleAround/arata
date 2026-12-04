package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
)

// lastSeenKey は user_last_seen に置く利用者の key の形 (<種類>:<ID>。ADR 0052 の値の規則)。ログ由来の値なので、ストアでも確かめ直す。
var lastSeenKey = regexp.MustCompile(`^([a-z_]{1,32}):([A-Za-z0-9_-]{1,64})$`)

// metaLastSeenSince は、ソースごとの user_last_seen の始まりの日の meta の key の接頭辞。
const metaLastSeenSince = "user_last_seen_since:"

// TouchUsers は Store の説明のとおり。1 つのトランザクションで読み書きする。
//
// 決定 (ADR 0098 の 4 節の「評価の順」): 時ごとに「前の状態で判定する → last_date を進める」。同じ日の 2 つ目の時でも同じ値を返すように、
// last_date の前の活動の日を prev_date に持つ。読み残した前の日を後で読んだときは、last_date を戻さず、date より前と分かる日が無ければ "?" を返す
// (休眠と取り違えない向き)。
func (s *Dir) TouchUsers(ctx context.Context, source, date string, users []string, keepFrom string) (map[string]string, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", wrap(err)
	}
	defer tx.Rollback()
	key := metaLastSeenSince + source
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)`, key, date); err != nil {
		return nil, "", wrap(err)
	}
	var since string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&since); err != nil {
		return nil, "", wrap(err)
	}
	prev := map[string]string{}
	for _, u := range users {
		m := lastSeenKey.FindStringSubmatch(u)
		if m == nil {
			continue
		}
		if _, done := prev[u]; done {
			continue
		}
		kind, id := m[1], m[2]
		var first, last, before string
		err := tx.QueryRowContext(ctx, `SELECT first_date, last_date, prev_date FROM user_last_seen WHERE source = ? AND kind = ? AND id = ?`, source, kind, id).Scan(&first, &last, &before)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			prev[u] = ""
			_, err = tx.ExecContext(ctx, `INSERT INTO user_last_seen(source, kind, id, first_date, last_date, prev_date) VALUES (?,?,?,?,?,'')`, source, kind, id, date, date)
		case err != nil:
		case last == date:
			prev[u] = before
		case last < date:
			prev[u] = last
			_, err = tx.ExecContext(ctx, `UPDATE user_last_seen SET prev_date = last_date, last_date = ? WHERE source = ? AND kind = ? AND id = ?`, date, source, kind, id)
		default: // date < last (読み残した前の日)
			prev[u] = "?"
			if before != "" && before < date {
				prev[u] = before
			}
			if date < first {
				_, err = tx.ExecContext(ctx, `UPDATE user_last_seen SET first_date = ? WHERE source = ? AND kind = ? AND id = ?`, date, source, kind, id)
			}
		}
		if err != nil {
			return nil, "", wrap(err)
		}
	}
	if keepFrom = strings.TrimSpace(keepFrom); keepFrom != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_last_seen WHERE source = ? AND last_date < ?`, source, keepFrom); err != nil {
			return nil, "", wrap(err)
		}
	}
	return prev, since, wrap(tx.Commit())
}

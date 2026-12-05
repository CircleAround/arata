package store

import (
	"context"
	"net/netip"
)

// ReplaceIPUserDay は Store の説明のとおり。1 つのトランザクションで置き換える (作り直しで二重に数えない)。
//
// 決定 (ADR 0099 の 7 節): IP は正規の形 (IPv4 を写した IPv6 は IPv4 に戻した形) だけを書く。ログ由来の値なので、ストアでも確かめ直す。
func (s *Dir) ReplaceIPUserDay(ctx context.Context, source, date string, rows []IPUserRow, keepFrom string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_user_days WHERE date = ? AND source = ?`, date, source); err != nil {
		return wrap(err)
	}
	for _, r := range rows {
		a, err := netip.ParseAddr(r.IP)
		if err != nil || r.Users < 0 || a.Zone() != "" || a.Is4In6() || a.String() != r.IP {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO ip_user_days(date, source, ip, users) VALUES (?,?,?,?)
			ON CONFLICT(date, source, ip) DO UPDATE SET users=excluded.users`, date, source, r.IP, r.Users); err != nil {
			return wrap(err)
		}
	}
	if keepFrom != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ip_user_days WHERE date < ?`, keepFrom); err != nil {
			return wrap(err)
		}
	}
	return wrap(tx.Commit())
}

// IPUserDays は date が [from, to] の行を (date, source, ip) の順に返す。空の from / to は条件にしない。
func (s *Dir) IPUserDays(ctx context.Context, from, to string) ([]IPUserRow, error) {
	q, args := `SELECT date, source, ip, users FROM ip_user_days WHERE 1=1`, []any{}
	if from != "" {
		q += ` AND date >= ?`
		args = append(args, from)
	}
	if to != "" {
		q += ` AND date <= ?`
		args = append(args, to)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY date, source, ip`, args...)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []IPUserRow
	for rows.Next() {
		var r IPUserRow
		if err := rows.Scan(&r.Date, &r.Source, &r.IP, &r.Users); err != nil {
			return nil, wrap(err)
		}
		out = append(out, r)
	}
	return out, wrap(rows.Err())
}

package store

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// MaxMultiWindows は利用者 1 人・1 日に持てる窓の数 (IP ごとの窓の番号を 1 つの整数のビットで持つ)。
const MaxMultiWindows = 48

// MultiWindowUser は利用者 1 人の、ある日の 60 分の窓と、窓ごとの IP (user_multi_source の組織と国の判定の材料。ADR 0129 の 3 節)。
type MultiWindowUser struct {
	Date, Source string
	User         string // <kind>:<id>
	// Starts は窓の始点 (番号の順)。
	Starts []time.Time
	IPs    []MultiWindowIP // IP の順
	// Cut は、上限を超えて窓か IP の全部は残せなかった印。
	Cut bool
}

// MultiWindowIP は IP 1 つと、その IP がいた窓の番号のビット (0 番目が Starts[0])。IP は正規の形 (netip.Addr.String())。
type MultiWindowIP struct {
	IP      string
	Windows uint64
}

// ReplaceMultiWindows は Store の説明のとおり。1 つのトランザクションで置き換える。
//
// 決定 (ADR 0129 の 3 節): 利用者と IP の組は要る長さだけ持つ。日の値 (metrics) にも raw にも書かず、keepFrom より前の日は書くときに消す。
// 形に合わない IP・窓の番号は書かず、その利用者に Cut を立てる (欠けた材料で軽くしない)。
func (s *Dir) ReplaceMultiWindows(ctx context.Context, source, date string, users []MultiWindowUser, keepFrom string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{`DELETE FROM multi_source_windows WHERE date = ? AND source = ?`, `DELETE FROM multi_source_window_ips WHERE date = ? AND source = ?`} {
		if _, err := tx.ExecContext(ctx, q, date, source); err != nil {
			return wrap(err)
		}
	}
	for _, u := range users {
		cut := u.Cut
		starts := u.Starts
		if len(starts) > MaxMultiWindows {
			starts, cut = starts[:MaxMultiWindows], true
		}
		all := uint64(1)<<len(starts) - 1
		for _, ip := range u.IPs {
			a, err := netip.ParseAddr(ip.IP)
			if err != nil || a.Zone() != "" || a.Is4In6() || a.String() != ip.IP || ip.Windows&^all != 0 || ip.Windows == 0 {
				cut = true
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO multi_source_window_ips(date, source, user, ip, windows) VALUES (?,?,?,?,?)`,
				date, source, u.User, ip.IP, int64(ip.Windows)); err != nil { // #nosec G115 -- 窓は 48 まで (上で確かめた)
				return wrap(err)
			}
		}
		parts := make([]string, len(starts))
		for i, t := range starts {
			parts[i] = strconv.FormatInt(t.Unix(), 10)
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO multi_source_windows(date, source, user, starts, cut) VALUES (?,?,?,?,?)`,
			date, source, u.User, strings.Join(parts, ","), cut); err != nil {
			return wrap(err)
		}
	}
	if keepFrom != "" {
		for _, q := range []string{`DELETE FROM multi_source_windows WHERE date < ?`, `DELETE FROM multi_source_window_ips WHERE date < ?`} {
			if _, err := tx.ExecContext(ctx, q, keepFrom); err != nil {
				return wrap(err)
			}
		}
	}
	return wrap(tx.Commit())
}

// ClearMultiWindows は窓の表を空にする (組織と国の判定をどのプロファイルも使わないとき)。
func (s *Dir) ClearMultiWindows(ctx context.Context) error {
	for _, q := range []string{`DELETE FROM multi_source_windows`, `DELETE FROM multi_source_window_ips`} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return wrap(err)
		}
	}
	return nil
}

// MultiWindows は date が [from, to] の行を (date, source, user) の順に返す。空の from / to は条件にしない。読めない始点があれば Cut を立てる。
func (s *Dir) MultiWindows(ctx context.Context, from, to string) ([]MultiWindowUser, error) {
	where, args := ` WHERE 1=1`, []any{}
	if from != "" {
		where += ` AND date >= ?`
		args = append(args, from)
	}
	if to != "" {
		where += ` AND date <= ?`
		args = append(args, to)
	}
	type key struct{ date, source, user string }
	ips := map[key][]MultiWindowIP{}
	rows, err := s.db.QueryContext(ctx, `SELECT date, source, user, ip, windows FROM multi_source_window_ips`+where+` ORDER BY date, source, user, ip`, args...)
	if err != nil {
		return nil, wrap(err)
	}
	for rows.Next() {
		var k key
		var r MultiWindowIP
		var w int64
		if err := rows.Scan(&k.date, &k.source, &k.user, &r.IP, &w); err != nil {
			rows.Close()
			return nil, wrap(err)
		}
		r.Windows = uint64(max(w, 0)) // #nosec G115 -- 負は 0 にした
		ips[k] = append(ips[k], r)
	}
	if err := rows.Close(); err != nil {
		return nil, wrap(err)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap(err)
	}
	rows, err = s.db.QueryContext(ctx, `SELECT date, source, user, starts, cut FROM multi_source_windows`+where+` ORDER BY date, source, user`, args...)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	var out []MultiWindowUser
	for rows.Next() {
		var u MultiWindowUser
		var starts string
		if err := rows.Scan(&u.Date, &u.Source, &u.User, &starts, &u.Cut); err != nil {
			return nil, wrap(err)
		}
		for _, p := range strings.Split(starts, ",") {
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil {
				u.Cut = true
				break
			}
			u.Starts = append(u.Starts, time.Unix(n, 0).UTC())
		}
		u.IPs = ips[key{u.Date, u.Source, u.User}]
		out = append(out, u)
	}
	return out, wrap(rows.Err())
}

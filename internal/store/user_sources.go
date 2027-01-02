package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"regexp"
	"sort"
	"strconv"
)

// いつもの送り元の表 (user_sources。schema 17。ADR 0163 の 2 節)。
//
// 決定:
//   - 行は (ソース, 利用者, 会社, 端末の形)。端末の形が空の行は、会社の単位の行 (ログイン中の要求とログインの両方で進む)。端末の形のある行はログインだけが作る。IP は持たない
//   - 時刻は UNIX 秒。first_seen = 0 は「まだ、いつものと数える始まりが無い」
//   - clean_from は「止め」。UserSourceHeld の間は、ログイン中の要求では first_seen を作らない (login_followup が指摘にしたログインの会社)。
//     指摘にならないログインが外すと、その時刻が入り、それより前の要求では first_seen を早めない (部品を読み直しても戻らない)
//   - 収集 (TouchUserSources) は min / max でしか動かさない。同じ時を何度読んでも、順を入れ替えて読んでも同じ行になる
//   - チェックの結果 (PutUserSources) は行を丸ごと置き換える。決まりは checks.LoginFollowup が持つ (時刻の順に通して決める)
//   - 最後に見てから Retention を過ぎた行は、次に見た時から数え直し、掃除は全部のソースについて行う (設定から外したソースの分も残さない)
//   - 利用者ごとの行は MaxPerUser まで。超えたら最後に見たのが古い行から消し、消した印 (会社 UserSourceEvicted) を残す。
//     印のある利用者の、表に無い会社は「初めて」と言わない (分からない)。印は上限に数えず、最後に消してから Retention で消える
type UserSource struct {
	Source, User, Org, Device string
	FirstSeen, LastSeen       int64
	CleanFrom                 int64
}

// UserSourceSeen は、ログイン中の要求で見た (利用者, 会社) と、その最初と最後の時刻 (UNIX 秒)。
type UserSourceSeen struct {
	User, Org   string
	First, Last int64
}

// UserSourceOptions は書く時の決まり。Now は今 (UNIX 秒)、Retention は保持の期間 (秒)、MaxPerUser は利用者ごとの行の上限 (0 以下は上限なし)。
type UserSourceOptions struct {
	Now, Retention int64
	MaxPerUser     int
}

const (
	// UserSourceHeld は clean_from の「止めている」値。
	UserSourceHeld = int64(math.MaxInt64)
	// UserSourceEvicted は、利用者ごとの上限で行を消した印の行の会社。
	UserSourceEvicted = "*"

	metaUserSourcesSince = "user_sources_since:"
)

var (
	userSourceOrg    = regexp.MustCompile(`^[A-Za-z0-9:./_-]{1,64}$`)
	userSourceDevice = regexp.MustCompile(`^[a-f0-9]{0,32}$`)
)

// ValidUserSource は行の値の形を確かめる (ログ由来の値なので、ストアでも確かめ直す)。
func ValidUserSource(user, org, device string) bool {
	return lastSeenKey.MatchString(user) && (org == UserSourceEvicted && device == "" || userSourceOrg.MatchString(org)) && userSourceDevice.MatchString(device)
}

// UserSources は Store の説明のとおり。
func (s *Dir) UserSources(ctx context.Context, source string, users []string) ([]UserSource, int64, error) {
	var since int64
	var v string
	switch err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaUserSourcesSince+source).Scan(&v); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, 0, wrap(err)
	default:
		since, _ = strconv.ParseInt(v, 10, 64)
	}
	if len(users) == 0 {
		return nil, since, nil
	}
	stmt, err := s.db.PrepareContext(ctx, `SELECT org, device, first_seen, last_seen, clean_from FROM user_sources WHERE source = ? AND user = ? ORDER BY org, device`)
	if err != nil {
		return nil, 0, wrap(err)
	}
	defer stmt.Close()
	var out []UserSource
	done := map[string]bool{}
	for _, u := range users {
		if done[u] || !lastSeenKey.MatchString(u) {
			continue
		}
		done[u] = true
		rows, err := stmt.QueryContext(ctx, source, u)
		if err != nil {
			return nil, 0, wrap(err)
		}
		for rows.Next() {
			r := UserSource{Source: source, User: u}
			if err := rows.Scan(&r.Org, &r.Device, &r.FirstSeen, &r.LastSeen, &r.CleanFrom); err != nil {
				rows.Close()
				return nil, 0, wrap(err)
			}
			out = append(out, r)
		}
		if err := rows.Close(); err != nil {
			return nil, 0, wrap(err)
		}
	}
	return out, since, nil
}

func userSourceRow(ctx context.Context, tx *sql.Tx, source, user, org, device string) (UserSource, bool, error) {
	r := UserSource{Source: source, User: user, Org: org, Device: device}
	err := tx.QueryRowContext(ctx, `SELECT first_seen, last_seen, clean_from FROM user_sources WHERE source = ? AND user = ? AND org = ? AND device = ?`,
		source, user, org, device).Scan(&r.FirstSeen, &r.LastSeen, &r.CleanFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, wrap(err)
}

func putUserSource(ctx context.Context, tx *sql.Tx, r UserSource) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO user_sources(source, user, org, device, first_seen, last_seen, clean_from) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(source, user, org, device) DO UPDATE SET first_seen = excluded.first_seen, last_seen = excluded.last_seen, clean_from = excluded.clean_from`,
		r.Source, r.User, r.Org, r.Device, r.FirstSeen, r.LastSeen, r.CleanFrom)
	return wrap(err)
}

// TouchUserSources は Store の説明のとおり。1 つのトランザクションで読み書きする。
func (s *Dir) TouchUserSources(ctx context.Context, source string, seen []UserSourceSeen, o UserSourceOptions) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	users := map[string]bool{}
	since := int64(0)
	for _, x := range seen {
		if !ValidUserSource(x.User, x.Org, "") || x.Org == UserSourceEvicted || x.First <= 0 || x.Last < x.First {
			continue
		}
		if since == 0 || x.First < since {
			since = x.First
		}
		r, ok, err := userSourceRow(ctx, tx, source, x.User, x.Org, "")
		if err != nil {
			return err
		}
		switch {
		case ok && o.Retention > 0 && x.Last < r.FirstSeen-o.Retention && r.FirstSeen > 0:
			continue // 今の行より期限の分だけ古い要求 (数え直した後に古い部品を読んだ) は足さない
		case !ok || o.Retention > 0 && r.LastSeen < x.First-o.Retention:
			r.FirstSeen, r.LastSeen, r.CleanFrom = x.First, x.Last, 0 // 無い・期限を過ぎた行は、ここから数え直す
		default:
			if x.Last > r.LastSeen {
				r.LastSeen = x.Last
			}
			// 止めている間は作らない。外した後は、外した時刻より前へ早めない
			if from := max(x.First, r.CleanFrom); r.CleanFrom != UserSourceHeld && x.Last >= from && (r.FirstSeen == 0 || from < r.FirstSeen) {
				r.FirstSeen = from
			}
		}
		if err := putUserSource(ctx, tx, r); err != nil {
			return err
		}
		users[x.User] = true
	}
	if err := finishUserSources(ctx, tx, source, since, users, o); err != nil {
		return err
	}
	return wrap(tx.Commit())
}

// PutUserSources は Store の説明のとおり。
func (s *Dir) PutUserSources(ctx context.Context, rows []UserSource, o UserSourceOptions) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	bySource := map[string]map[string]bool{}
	since := map[string]int64{}
	for _, r := range rows {
		if !ValidUserSource(r.User, r.Org, r.Device) || r.Org == UserSourceEvicted || r.FirstSeen < 0 || r.LastSeen <= 0 || r.CleanFrom < 0 {
			continue
		}
		if err := putUserSource(ctx, tx, r); err != nil {
			return err
		}
		if bySource[r.Source] == nil {
			bySource[r.Source] = map[string]bool{}
		}
		bySource[r.Source][r.User] = true
		if since[r.Source] == 0 || r.LastSeen < since[r.Source] {
			since[r.Source] = r.LastSeen
		}
	}
	sources := make([]string, 0, len(bySource))
	for src := range bySource {
		sources = append(sources, src)
	}
	sort.Strings(sources)
	for _, src := range sources {
		if err := finishUserSources(ctx, tx, src, since[src], bySource[src], o); err != nil {
			return err
		}
	}
	if len(sources) == 0 {
		if err := finishUserSources(ctx, tx, "", 0, nil, o); err != nil {
			return err
		}
	}
	return wrap(tx.Commit())
}

// finishUserSources は表の始まりを残し、期限を過ぎた行を全部のソースから消し、書いた利用者の行を上限まで減らす。
func finishUserSources(ctx context.Context, tx *sql.Tx, source string, since int64, users map[string]bool, o UserSourceOptions) error {
	if since > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)`, metaUserSourcesSince+source, strconv.FormatInt(since, 10)); err != nil {
			return wrap(err)
		}
	}
	if o.Retention > 0 && o.Now > o.Retention {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sources WHERE last_seen < ?`, o.Now-o.Retention); err != nil {
			return wrap(err)
		}
	}
	if o.MaxPerUser <= 0 {
		return nil
	}
	names := make([]string, 0, len(users))
	for u := range users {
		names = append(names, u)
	}
	sort.Strings(names)
	for _, u := range names {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sources WHERE source = ? AND user = ? AND org <> ?`, source, u, UserSourceEvicted).Scan(&n); err != nil {
			return wrap(err)
		}
		if n <= o.MaxPerUser {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sources WHERE source = ?1 AND user = ?2 AND org <> ?3 AND (org, device) IN (
			SELECT org, device FROM user_sources WHERE source = ?1 AND user = ?2 AND org <> ?3 ORDER BY last_seen, org, device LIMIT ?4)`,
			source, u, UserSourceEvicted, n-o.MaxPerUser); err != nil {
			return wrap(err)
		}
		if err := putUserSource(ctx, tx, UserSource{Source: source, User: u, Org: UserSourceEvicted, LastSeen: o.Now}); err != nil {
			return err
		}
	}
	return nil
}

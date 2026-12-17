package store

import (
	"context"
	"errors"
	"strings"

	"github.com/CircleAround/arata/internal/record"
)

// ErrUserIPRaw は、利用者の ID と IP の組を持つ日の値を原本の JSONL に書こうとしたとき (ADR 0131。呼び出し側の誤り)。
var ErrUserIPRaw = errors.New("store: a user ID x IP metric must not be written to raw")

// metaUserIPLegacyTo は、schema 16 に上げたときの metrics の最後の日。この日までは「組が 0 件だった日」にも、移すときに記録の印を付ける
// (前の版は印を書かない)。初めから schema 16 のストアと、rebuild で作り直したストアには無い。
const metaUserIPLegacyTo = "user_ip_legacy_to"

// metaUserIPExpiredBefore は、組を期限で消した日の境 (これより前の日は消した。進むだけで戻らない)。
// 決定 (ADR 0131 の 4 節): 後で期限を延ばしても、これより前の日は metrics から写さず、印も付けない。版を上げた日のように両方の版が組を書いた日では、
// metrics に残る前の版の分だけが戻り、欠けたまま「記録した」ことになるため。
const metaUserIPExpiredBefore = "user_ip_expired_before"

// userIPKinds は組を持つ日の値の From。
const userIPKinds = `('` + string(record.KindHTTPUserActivity) + `','` + string(record.KindHTTPSignup) + `')`

// userIPNames は組を持つ日の値の名前の SQL の並び (定数だけ)。
var userIPNames = `('` + strings.Join(record.UserIPMetrics(), `','`) + `')`

// adoptUserIPs は、前の版が metrics に書いた組のうち date が keepFrom 以後のものを user_ip_metrics へ写す (ADR 0131)。src は元の表のスキーマの名前。
//
// 決定: 写すのは、記録の印が無い (日, ソース, From) だけで、ある行は書き換えない (更新済みの値を古い値に戻さない)。metrics の側は消さない。
// 一度期限で消した日 (metaUserIPExpiredBefore より前) も写さない。何度呼んでもよい。古い版に戻して書いた日も、印が無ければ次に写る。
func adoptUserIPs(ctx context.Context, db execer, src, keepFrom string) error {
	notExpired := ` AND m.date >= COALESCE((SELECT value FROM ` + src + `.meta WHERE key = '` + metaUserIPExpiredBefore + `'), '')`
	noMark := ` AND NOT EXISTS (SELECT 1 FROM main.user_ip_metrics AS r WHERE r.date = m.date AND r.source = m.source AND r."from" = m."from" AND r.metric = '` + record.MetricUserIPRecorded + `')`
	for _, q := range []string{
		`INSERT OR IGNORE INTO main.user_ip_metrics(date, source, "from", metric, key, value)
			SELECT m.date, m.source, m."from", m.metric, m.key, m.value FROM ` + src + `.metrics AS m WHERE m.metric IN ` + userIPNames + ` AND m.date >= ?1` + notExpired + noMark,
		// 写した日の印。schema を上げる前の日には、組が 0 件でも付ける
		`INSERT OR IGNORE INTO main.user_ip_metrics(date, source, "from", metric, key, value)
			SELECT DISTINCT m.date, m.source, m."from", '` + record.MetricUserIPRecorded + `', '', 1 FROM ` + src + `.metrics AS m
			WHERE m.date >= ?1 AND m."from" IN ` + userIPKinds + ` AND (m.metric IN ` + userIPNames + `
				OR m.date <= COALESCE((SELECT value FROM ` + src + `.meta WHERE key = '` + metaUserIPLegacyTo + `'), ''))` + notExpired,
	} {
		if _, err := db.ExecContext(ctx, q, keepFrom); err != nil {
			return wrap(err)
		}
	}
	return nil
}

// expireUserIPs は keepFrom より前の日の組を消し、消した日の境を meta に残す。
func expireUserIPs(ctx context.Context, db execer, keepFrom string) error {
	if _, err := db.ExecContext(ctx, `DELETE FROM main.user_ip_metrics WHERE date < ?`, keepFrom); err != nil {
		return wrap(err)
	}
	_, err := db.ExecContext(ctx, `INSERT INTO main.meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = MAX(value, excluded.value)`, metaUserIPExpiredBefore, keepFrom)
	return wrap(err)
}

// PrepareUserIPs は Store の説明のとおり。1 つのトランザクションで写して消す。
func (s *Dir) PrepareUserIPs(ctx context.Context, k UserIPKeep) error {
	if k.From == "" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := adoptUserIPs(ctx, tx, "main", k.From); err != nil {
		return err
	}
	if err := expireUserIPs(ctx, tx, k.From); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM multi_source_windows WHERE date < ?`, `DELETE FROM multi_source_window_ips WHERE date < ?`} {
		if _, err := tx.ExecContext(ctx, q, k.From); err != nil {
			return wrap(err)
		}
	}
	if k.PartsFrom != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM metric_parts WHERE query = ? AND date < ?`, k.PartsQuery, k.PartsFrom); err != nil {
			return wrap(err)
		}
	}
	return wrap(tx.Commit())
}

// upsertUserIP は組を持つ日の値の行を置き換える。
func upsertUserIP(ctx context.Context, db execer, m record.Metric) error {
	if m.Hour != "" {
		return errors.New("store: " + m.Metric + " has no hourly rows")
	}
	_, err := db.ExecContext(ctx, `INSERT INTO user_ip_metrics(date, source, "from", metric, key, value) VALUES (?,?,?,?,?,?)
		ON CONFLICT(date, source, metric, "from", key) DO UPDATE SET value=excluded.value`,
		m.Date, m.Source, string(m.From), m.Metric, m.Key, m.Value)
	return wrap(err)
}

// userIPMetrics は組を持つ日の値を Metrics と同じ順 (date, source, key) で返す。
func (s *Dir) userIPMetrics(ctx context.Context, f MetricFilter) ([]record.Metric, error) {
	q := `SELECT date, source, "from", metric, key, value FROM user_ip_metrics WHERE metric = ? AND (? = '' OR date >= ?) AND (? = '' OR date <= ?)`
	args := []any{f.Metric, f.From, f.From, f.To, f.To}
	if len(f.Sources) > 0 {
		q += ` AND source IN (` + placeholders(len(f.Sources)) + `)` // #nosec G202 -- 結合するのは定数と placeholders() の ? だけ。値はすべて束縛する
		for _, src := range f.Sources {
			args = append(args, src)
		}
	}
	return s.scanMetrics(ctx, q+` ORDER BY date, source, key`, args)
}

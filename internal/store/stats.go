package store

import (
	"context"
	"fmt"
	"regexp"
	"sort"
)

// MaxDatabaseBytes は S3 の SQLite を展開した大きさの上限 (maxDatabaseBytes)。超えると開けない (ErrDatabaseTooLarge)。
const MaxDatabaseBytes = maxDatabaseBytes

// Stats は SQLite の大きさの内訳。行の中身 (key・利用者の ID・IP・ソースの名前) は持たない。
type Stats struct {
	// DatabaseBytes はファイルの大きさ (展開後)、FreeBytes はそのうち空いたページの分。
	DatabaseBytes, FreeBytes int64
	Tables                   []TableStats
}

// TableStats は 1 つの表。Bytes は索引も含む。
type TableStats struct {
	Name  string
	Rows  int64
	Bytes int64
	// Names は、値の名前 (metrics の metric、metric_parts の query) ごとの内訳。Bytes は表の大きさを行の文字の量で分けた概算。
	Names []NameStats
}

// NameStats は値の名前 1 つ分。Oldest は最も古い日 (YYYY-MM-DD)。
type NameStats struct {
	Name   string
	Rows   int64
	Bytes  int64
	Oldest string
}

// statsNames は、値の名前ごとに分ける表と、名前の列・大きさを決める列。
var statsNames = map[string]struct{ name, payload string }{
	"metrics":         {"metric", `length(CAST(source AS BLOB)) + length(CAST("from" AS BLOB)) + 2*length(CAST(metric AS BLOB)) + length(CAST(key AS BLOB)) + 30`},
	"metrics_hourly":  {"metric", `length(CAST(source AS BLOB)) + length(CAST("from" AS BLOB)) + 2*length(CAST(metric AS BLOB)) + length(CAST(key AS BLOB)) + 50`},
	"user_ip_metrics": {"metric", `length(CAST(source AS BLOB)) + length(CAST("from" AS BLOB)) + 2*length(CAST(metric AS BLOB)) + length(CAST(key AS BLOB)) + 30`},
	"metric_parts":    {"query", `length(CAST(rows AS BLOB)) + 80`},
}

var (
	statsNameRE = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	statsDateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// statsOther は、決まった形でない名前をまとめる先。ストアの中身をそのまま出さない (ADR 0037)。
const statsOther = "(other)"

// DatabaseBytes は SQLite の大きさ (展開後)。ページの数を読むだけで、表は読まない。
func (s *Dir) DatabaseBytes(ctx context.Context) (int64, error) {
	var n, size int64
	if err := s.db.QueryRowContext(ctx, `SELECT page_count, page_size FROM pragma_page_count, pragma_page_size`).Scan(&n, &size); err != nil {
		return 0, wrap(err)
	}
	return n * size, nil
}

// Stats は表ごと・値の名前ごとの行の数と大きさを数える。全部のページを読むので、大きいストアでは時間がかかる。
func (s *Dir) Stats(ctx context.Context) (*Stats, error) {
	out := &Stats{}
	var err error
	if out.DatabaseBytes, err = s.DatabaseBytes(ctx); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT freelist_count * page_size FROM pragma_freelist_count, pragma_page_size`).Scan(&out.FreeBytes); err != nil {
		return nil, wrap(err)
	}
	// 索引の大きさは、その表に足す
	rows, err := s.db.QueryContext(ctx, `SELECT m.tbl_name, SUM(d.b) FROM (SELECT name, SUM(pgsize) AS b FROM dbstat GROUP BY name) d
		JOIN sqlite_schema m ON m.name = d.name WHERE m.type IN ('table', 'index') GROUP BY m.tbl_name`)
	if err != nil {
		return nil, wrap(err)
	}
	defer rows.Close()
	for rows.Next() {
		var t TableStats
		if err := rows.Scan(&t.Name, &t.Bytes); err != nil {
			return nil, wrap(err)
		}
		out.Tables = append(out.Tables, t)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap(err)
	}
	rows.Close() // 接続は 1 本なので、次の問い合わせの前に放す
	known, err := schemaTables()
	if err != nil {
		return nil, err
	}
	kept := out.Tables[:0]
	for _, t := range out.Tables {
		if !known[t.Name] { // この版が作らない表は、名前も出さない
			continue
		}
		if err := s.tableStats(ctx, &t); err != nil {
			return nil, err
		}
		kept = append(kept, t)
	}
	out.Tables = kept
	sort.Slice(out.Tables, func(i, j int) bool {
		a, b := out.Tables[i], out.Tables[j]
		if a.Bytes != b.Bytes {
			return a.Bytes > b.Bytes
		}
		return a.Name < b.Name
	})
	return out, nil
}

var createTableRE = regexp.MustCompile(`(?m)^CREATE TABLE IF NOT EXISTS ([a-z_]+)`)

func schemaTables() (map[string]bool, error) {
	out := map[string]bool{}
	for _, m := range createTableRE.FindAllStringSubmatch(schemaSQL, -1) {
		out[m[1]] = true
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("store: no table in the schema")
	}
	return out, nil
}

// tableStats は 1 つの表の行の数と、値の名前ごとの内訳を数える。t.Name は schemaTables にある名前だけ (SQL に埋め込むため)。
func (s *Dir) tableStats(ctx context.Context, t *TableStats) error {
	split, ok := statsNames[t.Name]
	if !ok {
		return wrap(s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t.Name).Scan(&t.Rows)) // #nosec G202 -- 表の名前は schema.sql にあるものだけ
	}
	q := `SELECT ` + split.name + `, COUNT(*), SUM(` + split.payload + `), MIN(date) FROM ` + t.Name + ` GROUP BY 1` // #nosec G202 -- 名前と式はこのファイルの定数だけ
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return wrap(err)
	}
	defer rows.Close()
	byName := map[string]*NameStats{}
	var total int64
	for rows.Next() {
		var n NameStats
		if err := rows.Scan(&n.Name, &n.Rows, &n.Bytes, &n.Oldest); err != nil {
			return wrap(err)
		}
		if !statsNameRE.MatchString(n.Name) {
			n.Name = statsOther
		}
		if !statsDateRE.MatchString(n.Oldest) {
			n.Oldest = ""
		}
		t.Rows += n.Rows
		total += n.Bytes
		if p := byName[n.Name]; p != nil {
			p.Rows, p.Bytes = p.Rows+n.Rows, p.Bytes+n.Bytes
			if p.Oldest == "" || (n.Oldest != "" && n.Oldest < p.Oldest) {
				p.Oldest = n.Oldest
			}
			continue
		}
		byName[n.Name] = &n
	}
	if err := rows.Err(); err != nil {
		return wrap(err)
	}
	for _, n := range byName {
		n.Bytes = int64(float64(t.Bytes) * float64(n.Bytes) / float64(total)) // 行があれば total は 0 にならない
		t.Names = append(t.Names, *n)
	}
	sort.Slice(t.Names, func(i, j int) bool {
		a, b := t.Names[i], t.Names[j]
		if a.Bytes != b.Bytes {
			return a.Bytes > b.Bytes
		}
		return a.Name < b.Name
	})
	return nil
}

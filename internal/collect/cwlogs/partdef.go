package cwlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 印の定義 (ADR 0155)。口の束に当たった行の印 (クエリ B の ed0, ed1, …、endpoint_abuse の ep0_0, …) は設定の並びの番号なので、
// 並びを変えると、同じ列の名前が別のパスを指す。前の設定で読んで貯めた部品を今の番号で読むと、別の束に数えてしまう。
//
// 決定:
//   - 印を使うクエリは、印の指す物 (パスの一覧・拡張子の扱い・メソッド) の要約を MergedQuery.Def に持ち、部品ごとに 1 行の印 (p_def) で残す
//   - 定義の違う・無い部品は、日の値に数えない。日の値を作り直す範囲 (B は前の日の頭から、endpoint_abuse は読んでいる日の頭から) の分は、同じ長さで読み直す
//   - 日の値は同じ key の上書きでしか直せず、当たりの無い窓は書かない。読み直した部品には印 (p_redo) を付け、その日の値を作るときに、
//     値の無い窓へ 0 を書く (前の番号のまま数えた値を残さない)。書き終えたら p_redo を外す
//   - 読み直しの量は 1 回の収集で rereadLimitBytes まで (max_scan_gb があればその半分まで)。超える見込みなら止めて WARN を出し、残りは次の回が読む。
//     まだ読んでいない時の読みは止めない
const (
	partDef  = "p_def"
	partRedo = "p_redo"
	// partRedoAny は、消す key の一覧の要らない読み直しの印の値。
	partRedoAny = "1"
	// rereadLimitBytes は 1 回の収集で読み直す量の上限 (2 GB)。
	rereadLimitBytes = 2e9
)

// rereadState は 1 回の収集の読み直しの量。
type rereadState struct {
	bytes, max float64 // 読み直した量と、部品 1 つの最大
	done, left map[string]int
}

// defOf は印の定義の要約。
func defOf(parts []string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:8])
}

// isStampRow は部品の印の行 (要求の行ではない) か。
func isStampRow(r map[string]string) bool {
	_, def := r[partDef]
	_, errs := r[errorReadMark]
	return def || errs
}

// partCurrent は、部品の行が今の定義 def で読んだ物か (def が空のクエリはいつも真)。
func partCurrent(def string, rows []map[string]string) bool {
	if def == "" {
		return true
	}
	for _, r := range rows {
		if r[partDef] == def {
			return true
		}
	}
	return false
}

// partRedoValue は読み直した部品の印の値 (無ければ空)。
func partRedoValue(rows []map[string]string) string {
	for _, r := range rows {
		if v := r[partRedo]; v != "" {
			return v
		}
	}
	return ""
}

// stampRow は部品の始まり start の印の行 (足す印が無ければ nil)。redo は読み直した部品の印の値 (空なら付けない)。
func (q MergedQuery) stampRow(start time.Time, redo string) map[string]string {
	if len(q.Stamp) == 0 && q.Def == "" {
		return nil
	}
	r := map[string]string{"t": start.Format(partTimeLayout)}
	for k, v := range q.Stamp {
		r[k] = v
	}
	if q.Def != "" {
		r[partDef] = q.Def
		if redo != "" {
			r[partRedo] = redo
		}
	}
	return r
}

// rereadPart は定義の違う部品 1 つを読み直す。上限を超える見込みなら読まずに ok = false を返す (残りとして数える)。
func (c *Collector) rereadPart(name string, read func() error) (ok bool, err error) {
	limit := float64(rereadLimitBytes)
	if m := c.src.MaxScanGB * 1e9 / 2; m > 0 && m < limit {
		limit = m
	}
	s := &c.partReread
	if s.done == nil {
		s.done, s.left = map[string]int{}, map[string]int{}
	}
	if s.left[name] > 0 || s.bytes+s.max > limit {
		s.left[name]++
		return false, nil
	}
	before := c.scanned
	err = read()
	n := c.scanned - before
	s.bytes += n
	s.max = max(s.max, n)
	if err != nil {
		return false, err
	}
	s.done[name]++
	return true, nil
}

// finishReread は収集の終わりに、読み直した部品の数を INFO で、上限で残した分を WARN で出す。
func (c *Collector) finishReread() {
	for _, name := range sortedKeys(c.partReread.done) {
		if n := c.partReread.done[name]; n > 0 {
			c.Logger.Info("stored hourly parts were read again because the endpoint marks changed", "source", c.src.ID, "query", name, "parts", n,
				"bytes_scanned", c.partReread.bytes)
		}
	}
	for _, name := range sortedKeys(c.partReread.left) {
		if n := c.partReread.left[name]; n > 0 {
			c.Logger.Warn("re-reading stored hourly parts stopped at the limit; the rest is not counted until the next collection", "code", codes.PartsRereadLimited,
				"source", c.src.ID, "query", name, "parts_left", n, "bytes_scanned", c.partReread.bytes)
		}
	}
}

// currentParts は [from, to) の、今の定義で読んだ部品の行と、その部品のある時の数。
func currentParts(def string, spans []store.PartSpan) (rows []map[string]string, hours int) {
	seen := map[time.Time]bool{}
	for _, s := range spans {
		if !partCurrent(def, s.Rows) {
			continue
		}
		rows = append(rows, s.Rows...)
		seen[s.Start.Truncate(time.Hour)] = true
	}
	return rows, len(seen)
}

// spansIn は始まりが [from, to) の部品。
func spansIn(spans []store.PartSpan, from, to time.Time) []store.PartSpan {
	var out []store.PartSpan
	for _, s := range spans {
		if !s.Start.Before(from) && s.Start.Before(to) {
			out = append(out, s)
		}
	}
	return out
}

// redoDays は読み直した部品のある日 → 印の値の一覧。
func redoDays(spans []store.PartSpan) map[string][]string {
	out := map[string][]string{}
	for _, s := range spans {
		if v := partRedoValue(s.Rows); v != "" {
			day := s.Start.UTC().Format(record.DateLayout)
			out[day] = append(out[day], v)
		}
	}
	return out
}

// clearRedo は、日の値を作り直した後に、部品から読み直しの印を外す。
func (c *Collector) clearRedo(ctx context.Context, query string, from, to time.Time) error {
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, query, from, to)
	if err != nil {
		return err
	}
	for _, s := range spans {
		if partRedoValue(s.Rows) == "" {
			continue
		}
		rows := make([]map[string]string, len(s.Rows))
		for i, r := range s.Rows {
			rows[i] = r
			if _, ok := r[partRedo]; ok {
				rows[i] = map[string]string{}
				for k, v := range r {
					if k != partRedo {
						rows[i][k] = v
					}
				}
			}
		}
		// 保持の日数 0 は、古い部品を消さない
		if err := c.Parts.PutPart(ctx, c.src.ID, query, s.Start, s.Length, rows, 0); err != nil {
			return err
		}
	}
	return nil
}

// seenSink は、書いた日の値の (日, 名前, key) を覚える sink。
type seenSink struct {
	collect.RecordSink
	seen map[string]bool
}

func newSeenSink(s collect.RecordSink) *seenSink { return &seenSink{s, map[string]bool{}} }

func (s *seenSink) Emit(ctx context.Context, rec record.Record) error {
	if m, ok := rec.(record.Metric); ok {
		s.seen[m.Date+"\x00"+m.Metric+"\x00"+m.Key] = true
	}
	return s.RecordSink.Emit(ctx, rec)
}

// zero は m をまだ書いていなければ 0 で書く。
func (s *seenSink) zero(ctx context.Context, m record.Metric) error {
	if s.seen[m.Date+"\x00"+m.Metric+"\x00"+m.Key] {
		return nil
	}
	m.Value = 0
	return s.Emit(ctx, m)
}

// clockGrid は 1 日を grid で割った時刻 (HH:MM) の一覧。
func clockGrid(grid time.Duration) []string {
	if grid <= 0 {
		return nil
	}
	var out []string
	for d := time.Duration(0); d < 24*time.Hour; d += grid {
		out = append(out, time.Time{}.Add(d).Format("15:04"))
	}
	return out
}

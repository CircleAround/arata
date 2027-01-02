package cwlogs

import (
	"context"
	"math"
	"time"

	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source.benign_writes (正規の一括の作業の書き込みの口。ADR 0186) の日の値。材料はクエリ A の部品の行だけで、クエリも列も足さない。
//
// 決定 (ADR 0186):
//   - 範囲は、日の始まりから、critical_wide に届いた最初の窓の始まりの 24 時間後まで。印 N はその日の最初の利用に付くので、日の始まりから数えれば、戻った時からの書き込みが全部入る
//   - 2 つの別の数を残し、チェックが突き合わせる: total は口を見ずに数えた通った書き込み (a_n_w)、口の名前ごとの数は口の軸の行の通った数。
//     書いていない口・口の読めない書き込みは total にだけ入るので、合わなくなる
//   - 分からない物は下げない側に数える: ステータスの分からない書き込みは unknown、切れた部品・口を読んでいない部品・抜けは incomplete
//   - 出すのは benign_writes を書いたときの、critical_wide に届いた利用者だけ。0 も出す (出さないと「読んでいない」と見分けられない)
const (
	// MetricMultiWrites は key = <kind>:<id>|<欄>。欄は MultiWrites… と、口の名前ごとの MultiWritesEndpoint + 名前。
	MetricMultiWrites = "multi_source_writes"

	MultiWritesTotal      = "total"      // 口を見ずに数えた、通った書き込みの数
	MultiWritesUnknown    = "unknown"    // 通ったか分からない書き込みの数
	MultiWritesIncomplete = "incomplete" // 読めていない部品の数 (切れた・口を読んでいない・抜け)
	MultiWritesWindow     = "window"     // 書いた口への通った書き込みのうち、届いた窓の中に確かに在る数
	MultiWritesFrom       = "from"       // 数えた範囲の始まり (UNIX 秒)
	MultiWritesThrough    = "through"    // 数え終えた所 (UNIX 秒)
	MultiWritesUntil      = "until"      // 範囲の終わり (UNIX 秒)
	MultiWritesEndpoint   = "endpoint:"
)

// multiWrites は利用者 1 人の、範囲の中の書き込み。
type multiWrites struct {
	total, unknown, incomplete, window float64
	named                              map[string]float64
	from, through, until               time.Time
}

// multiWritePart は部品 1 つ: 長さと読めたか、届いた利用者の行 (口ごとに割れたまま)。
type multiWritePart struct {
	start, end time.Time
	whole      bool // 切れておらず、口も読んでいる
	rows       map[string][]multiWriteRow
}

type multiWriteRow struct {
	raw map[string]string
	r   activityRow
}

// multiWriteParts は emitMulti が読む日 [from, to) の範囲に掛かる部品を、足し戻す前の行で読む。
// benign_writes を書き、critical_wide に届いた利用者 (crit。日 → 利用者 → 窓の始まり) がいるときだけ。
func (c *Collector) multiWriteParts(ctx context.Context, from, to time.Time, crit map[time.Time]map[string]time.Time) ([]multiWritePart, error) {
	if len(c.checks.UserMultiSource.BenignWrites) == 0 || len(crit) == 0 {
		return nil, nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, DayStart(from), DayStart(to).AddDate(0, 0, 2))
	if err != nil {
		return nil, err
	}
	users := map[string]bool{}
	for _, m := range crit {
		for u := range m {
			users[u] = true
		}
	}
	return indexMultiWrites(spans, users), nil
}

func indexMultiWrites(spans []store.PartSpan, users map[string]bool) []multiWritePart {
	out := make([]multiWritePart, 0, len(spans))
	for _, p := range spans {
		w := multiWritePart{start: p.Start, end: p.Start.Add(p.Length), rows: map[string][]multiWriteRow{}}
		stamped, cut := false, false
		for _, raw := range p.Rows {
			stamped = stamped || raw[activityWriteRead] == "1"
			cut = cut || raw[activityTrunc] == "1"
			if r, ok := readActivityRow(raw); ok && users[r.user] {
				w.rows[r.user] = append(w.rows[r.user], multiWriteRow{raw, r})
			}
		}
		w.whole = stamped && !cut
		out = append(out, w)
	}
	return out
}

// readMultiWrites は、日 d に critical_wide に届いた窓の始まりが crit の利用者 user の書き込みを、部品 parts から数える。
func (c *Collector) readMultiWrites(user string, d, crit time.Time, parts []multiWritePart) multiWrites {
	out := multiWrites{named: map[string]float64{}, from: d, through: d, until: crit.Add(multiChangeSpan)}
	covered := map[time.Time]bool{} // 読めた 15 分の箱
	for _, p := range parts {
		if !p.end.After(d) || !p.start.Before(out.until) {
			continue
		}
		for q := p.start; p.whole && q.Before(p.end); q = q.Add(store.PartQuarter) {
			covered[q.UTC()] = true
		}
		if p.end.After(out.through) {
			out.through = p.end
		}
		inWindow := !p.start.Before(crit) && !p.end.After(crit.Add(time.Hour))
		for _, w := range p.rows[user] {
			c.addMultiWrites(&out, w.raw, w.r, inWindow)
		}
	}
	if out.total >= maxRequestCount {
		out.incomplete++ // 上限に当たった数は突き合わせられない
	}
	if out.through.After(out.until) {
		out.through = out.until
	}
	for q := d; q.Before(out.through); q = q.Add(store.PartQuarter) {
		if !covered[q.UTC()] {
			out.incomplete++
		}
	}
	return out
}

// addMultiWrites は A の部品の 1 行を足す。
func (c *Collector) addMultiWrites(out *multiWrites, raw map[string]string, r activityRow, inWindow bool) {
	add := func(v *float64, n float64) { *v = math.Min(*v+math.Max(0, n), maxRequestCount) }
	writes := math.Floor(num(raw[activityWrites])) // 通った数で切らない (合わない時に気づくため)
	add(&out.total, writes)
	ep := raw[activityWriteKey]
	if !ValidWriteEndpoint(ep) {
		if redirected := math.Floor(num(raw["a_n_pr"])); writes < redirected {
			add(&out.unknown, redirected-writes) // GET・HEAD でない転送なのに、書き込みに数えられていない
		}
		return
	}
	passed := math.Floor(num(raw["a_n_ok"])) + math.Floor(num(raw["a_n_pr"]))
	add(&out.unknown, r.n-passed-math.Floor(num(raw[activityWrite4xx]))-math.Floor(num(raw[activityWrite5xx])))
	add(&out.unknown, math.Abs(passed-writes)) // 同じ行の 2 つの数は同じはず。違えば、ほかの行のずれと打ち消し合わないように残す
	name := c.checks.UserMultiSource.BenignWriteOf(ep)
	if name == "" || passed < 1 {
		return
	}
	n := out.named[name]
	add(&n, passed)
	out.named[name] = n
	if inWindow {
		add(&out.window, passed)
	}
}

// emitMultiWrites は利用者 user の書き込みの日の値を出す。届いた窓が次の日に始まる時は出さない
// (24 時間の終わりが、作り直す範囲の外に出る。値が無ければチェックは下げない)。
func (c *Collector) emitMultiWrites(d time.Time, user string, crit time.Time, parts []multiWritePart, emit func(day, name, key string, v float64) error) error {
	if len(c.checks.UserMultiSource.BenignWrites) == 0 || crit.IsZero() || !DayStart(crit).Equal(d) {
		return nil
	}
	w := c.readMultiWrites(user, d, crit, parts)
	vals := map[string]float64{MultiWritesTotal: w.total, MultiWritesUnknown: w.unknown, MultiWritesIncomplete: w.incomplete, MultiWritesWindow: w.window,
		MultiWritesFrom: float64(w.from.Unix()), MultiWritesThrough: float64(w.through.Unix()), MultiWritesUntil: float64(w.until.Unix())}
	for name, n := range w.named {
		vals[MultiWritesEndpoint+name] = n
	}
	for _, k := range sortedKeys(vals) {
		if err := emit(d.Format(record.DateLayout), MetricMultiWrites, user+"|"+k, vals[k]); err != nil {
			return err
		}
	}
	return nil
}

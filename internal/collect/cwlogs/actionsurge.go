package cwlogs

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// action_surge (同じ重い操作をした利用者の数が増えた。ADR 0170) の日の値。材料はクエリ A の口の軸の部品の行だけで、A の文・本数・読む範囲は変えない。
//
// 決定 (ADR 0170):
//   - 数えるのは、通った要求 (2xx・3xx。rejected_paths に当たった転送は外す) をした異なる利用者。部品の行には最初と最後の時刻しか無いので、
//     「確かに要求が在る」幅と「在りうる」幅の両方を残す。全部が通った行なら、最初と最後はちょうどの時刻
//   - 残すのは (行の名前, 利用者, 部品) ごとに 1 つ。確かな幅は、いちばん早い物といちばん遅い物の 2 つまで (人数の下限が小さくなる向き)。送り元は残さない
//   - 上限 (surgeStoreTop) は、行の名前の間で等しく分け、時刻の早い順に残す。余りをほかの名前へ回さない
//     (回すと、後から増えたほかの操作が、前に知らせた指摘の材料を押し出す)
//   - 平常帯の元 (1 日の窓の最大の人数) は利用者を持たない値にし、上限で落とす前の行から作る
const (
	// MetricActionSurgeOp は key = <名前>|<口の要約>|<利用者>|<部品の始まり HH:MM>|<長さ (分)>|<確かな幅 1>|<確かな幅 2>|<在りうる幅>。値は通った要求の数。
	// 幅は <始まり>-<終わり> (部品の始まりからのミリ秒。両端を含む)。無い幅は空。
	MetricActionSurgeOp = "action_surge_op"
	// MetricActionSurgeRead は key = <部品の始まり>|<長さ>。口を読んだ部品の印。値は、行の上限で切れた部品が 1、ほかは 0。
	MetricActionSurgeRead = "action_surge_read"
	// MetricActionSurgeCut は key = <名前>|<口の要約>。上限を超えて残さなかった組の数 (0 は出さない)。
	MetricActionSurgeCut = "action_surge_cut"
	// MetricActionSurgePeak は key = <名前>|<窓>|<口の要約>。その日に終わる窓の、確かな人数の最大 (読んだ日は 0 も出す)。
	MetricActionSurgePeak = "action_surge_peak"

	// surgeStoreTop は、1 つのソースの 1 日に残す組の数。
	surgeStoreTop = 5000
)

// SurgeSpan は、両端を含む幅 (UNIX ミリ秒)。
type SurgeSpan struct{ From, To int64 }

// SurgeCell は、1 人が 1 つの部品の中でした操作。
type SurgeCell struct {
	User     string
	Sure     []SurgeSpan // それぞれの中に、通った要求が必ず 1 つは在る (0〜2 個。時刻の順)
	Possible SurgeSpan   // 通った要求は、必ずこの中に在る
	N        float64     // 確かに通った要求の数
}

// add は、行 1 本の幅を足す。
func (c *SurgeCell) add(sure []SurgeSpan, possible SurgeSpan, n float64) {
	if c.Possible == (SurgeSpan{}) {
		c.Possible = possible
	}
	c.Possible = SurgeSpan{min(c.Possible.From, possible.From), max(c.Possible.To, possible.To)}
	c.N = math.Min(c.N+n, maxRequestCount)
	all := append(append([]SurgeSpan(nil), c.Sure...), sure...)
	if len(all) == 0 {
		return
	}
	early, late := all[0], all[0]
	for _, s := range all[1:] {
		if s.To < early.To || s.To == early.To && s.From > early.From {
			early = s
		}
		if s.From > late.From || s.From == late.From && s.To < late.To {
			late = s
		}
	}
	if c.Sure = []SurgeSpan{early}; late != early {
		c.Sure = append(c.Sure, late)
	}
}

// surgeRow は、部品 [start, start+length) の行 raw の n 件 (うち確かに通った passed 件、分からない unknown 件) の幅。ok = false は、通った要求が無い。
func surgeRow(raw map[string]string, n, passed, unknown float64, start time.Time, length time.Duration) (sure []SurgeSpan, possible SurgeSpan, ok bool) {
	if passed < 1 && unknown < 1 {
		return nil, SurgeSpan{}, false
	}
	lo, hi := start.UnixMilli(), start.Add(length).UnixMilli()-1
	point := func(col string) (SurgeSpan, bool) {
		ms, exact, ok := paymentTime(raw[col])
		if !ok || ms < lo || ms > hi {
			return SurgeSpan{}, false
		}
		if exact {
			return SurgeSpan{ms, ms}, true
		}
		return SurgeSpan{ms, min(ms+999, hi)}, true // 秒までの時刻は、その秒のどこか分からない
	}
	first, okFirst := point("a_t")
	last, okLast := point("a_t2")
	if okFirst && okLast && last.To < first.From {
		okLast = false
	}
	if !okLast && okFirst && n == 1 {
		last, okLast = first, true // 1 件だけなら、最初が最後
	}
	possible = SurgeSpan{lo, hi}
	if okFirst {
		possible.From = first.From
	}
	if okLast {
		possible.To = last.To
	}
	switch {
	case passed < 1:
		return nil, possible, true
	case passed < n:
		return []SurgeSpan{possible}, possible, true // どれが通ったかは分からない
	}
	if okFirst {
		sure = append(sure, first)
	}
	if okLast && (!okFirst || last != first) {
		sure = append(sure, last)
	}
	if len(sure) == 0 {
		sure = []SurgeSpan{possible}
	}
	return sure, possible, true
}

// surgeCellKey は、MetricActionSurgeOp の key。
func surgeCellKey(name, sig string, p paymentPart, c SurgeCell) string {
	base := p.start.UnixMilli()
	text := func(s SurgeSpan) string { return fmt.Sprintf("%d-%d", s.From-base, s.To-base) }
	var first, second string
	if len(c.Sure) > 0 {
		first = text(c.Sure[0])
	}
	if len(c.Sure) > 1 {
		second = text(c.Sure[1])
	}
	return strings.Join([]string{name, sig, c.User, p.key(), first, second, text(c.Possible)}, "|")
}

// ParseSurgeCell は、日 day の MetricActionSurgeOp の key と値を読む。part は部品の key (<始まり>|<長さ>)。形の違う物・部品の外の幅は ok = false (ストアの値は信用しない)。
func ParseSurgeCell(day time.Time, key string, n float64) (name, sig, part string, c SurgeCell, ok bool) {
	f := strings.Split(key, "|")
	if len(f) != 8 || f[0] == "" || f[1] == "" || !(n >= 0) || n > maxRequestCount {
		return "", "", "", SurgeCell{}, false
	}
	at, err := time.Parse("15:04", f[3])
	minutes, err2 := strconv.Atoi(f[4])
	kind, id, cut := strings.Cut(f[2], ":")
	if err != nil || err2 != nil || at.Format("15:04") != f[3] || minutes != 60 && minutes != 15 || !cut || !ValidUserKind(kind) || !ValidUserID(id) {
		return "", "", "", SurgeCell{}, false
	}
	base := DayStart(day).Add(time.Duration(at.Hour())*time.Hour + time.Duration(at.Minute())*time.Minute).UnixMilli()
	size := int64(minutes) * 60_000
	span := func(s string) (SurgeSpan, bool) {
		a, b, ok := strings.Cut(s, "-")
		from, err := strconv.ParseInt(a, 10, 64)
		to, err2 := strconv.ParseInt(b, 10, 64)
		return SurgeSpan{base + from, base + to}, ok && err == nil && err2 == nil && 0 <= from && from <= to && to < size
	}
	c = SurgeCell{User: f[2], N: n}
	if c.Possible, ok = span(f[7]); !ok {
		return "", "", "", SurgeCell{}, false
	}
	for i, s := range f[5:7] {
		if s == "" {
			continue
		}
		v, ok := span(s)
		if !ok || i == 1 && len(c.Sure) == 0 || v.From < c.Possible.From || v.To > c.Possible.To {
			return "", "", "", SurgeCell{}, false
		}
		c.Sure = append(c.Sure, v)
	}
	if (len(c.Sure) > 0) != (n >= 1) {
		return "", "", "", SurgeCell{}, false
	}
	return f[0], f[1], f[3] + "|" + f[4], c, true
}

// SurgePeak は、[from, to) (UNIX ミリ秒) に終わる長さ w の窓 (始まりを含まず、終わりを含む) の、確かな人数の最大。
// 幅 [a, b] の要求は、終わりが [b, a+w) の窓に必ず入る。
func SurgePeak(cells []SurgeCell, w, from, to int64) int {
	type edge struct {
		at   int64
		user string
		d    int
	}
	var l []edge
	for _, c := range cells {
		for _, s := range c.Sure {
			if s.To < s.From+w && s.To < to && s.From+w > from {
				l = append(l, edge{max(s.To, from), c.User, 1}, edge{s.From + w, c.User, -1})
			}
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].at < l[j].at })
	in, n, best := map[string]int{}, 0, 0
	for i, e := range l {
		if e.at >= to {
			break
		}
		if in[e.user] == 0 {
			n++
		}
		if in[e.user] += e.d; in[e.user] == 0 {
			n--
		}
		if i+1 == len(l) || l[i+1].at != e.at { // 同じ時刻の出入りを全部済ませてから数える
			best = max(best, n)
		}
	}
	return best
}

// activitySurge はこのソースの A の行から action_surge の日の値を作るか (口の軸のあるソースだけ)。
func (c *Collector) activitySurge() bool {
	return c.selected[record.KindHTTPUserActivity] && c.checks.ActionSurge.Covers(c.src.ID) && c.writeCovered()
}

type surgeKey struct{ name, user string }

// surgeInput は、部品の行から読んだ操作。
type surgeInput struct {
	read     map[paymentPart]bool // 口を読んだ部品 → 切れたか
	cells    map[paymentPart]map[surgeKey]*SurgeCell
	overflow bool
}

// writeAction は、名前の付いた口への、部品の行 1 本。passed は確かに通った数、unknown は通ったか分からない数。
type writeAction struct {
	at              paymentPart
	name, user      string
	passed, unknown float64
	sure            []SurgeSpan
	possible        SurgeSpan
	signup          bool // 登録の要求の行
}

// eachWriteAction は、始まりが [first, to) の部品 spans (足し戻す前の行) の、actionOf が名前を返す口の行を fn に渡す。
// 返すのは、口を読んだ部品 → 行の上限で切れたか。
func eachWriteAction(actionOf func(endpoint string) string, rejects bool, first, to time.Time, spans []store.PartSpan, fn func(writeAction)) map[paymentPart]bool {
	read := map[paymentPart]bool{}
	names := map[string]string{} // 口 → 行の名前 (同じ口の行が多いので覚える)
	for _, p := range spans {
		if p.Start.Before(first) || !p.Start.Before(to) || p.Length != time.Hour && p.Length != store.PartQuarter {
			continue
		}
		stamped, cut := false, false
		for _, raw := range p.Rows {
			stamped = stamped || raw[activityWriteRead] == "1"
			cut = cut || raw[activityTrunc] == "1"
		}
		if !stamped {
			continue // 口の列の無い旧い部品 (write_repeat を書く前に読んだ時)
		}
		at := paymentPart{p.Start.UTC(), p.Length}
		read[at] = read[at] || cut
		for _, raw := range p.Rows {
			r, ok := readWriteRow(raw)
			if !ok {
				continue
			}
			name, seen := names[r.endpoint]
			if !seen {
				name = actionOf(r.endpoint)
				names[r.endpoint] = name
			}
			if name == "" {
				continue
			}
			a, ok := readActivityRow(raw)
			if !ok {
				continue
			}
			passed, unknown := math.Min(a.passed, r.n), math.Max(0, r.n-a.passed-r.s4-r.s5)
			if rejects {
				unknown = 0 // 断りの転送と分けられないので「通っていない」と読む (payment_probe と同じ)
			}
			if sure, possible, ok := surgeRow(raw, r.n, passed, unknown, at.start, at.length); ok {
				fn(writeAction{at: at, name: name, user: r.user, passed: passed, unknown: unknown, sure: sure, possible: possible, signup: a.signup != ""})
			}
		}
	}
	return read
}

// readSurge は、始まりが [first, to) の部品 spans (足し戻す前の行) を読む。
func readSurge(cfg config.ActionSurge, rejects bool, first, to time.Time, spans []store.PartSpan) *surgeInput {
	in := &surgeInput{cells: map[paymentPart]map[surgeKey]*SurgeCell{}}
	rows := 0
	in.read = eachWriteAction(cfg.ActionOf, rejects, first, to, spans, func(a writeAction) {
		if rows++; rows > maxActivityUsers {
			in.overflow = true
			return
		}
		if in.cells[a.at] == nil {
			in.cells[a.at] = map[surgeKey]*SurgeCell{}
		}
		k := surgeKey{a.name, a.user}
		if in.cells[a.at][k] == nil {
			in.cells[a.at][k] = &SurgeCell{User: a.user}
		}
		in.cells[a.at][k].add(a.sure, a.possible, a.passed)
	})
	return in
}

// emitActionSurge は [from, to) の A の部品から、人ごとの時刻と、日ごとの窓の最大の人数を出す。
// raw は rawFrom からの部品 (足し戻す前の行)。窓が日をまたぐ分は、手元の部品をさかのぼって読む (Insights は流さない)。
func (c *Collector) emitActionSurge(ctx context.Context, from, to, rawFrom time.Time, raw []store.PartSpan, sink collect.RecordSink) error {
	cfg := c.checks.ActionSurge
	first := DayStart(from)
	look := first.Add(-cfg.MaxWindow()).Truncate(time.Hour)
	if look.Before(rawFrom) {
		before, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, look, rawFrom)
		if err != nil {
			return err
		}
		raw = append(stripAnonSpans(before), raw...)
	}
	in := readSurge(cfg, len(c.prof.req.rejected) > 0, look, to, raw)
	emit := func(day time.Time, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day.UTC().Format(record.DateLayout), Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	parts := make([]paymentPart, 0, len(in.read))
	days := map[time.Time]bool{}
	for p := range in.read {
		parts = append(parts, p)
		if d := DayStart(p.start); !d.Before(first) {
			days[d] = true
		}
	}
	sort.Slice(parts, func(i, j int) bool {
		if !parts[i].start.Equal(parts[j].start) {
			return parts[i].start.Before(parts[j].start)
		}
		return parts[i].length < parts[j].length
	})
	for _, p := range parts {
		if p.start.Before(first) {
			continue
		}
		mark := 0.0
		if in.read[p] || in.overflow {
			mark = 1 // 数えきれなかった時も、切れた部品と同じに読む (人数は下限)
		}
		if err := emit(p.start, MetricActionSurgeRead, p.key(), mark); err != nil {
			return err
		}
	}
	type stored struct {
		part paymentPart
		cell SurgeCell
	}
	for _, line := range cfg.Rows {
		byDay := map[time.Time][]stored{}
		var counted []SurgeCell
		for _, p := range parts {
			for k, cell := range in.cells[p] {
				if k.name != line.Name {
					continue
				}
				if !cfg.Exempt(k.user, p.start.Format(record.DateLayout)) {
					counted = append(counted, *cell)
				}
				if d := DayStart(p.start); days[d] {
					byDay[d] = append(byDay[d], stored{p, *cell})
				}
			}
		}
		for d := range days {
			peak := SurgePeak(counted, line.Window.Milliseconds(), d.UnixMilli(), d.AddDate(0, 0, 1).UnixMilli())
			if err := emit(d, MetricActionSurgePeak, strings.Join([]string{line.Name, line.WindowKey(), line.Sig}, "|"), float64(peak)); err != nil {
				return err
			}
			l := byDay[d]
			sort.Slice(l, func(i, j int) bool {
				a, b := l[i], l[j]
				switch {
				case !a.part.start.Equal(b.part.start):
					return a.part.start.Before(b.part.start)
				case a.part.length != b.part.length:
					return a.part.length < b.part.length
				case a.cell.Possible.From != b.cell.Possible.From:
					return a.cell.Possible.From < b.cell.Possible.From
				}
				return a.cell.User < b.cell.User
			})
			if top := surgeStoreTop / len(cfg.Rows); len(l) > top {
				if err := emit(d, MetricActionSurgeCut, line.Name+"|"+line.Sig, float64(len(l)-top)); err != nil {
					return err
				}
				l = l[:top]
			}
			for _, s := range l {
				if err := emit(d, MetricActionSurgeOp, surgeCellKey(line.Name, line.Sig, s.part, s.cell), s.cell.N); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

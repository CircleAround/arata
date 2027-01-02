package cwlogs

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// payment_probe (カード・支払いの試し。ADR 0165) の日の値。材料はクエリ A の口の軸の部品の行だけで、A の文・本数・読む範囲は変えない。
//
// 決定 (ADR 0165):
//   - 部品の行には、件数と、最初と最後の要求の時刻しか無い。短い窓の中の最大の件数は、下限と上限の幅で出す (paymentLow・paymentHigh)
//   - 行 (送り元などで割れる) を (利用者, 名前, 部品) にまとめる前に、部品の中の下限と上限を計算して残す。まとめた後の幅だけで計算すると、広くなる
//   - 残すのは、どれかの窓の上限が線を超える (利用者, 名前) と、その人の確定だけ。送り元は残さない
//   - 最後の時刻 (a_t2) の列は、ソースが auth か罠の行を読む時だけ在る。無い行は、部品の端まで続いたとみなす (下限が小さくなる向き。1 件だけの行は最初 = 最後)
//   - 確定は、通った要求 (2xx・3xx。rejected_paths に当たった転送は外す) だけ。ステータスの分からない要求は「在るかもしれない」。
//     rejected_paths を書いたソースでは、断りの転送とステータスの分からない要求を A の列から分けられないので、どちらも「通っていない」と読む
const (
	// MetricPaymentCell は key = <形>|<名前>|<利用者>|<部品の始まり HH:MM>|<部品の長さ (分)>|<欄>。形は flows (登録)・repeats・done (確定。名前は流れの名前)。
	// 欄は、flows と repeats が n・low・high・first・last、done が ok・first・last・from・to (時刻は UNIX ミリ秒)。
	MetricPaymentCell = "payment_probe_cell"
	// MetricPaymentRead は key = <部品の始まり>|<長さ>。口を読んだ部品の印。値は、行の上限で切れた部品が 1、ほかは 0。
	MetricPaymentRead = "payment_probe_read"
	// MetricPaymentDropped は key なし。paymentStoreTop を超えて残さなかった (利用者, 名前) の数 (0 は出さない)。
	MetricPaymentDropped = "payment_probe_dropped"

	// PaymentDoneForm は確定の形の名前。
	PaymentDoneForm = "done"

	// paymentStoreTop は、1 回の書き直しで残す (利用者, 名前) の数 (上限の大きい順)。
	paymentStoreTop = 2000
	// paymentLowStarts は、下限を探す窓の始まりの候補の数の上限 (行の多い部品で時間を使いすぎない。候補を間引いても下限のまま)。
	paymentLowStarts = 500
)

// PaymentSpan は、最初が First、最後が Last (UNIX ミリ秒) の N 件の要求。Low・High は、その中だけで窓 1 つに入る最大の件数の下限と上限。
type PaymentSpan struct {
	First, Last  int64
	N, Low, High float64
}

// paymentPieces は、長さ length (両端を含む) を覆うのに要る、長さ w の窓 (始まりを含み、終わりを含まない) の数。
func paymentPieces(length, w int64) float64 {
	if length < 0 || w <= 0 {
		return 1
	}
	return float64(length/w) + 1
}

// newPaymentSpan は、部品の行 1 本の幅。exact は両端がちょうど要求の時刻か (丸めた時刻・部品の端なら false)。
func newPaymentSpan(n float64, first, last int64, exact bool, w int64) PaymentSpan {
	s := PaymentSpan{First: first, Last: last, N: n, High: n}
	s.Low = math.Ceil(n / paymentPieces(last-first, w))
	if exact && last-first >= w && n > 1 {
		s.High = n - 1 // 両端に 1 件ずつ在り、1 つの窓には両方は入らない
	}
	return s
}

// paymentLow は、spans を合わせた要求のうち、窓 1 つに入る最大の件数の下限: 区間に全部入る物の和 ÷ 区間を覆う窓の数 (切り上げ) の最大。
func paymentLow(spans []PaymentSpan, w int64) float64 {
	byLast := append([]PaymentSpan(nil), spans...)
	sort.Slice(byLast, func(i, j int) bool { return byLast[i].Last < byLast[j].Last })
	starts := make([]int64, 0, len(spans))
	low := 0.0
	for _, s := range spans {
		low = math.Max(low, s.Low)
		starts = append(starts, s.First)
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	step := (len(starts) + paymentLowStarts - 1) / paymentLowStarts
	for i := 0; i < len(starts); i += max(step, 1) {
		if i > 0 && step <= 1 && starts[i] == starts[i-1] {
			continue
		}
		sum := 0.0
		for _, s := range byLast {
			if s.First >= starts[i] {
				sum += s.N
				low = math.Max(low, math.Ceil(sum/paymentPieces(s.Last-starts[i], w)))
			}
		}
	}
	return low
}

// paymentHigh は、同じ最大の上限: どれかの最後を始まりとする窓に掛かりうる物の上限の和の最大。
// (本当の最大の窓の始まりを、次に来る「最後」まで遅らせても、掛かりうる物は減らない。だから候補は「最後」だけでよい)
func paymentHigh(spans []PaymentSpan, w int64) float64 {
	byFirst, byLast := append([]PaymentSpan(nil), spans...), append([]PaymentSpan(nil), spans...)
	sort.Slice(byFirst, func(i, j int) bool { return byFirst[i].First < byFirst[j].First })
	sort.Slice(byLast, func(i, j int) bool { return byLast[i].Last < byLast[j].Last })
	high, begun, ended, f, e := 0.0, 0.0, 0.0, 0, 0
	for _, c := range byLast {
		for ; f < len(byFirst) && byFirst[f].First < c.Last+w; f++ {
			begun += byFirst[f].High
		}
		for ; e < len(byLast) && byLast[e].Last < c.Last; e++ {
			ended += byLast[e].High
		}
		high = math.Max(high, begun-ended)
	}
	return high
}

// mergePaymentSpans は、1 つの部品の行をまとめる。下限と上限は、行を分けたまま計算した値を持つ。
func mergePaymentSpans(rows []PaymentSpan, w int64) PaymentSpan {
	out := rows[0]
	out.N = 0
	for _, r := range rows {
		out.First, out.Last, out.N = min(out.First, r.First), max(out.Last, r.Last), math.Min(out.N+r.N, maxRequestCount)
	}
	out.Low, out.High = math.Min(paymentLow(rows, w), out.N), math.Min(paymentHigh(rows, w), out.N)
	return out
}

// PaymentWindow は、件数 Count が窓 1 つに入りうる (入ると言える) 範囲。From・To は、数えた要求の最初と最後 (UNIX ミリ秒)、At は窓の始まり (下限では From)、Day はその日。
type PaymentWindow struct {
	From, To int64
	At       int64
	Count    float64
	Day      string
}

func paymentDay(ms int64) string { return time.UnixMilli(ms).UTC().Format(record.DateLayout) }

// PaymentLows は、部品ごとの幅 cells (重ならない) から、下限の窓を全部返す。部品 1 つの中の下限と、隣り合う部品をまたぐ区間の下限。
func PaymentLows(cells []PaymentSpan, window time.Duration) []PaymentWindow {
	l, w := sortedPayment(cells), window.Milliseconds()
	var out []PaymentWindow
	for i, a := range l {
		out = append(out, PaymentWindow{a.First, a.Last, a.First, a.Low, paymentDay(a.First)})
		sum := a.N
		// 長い区間は薄まるだけなので、窓と部品 2 つ分までを見る (間引いても下限のまま)
		for _, b := range l[i+1:] {
			if b.Last-a.First > w+2*time.Hour.Milliseconds() {
				break
			}
			sum += b.N
			out = append(out, PaymentWindow{a.First, b.Last, a.First, math.Ceil(sum / paymentPieces(b.Last-a.First, w)), paymentDay(a.First)})
		}
	}
	return out
}

// PaymentHighs は、上限の窓を全部返す (部品の最後を始まりとする窓ごとに 1 つ)。
func PaymentHighs(cells []PaymentSpan, window time.Duration) []PaymentWindow {
	l, w := sortedPayment(cells), window.Milliseconds()
	var out []PaymentWindow
	for _, c := range l {
		p := PaymentWindow{From: c.First, To: c.Last, At: c.Last, Day: paymentDay(c.Last)}
		for _, s := range l {
			if s.First < c.Last+w && s.Last >= c.Last {
				p.From, p.To, p.Count = min(p.From, s.First), max(p.To, s.Last), p.Count+s.High
			}
		}
		out = append(out, p)
	}
	return out
}

func sortedPayment(cells []PaymentSpan) []PaymentSpan {
	l := append([]PaymentSpan(nil), cells...)
	sort.Slice(l, func(i, j int) bool { return l[i].First < l[j].First })
	return l
}

// paymentTime は A の時刻の列を UNIX ミリ秒で読む。exact は、ミリ秒まで書いてあるか (秒までの時刻は、その秒のどこか分からない)。
func paymentTime(s string) (ms int64, exact, ok bool) {
	t, ok := parseTime(s)
	if !ok {
		return 0, false, false
	}
	return t.UnixMilli(), strings.Contains(s, ".") || !strings.Contains(s, ":"), true
}

// paymentRow は、部品 [start, start+length) の行 raw の n 件の幅。
func paymentRow(raw map[string]string, n float64, start time.Time, length time.Duration, w int64) PaymentSpan {
	lo, hi := start.UnixMilli(), start.Add(length).UnixMilli()-1
	first, last, exact := lo, hi, false
	in := func(ms int64) bool { return ms >= lo && ms <= hi }
	a, exactA, okA := paymentTime(raw["a_t"])
	okA = okA && in(a)
	if okA {
		first = a
		if n == 1 {
			last, exact = a, exactA // 1 件だけなら、最初が最後
		}
	}
	if b, exactB, ok := paymentTime(raw["a_t2"]); ok && in(b) && b >= first {
		last, exact = b, exactB && exactA && okA
		if !exactB {
			last = min(b+999, hi)
		}
	} else if okA && n == 1 && !exactA {
		last = min(a+999, hi)
	}
	return newPaymentSpan(n, first, last, exact, w)
}

// paymentDone は、1 つの部品の確定。first・last は、通ったかもしれない要求の在りうる範囲。from・to は、通った要求が必ず 1 つは在る範囲 (sure の時だけ)。
type paymentDone struct {
	ok          float64
	first, last int64
	sure        bool
	from, to    int64
}

func (d *paymentDone) add(s PaymentSpan, passed, unknown float64) {
	if d.last == 0 || s.First < d.first {
		d.first = s.First
	}
	d.last = max(d.last, s.Last)
	if passed < 1 {
		return
	}
	d.ok = math.Min(d.ok+passed, maxRequestCount)
	from, to := s.First, s.Last
	if passed == s.N && unknown == 0 && s.High < s.N {
		from = to // 全部が通り、最後がちょうど要求の時刻
	}
	if !d.sure || to-from < d.to-d.from {
		d.sure, d.from, d.to = true, from, to
	}
}

type paymentKey struct{ form, name, user string }

type paymentPart struct {
	start  time.Time
	length time.Duration
}

func (p paymentPart) key() string {
	return fmt.Sprintf("%s|%d", p.start.UTC().Format("15:04"), int(p.length/time.Minute))
}

// paymentCovered はこのソースの A の行から payment_probe の日の値を作るか (口の軸のあるソースだけ)。
func (c *Collector) paymentCovered() bool {
	return c.checks.PaymentProbe.Covers(c.src.ID) && c.writeCovered()
}

func (c *Collector) activityPayment() bool {
	return c.selected[record.KindHTTPUserActivity] && c.paymentCovered()
}

// paymentInput は、部品の行から読んだ、登録・くり返し・確定。
type paymentInput struct {
	cfg      config.PaymentProbe
	rejects  bool // rejected_paths を書いたソース
	w        int64
	read     map[paymentPart]bool // 口を読んだ部品 → 切れたか
	counts   map[paymentKey]map[paymentPart][]PaymentSpan
	done     map[paymentKey]map[paymentPart]*paymentDone
	rows     int
	overflow bool
}

// readPayment は、始まりが [first, to) の部品 spans (足し戻す前の行) を読む。
func readPayment(cfg config.PaymentProbe, rejects bool, first, to time.Time, spans []store.PartSpan) *paymentInput {
	in := &paymentInput{cfg: cfg, rejects: rejects, w: cfg.WindowDuration().Milliseconds(), read: map[paymentPart]bool{},
		counts: map[paymentKey]map[paymentPart][]PaymentSpan{}, done: map[paymentKey]map[paymentPart]*paymentDone{}}
	type match struct {
		register, repeat string
		completes        []string
	}
	matches := map[string]match{} // 口 → 当たる名前 (同じ口の行が多いので覚える)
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
		in.read[at] = in.read[at] || cut
		for _, raw := range p.Rows {
			r, ok := readWriteRow(raw)
			if !ok || cfg.Exempt(r.user, at.start.Format(record.DateLayout)) {
				continue
			}
			m, seen := matches[r.endpoint]
			if !seen {
				m = match{cfg.RegisterOf(r.endpoint), cfg.RepeatOf(r.endpoint), cfg.CompletesOf(r.endpoint)}
				matches[r.endpoint] = m
			}
			if m.register == "" && m.repeat == "" && len(m.completes) == 0 {
				continue
			}
			if in.rows++; in.rows > maxActivityUsers {
				in.overflow = true
				continue
			}
			s := paymentRow(raw, r.n, at.start, at.length, in.w)
			if m.register != "" {
				in.count(paymentKey{config.PaymentFlowForm, m.register, r.user}, at, s)
			}
			if m.repeat != "" {
				in.count(paymentKey{config.PaymentRepeatForm, m.repeat, r.user}, at, s)
			}
			a, ok := readActivityRow(raw)
			if !ok {
				continue
			}
			unknown := math.Max(0, r.n-a.passed-r.s4-r.s5)
			if in.rejects {
				unknown = 0
			}
			if a.passed < 1 && unknown < 1 {
				continue
			}
			for _, name := range m.completes {
				k := paymentKey{PaymentDoneForm, name, r.user}
				if in.done[k] == nil {
					in.done[k] = map[paymentPart]*paymentDone{}
				}
				if in.done[k][at] == nil {
					in.done[k][at] = &paymentDone{}
				}
				in.done[k][at].add(s, a.passed, unknown)
			}
		}
	}
	return in
}

func (in *paymentInput) count(k paymentKey, at paymentPart, s PaymentSpan) {
	if in.counts[k] == nil {
		in.counts[k] = map[paymentPart][]PaymentSpan{}
	}
	in.counts[k][at] = append(in.counts[k][at], s)
}

// emitPaymentProbe は [from, to) の A の部品 spans (足し戻す前の行) から、読んだ部品の印と、線を超えうる人の部品ごとの幅を出す。
func (c *Collector) emitPaymentProbe(ctx context.Context, from, to time.Time, spans []store.PartSpan, sink collect.RecordSink) error {
	cfg := c.checks.PaymentProbe
	in := readPayment(cfg, len(c.prof.req.rejected) > 0, DayStart(from), to, spans)
	emit := func(day time.Time, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day.UTC().Format(record.DateLayout), Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	parts := make([]paymentPart, 0, len(in.read))
	for p := range in.read {
		parts = append(parts, p)
	}
	sort.Slice(parts, func(i, j int) bool {
		if !parts[i].start.Equal(parts[j].start) {
			return parts[i].start.Before(parts[j].start)
		}
		return parts[i].length < parts[j].length
	})
	for _, p := range parts {
		mark := 0.0
		if in.read[p] || in.overflow {
			mark = 1 // 数えきれなかった時も、切れた部品と同じに読む (件数は下限)
		}
		if err := emit(p.start, MetricPaymentRead, p.key(), mark); err != nil {
			return err
		}
	}
	type over struct {
		k     paymentKey
		cells map[paymentPart]PaymentSpan
		high  float64
	}
	var kept []over
	for k, rows := range in.counts {
		line, ok := cfg.Line(k.form, k.name)
		if !ok {
			continue
		}
		o := over{k: k, cells: map[paymentPart]PaymentSpan{}}
		var all []PaymentSpan
		for p, l := range rows {
			o.cells[p] = mergePaymentSpans(l, in.w)
			all = append(all, o.cells[p])
		}
		if o.high = paymentHigh(all, in.w); o.high > line {
			kept = append(kept, o)
		}
	}
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].high != kept[j].high {
			return kept[i].high > kept[j].high
		}
		a, b := kept[i].k, kept[j].k
		return a.form+"|"+a.name+"|"+a.user < b.form+"|"+b.name+"|"+b.user
	})
	if len(kept) > paymentStoreTop {
		lost := map[time.Time]float64{}
		for _, o := range kept[paymentStoreTop:] {
			days := map[time.Time]bool{}
			for p := range o.cells {
				days[DayStart(p.start)] = true
			}
			for d := range days {
				lost[d]++
			}
		}
		for d, n := range lost {
			if err := emit(d, MetricPaymentDropped, "", n); err != nil {
				return err
			}
		}
		kept = kept[:paymentStoreTop]
	}
	type field struct {
		name string
		v    float64
	}
	put := func(k paymentKey, p paymentPart, fields ...field) error {
		for _, f := range fields {
			if err := emit(p.start, MetricPaymentCell, strings.Join([]string{k.form, k.name, k.user, p.key(), f.name}, "|"), f.v); err != nil {
				return err
			}
		}
		return nil
	}
	for _, o := range kept {
		for _, p := range parts {
			if s, ok := o.cells[p]; ok {
				if err := put(o.k, p, field{"n", s.N}, field{"low", s.Low}, field{"high", s.High}, field{"first", float64(s.First)}, field{"last", float64(s.Last)}); err != nil {
					return err
				}
			}
			if o.k.form != config.PaymentFlowForm {
				continue
			}
			k := paymentKey{PaymentDoneForm, o.k.name, o.k.user}
			d := in.done[k][p]
			if d == nil {
				continue
			}
			fields := []field{{"ok", d.ok}, {"first", float64(d.first)}, {"last", float64(d.last)}}
			if d.sure {
				fields = append(fields, field{"from", float64(d.from)}, field{"to", float64(d.to)})
			}
			if err := put(k, p, fields...); err != nil {
				return err
			}
		}
	}
	return nil
}

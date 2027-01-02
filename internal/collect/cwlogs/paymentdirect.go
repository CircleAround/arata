package cwlogs

import (
	"context"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// payment_probe の direct (ログインの無い要求が来てはいけない口に来た、番号の無い書き込み。ADR 0165 の 6 節) の日の値。
//
// 決定 (ADR 0165 の 6 節):
//   - 材料は、送り元の単位の書き込み (ADR 0154 の (a)) がクエリ A に足す行。A の文・本数・読む範囲は変えない
//   - 1 件から知らせるので、番号の在る要求が「番号なし」に見える形を除く。除いた数は、どれも残して注記に出す (黙って消さない)
//     (a) actor の行の時刻が Started の行より先で、間に部品の境がある要求は、前の部品では番号あり、次の部品では番号なしに見える。
//     同じ送り元・同じ口・同じ結果の番号ありの要求が、境の前の 1 秒に在る時だけ、境の後の 1 秒の番号なしから、その数を上限に引く
//     (b) ステータスの分からない要求は、終わりの行が問い合わせの範囲に無い。actor の行も範囲の外かもしれないので数えない
//     (rejected_paths を書いたソースでは、断りの転送も A の列から分けられず、ここに入る)
//   - 送り元 (IPv6 は /64) を持つ値は期限のある表に置く。利用者の番号は持たない
const (
	// MetricPaymentDirect は key = <口の名前>|<送り元>|<部品の始まり HH:MM>|<部品の長さ (分)>|<欄>。
	// 欄は ok (通った数)・s4・s5・first・last と、ok が 1 以上なら pass (通った要求の在る行の最初)。時刻は UNIX ミリ秒。
	MetricPaymentDirect = "payment_probe_direct"
	// MetricPaymentDirectRead は key = <部品の始まり>|<長さ>。番号の無い書き込みを読んだ部品の印。値は、行の上限で切れた部品が 1、ほかは 0。送り元の値と同じ表に置く。
	MetricPaymentDirectRead = "payment_probe_direct_read"
	// MetricPaymentDirectSkipped は key = unknown (ステータスの分からない要求の数)・boundary (部品の境で引いた数)・dropped (残さなかった送り元と口の組の数)。0 は出さない。
	MetricPaymentDirectSkipped = "payment_probe_direct_skipped"

	PaymentSkippedUnknown  = "unknown"
	PaymentSkippedBoundary = "boundary"
	PaymentSkippedDropped  = "dropped"

	// paymentEdge は、(a) で見る境の前後の長さ。
	paymentEdge = time.Second
)

// directCounts は、結果ごとの要求の数 (通った・4xx・5xx)。
type directCounts [3]float64

func (d directCounts) sum() float64 { return d[0] + d[1] + d[2] }

// readDirectCounts は行 raw の n 件の結果。和は n を超えない。
func readDirectCounts(raw map[string]string, n float64) directCounts {
	var out directCounts
	left := n
	for i, v := range []float64{num(raw["a_n_ok"]) + num(raw["a_n_pr"]), num(raw[activityWrite4xx]), num(raw[activityWrite5xx])} {
		if v = math.Floor(v); v >= 1 {
			out[i] = math.Min(v, left)
			left -= out[i]
		}
	}
	return out
}

// edgeCount は、n 件の幅 s のうち、確かに [lo, hi) (UNIX ミリ秒) に在る数。端の時刻は、両端がちょうど要求の時刻の時だけ使う。
// 境の前は最後 (tail)、境の後は最初を見る。
func edgeCount(s PaymentSpan, known, tail bool, lo, hi int64) float64 {
	in := func(ms int64) bool { return ms >= lo && ms < hi }
	switch {
	case !known:
		return 0
	case in(s.First) && in(s.Last):
		return s.N
	case tail && in(s.Last), !tail && in(s.First):
		return 1
	}
	return 0
}

// knownSpan は、行の最初と最後がどちらも要求の時刻として読めるか (最後の列が無ければ、1 件だけの行は最初が最後)。
func knownSpan(raw map[string]string, n float64) bool {
	_, _, a := paymentTime(raw["a_t"])
	_, _, b := paymentTime(raw["a_t2"])
	return a && (b || n == 1)
}

type directEdge struct {
	at       int64 // 境 (UNIX ミリ秒)
	ip       netip.Addr
	endpoint string
}

type directBudget struct {
	n    float64
	kind [3]bool // 番号ありの行に在る結果
}

type directKey struct{ name, subject string }

type directCell struct {
	counts      directCounts
	first, last int64
	pass        int64 // 通った要求の在る行の最初 (通った物が無ければ 0)
}

// directInput は、部品の行から読んだ、番号の無い書き込み。
type directInput struct {
	read    map[paymentPart]bool // 読んだ部品 → 切れたか
	cells   map[directKey]map[paymentPart]*directCell
	skipped map[string]map[time.Time]float64 // 理由 → 日
}

func (in *directInput) skip(why string, day time.Time, n float64) {
	if n <= 0 {
		return
	}
	if in.skipped[why] == nil {
		in.skipped[why] = map[time.Time]float64{}
	}
	in.skipped[why][day] = math.Min(in.skipped[why][day]+n, maxRequestCount)
}

// readDirect は、始まりが [first, to) の部品 spans (番号の無い行を外す前) を読む。spans には、境を見るために first の前の部品も渡す。
func readDirect(cfg config.PaymentProbe, counted func(netip.Addr, time.Time) bool, first, to time.Time, spans []store.PartSpan) *directInput {
	in := &directInput{read: map[paymentPart]bool{}, cells: map[directKey]map[paymentPart]*directCell{}, skipped: map[string]map[time.Time]float64{}}
	w := cfg.WindowDuration().Milliseconds()
	names := map[string]string{}
	nameOf := func(ep string) string {
		n, ok := names[ep]
		if !ok {
			n = cfg.DirectOf(ep)
			names[ep] = n
		}
		return n
	}
	sized := func(p store.PartSpan) bool { return p.Length == time.Hour || p.Length == store.PartQuarter }
	// 番号ありの要求のうち、部品の終わりの直前に在る物
	edges := map[directEdge][]*directBudget{}
	for _, p := range spans {
		if !sized(p) {
			continue
		}
		end := p.Start.Add(p.Length).UnixMilli()
		for _, raw := range p.Rows {
			r, ok := readWriteRow(raw)
			if !ok || nameOf(r.endpoint) == "" {
				continue
			}
			ip, err := netip.ParseAddr(strings.TrimSpace(raw["ip"]))
			if err != nil {
				continue
			}
			s := paymentRow(raw, r.n, p.Start, p.Length, w)
			if n := edgeCount(s, knownSpan(raw, r.n), true, end-paymentEdge.Milliseconds(), end); n > 0 {
				b := &directBudget{n: n}
				for i, v := range readDirectCounts(raw, r.n) {
					b.kind[i] = v > 0
				}
				k := directEdge{end, ip.Unmap(), r.endpoint}
				edges[k] = append(edges[k], b)
			}
		}
	}
	rows := 0
	for _, p := range spans {
		if p.Start.Before(first) || !p.Start.Before(to) || !sized(p) {
			continue
		}
		stamped, cut := false, false
		for _, raw := range p.Rows {
			stamped = stamped || raw[activityIPRead] == "1" && raw[activityWriteRead] == "1"
			cut = cut || raw[activityTrunc] == "1"
		}
		if !stamped {
			continue // 番号の無い書き込みを読んでいない旧い部品
		}
		at, day := paymentPart{p.Start.UTC(), p.Length}, DayStart(p.Start)
		in.read[at] = in.read[at] || cut
		for _, raw := range p.Rows {
			r, ok := readIPWriteRow(raw)
			if !ok || counted != nil && !counted(r.ip, r.hour) {
				continue
			}
			name := nameOf(r.endpoint)
			if name == "" {
				continue
			}
			if rows++; rows > maxActivityUsers {
				in.read[at] = true // 数えきれなかった時も、切れた部品と同じに読む
				continue
			}
			counts := readDirectCounts(raw, r.n)
			in.skip(PaymentSkippedUnknown, day, r.n-counts.sum())
			s, start := paymentRow(raw, r.n, at.start, at.length, w), at.start.UnixMilli()
			near := edgeCount(s, knownSpan(raw, r.n), false, start, start+paymentEdge.Milliseconds())
			for _, b := range edges[directEdge{start, r.ip, r.endpoint}] {
				for i := range counts {
					if !b.kind[i] {
						continue
					}
					n := math.Min(math.Min(near, b.n), counts[i])
					counts[i], near, b.n = counts[i]-n, near-n, b.n-n
					in.skip(PaymentSkippedBoundary, day, n)
				}
			}
			if counts.sum() < 1 {
				continue
			}
			k := directKey{name, r.subject}
			if in.cells[k] == nil {
				in.cells[k] = map[paymentPart]*directCell{}
			}
			c := in.cells[k][at]
			if c == nil {
				c = &directCell{first: s.First, last: s.Last}
				in.cells[k][at] = c
			}
			c.first, c.last = min(c.first, s.First), max(c.last, s.Last)
			if counts[0] >= 1 && (c.pass == 0 || s.First < c.pass) {
				c.pass = s.First
			}
			for i := range counts {
				c.counts[i] = math.Min(c.counts[i]+counts[i], maxRequestCount)
			}
		}
	}
	return in
}

// emitPaymentDirect は [from, to) の A の部品 spans (番号の無い行を外す前) から、番号の無い書き込みの日の値を出す。
func (c *Collector) emitPaymentDirect(ctx context.Context, from, to time.Time, spans []store.PartSpan, sink collect.RecordSink) error {
	cfg := c.checks.PaymentProbe
	first := DayStart(from)
	// 最初の日の頭の境を見るために、前の日の最後の 1 時間の部品も見る (置いてある部品を読むだけ)。無い時だけ 0 時の境の引き算ができない
	before, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, first.Add(-time.Hour), first)
	if err != nil {
		return err
	}
	all := before
	for _, p := range spans {
		if !p.Start.Before(first) {
			all = append(all, p)
		}
	}
	var counted func(netip.Addr, time.Time) bool
	if c.Write != nil {
		counted = c.Write.Counted
	}
	in := readDirect(cfg, counted, first, to, all)
	emit := func(day time.Time, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day.UTC().Format(record.DateLayout), Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	for p, cut := range in.read {
		mark := 0.0
		if cut {
			mark = 1
		}
		if err := emit(p.start, MetricPaymentDirectRead, p.key(), mark); err != nil {
			return err
		}
	}
	// 残す組は (日, 口, 送り元) ごとに数える。通った送り元を先に、件数の多い順
	type group struct {
		day time.Time
		k   directKey
	}
	totals := map[group]directCounts{}
	for k, parts := range in.cells {
		for p, v := range parts {
			g := group{DayStart(p.start), k}
			t := totals[g]
			for i := range t {
				t[i] += v.counts[i]
			}
			totals[g] = t
		}
	}
	byDay := map[time.Time][]group{}
	for g := range totals {
		byDay[g.day] = append(byDay[g.day], g)
	}
	keep := map[group]bool{}
	for day, l := range byDay {
		sort.Slice(l, func(i, j int) bool {
			a, b := totals[l[i]], totals[l[j]]
			if (a[0] > 0) != (b[0] > 0) {
				return a[0] > 0
			}
			if a.sum() != b.sum() {
				return a.sum() > b.sum()
			}
			return l[i].k.name+"|"+l[i].k.subject < l[j].k.name+"|"+l[j].k.subject
		})
		for i, g := range l {
			if i < paymentStoreTop {
				keep[g] = true
			} else {
				in.skip(PaymentSkippedDropped, day, 1)
			}
		}
	}
	for why, days := range in.skipped {
		for day, n := range days {
			if err := emit(day, MetricPaymentDirectSkipped, why, n); err != nil {
				return err
			}
		}
	}
	for k, parts := range in.cells {
		for p, v := range parts {
			if !keep[group{DayStart(p.start), k}] {
				continue
			}
			fields := map[string]float64{"ok": v.counts[0], "s4": v.counts[1], "s5": v.counts[2], "first": float64(v.first), "last": float64(v.last)}
			if v.pass > 0 {
				fields["pass"] = float64(v.pass)
			}
			for f, x := range fields {
				if err := emit(p.start, MetricPaymentDirect, strings.Join([]string{k.name, k.subject, p.key(), f}, "|"), x); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

package checks

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// PaymentProbe は、カード・支払いの試しを見る (ADR 0165)。登録をくり返して確定へ進まない動き (flows) と、1 人が同じ口をくり返す動き (repeats)。番号の無い書き込み (direct) は payment_direct.go。
// 材料は cwlogs の payment_probe_* の日の値 (クエリ A の口の軸の部品の行から作る。Insights は流さず、A の文も変えない)。
//
// 決定 (ADR 0165):
//   - 窓 (window) の中の最大の件数は、下限と上限の幅でしか分からない。下限が線を超えれば high、上限だけなら medium。線を超える = 書いた数より多い
//   - 「確定へ進んだか」は、登録の行の幅の前後 window の範囲で決め、確かに無い・在るかもしれない・確かに在る、の 3 つに分ける。
//     確かに在れば線を completed_factor 倍にし、在るかもしれなければ medium まで
//   - 範囲をまだ読み終えていなければ保留し、数だけを coverage.notes に出す (回し方で答えを変えない)。確定が在っても超える件数なら待たない。
//     範囲の先の部品を読んだのに、そこだけ穴・切れなら、もう待っても決まらないので「在るかもしれない」。部品がもう来ない時も、paymentHold で同じに決める
//   - repeats は、確かに超えた時だけ知らせる (上限だけの人は数を注記する)
//   - hourly はいつも前の日も評価する (ADR 0147)。日をまたぐ窓は、始まりの日の指摘にする。同じ日は 1 つ
type PaymentProbe struct {
	Config config.PaymentProbe
	except *exceptRun // 見張りの一覧の例外 (ApplyExceptions。ADR 0166)
}

const (
	paymentProbeName       = "payment_probe"
	paymentRepeatKeyPrefix = config.PaymentRepeatForm // playbook の表に書ける形 (| を含めない)

	// 確定に進んだか (data の completed)。
	paymentNone  = "none"
	paymentMaybe = "maybe"
	paymentYes   = "yes"

	// paymentHold は、続きの部品を待つ長さ。これを過ぎても来なければ、読んでいない穴と同じに決める。
	// 範囲の終わりは窓の日の翌日の 2 時まで (部品 1 時間と window の上限 60 分) なので、判定が前の日を評価しているうちに必ず決まる。
	paymentHold = 12 * time.Hour
)

func (PaymentProbe) Name() string         { return paymentProbeName }
func (PaymentProbe) Cadence() Cadence     { return Hourly }
func (PaymentProbe) Mode() Mode           { return ModeEvent }
func (PaymentProbe) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c PaymentProbe) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + paymentProbeName + ".sources is empty (nothing to count; see `arata help ai playbook " + paymentProbeName + "`)"
	}
	return ""
}

func (c PaymentProbe) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// paymentKey は判定の単位。
type paymentKey struct{ source, form, name, user string }

// paymentPart は読んだ部品 (UNIX ミリ秒。終わりを含まない)。
type paymentPart struct {
	from, to int64
	cut      bool
}

// paymentDone は 1 つの部品の確定。
type paymentDone struct {
	ok, first, last, from, to float64
	sure                      bool
}

// paymentData は日の値を読んだ物。
type paymentData struct {
	parts   map[string][]paymentPart // ソース → 読んだ部品 (始まりの順。重ならない)
	cells   map[paymentKey][]cwlogs.PaymentSpan
	done    map[paymentKey][]paymentDone // form は flows
	dropped map[string]map[string]bool   // ソース → 日
}

// paymentPartOf は、日 day の部品の key (<始まり HH:MM>|<長さ>)。
func paymentPartOf(day time.Time, key string) (paymentPart, bool) {
	at, minutes, ok := gapPartKey(key)
	start := day.Add(at)
	return paymentPart{from: start.UnixMilli(), to: start.Add(time.Duration(minutes) * time.Minute).UnixMilli()}, ok
}

// disjointParts は、部品を始まりの順に並べ、1 時間の部品と 15 分の部品が重なれば長いほうだけを残す (二重に数えない)。known は残した部品 (cut は付けない)。
func disjointParts(l []paymentPart) (keep []paymentPart, known map[paymentPart]bool) {
	sort.Slice(l, func(i, j int) bool { return l[i].from < l[j].from || l[i].from == l[j].from && l[i].to > l[j].to })
	known = map[paymentPart]bool{}
	for _, p := range l {
		if n := len(keep); n > 0 && p.from < keep[n-1].to {
			continue
		}
		keep = append(keep, p)
		known[paymentPart{from: p.from, to: p.to}] = true
	}
	return keep, known
}

// loadPayment は [from, to] の日の値を読む。形の違う key・範囲の外の値・読んだ印の無い部品の値は読まない (ストアの値は信用しない)。
func (c PaymentProbe) loadPayment(ctx context.Context, q store.Query, from, to string) (*paymentData, error) {
	out := &paymentData{parts: map[string][]paymentPart{}, cells: map[paymentKey][]cwlogs.PaymentSpan{}, done: map[paymentKey][]paymentDone{}, dropped: map[string]map[string]bool{}}
	get := func(metric string, fn func(m record.Metric, day time.Time)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Config.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if day, err := time.Parse(record.DateLayout, m.Date); err == nil && c.Config.Covers(m.Source) && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				fn(m, day)
			}
		}
		return nil
	}
	if err := get(cwlogs.MetricPaymentRead, func(m record.Metric, day time.Time) {
		if p, ok := paymentPartOf(day, m.Key); ok {
			p.cut = m.Value > 0
			out.parts[m.Source] = append(out.parts[m.Source], p)
		}
	}); err != nil {
		return nil, err
	}
	known := map[string]map[paymentPart]bool{}
	for src, l := range out.parts {
		out.parts[src], known[src] = disjointParts(l)
	}
	if err := get(cwlogs.MetricPaymentDropped, func(m record.Metric, _ time.Time) {
		if m.Value > 0 {
			if out.dropped[m.Source] == nil {
				out.dropped[m.Source] = map[string]bool{}
			}
			out.dropped[m.Source][m.Date] = true
		}
	}); err != nil {
		return nil, err
	}
	type slot struct {
		paymentKey
		part paymentPart
	}
	vals := map[slot]map[string]float64{}
	if err := get(cwlogs.MetricPaymentCell, func(m record.Metric, day time.Time) {
		f := strings.Split(m.Key, "|") // 形|名前|利用者|始まり|長さ|欄
		if len(f) != 6 || !validWriteSubject(WriteSubjectUser, f[2]) {
			return
		}
		p, ok := paymentPartOf(day, f[3]+"|"+f[4])
		if !ok || !known[m.Source][p] {
			return
		}
		k := slot{paymentKey{m.Source, f[0], f[1], f[2]}, p}
		if vals[k] == nil {
			vals[k] = map[string]float64{}
		}
		vals[k][f[5]] = m.Value
	}); err != nil {
		return nil, err
	}
	for k, v := range vals {
		in := func(a, b float64) bool { return float64(k.part.from) <= a && a <= b && b < float64(k.part.to) }
		if !in(v["first"], v["last"]) {
			continue
		}
		if k.form == cwlogs.PaymentDoneForm {
			d := paymentDone{ok: math.Min(v["ok"], maxWriteCount), first: v["first"], last: v["last"], from: v["from"], to: v["to"]}
			d.sure = d.ok >= 1 && in(d.from, d.to) && d.from >= d.first && d.to <= d.last
			k.form = config.PaymentFlowForm
			out.done[k.paymentKey] = append(out.done[k.paymentKey], d)
			continue
		}
		s := cwlogs.PaymentSpan{First: int64(v["first"]), Last: int64(v["last"]), N: v["n"], Low: v["low"], High: v["high"]}
		if 1 <= s.Low && s.Low <= s.High && s.High <= s.N && s.N <= maxWriteCount {
			// 例外は、部品を残して数だけを 0 にする。部品を除くと窓の幅が変わり、確定 (complete) が窓から外れて新しい指摘になりうる
			if c.except.drop(k.user, c.except.name(k.name), s.First, s.Last, s.N) {
				s.N, s.Low, s.High = 0, 0, 0
			}
			out.cells[k.paymentKey] = append(out.cells[k.paymentKey], s)
		}
	}
	return out, nil
}

// paymentRead は、読んだ部品 parts が、範囲 [a, b] (UNIX ミリ秒) をどこまで覆うか。
// pending は、続きの部品がまだ来ていない。unsure は、待っても決まらない穴か、切れた部品がある。
func paymentRead(parts []paymentPart, a, b, now int64) (pending, unsure bool) {
	pos := a
	for _, p := range parts {
		if p.to <= pos {
			continue
		}
		if p.from > pos {
			unsure = true // 先の部品は読んだのに、手前に穴がある (初めて読んだ部品の前も同じ)
		}
		if p.from > b {
			return false, true
		}
		unsure = unsure || p.cut
		if pos = p.to; pos > b {
			return false, unsure
		}
	}
	if now >= b+paymentHold.Milliseconds() {
		return false, true
	}
	return true, unsure
}

// completed は、登録の範囲 [x.From, x.To] の前後 window に、確定が在るか。
func (c PaymentProbe) completed(x cwlogs.PaymentWindow, done []paymentDone, parts []paymentPart, now int64) (state string, pending bool) {
	w := c.Config.WindowDuration().Milliseconds()
	a, b := x.From-w, x.To+w
	maybe := false
	for _, d := range done {
		if d.sure && d.from >= float64(a) && d.to <= float64(b) {
			return paymentYes, false
		}
		maybe = maybe || d.last >= float64(a) && d.first <= float64(b)
	}
	pending, unsure := paymentRead(parts, a, b, now)
	if maybe || unsure {
		return paymentMaybe, pending
	}
	return paymentNone, pending
}

// paymentHit は、1 つの窓の判定。
type paymentHit struct {
	win       cwlogs.PaymentWindow
	lower     bool // 下限の窓か
	severity  Severity
	completed string
}

// better は、h を見出しにするか (重い順、下限の順、件数の多い順、早い順)。
func (h paymentHit) better(o paymentHit) bool {
	switch {
	case h.severity != o.severity:
		return h.severity.Rank() > o.severity.Rank()
	case h.lower != o.lower:
		return h.lower
	case h.win.Count != o.win.Count:
		return h.win.Count > o.win.Count
	case h.win.To-h.win.From != o.win.To-o.win.From:
		return h.win.To-h.win.From < o.win.To-o.win.From
	}
	return h.win.From < o.win.From
}

// judgeFlow は flows の 1 つの窓の重大度 (空なら知らせない)。held は、続きを読むまで決めないか。
func (c PaymentProbe) judgeFlow(x cwlogs.PaymentWindow, lower bool, line float64, done []paymentDone, parts []paymentPart, now int64) (h paymentHit, held bool) {
	if x.Count <= line {
		return h, false
	}
	state, pending := c.completed(x, done, parts, now)
	h = paymentHit{win: x, lower: lower, completed: state}
	if x.Count > line*c.Config.CompletedFactor {
		// 確定が在っても超える件数: 続きを待たない (その時の「無い」は、まだ言い切れない)
		if pending && state == paymentNone {
			h.completed = paymentMaybe
		}
		h.severity = Medium
		if lower {
			h.severity = High
		}
		return h, false
	}
	switch {
	case pending && state != paymentYes:
		return h, true
	case state == paymentNone && lower:
		h.severity = High
	case state != paymentYes:
		h.severity = Medium
	}
	return h, false
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記を添えて返す (Noter)。
func (c PaymentProbe) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	in, err := c.loadPayment(ctx, q, addDays(dates[0], -1), addDays(dates[len(dates)-1], 1))
	if err != nil {
		return nil, nil, err
	}
	eval := map[string]bool{}
	for _, d := range dates {
		eval[d] = true
	}
	now, window := w.To.UnixMilli(), c.Config.WindowDuration()
	out := map[string]Observation{}
	held, over := map[string]map[string]bool{}, map[string]map[string]bool{} // ソース → 利用者
	mark := func(m map[string]map[string]bool, src, user string) {
		if m[src] == nil {
			m[src] = map[string]bool{}
		}
		m[src][user] = true
	}
	for k, cells := range in.cells {
		line, ok := c.Config.Line(k.form, k.name)
		if !ok {
			continue // 今の設定に無い名前
		}
		lows, highs := cwlogs.PaymentLows(cells, window), cwlogs.PaymentHighs(cells, window)
		best := map[string]paymentHit{} // 日 → 見出しの窓
		waits := false
		see := func(x cwlogs.PaymentWindow, lower bool) {
			if !eval[x.Day] {
				return
			}
			h := paymentHit{win: x, lower: lower}
			if k.form == config.PaymentRepeatForm {
				if x.Count <= line {
					return
				}
				if !lower {
					if own[x.Day] {
						mark(over, k.source, k.user)
					}
					return
				}
				h.severity = Severity(c.repeatSeverity(k.name))
			} else {
				var hold bool
				h, hold = c.judgeFlow(x, lower, line, in.done[k], in.parts[k.source], now)
				waits = waits || hold
			}
			if h.severity == "" {
				return
			}
			if b, ok := best[x.Day]; !ok || h.better(b) {
				best[x.Day] = h
			}
		}
		for _, x := range lows {
			see(x, true)
		}
		for _, x := range highs {
			see(x, false)
		}
		if waits {
			mark(held, k.source, k.user)
		}
		for day, h := range best {
			if k.form == config.PaymentRepeatForm {
				delete(over[k.source], k.user) // 確かに超えた人は、注記の数に入れない
			}
			o := c.observe(k, day, h, line, lows, highs, in.done[k])
			out[o.Key] = o
		}
	}
	var notes []string
	for _, src := range c.Config.Sources {
		note := func(format string, a ...any) {
			notes = append(notes, paymentProbeName+": "+src+": "+fmt.Sprintf(format, a...))
		}
		if len(c.Config.Flows)+len(c.Config.RepeatRows) > 0 {
			c.readNotes(in, src, dates, own, note)
		}
		if n := len(held[src]); n > 0 {
			note("%d 人の登録が線を超えうるが、その後の %s をまだ読み終えていない (確定へ進んだかを、続きを読んだ回で決める)", n, c.Config.Window)
		}
		if n := len(over[src]); n > 0 {
			note("repeats の回数が線を超えうる人が %d 人いる (部品の行からは、確かに超えたと言えない。知らせていない)", n)
		}
	}
	direct, more, err := c.evaluateDirect(ctx, q, dates, own, al)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range direct {
		out[o.Key] = o
	}
	return sortedObs(out), append(notes, more...), nil
}

func (c PaymentProbe) repeatSeverity(name string) string {
	for _, r := range c.Config.RepeatRows {
		if r.Name == name {
			return r.Severity
		}
	}
	return string(Medium)
}

// partGaps は、日 day の、読んでいない範囲と、行の上限で切れた部品の始まり。
func partGaps(parts []paymentPart, day string) (holes, cuts []string) {
	d, err := time.Parse(record.DateLayout, day)
	if err != nil || len(parts) == 0 {
		return nil, nil
	}
	hm := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("15:04") }
	lo, hi := max(d.UnixMilli(), parts[0].from), min(d.AddDate(0, 0, 1).UnixMilli(), parts[len(parts)-1].to)
	pos := lo
	for _, p := range parts {
		if p.to <= lo || p.from >= hi {
			continue
		}
		if p.from > pos {
			holes = append(holes, hm(pos)+"〜"+hm(p.from))
		}
		if p.cut {
			cuts = append(cuts, hm(p.from))
		}
		pos = p.to
	}
	if pos < hi {
		holes = append(holes, hm(pos)+"〜"+hm(hi))
	}
	return holes, cuts
}

// readNotes は、own の日の、読んでいない部品・切れた部品・残さなかった組の注記を出す。
func (c PaymentProbe) readNotes(in *paymentData, src string, dates []string, own map[string]bool, note func(string, ...any)) {
	parts := in.parts[src]
	if len(parts) == 0 {
		note("口ごとの件数を読んだ部品が無い (判定していない。0 件を「無かった」と読まない)")
		return
	}
	for _, day := range dates {
		if !own[day] {
			continue
		}
		holes, cuts := partGaps(parts, day)
		if len(holes) > 0 {
			note("%s の %s を読んでいない (その間の登録は数えず、確定は「在るかもしれない」とみなす)", day, strings.Join(holes, "・"))
		}
		if len(cuts) > 0 {
			note("%s の %s からの部品は行の上限で切れた (回数は下限。線を超えなかった人を「無かった」と読まない)", day, strings.Join(cuts, "・"))
		}
		if in.dropped[src][day] {
			note("%s は線を超えうる人が多く、回数の少ない人を残していない", day)
		}
	}
}

// observe は 1 つの Key の観測。回数の下限と上限は、見出しの窓の範囲の中の、最大の幅。
func (c PaymentProbe) observe(k paymentKey, day string, h paymentHit, line float64, lows, highs []cwlogs.PaymentWindow, done []paymentDone) Observation {
	low, high := 0.0, 0.0
	if h.lower {
		low = h.win.Count
	} else {
		high = h.win.Count
	}
	for _, x := range lows {
		if x.From >= h.win.From && x.To <= h.win.To {
			low = math.Max(low, x.Count)
		}
	}
	for _, x := range highs {
		if h.lower && x.At >= h.win.From && x.At <= h.win.To {
			high = math.Max(high, x.Count)
		}
	}
	high = math.Max(high, low)
	rfc := func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }
	data := map[string]any{"source": k.source, "user": k.user, "date": day, "form": k.form, "endpoint": k.name, "count_min": low, "count_max": high, "line": line,
		"window": c.Config.Window, "first_time": rfc(h.win.From), "last_time": rfc(h.win.To)}
	count := fmt.Sprintf("%.0f", low)
	if high != low {
		count = fmt.Sprintf("%.0f〜%.0f", low, high)
	}
	span := fmt.Sprintf("%s の %s。%s から %s UTC", k.source, k.name, rfc(h.win.From), rfc(h.win.To))
	summary := fmt.Sprintf("%s が同じ口を %s のうちに %s 回くり返した (%s。線 %.0f)", k.user, c.Config.Window, count, span, line)
	if k.form == config.PaymentFlowForm {
		w := c.Config.WindowDuration().Milliseconds()
		passed := 0.0
		for _, d := range done {
			if d.last >= float64(h.win.From-w) && d.first <= float64(h.win.To+w) {
				passed += d.ok
			}
		}
		complete := ""
		for _, f := range c.Config.Flows {
			if f.Register == k.name {
				complete = f.Complete
			}
		}
		data["complete"], data["completed"], data["completed_requests"], data["completed_factor"] = complete, h.completed, passed, c.Config.CompletedFactor
		tail := map[string]string{paymentNone: "確定 (" + complete + ") へ進んでいない", paymentMaybe: "確定 (" + complete + ") へ進んだかは分からない",
			paymentYes: "確定 (" + complete + ") へ進んだ後も続けている"}[h.completed]
		summary = fmt.Sprintf("%s が登録を %s のうちに %s 回くり返し、%s (%s。線 %.0f)", k.user, c.Config.Window, count, tail, span, line)
	}
	return Observation{Check: paymentProbeName, Key: strings.Join([]string{k.form, k.source, k.user, day, k.name}, "|"), Severity: h.severity, Summary: summary,
		Fingerprint: fingerprint(h.severity, nil, h.completed), Data: data, grow: replaceSameDay("date")}
}

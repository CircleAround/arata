package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// 見張りの一覧の例外 (except。ADR 0166 の 4 節)。
//
// 決定:
//   - 外すのは判定の側。日の値・クエリ・平常帯・「いつもの送り元」の表は変えない。例外を取り消せば、次の回が元の数で判定し直す
//   - 期間に全部入る数だけを外す (時ごとの数は、その 1 時間が全部入る時)。境をまたぐ数は残す
//   - 見張りと同じ操作・同じ時は外さない。誤りの見張りの行と同じ対象の例外は、全部効かせない
//   - **例外を足しても、新しい Key は出ず、重大度も上がらない** (4 つの検査とも。FuzzExceptions が確かめる)

// Exception は例外の 1 行。
type Exception struct {
	ID, Target, Use string
	From, Expires   time.Time // Expires の時刻は含まない
	// Watched は、同じ操作を見る見張りの期間。BadWatch は、同じ対象の見張りの行に誤りがあるか (全部効かせない)。
	Watched  []ExceptPeriod
	BadWatch bool
}

// ExceptPeriod は期間 [From, To)。
type ExceptPeriod struct{ From, To time.Time }

// ExceptInput は、この回に使う例外 (Registry の外で engine が持つ)。
type ExceptInput struct {
	ByCheck map[string][]Exception
	// Hit は、口が名前 use に当たるか。sole は、use に当たる口がその 1 つだけか。
	Hit func(use, endpoint string) (hit, sole bool)
}

// Excepter は例外を受ける検査が満たす。返した検査の判定が、例外を効かせた判定。
type Excepter interface {
	Check
	Noter
	withExceptions(*exceptRun) Noter
}

func (c WriteRepeat) withExceptions(x *exceptRun) Noter   { c.except = x; return c }
func (c LongActivity) withExceptions(x *exceptRun) Noter  { c.except = x; return c }
func (c LoginFollowup) withExceptions(x *exceptRun) Noter { c.except = x; return c }
func (c PaymentProbe) withExceptions(x *exceptRun) Noter  { c.except = x; return c }

// exceptRun は、1 つの検査の 1 回の判定で使う例外と、外した数。nil なら何も外さない。
type exceptRun struct {
	list    []Exception
	hit     func(use, endpoint string) (hit, sole bool)
	since   time.Time // これより前の操作は外すが数えない (この回が判定する日の外)
	ops     []float64
	unknown []int
}

// covers は、ミリ秒の幅 [first, last] の操作を外してよいか。
func (x Exception) covers(first, last int64) bool {
	a, b := time.UnixMilli(first), time.UnixMilli(last)
	if x.BadWatch || a.Before(x.From) || !b.Before(x.Expires) {
		return false
	}
	return !slices.ContainsFunc(x.Watched, func(w ExceptPeriod) bool { return !b.Before(w.From) && a.Before(w.To) })
}

// drop は、対象 target の、match に当たる操作 n 回 (ミリ秒の幅 [first, last]) を外すか。外した数は、先に書いた行に数える。
func (r *exceptRun) drop(target string, match func(use string) bool, first, last int64, n float64) bool {
	if r == nil {
		return false
	}
	for i, x := range r.list {
		if x.Target == target && match(x.Use) && x.covers(first, last) {
			if !time.UnixMilli(first).Before(r.since) {
				r.ops[i] = math.Min(r.ops[i]+n, maxWriteCount)
			}
			return true
		}
	}
	return false
}

// name は、名前がそのまま操作の名前の検査の当て方。
func (r *exceptRun) name(name string) func(string) bool {
	return func(use string) bool { return use == name }
}

// endpoint は、口の検査の当て方。
func (r *exceptRun) endpoint(ep string) func(string) bool {
	return func(use string) bool { hit, _ := r.hit(use, ep); return hit }
}

// has は、対象 target の例外が在るか。
func (r *exceptRun) has(target string) bool {
	return r != nil && slices.ContainsFunc(r.list, func(x Exception) bool { return x.Target == target })
}

// hourMillis は、1 時間 h の最初と最後のミリ秒。
func hourMillis(h time.Time) (first, last int64) {
	return h.UnixMilli(), h.Add(time.Hour).UnixMilli() - 1
}

// ApplyExceptions は、例外を効かせて c を判定し直す。raw は例外の無い判定。例外が無い検査では raw をそのまま返す (2 度は判定しない)。
// 注記と表は、例外の無い判定の物を使う (呼び出し側)。
func ApplyExceptions(ctx context.Context, c Check, in *ExceptInput, raw []Observation, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []schema.WatchExcepted, error) {
	x, ok := c.(Excepter)
	dates := hourlyDates(w)
	if !ok || in == nil || len(dates) == 0 {
		return raw, nil, nil
	}
	day0, err := time.Parse(record.DateLayout, dates[0])
	if err != nil {
		return nil, nil, err
	}
	run := &exceptRun{hit: in.Hit, since: day0}
	for _, e := range in.ByCheck[c.Name()] {
		if e.Expires.After(day0) && e.From.Before(w.To) {
			run.list = append(run.list, e)
		}
	}
	if len(run.list) == 0 {
		return raw, nil, nil
	}
	run.ops, run.unknown = make([]float64, len(run.list)), make([]int, len(run.list))
	kept, _, err := x.withExceptions(run).EvaluateWithNotes(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	left := map[string]Severity{}
	for _, o := range kept {
		left[o.Key] = o.Severity
	}
	findings := make([]int, len(run.list))
	for _, o := range raw {
		if s, ok := left[o.Key]; ok && s.Rank() >= o.Severity.Rank() {
			continue
		}
		for i, e := range run.list {
			if run.ops[i] > 0 && run.touches(e, o) {
				findings[i]++
			}
		}
	}
	out := make([]schema.WatchExcepted, 0, len(run.list))
	for i, e := range run.list {
		r := schema.WatchExcepted{ID: e.ID, Check: c.Name(), Operations: run.ops[i], Findings: findings[i], UnknownHours: run.unknown[i]}
		switch {
		case e.BadWatch:
			r.Overridden = schema.ExceptBadWatchRow
		case slices.ContainsFunc(e.Watched, func(p ExceptPeriod) bool { return p.From.Before(e.Expires) && e.From.Before(p.To) }):
			r.Overridden = schema.ExceptWatched
		}
		out = append(out, r)
	}
	return kept, out, nil
}

// touches は、指摘 o が、例外 e の外した操作を含みうるか。1 人の指摘は対象で、多くの相手をまとめた指摘は単位と口で見る。
func (r *exceptRun) touches(e Exception, o Observation) bool {
	str := func(k string) string { s, _ := o.Data[k].(string); return s }
	switch ip, user := str("ip"), str("user"); {
	case user != "":
		if e.Target != user {
			return false
		}
	case ip != "":
		if e.Target != "ip:"+ip {
			return false
		}
	case (str("subject") == WriteSubjectIP) != strings.HasPrefix(e.Target, "ip:"):
		return false
	}
	ep := str("endpoint")
	if ep == "" {
		return true
	}
	if o.Check == paymentProbeName {
		return ep == e.Use
	}
	hit, _ := r.hit(e.Use, ep)
	return hit
}

// longestRun は、稼働した時の集まり hours の、[start, end] の中で一番長い連続 (同じ長さなら早いほう)。無ければ n は 0。
func longestRun(hours map[time.Time]float64, start, end time.Time) (from, to time.Time, n int) {
	var at time.Time
	run := 0
	for h := start; !h.After(end); h = h.Add(time.Hour) {
		if _, ok := hours[h]; !ok {
			run = 0
			continue
		}
		if run++; run == 1 {
			at = h
		}
		if run > n {
			from, to, n = at, h, run
		}
	}
	return from, to, n
}

// exceptHours は、対象 target の稼働した時 hours から、例外の口の書き込みを引いた物。残りが線 active に届かない時は「稼働していない」。
// 内訳 ops に無い口は引けない (時ごとに多い口だけを残しているため)。その時の数は unknown に出す。
func (r *exceptRun) exceptHours(target string, hours map[time.Time]float64, ops map[time.Time]map[string]float64, active float64) map[time.Time]float64 {
	if !r.has(target) {
		return hours
	}
	out := map[time.Time]float64{}
	for h, total := range hours {
		first, last := hourMillis(h)
		left, listed := total, 0.0
		sole := make([]bool, len(r.list))
		for _, ep := range sortedMapKeys(ops[h]) {
			n := math.Min(ops[h][ep], total)
			listed += n
			for i, x := range r.list {
				if x.Target == target {
					hit, one := r.hit(x.Use, ep)
					sole[i] = sole[i] || hit && one
				}
			}
			if r.drop(target, r.endpoint(ep), first, last, n) {
				left -= n
			}
		}
		for i, x := range r.list {
			if x.Target == target && x.covers(first, last) && listed < total && !sole[i] && !h.Before(r.since) {
				r.unknown[i]++
			}
		}
		if left >= active {
			out[h] = left
		}
	}
	return out
}

func exceptNote(start, end time.Time, n int) string {
	return fmt.Sprintf("。例外 (except) を除いた残り。元は %s から %s まで、外した時 %d", start.Format(longHourLayout), end.Format(longHourLayout), n)
}

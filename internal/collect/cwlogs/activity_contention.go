package cwlogs

import (
	"context"
	"fmt"
	"hash/fnv"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 再設定を「取り合い」で見る材料 (ADR 0150。user_inactive_access.contention を書いたときだけ)。
//
// 決定 (ADR 0150):
//   - 日の再設定の成功を全部見る (再設定の後に使われたかは問わない)。再設定のあった利用者だけの、前後 24 時間の再設定・ログインの失敗・
//     アカウントの変更・退会・送信を、再設定の日の値にする。IP は書かず、「利用者・種類・時刻・まとまり・数」だけを期限のある表に置く
//   - ログインの失敗と再設定の時刻は、行の最初と最後の要求の秒 (どちらも実際の失敗・再設定の時刻)。変更などの時刻は、行 (時 × 送り元 × 利用者) の幅で、概数
//   - 日の値は、次の日の時を読むたびに前の日の分も作り直す (emitActivity の from は読んだ日の前の日)。再設定の日の翌日の出来事も再設定の日に付く
//   - 設定を選ぶ前・入口を変える前・古い版で読んだ部品は読み直さず、読めた時の数 (inactive_reset_read_hours) に入れない。行の上限に当たった部品も入れない
const (
	// MetricResetEvents は key = <kind>:<id>|<種類>|<最初の秒>|<最後の秒>|<まとまり か ->。値は数。種類は reset・fail か after_reset の種類。
	MetricResetEvents = "inactive_reset_events"
	// MetricResetReadHours は key なし。その日のうち、取り合いの見方で全部の行を読めた時の数 (0 も出す)。無い日は、この見方で作っていない日。
	MetricResetReadHours = "inactive_reset_read_hours"
	// MetricResetDropped は key なし。inactiveStoreTop を超えて残さなかった、再設定のあった利用者の数。
	MetricResetDropped = "inactive_reset_dropped"

	// ResetEventReset・ResetEventFail は MetricResetEvents の種類 (ほかは after_reset の種類)。
	ResetEventReset = "reset"
	ResetEventFail  = "fail"
	// ResetNoGroup は読めない送り元のまとまり。
	ResetNoGroup = "-"
)

// activityContentionRead は、取り合いの見方で読んだ部品の印の行の列 (contentionReadMark)。
const activityContentionRead = "a_ct_read"

// maxResetEvents は利用者ごと・種類ごとに残す出来事の数。別の場所の物から残すので、多数の送り元からの失敗で変更や再設定を押し出せない。
const maxResetEvents = 64

// contentionReadMark は、読んだときの after_reset の入口の短いハッシュ (設定が変わったかを見分ける印で、秘密を守るものではない)。
func contentionReadMark(a config.AfterReset) string {
	var l []string
	for _, k := range a.Kinds() {
		for _, e := range a.Endpoints(k) {
			for _, m := range e.MatchKeys() {
				l = append(l, k+" "+m)
			}
		}
	}
	sort.Strings(l)
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.Join(l, "\n")))
	return fmt.Sprintf("%08x", h.Sum32())
}

// contention はこのソースで、再設定を取り合いで見るか。
func (c *Collector) contention() bool {
	return c.inactiveCovered() && c.checks.UserInactiveAccess.Contention.Enabled() && activityAuth(c.prof)
}

// resetEvent は、ある利用者の出来事 1 つ (同じ種類・まとまり・時の行をまとめたもの)。
type resetEvent struct {
	from, to time.Time
	group    string
	n        float64
}

type resetEventKey struct {
	group string
	hour  time.Time
}

// resetHistory は利用者 1 人の出来事 (種類 → まとまりと時 → 出来事)。
type resetHistory map[string]map[resetEventKey]*resetEvent

func (h resetHistory) add(kind, group string, r activityRow, n float64) {
	from, to := r.first, r.last
	if from.IsZero() {
		from, to = r.t, r.t
	}
	if h[kind] == nil {
		h[kind] = map[resetEventKey]*resetEvent{}
	}
	k := resetEventKey{group, from.Truncate(time.Hour)}
	e := h[kind][k]
	if e == nil {
		h[kind][k] = &resetEvent{from: from, to: to, group: group, n: n}
		return
	}
	if from.Before(e.from) {
		e.from = from
	}
	if to.After(e.to) {
		e.to = to
	}
	e.n = math.Min(e.n+n, maxRequestCount)
}

// near は、再設定 (最初 lo、最後 hi) の後 24 時間 (再設定は前の 24 時間も。ほかの出来事は前を見ないので残さない) に重なる出来事を、残す順 (再設定のまとまり home と別の物から、時刻の順) に返す。
func (h resetHistory) near(kind string, lo, hi time.Time, home map[string]bool) []*resetEvent {
	since := lo
	if kind == ResetEventReset {
		since = lo.Add(-config.ResetContentionWindow)
	}
	var out []*resetEvent
	for _, e := range h[kind] {
		if !e.to.Before(since) && !e.from.After(hi.Add(config.ResetContentionWindow)) {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ha, hb := home[a.group], home[b.group]; ha != hb {
			return hb
		}
		if !a.from.Equal(b.from) {
			return a.from.Before(b.from)
		}
		return a.group < b.group
	})
	if len(out) > maxResetEvents {
		out = out[:maxResetEvents]
	}
	return out
}

// readContention は部品 spans から、再設定のあった利用者の出来事を集める。
func (c *Collector) readContention(spans []store.PartSpan) map[string]resetHistory {
	ct := c.checks.UserInactiveAccess.Contention
	with := c.GroupWith
	if with == nil {
		with = (*ipranges.Table)(nil).GroupWith
	}
	group := func(ip netip.Addr) string {
		if g := with(ip, ct.IPv4Prefix, ct.IPv6Prefix); g != "" {
			return g
		}
		return ResetNoGroup
	}
	users := map[string]resetHistory{}
	each := func(fn func(r activityRow)) {
		for _, p := range spans {
			for _, raw := range p.Rows {
				if r, ok := readActivityRow(raw); ok {
					fn(r)
				}
			}
		}
	}
	each(func(r activityRow) {
		if r.auth == "" || r.authVia != "reset" {
			return
		}
		if users[r.auth] == nil {
			if len(users) >= maxActivityUsers {
				return
			}
			users[r.auth] = resetHistory{}
		}
		users[r.auth].add(ResetEventReset, group(r.ip), r, r.n)
	})
	if len(users) == 0 {
		return users
	}
	each(func(r activityRow) {
		if h := users[r.fail]; h != nil && r.fail != "" {
			h.add(ResetEventFail, group(r.ip), r, r.n)
		}
		// 再設定の要求と登録の要求は、利用に数えない (signalInput.add と同じ)。再設定の入口が after_reset の種類にも当たる設定で、再設定そのものを変更にしないため
		if h := users[r.user]; h != nil && r.user != "" && r.authVia != "reset" && r.signup == "" {
			for k, n := range r.after {
				h.add(k, group(r.ip), r, n)
			}
		}
	})
	return users
}

// contentionHours は、日ごとの、取り合いの見方で全部の行を読めた時の数。15 分の部品は、その時の部品がどれも読めたときだけ 1 つに数える。
func contentionHours(spans []store.PartSpan, mark string) map[string]float64 {
	ok := map[time.Time]bool{}
	for _, p := range spans {
		read, truncated := false, false
		for _, raw := range p.Rows {
			read = read || raw[activityContentionRead] == mark
			truncated = truncated || raw[activityTrunc] == "1"
		}
		h := p.Start.Truncate(time.Hour)
		if v, seen := ok[h]; !seen || v {
			ok[h] = read && !truncated
		}
	}
	out := map[string]float64{}
	for h, v := range ok {
		if v {
			out[h.Format(record.DateLayout)]++
		}
	}
	return out
}

// emitContention は [from, to) の、部品のある日の再設定の出来事を、再設定の日の値にする。
func (c *Collector) emitContention(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	w := config.ResetContentionWindow
	// 前の日の再設定も取り合いに数えるので、始まりの日のさらに 24 時間前から読む。終わりの側は、部品があれば 24 時間後まで
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, from.Add(-w).UTC().Truncate(time.Hour), to.Add(w).UTC())
	if err != nil {
		return err
	}
	spans = mergeWriteSpans(spans) // 口ごとに割れた行を足し戻す (ADR 0151)
	read := contentionHours(spans, contentionReadMark(c.checks.UserInactiveAccess.AfterReset))
	users := c.readContention(spans)
	kinds := append([]string{ResetEventReset, ResetEventFail}, c.checks.UserInactiveAccess.AfterReset.Kinds()...)
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue
		}
		day := d.Format(record.DateLayout)
		emit := func(name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
		}
		if err := emit(MetricResetReadHours, "", read[day]); err != nil {
			return err
		}
		type cand struct {
			user   string
			events map[string][]*resetEvent
			other  int // 再設定のほかの出来事の数 (上限で落とすときに、何も無い利用者から落とす)
		}
		var cands []cand
		for user, h := range users {
			var lo, hi time.Time
			home := map[string]bool{}
			for _, e := range h[ResetEventReset] {
				if e.from.Before(d) || !e.from.Before(d.AddDate(0, 0, 1)) {
					continue
				}
				home[e.group] = true
				if lo.IsZero() || e.from.Before(lo) {
					lo = e.from
				}
				if e.to.After(hi) {
					hi = e.to
				}
			}
			if lo.IsZero() {
				continue
			}
			cd := cand{user: user, events: map[string][]*resetEvent{}}
			for _, k := range kinds {
				keep := home
				if k == ResetEventReset {
					keep = nil // 再設定は時刻の順に残す
				}
				cd.events[k] = h.near(k, lo, hi, keep)
				cd.other += len(cd.events[k])
			}
			cands = append(cands, cd)
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].other != cands[j].other {
				return cands[i].other > cands[j].other
			}
			return cands[i].user < cands[j].user
		})
		if n := len(cands) - inactiveStoreTop; n > 0 {
			if err := emit(MetricResetDropped, "", float64(n)); err != nil {
				return err
			}
			cands = cands[:inactiveStoreTop]
		}
		for _, cd := range cands {
			for _, k := range kinds {
				for _, e := range cd.events[k] {
					key := strings.Join([]string{cd.user, k, strconv.FormatInt(e.from.Unix(), 10), strconv.FormatInt(e.to.Unix(), 10), e.group}, "|")
					if err := emit(MetricResetEvents, key, e.n); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

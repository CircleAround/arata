package cwlogs

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_watch (決めた利用者の要求を時ごとに見張る。ADR 0144) の時の値。材料はクエリ A の部品の行だけで、クエリの本数も範囲も増やさない。
//
// 決定 (ADR 0144 の 2 節):
//   - A の印 (a_m) に見張る利用者の ID を足し、行の上限で落ちにくくする (watchMark)。user_watch を書かなければ A の文は 1 バイトも変わらない。
//     印は ID だけで当てる (種類の違う同じ ID の行も先に残るだけで、数えるのは種類も合う行だけ)
//   - 送り元は、その場で国に変えてから捨てる。日の値に残すのは国ごとの送り元の数だけなので、期限の無い metrics に置く (ADR 0131)
//   - 国を引けない送り元 (表に無い・表が無い・送り元が読めない) は unknown。読めない送り元は合わせて 1 つに数える。
//     1 つの送り元は 1 つの国にだけ数えるので、国ごとの数の和が送り元の全体の数になる
//   - 通った書き込みは、A が書き込みを数えるソース (after_reset) でだけ、0 件の時も出す (数えていないのと 0 件を分ける)
//   - by の付いた要求 (代わりの操作) は A が外しているので数えない。state の付いた要求は数える
const (
	MetricUserWatchHour      = "user_watch_hour"       // key = <kind>:<id>|<時 00〜23>|<requests か writes>。要求の数・通った書き込みの数
	MetricUserWatchCountry   = "user_watch_country"    // key = <kind>:<id>|<時>|<国 (2 文字) か unknown>。異なる送り元の数
	MetricUserWatchHoursRead = "user_watch_hours_read" // key = <時>。A の部品を読んだ時の印。値は、行の上限で切れた時が 1、ほかは 0
)

// user_watch の時の値の key の最後の部分。
const (
	UserWatchRequests = "requests"
	UserWatchWrites   = "writes"
	UserWatchUnknown  = "unknown" // 国を引けない
)

// ValidCountry は国の形 (2 文字の英大文字) か。
func ValidCountry(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// watchMark は A に足す、見張る利用者の印の行。ID の形 (英数字・_・-) に合うものだけを入れるので、正規表現から抜け出さない。無ければ空。
func watchMark(ids []string) string {
	var ok []string
	for _, id := range ids {
		if ValidUserID(id) {
			ok = append(ok, id)
		}
	}
	if len(ok) == 0 {
		return ""
	}
	return "\n| parse user_id /^(?<a_uw>" + strings.Join(ok, "|") + ")$/"
}

// watchCovered はこのソースの A の行から user_watch の時の値を作るか (config.Config.UserWatchSources と同じ条件)。
func (c *Collector) watchCovered() bool {
	return c.checks.UserWatch.Enabled() && c.checks.ActivitySource(c.src.ID) && c.prof.req != nil && c.prof.req.hasUserField("user_state")
}

func (c *Collector) activityWatch() bool {
	return c.selected[record.KindHTTPUserActivity] && c.watchCovered()
}

type watchSlot struct {
	user string
	hour time.Time
}

type watchCount struct {
	n, writes float64
	ips       map[netip.Addr]string // 送り元 → 国 (数えるためだけに持ち、残さない)
	unread    bool                  // 送り元の読めない行があった
}

// watchInput は見張る利用者の行を、時ごとに束ねたもの。
type watchInput struct {
	users   map[string]bool
	country func(netip.Addr) string
	slots   map[watchSlot]*watchCount
	// shared は (時, 送り元) → A の行の利用者 (waf_actions を数えるときだけ。ADR 0146 の 3 節)。
	shared map[watchIPSlot]map[string]bool
}

func (c *Collector) newWatchInput() *watchInput {
	in := &watchInput{users: map[string]bool{}, country: c.Country, slots: map[watchSlot]*watchCount{}}
	for _, u := range c.checks.UserWatch.Users {
		in.users[u.User] = true
	}
	if c.watchIPsCovered() {
		in.shared = map[watchIPSlot]map[string]bool{}
	}
	return in
}

func (in *watchInput) add(r activityRow) {
	in.addShared(r)
	if r.user == "" || !in.users[r.user] {
		return
	}
	k := watchSlot{r.user, r.t.Truncate(time.Hour)}
	v := in.slots[k]
	if v == nil {
		v = &watchCount{ips: map[netip.Addr]string{}}
		in.slots[k] = v
	}
	v.n, v.writes = math.Min(v.n+r.n, maxRequestCount), math.Min(v.writes+r.writes, maxRequestCount)
	if !r.ip.IsValid() {
		v.unread = true
		return
	}
	if _, ok := v.ips[r.ip]; ok {
		return
	}
	cc := UserWatchUnknown
	if in.country != nil {
		if s := in.country(r.ip); ValidCountry(s) {
			cc = s
		}
	}
	v.ips[r.ip] = cc
}

// emitWatch は [from, to) の部品 spans のある時の印と、見張る利用者の時の値を出す。
func (c *Collector) emitWatch(ctx context.Context, from, to time.Time, spans []store.PartSpan, in *watchInput, sink collect.RecordSink) error {
	hours := map[time.Time]bool{} // 読んだ時 → 切れたか
	minutes := hourMinutes{}
	for _, p := range spans {
		h := p.Start.UTC().Truncate(time.Hour)
		if h.Before(DayStart(from)) || !h.Before(to) {
			continue
		}
		cut := hours[h]
		for _, r := range p.Rows {
			cut = cut || r[activityTrunc] == "1"
		}
		hours[h] = cut
		minutes.add(p)
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		if err := minutes.emitDay(d, MinutesWatch, func(name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: d.Format(record.DateLayout), Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
		}); err != nil {
			return err
		}
	}
	for h := DayStart(from); h.Before(to); h = h.Add(time.Hour) {
		cut, read := hours[h]
		if !read {
			continue
		}
		emit := func(name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: h.Format(record.DateLayout), Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
		}
		hh, mark := fmt.Sprintf("%02d", h.Hour()), 0.0
		if cut {
			mark = 1
		}
		if err := emit(MetricUserWatchHoursRead, hh, mark); err != nil {
			return err
		}
		for _, u := range c.checks.UserWatch.Users {
			v := in.slots[watchSlot{u.User, h}]
			if v == nil {
				continue
			}
			key := u.User + "|" + hh + "|"
			if err := emit(MetricUserWatchHour, key+UserWatchRequests, v.n); err != nil {
				return err
			}
			if c.checks.UserWatchCountsWrites(c.src.ID) {
				if err := emit(MetricUserWatchHour, key+UserWatchWrites, v.writes); err != nil {
					return err
				}
			}
			countries := map[string]float64{}
			for _, cc := range v.ips {
				countries[cc]++
			}
			if v.unread {
				countries[UserWatchUnknown]++
			}
			for _, cc := range sortedFloatKeys(countries) {
				if err := emit(MetricUserWatchCountry, key+cc, countries[cc]); err != nil {
					return err
				}
			}
			if in.shared == nil {
				continue
			}
			ips := make([]string, 0, len(v.ips))
			byString := map[string]netip.Addr{}
			for ip := range v.ips {
				ips = append(ips, ip.String())
				byString[ip.String()] = ip
			}
			sort.Strings(ips)
			for _, ip := range ips {
				if err := emit(MetricUserWatchIPs, key+ip, float64(in.othersAt(h, byString[ip], u.User))); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

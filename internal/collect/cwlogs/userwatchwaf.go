package cwlogs

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// user_watch.waf_actions (見張る利用者の操作を、WAF のログの入口の数と結んで数える。ADR 0146) の材料。
//
// 決定 (ADR 0146 の 2 節):
//   - クエリの本数と読む範囲を増やさない。WAF の側は signup_waf に種類ごとの入口の印の列を足し、アプリの側はクエリ A の部品の行から Go で作る (A の文は変えない)
//   - 入口の当て方は login_waf_risk.waf_paths と同じ (メソッドとパスの sw_mp に、種類ごとに 1 つの parse)。種類の名前の空間は別で、
//     列の名前は種類の名前から作る (ua_<名前>。部品の行は残るので、設定の順が変わっても列の意味が変わらないように)。login_waf_risk の列と判定は変えない
//   - WAF の側の日の値は、WAF が通した (ALLOW) 要求の数だけ。止めた要求 (BLOCK・CAPTCHA・CHALLENGE) は数えない。
//     key に利用者を持たないので、期限の無い metrics に置く (login_waf_writes と同じ。ADR 0131)
//   - 読んだ時の印 (user_watch_waf_hours_read) を時ごとに出す。チェックは、A と signup_waf の両方の時を読み終えてから判定し、切れた時の数は下限とする
//   - アプリの側は、見張る利用者の (時, 送り元) と、同じ時・同じ送り元の A の行にいたほかの利用者の数を、期限のある user_ip_metrics に残す (共有の送り元の印)。
//     報告と通知には送り元を出さない (チェックの側)
//   - waf_actions を書かなければ (利用者も種類も)、signup_waf の文も A の文も 1 バイトも変わらず、日の値も出さない
const (
	MetricUserWatchWAF          = "user_watch_waf"            // key = <送り元>|<分の頭の UNIX 秒>|<waf_actions の種類>。WAF が通した要求の数
	MetricUserWatchWAFHoursRead = "user_watch_waf_hours_read" // key = <時 00〜23>。signup_waf の部品を読んだ時の印。値は、行の上限で切れた時が 1、ほかは 0
	MetricUserWatchIPs          = "user_watch_ips"            // key = <kind>:<id>|<時>|<送り元>。値は、同じ時・同じ送り元の A の行のほかの利用者の数 (user_ip_metrics)
)

// watchWAFColumn は種類 name の signup_waf の列。watchWAFCapture はその parse の捕獲の名前。
func watchWAFColumn(name string) string  { return "ua_" + name }
func watchWAFCapture(name string) string { return "sw_ua_" + name }

// watchWAFQueryParts は user_watch.waf_actions の列。数えない設定では空 (クエリは 1 文字も変わらない)。
// mp は、sw_mp (メソッドとパス) を前の部品 (login_waf_risk) が作ったか。
func watchWAFQueryParts(u config.UserWatch, mp bool) loginWAFParts {
	var out loginWAFParts
	if !u.CountsWAF() {
		return out
	}
	if !mp {
		out.parse = append(out.parse, `| fields concat(method, " ", path) as sw_mp`)
	}
	const suffix = `(?:[?#].*)?$/`
	for _, a := range u.WAFActions {
		if !validWatchActionName(a.Name) || len(a.Entries) == 0 {
			continue // 検証済みの前提。列の名前に入らない値は使わない
		}
		alts := make([]string, 0, len(a.Entries))
		for _, e := range a.Entries {
			alts = append(alts, entryBody(e, ""))
		}
		capture := watchWAFCapture(a.Name)
		out.parse = append(out.parse, "| parse sw_mp /(?i)^(?<"+capture+">"+strings.Join(alts, "|")+")"+suffix)
		out.filter = append(out.filter, "ispresent("+capture+")")
		out.fields = append(out.fields, "ispresent("+capture+") as "+watchWAFColumn(a.Name))
		out.group = append(out.group, watchWAFColumn(a.Name))
	}
	return out
}

// validWatchActionName は種類の名前の形 (config の userWatchActionName と同じ。列の名前と key に入る)。
func validWatchActionName(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && r != '_' {
			return false
		}
	}
	return true
}

// watchWAFDays は signup_waf の行から、日 → key (<送り元>|<分>|<種類>) → WAF が通した要求の数を作る。
func watchWAFDays(rows []map[string]string, u config.UserWatch) map[string]map[string]float64 {
	out := map[string]map[string]float64{}
	if !u.CountsWAF() {
		return out
	}
	for _, raw := range rows {
		if raw["action"] != wafAllow {
			continue
		}
		r, ok := readSignupWAFRow(raw)
		if !ok || r.ip == "" {
			continue
		}
		day := r.t.Format(record.DateLayout)
		for _, a := range u.WAFActions {
			if !validWatchActionName(a.Name) || !flagOn(raw[watchWAFColumn(a.Name)]) {
				continue
			}
			if out[day] == nil {
				out[day] = map[string]float64{}
			}
			k := riskMinuteKey(r.ip, r.t) + "|" + a.Name
			out[day][k] = math.Min(out[day][k]+r.n, maxRequestCount)
		}
	}
	return out
}

// emitWatchWAF は日 day の、signup_waf の部品を読んだ時の印と、種類ごとの数を出す。
func (c *Collector) emitWatchWAF(ctx context.Context, day time.Time, counts map[string]float64, emit func(day, name, key string, v float64) error) error {
	if !c.checks.UserWatch.CountsWAF() {
		return nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, WAFSignupPartsQuery, day, day.AddDate(0, 0, 1))
	if err != nil {
		return err
	}
	hours := map[int]bool{} // 読んだ時 → 切れたか
	minutes := hourMinutes{}
	for _, p := range spans {
		h := p.Start.UTC()
		if h.Before(day) || !h.Before(day.AddDate(0, 0, 1)) {
			continue
		}
		cut := hours[h.Hour()]
		for _, r := range p.Rows {
			cut = cut || r[wafSignupTrunc] == "1"
		}
		hours[h.Hour()] = cut
		minutes.add(p)
	}
	d := day.Format(record.DateLayout)
	if err := minutes.emitDay(day, MinutesWatchWAF, func(name, key string, v float64) error { return emit(d, name, key, v) }); err != nil {
		return err
	}
	for h := 0; h < 24; h++ {
		cut, read := hours[h]
		if !read {
			continue
		}
		mark := 0.0
		if cut {
			mark = 1
		}
		if err := emit(d, MetricUserWatchWAFHoursRead, fmt.Sprintf("%02d", h), mark); err != nil {
			return err
		}
	}
	for _, k := range sortedFloatKeys(counts) {
		if err := emit(d, MetricUserWatchWAF, k, counts[k]); err != nil {
			return err
		}
	}
	return nil
}

// watchIPSlot は A の行の (時, 送り元)。
type watchIPSlot struct {
	hour time.Time
	ip   netip.Addr
}

// watchIPsCovered はこのソースの A の行から user_watch_ips を作るか。
func (c *Collector) watchIPsCovered() bool {
	return c.watchCovered() && c.checks.UserWatch.CountsWAF()
}

// addShared は A の行 r の利用者を、(時, 送り元) の利用者に足す (共有の送り元の印の材料)。
func (in *watchInput) addShared(r activityRow) {
	if in.shared == nil || r.user == "" || !r.ip.IsValid() {
		return
	}
	k := watchIPSlot{r.t.Truncate(time.Hour), r.ip}
	if in.shared[k] == nil {
		in.shared[k] = map[string]bool{}
	}
	in.shared[k][r.user] = true
}

// othersAt は (時 h, 送り元 ip) の、user のほかの利用者の数。
func (in *watchInput) othersAt(h time.Time, ip netip.Addr, user string) int {
	users := in.shared[watchIPSlot{h, ip}]
	n := len(users)
	if users[user] {
		n--
	}
	return n
}

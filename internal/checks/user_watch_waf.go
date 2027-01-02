package checks

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_watch.waf_actions (見張る利用者の操作を、WAF のログの入口の数と結んで数える。ADR 0146)。
// 材料は cwlogs の user_watch_waf・user_watch_waf_hours_read (signup_waf) と user_watch_ips (A の部品。user_ip_metrics)。
//
// 決定 (ADR 0146 の 2 節・3 節):
//   - 結ぶのはここ (ソースは別々に読み進むので)。同じ日・同じ時・同じ送り元の WAF の数を、その利用者の数とする。A と signup_waf の両方の時を読み終えてから判定する
//   - max_actions を書いた種類だけ、超えた時に severity。max_total は結ばずに、その時の種類の全体の数で判定する (signup_waf の時を読んだら)
//   - 共有の送り元 (同じ時・同じ送り元の A の行にほかの利用者がいる) でも重大度を下げない。summary と data に印 (shared_source) とほかの利用者の数を出す。
//     A が行の上限で切れた時は、ほかの利用者を見落としうるので、ほかの利用者が見えていなければ「分からない」
//   - 報告と通知に送り元を出さない (数と共有の印だけ)。送り元は user_ip_metrics にだけあり、期限で消える
//   - どちらかが行の上限で切れた時の数は下限 (lower_bound)
//   - Key は `<利用者>|<日>|action:<種類>` と `*|<日>|total:<種類>`。同じ日の時は 1 つにまとめる

// 共有の送り元の印 (data の shared_source)。
const (
	sharedNo      = "no"
	sharedYes     = "yes"
	sharedUnknown = "unknown"
)

// watchAction は見張る利用者 1 人の、時 1 つの、種類 1 つの数。
type watchAction struct {
	// Count は、その時に利用者が使った送り元の、WAF が通した入口の要求の数。
	Count float64 `json:"count"`
	// SharedSource は、数えた送り元を同じ時にほかの利用者も使ったか (yes・no・unknown)。OtherUsers はそのほかの利用者の数 (送り元ごとの最大)。
	SharedSource string  `json:"shared_source"`
	OtherUsers   float64 `json:"other_users"`
	LowerBound   bool    `json:"lower_bound,omitempty"` // A か signup_waf が行の上限で切れた時 (数は下限)
	hourPart
}

// watchTotal は種類 1 つの、時 1 つの全体の数。
type watchTotal struct {
	Count      float64 `json:"count"`
	LowerBound bool    `json:"lower_bound,omitempty"` // signup_waf が行の上限で切れた時
	hourPart
}

type watchHourKey struct{ date, hour string }

// watchWAFData は WAF の側とアプリの側の材料。
type watchWAFData struct {
	waf     map[watchHourKey]map[string]map[string]float64 // (日, 時) → 送り元 → 種類 → 数
	wafRead map[string]map[string]bool                     // 日 → 読んだ時 → 切れたか
	ips     map[watchKey]map[string]float64                // (利用者, 日, 時) → 送り元 → ほかの利用者の数
	parts   watchParts
}

// OptionalNeeds は、waf_actions を書いたときの waf_signup (signup_waf を流させる。取れなくても要求の数・国外の判定は止めない)。
func (c UserWatch) OptionalNeeds() []record.Kind {
	if !c.Config.CountsWAF() {
		return nil
	}
	return []record.Kind{record.KindWAFSignup}
}

// UserIPNeeds は読む組 (見張る利用者の時と送り元)。waf_actions を書いたときだけ。
func (c UserWatch) UserIPNeeds(w collect.Window) []UserIPNeed {
	dates := windowDates(w)
	if len(dates) == 0 || !c.Config.CountsWAF() {
		return nil
	}
	return []UserIPNeed{{From: record.KindHTTPUserActivity, Read: cwlogs.MetricUserWatchHoursRead, Covers: c.Activity, First: dates[0], Last: dates[len(dates)-1],
		Effect: "見張る利用者の操作 (waf_actions) を WAF の数と結べず、操作の指摘が出ない (max_total は出る)"}}
}

func (c UserWatch) loadWAF(ctx context.Context, q store.Query, dates []string) (*watchWAFData, error) {
	d := &watchWAFData{waf: map[watchHourKey]map[string]map[string]float64{}, wafRead: map[string]map[string]bool{}, ips: map[watchKey]map[string]float64{}, parts: newWatchParts()}
	if !c.Config.CountsWAF() {
		return d, nil
	}
	watched := map[string]bool{}
	for _, u := range c.Config.Users {
		watched[u.User] = true
	}
	get := func(metric string, covers func(string) bool, fn func(m record.Metric, p []string)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if slices.Contains(dates, m.Date) && (covers == nil || covers(m.Source)) && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				m.Value = min(m.Value, maxWatchCount)
				fn(m, strings.Split(m.Key, "|"))
			}
		}
		return nil
	}
	if err := get(cwlogs.MetricUserWatchWAFHoursRead, c.WAF, func(m record.Metric, p []string) {
		if len(p) != 1 || !validHour(p[0]) {
			return
		}
		if d.wafRead[m.Date] == nil {
			d.wafRead[m.Date] = map[string]bool{}
		}
		d.wafRead[m.Date][p[0]] = d.wafRead[m.Date][p[0]] || m.Value > 0
		d.parts.mark(m, p[0])
	}); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricHourMinutes, c.WAF, func(m record.Metric, _ []string) { d.parts.minutes.add(m, cwlogs.MinutesWatchWAF) }); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricUserWatchWAF, c.WAF, func(m record.Metric, p []string) {
		if len(p) != 3 || m.Value == 0 {
			return
		}
		ip, ok := watchSourceIP(p[0])
		sec, err := strconv.ParseInt(p[1], 10, 64)
		if _, known := c.Config.WAFAction(p[2]); !ok || err != nil || !known || sec < 0 || sec > maxUnixSec {
			return
		}
		at := time.Unix(sec, 0).UTC()
		if at.Format(record.DateLayout) != m.Date {
			return // 分と日が合わない値は使わない
		}
		k := watchHourKey{m.Date, fmt.Sprintf("%02d", at.Hour())}
		if d.waf[k] == nil {
			d.waf[k] = map[string]map[string]float64{}
		}
		if d.waf[k][ip] == nil {
			d.waf[k][ip] = map[string]float64{}
		}
		d.waf[k][ip][p[2]] = min(d.waf[k][ip][p[2]]+m.Value, maxWatchCount)
	}); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricUserWatchIPs, c.Activity, func(m record.Metric, p []string) {
		if len(p) != 3 || !watched[p[0]] || !validHour(p[1]) {
			return
		}
		ip, ok := watchSourceIP(p[2])
		if !ok {
			return
		}
		k := watchKey{p[0], m.Date, p[1]}
		if d.ips[k] == nil {
			d.ips[k] = map[string]float64{}
		}
		// 2 つ以上のソースに同じ送り元があれば、ほかの利用者の数は多い方 (見落とさない向き)
		d.ips[k][ip] = max(d.ips[k][ip], math.Floor(m.Value))
	}); err != nil {
		return nil, err
	}
	return d, nil
}

// maxUnixSec は分の UNIX 秒の上限 (それより先の値は使わない)。
const maxUnixSec = 1 << 40

// watchSourceIP は送り元の正規の形 (ゾーンの無いもの。IPv4 に写した IPv6 は IPv4 に)。
func watchSourceIP(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

// evaluateActions は waf_actions の観測と注記。
func (c UserWatch) evaluateActions(d *watchData, w *watchWAFData, dates []string, own map[string]bool) ([]Observation, []string) {
	if !c.Config.CountsWAF() {
		return nil, nil
	}
	var obs []Observation
	var notes []string
	note := func(format string, a ...any) { notes = append(notes, userWatchName+": "+fmt.Sprintf(format, a...)) }
	waiting := map[string][]string{} // 日 → A を読んだが signup_waf をまだ読んでいない時 (見張る利用者がいた時だけ)
	for _, u := range c.Config.Users {
		for _, date := range dates {
			over := map[string]map[string]watchAction{}
			for _, hh := range hoursOfDay {
				ips := w.ips[watchKey{u.User, date, hh}]
				if len(ips) == 0 {
					continue
				}
				aCut, aRead := d.read[date][hh]
				wCut, wRead := w.wafRead[date][hh]
				if !aRead {
					continue
				}
				if !wRead {
					if !slices.Contains(waiting[date], hh) {
						waiting[date] = append(waiting[date], hh)
					}
					continue
				}
				for _, a := range c.Config.WAFActions {
					limit := u.MaxActions[a.Name]
					if limit == nil {
						continue // 数えるだけ
					}
					h := watchAction{SharedSource: sharedNo, LowerBound: aCut || wCut, hourPart: d.parts.of(date, hh).shorter(w.parts.of(date, hh))}
					for ip, others := range ips {
						n := w.waf[watchHourKey{date, hh}][ip][a.Name]
						if n == 0 {
							continue
						}
						h.Count = min(h.Count+n, maxWatchCount)
						if others > 0 {
							h.SharedSource, h.OtherUsers = sharedYes, max(h.OtherUsers, others)
						}
					}
					if h.SharedSource == sharedNo && aCut {
						h.SharedSource = sharedUnknown
					}
					if h.Count > float64(*limit) {
						if over[a.Name] == nil {
							over[a.Name] = map[string]watchAction{}
						}
						over[a.Name][hh] = h
					}
				}
			}
			for _, a := range c.Config.WAFActions {
				if len(over[a.Name]) > 0 {
					obs = append(obs, c.observeAction(u, date, a.Name, over[a.Name]))
				}
			}
		}
	}
	for _, a := range c.Config.WAFActions {
		if a.MaxTotal == nil {
			continue
		}
		for _, date := range dates {
			over := map[string]watchTotal{}
			for _, hh := range hoursOfDay {
				cut, read := w.wafRead[date][hh]
				if !read {
					continue
				}
				h := watchTotal{LowerBound: cut, hourPart: w.parts.of(date, hh)}
				for _, kinds := range w.waf[watchHourKey{date, hh}] {
					h.Count = min(h.Count+kinds[a.Name], maxWatchCount)
				}
				if h.Count > float64(*a.MaxTotal) {
					over[hh] = h
				}
			}
			if len(over) > 0 {
				obs = append(obs, c.observeTotal(date, a, over))
			}
		}
	}
	for _, date := range dates {
		if hs := waiting[date]; len(hs) > 0 && own[date] {
			sort.Strings(hs)
			note("%s の %s 時は signup_waf をまだ読んでいないので、見張る利用者の操作 (waf_actions) を数えていない (読んだ後の評価で判定する)", date, strings.Join(hs, "・"))
		}
		var cut []string
		for _, hh := range hoursOfDay {
			if w.wafRead[date][hh] {
				cut = append(cut, hh)
			}
		}
		if len(cut) > 0 {
			note("%s の %s 時は signup_waf が行の上限に当たって切れ、操作の数 (waf_actions) は下限", date, strings.Join(cut, "・"))
		}
	}
	return obs, notes
}

func sortedHours[T any](over map[string]T) []string {
	hours := make([]string, 0, len(over))
	for h := range over {
		hours = append(hours, h)
	}
	sort.Strings(hours)
	return hours
}

func (c UserWatch) observeAction(u config.UserWatchUser, date, name string, over map[string]watchAction) Observation {
	hours := sortedHours(over)
	var most, others float64
	shared := sharedNo
	for _, h := range over {
		most, others = max(most, h.Count), max(others, h.OtherUsers)
		switch {
		case h.SharedSource == sharedYes:
			shared = sharedYes
		case h.SharedSource == sharedUnknown && shared == sharedNo:
			shared = sharedUnknown
		}
	}
	limit := *u.MaxActions[name]
	sev := Severity(c.Config.Severity) // 共有の送り元でも下げない (ADR 0146 の 3 節)
	data := map[string]any{"user": u.User, "date": date, "kind": "action", "action": name, "hours": hours, "by_hour": over, "max_actions": limit,
		"shared_source": shared, "other_users": others}
	summary := fmt.Sprintf("見張る利用者の操作 %s の数が閾値を超えた: %s の %s (時 %s。最も多い時 %.0f 件、閾値 %d)",
		name, date, u.User, strings.Join(hours, "・"), most, limit)
	switch shared {
	case sharedYes:
		summary += fmt.Sprintf("。同じ送り元にほかの利用者もいる (最大 %.0f 人。誰の要求か分けられない)", others)
	case sharedUnknown:
		summary += "。同じ送り元にほかの利用者がいたかは分からない (user_activity が切れた時)"
	}
	summary += partialText(over)
	return Observation{Check: userWatchName, Key: u.User + "|" + date + "|action:" + name, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil), Data: data,
		grow: growHours(over, func(h watchAction) bool {
			return slices.Contains([]string{sharedYes, sharedNo, sharedUnknown}, h.SharedSource)
		},
			func(all map[string]watchAction) Observation { return c.observeAction(u, date, name, all) })}
}

func (c UserWatch) observeTotal(date string, a config.UserWatchWAFAction, over map[string]watchTotal) Observation {
	hours := sortedHours(over)
	var most float64
	for _, h := range over {
		most = max(most, h.Count)
	}
	sev := Severity(c.Config.Severity)
	data := map[string]any{"date": date, "kind": "total", "action": a.Name, "hours": hours, "by_hour": over, "max_total": *a.MaxTotal}
	summary := fmt.Sprintf("操作 %s の全体の数が閾値を超えた: %s (時 %s。最も多い時 %.0f 件、閾値 %d。見張る利用者と結んでいない数)",
		a.Name, date, strings.Join(hours, "・"), most, *a.MaxTotal) + partialText(over)
	return Observation{Check: userWatchName, Key: "*|" + date + "|total:" + a.Name, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil), Data: data,
		grow: growHours(over, nil, func(all map[string]watchTotal) Observation { return c.observeTotal(date, a, all) })}
}

package checks

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// UserMultiSource は、同じ利用者が 1 時間に多数の広い送り元 (IPv4 の /16・IPv6 の /32) から使われたことを報告する (ADR 0099)。
// 1 時間は収集の 60 分の窓 (15 分の部品のソースは 15 分の格子の上を滑る。1 時間の部品のソースは正時の時。ADR 0101 の 2 節)。data の hour は窓の始点。
// 材料は cwlogs の multi_source_* (http_user_activity。A を時の単位で続きから読んで作る日の値)。
//
// 決定 (ADR 0099 の 4 節・6 節):
//   - 学習しない。その日の最も多い時の広い送り元の数が high_wide 以上で high、critical_wide 以上で id に印 (state・作ったばかり・0098 の R・N・D) があれば critical。
//     作ったばかり (new_id) は signup の行の登録の時刻があるときだけ。signup の行を読まないソースでは使わず、coverage.notes に出す
//     下限より下は報告しない (medium・low は持たない)
//   - finding は (利用者, 日) ごとに 1 つ (key は `<kind>:<id>|<日>`)。同じ利用者が 2 つのソースに出たら、広い送り元の多い方の値を使う
//   - allowlist の source_ips の送り元は数えない。収集は IP を最大 20 まで残すので、IP の数がそれ以下 (全部残っている) のときだけ数え直す
//   - クラウドの事業者の範囲 (ip_ranges) と怪しい IP の一覧 (ip_list) は送り元の data に添えるだけで、重大度を変えない (VPN の出口と重なる)
//   - 中継の出口 (ADR 0104): relay_ranges を書けば、同じ中継の事業者の出口を、まとめて 1 つの広い送り元として数える (data の relay_sources・wide_sources_raw)。
//     書かなくても、送り元の data に relay {provider, region} を添える
//   - 止める案 (block_hint。7 節): 送り元の IP を /32 (IPv6 は /128) だけで出す。範囲は出さない。巻き添えの根拠は、評価する日の前の 14 日の
//     ip_user_days (同じソース) の利用者の数の和 (other_users_14d) と、その IP を見た日の数。表は利用者と IP の組を持たないので、
//     この利用者が前の日に同じ IP を使っていれば、その日の数に入る (多めに出る。止めない向き)
//   - 片付け: high 以上は ack できない (ADR 0068。triage.go)
//   - hourly と daily の両方に入る
type UserMultiSource struct {
	Config config.UserMultiSource
	// IPList は怪しい IP の一覧の設定 (ADR 0069)、Ranges はクラウドの事業者の範囲 (ADR 0095)。どちらも nil なら添えない。
	IPList *config.IPList
	Ranges *ipranges.Table
}

const userMultiSourceName = "user_multi_source"

func (UserMultiSource) Name() string         { return userMultiSourceName }
func (UserMultiSource) Cadence() Cadence     { return Hourly }
func (UserMultiSource) Mode() Mode           { return ModeEvent }
func (UserMultiSource) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (Insights も流さない。ADR 0014)。
func (c UserMultiSource) Disabled() string {
	if len(c.Config.Sources) == 0 {
		return "checks." + userMultiSourceName + ".sources is empty (nothing to read; see `arata help ai playbook " + userMultiSourceName + "`)"
	}
	return ""
}

// multiUser は利用者 1 人・1 つのソースの、ある日の値。
type multiUser struct {
	source         string
	wide           float64
	hour           float64
	ips, narrow    float64
	wide2h         float64
	first          map[string]float64
	requests, pass map[string]float64
	marks          map[string]float64
	states         map[string]bool
}

func (c UserMultiSource) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (A が行の上限に当たった日、残さなかった利用者の数) を添えて返す (Noter)。
func (c UserMultiSource) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates := windowDates(w)
	if len(dates) == 0 {
		return nil, nil, nil
	}
	per := map[string]map[string]map[string]*multiUser{} // 日 → 利用者 → ソース → 値
	var notes []string
	noSignup := map[string]bool{}
	for _, name := range []string{cwlogs.MetricMultiNoSignup, cwlogs.MetricMultiWide, cwlogs.MetricMultiDetail, cwlogs.MetricMultiIPs, cwlogs.MetricMultiIPRequests, cwlogs.MetricMultiIPPassed,
		cwlogs.MetricMultiMarks, cwlogs.MetricMultiStates, cwlogs.MetricMultiDropped, cwlogs.MetricActivityTruncated} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if !c.Config.Covers(m.Source) {
				continue
			}
			switch name {
			case cwlogs.MetricMultiNoSignup:
				noSignup[m.Source] = true
				continue
			case cwlogs.MetricMultiDropped:
				notes = append(notes, fmt.Sprintf("user_multi_source: %s の %s は、広い送り元の多い利用者が %.0f 人多く、残していない", m.Source, m.Date, m.Value))
				continue
			case cwlogs.MetricActivityTruncated:
				notes = append(notes, fmt.Sprintf("user_multi_source: %s の %s は A が行の上限に当たった時が %.0f つあり、送り元を少なめに数えている", m.Source, m.Date, m.Value))
				continue
			}
			user, rest, _ := strings.Cut(m.Key, "|")
			v := per[m.Date][user][m.Source]
			if v == nil {
				if name != cwlogs.MetricMultiWide {
					continue // 利用者の行 (multi_source_wide) を先に読む。それが無い値は読まない
				}
				if per[m.Date] == nil {
					per[m.Date] = map[string]map[string]*multiUser{}
				}
				if per[m.Date][user] == nil {
					per[m.Date][user] = map[string]*multiUser{}
				}
				v = &multiUser{source: m.Source, first: map[string]float64{}, requests: map[string]float64{}, pass: map[string]float64{}, marks: map[string]float64{}, states: map[string]bool{}}
				per[m.Date][user][m.Source] = v
			}
			switch name {
			case cwlogs.MetricMultiWide:
				v.wide = m.Value
			case cwlogs.MetricMultiDetail:
				switch rest {
				case "hour":
					v.hour = m.Value
				case "ips":
					v.ips = m.Value
				case "narrow":
					v.narrow = m.Value
				case "wide_2h":
					v.wide2h = m.Value
				}
			case cwlogs.MetricMultiIPs:
				v.first[rest] = m.Value
			case cwlogs.MetricMultiIPRequests:
				v.requests[rest] = m.Value
			case cwlogs.MetricMultiIPPassed:
				v.pass[rest] = m.Value
			case cwlogs.MetricMultiMarks:
				v.marks[rest] = m.Value
			case cwlogs.MetricMultiStates:
				v.states[rest] = true
			}
		}
	}
	suspect, err := c.suspectIPs(ctx, q, al, dates)
	if err != nil {
		return nil, nil, err
	}
	tools, err := clientIPsOn(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	for _, date := range dates {
		for _, user := range sortedMapKeys(per[date]) {
			var best *multiUser
			var bestRelay map[string]map[string]int
			bestN := 0
			for _, src := range sortedMapKeys(per[date][user]) {
				v := per[date][user][src]
				if n, relay := c.wideCount(v, al); best == nil || n > bestN {
					best, bestN, bestRelay = v, n, relay
				}
			}
			if best == nil {
				continue
			}
			if o, ok := c.observe(user, date, best, bestN, bestRelay, al, suspect[date]); ok {
				hit := false
				for ip := range best.first {
					hit = hit || tools[date][ip]
				}
				addClientRelated(o, hit)
				if err := addBlockHint(ctx, q, o, best.source, date); err != nil {
					return nil, nil, err
				}
				obs = append(obs, o)
			}
		}
	}
	for _, src := range sortedMapKeys(noSignup) {
		notes = append(notes, fmt.Sprintf("user_multi_source: %s は signup の行を読まないので、作ったばかりの id (new_id) の印を使わない", src))
	}
	sort.Strings(notes)
	if c.IPList == nil {
		notes = append(notes, "user_multi_source: ip_list が無いので、送り元に怪しい IP の一覧を添えていない")
	}
	if c.Config.RelayRanges && !c.Ranges.HasRelay() {
		notes = append(notes, "user_multi_source: relay_ranges を書いたが ip_ranges に中継の出口の一覧 (icloud_relay) が無いので、中継の出口をまとめていない (arata help ai ip_ranges)")
	}
	return obs, notes, nil
}

// wideCount は、allowlist の source_ips の送り元を除き、relay_ranges を書いたなら同じ中継の事業者の出口を 1 つにまとめた広い送り元の数と、
// まとめた中継の事業者ごとの数 (relay_sources。まとめないときは nil) を返す。
//
// 決定 (ADR 0104 の 3 節):
//   - 残した IP が全部 (IP の数 ≦ 残した数) なら数え直す: 中継の出口は "事業者" を 1 つの送り元に、ほかは広い送り元 (/16・/32) に
//   - 全部は残していなければ、収集の値から、残した IP のうち中継の出口だけがいる広い送り元の数を引き、中継の事業者の数を足す
//     (残さなかった IP の中の中継の出口は引けないので、多めに数える向き。allowlist の除き方は今までどおり、全部を残したときだけ)
//   - まとめて数を増やさない (中継の出口とほかの送り元が同じ広い送り元にいるとき)
func (c UserMultiSource) wideCount(v *multiUser, al *allowlist.List) (int, map[string]map[string]int) {
	group := c.Config.RelayRanges && c.Ranges.HasRelay()
	all := len(v.first) > 0 && float64(len(v.first)) >= v.ips
	allowedIP := func(ip string) bool { return al != nil && al.SourceIPAllowed(ip) }
	wide := map[string]bool{} // 数え直した送り元 (広い送り元の文字列か "relay:<事業者>")
	plain, relayWide := map[netip.Prefix]bool{}, map[netip.Prefix]bool{}
	relayIPs, relayByProvider := map[string]int{}, map[string]map[netip.Prefix]bool{}
	allowed := false
	for ip := range v.first {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if all && allowedIP(ip) {
			allowed = true
			continue
		}
		p := widePrefix(a.Unmap())
		if group {
			if r, ok := c.Ranges.LookupRelay(a); ok {
				relayIPs[r.Provider]++
				if relayByProvider[r.Provider] == nil {
					relayByProvider[r.Provider] = map[netip.Prefix]bool{}
				}
				relayByProvider[r.Provider][p] = true
				relayWide[p] = true
				wide["relay:"+r.Provider] = true
				continue
			}
		}
		plain[p] = true
		wide[p.String()] = true
	}
	var relay map[string]map[string]int
	if len(relayIPs) > 0 {
		relay = map[string]map[string]int{}
		for prov, n := range relayIPs {
			relay[prov] = map[string]int{"ips": n, "wide": len(relayByProvider[prov])}
		}
	}
	switch {
	case all && allowed && relay == nil:
		return len(wide), nil
	case all && relay != nil:
		// まとめて数を増やさない (中継の出口とほかの送り元が同じ広い送り元にいれば、まとめる前の方が少ないことがある)
		before := len(plain)
		for p := range relayWide {
			if !plain[p] {
				before++
			}
		}
		return min(len(wide), before), relay
	case !all && relay != nil:
		only := 0
		for p := range relayWide {
			if !plain[p] {
				only++
			}
		}
		return min(max(int(v.wide)-only+len(relay), len(wide)), int(v.wide)), relay
	}
	return int(v.wide), nil
}

// widePrefix は広い送り元 (IPv4 の /16・IPv6 の /32。ADR 0099 の 3 節)。収集 (cwlogs) と同じ。
func widePrefix(a netip.Addr) netip.Prefix {
	bits := 32
	if a.Is4() {
		bits = 16
	}
	p, _ := a.Prefix(bits)
	return p
}

// suspectIPs は怪しい IP の一覧のうち、日ごとにアクティブな IP と理由 (一覧に載った理由のすべて。添えるだけ)。
func (c UserMultiSource) suspectIPs(ctx context.Context, q store.Query, al *allowlist.List, dates []string) (map[string]map[string][]string, error) {
	out := map[string]map[string][]string{}
	if c.IPList == nil {
		return out, nil
	}
	n := c.IPList.ActiveDays()
	for _, date := range dates {
		d, err := time.Parse(record.DateLayout, date)
		if err != nil {
			continue
		}
		from := d.AddDate(0, 0, -(n - 1)).Format(record.DateLayout)
		rows, err := q.IPListDays(ctx, from, date)
		if err != nil {
			return nil, err
		}
		reasons := map[string]map[string]bool{}
		for _, r := range rows {
			if r.Date < from || r.Date > date || al != nil && al.SourceIPAllowed(r.IP) {
				continue
			}
			if reasons[r.IP] == nil {
				reasons[r.IP] = map[string]bool{}
			}
			reasons[r.IP][r.Reason] = true
		}
		out[date] = map[string][]string{}
		for ip, rs := range reasons {
			out[date][ip] = sortedMapKeys(rs)
		}
	}
	return out, nil
}

func (c UserMultiSource) observe(user, date string, v *multiUser, n int, relay map[string]map[string]int, al *allowlist.List, suspect map[string][]string) (Observation, bool) {
	var reasons, signals []string
	if v.marks["state"] > 0 {
		reasons = append(reasons, "state")
	}
	if _, ok := v.marks["new_id"]; ok {
		reasons = append(reasons, "new_id")
	}
	for _, s := range []string{"R", "N", "D"} {
		if v.marks[s] > 0 {
			signals = append(signals, s)
		}
	}
	if len(signals) > 0 {
		reasons = append(reasons, "takeover_mark")
	}
	var sev Severity
	switch {
	case n >= c.Config.CriticalWide && len(reasons) > 0:
		sev = Critical
	case n >= c.Config.HighWide:
		sev = High
	default:
		return Observation{}, false
	}
	hour := time.Unix(int64(v.hour), 0).UTC()
	data := map[string]any{"user": user, "date": date, "source": v.source, "wide_sources": n, "hour": hour.Format(time.RFC3339),
		"wide_sources_2h": v.wide2h, "ips": v.ips, "narrow_sources": v.narrow}
	ips := sortedMapKeys(v.first)
	sort.SliceStable(ips, func(i, j int) bool { return v.first[ips[i]] < v.first[ips[j]] })
	var srcs []map[string]any
	for _, ip := range ips {
		a, err := netip.ParseAddr(ip)
		if err != nil || al != nil && al.SourceIPAllowed(ip) {
			continue
		}
		s := map[string]any{"ip": ip, "wide": widePrefix(a.Unmap()).String(), "first_at": rfc3339(v.first[ip]), "requests": v.requests[ip], "passed": v.pass[ip]}
		if c.Ranges != nil {
			if e, ok := c.Ranges.LookupString(ip); ok {
				s["cloud"] = map[string]any{"provider": e.Provider, "region": e.Region}
			}
			if e, ok := c.Ranges.LookupRelayString(ip); ok {
				s["relay"] = map[string]any{"provider": e.Provider, "region": e.Region}
			}
		}
		if r := suspect[ip]; len(r) > 0 {
			s["ip_list"] = r
		}
		srcs = append(srcs, s)
	}
	data["sources"] = srcs
	if relay != nil {
		data["relay_sources"] = relay
		data["wide_sources_raw"] = int(v.wide)
	}
	if sev == Critical {
		data["reasons"] = reasons
	}
	if len(v.states) > 0 {
		data["states"] = sortedMapKeys(v.states)
	}
	if len(signals) > 0 {
		data["signals"] = signals
	}
	if t, ok := v.marks["new_id"]; ok && t > 0 {
		data["created_at"] = rfc3339(t)
	}
	if v.marks["state"] > 0 {
		data["related"] = []string{userInactiveAccessName}
	}
	when := hour.Format("2006-01-02 15:04Z")
	summary := fmt.Sprintf("同じ利用者 %s が、1 時間 (%s から) に %d の広い送り元 (/16・/32) から使われた (IP %.0f)", user, when, n, v.ips)
	if sev == Critical {
		var why []string
		for _, r := range reasons {
			why = append(why, multiReasonLabels[r])
		}
		summary = fmt.Sprintf("%s の利用者 %s が、1 時間 (%s から) に %d の広い送り元 (/16・/32) から使われた (IP %.0f)", strings.Join(why, "・"), user, when, n, v.ips)
	}
	if relay != nil {
		summary += fmt.Sprintf("。中継の出口は事業者ごとに 1 つと数えた (まとめる前は %.0f)", v.wide)
	}
	fp := fingerprint(sev, nil, strings.Join(reasons, ","))
	return Observation{Check: c.Name(), Key: user + "|" + date, Severity: sev, Summary: summary, Fingerprint: fp, Data: data}, true
}

// addBlockHint は o の data に止める案 (block_hint) を足す (ADR 0099 の 7 節)。
func addBlockHint(ctx context.Context, q store.Query, o Observation, source, date string) error {
	d, err := time.Parse(record.DateLayout, date)
	if err != nil {
		return nil
	}
	from, to := d.AddDate(0, 0, -config.BlockHintDays).Format(record.DateLayout), d.AddDate(0, 0, -1).Format(record.DateLayout)
	rows, err := q.IPUserDays(ctx, from, to)
	if err != nil {
		return err
	}
	users, days, dates := map[string]int{}, map[string]int{}, map[string]bool{}
	for _, r := range rows {
		if r.Source != source {
			continue
		}
		users[r.IP] += r.Users
		days[r.IP]++
		dates[r.Date] = true
	}
	trunc, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricActivityTruncated, From: from, To: to, Sources: []string{source}})
	if err != nil {
		return err
	}
	truncDays := map[string]bool{}
	for _, m := range trunc {
		if m.Value > 0 {
			truncDays[m.Date] = true
		}
	}
	srcs, _ := o.Data["sources"].([]map[string]any)
	ips := make([]map[string]any, 0, len(srcs))
	for _, s := range srcs {
		ip, _ := s["ip"].(string)
		a, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		ips = append(ips, map[string]any{"ip": netip.PrefixFrom(a, a.BitLen()).String(), "other_users_14d": users[ip], "days_seen_14d": days[ip]})
	}
	o.Data["block_hint"] = map[string]any{"ips": ips, "basis": "ip_user_days", "basis_days": config.BlockHintDays, "days_with_data": len(dates), "truncated_days": len(truncDays)}
	return nil
}

var multiReasonLabels = map[string]string{"state": "有効でない", "new_id": "作ったばかり", "takeover_mark": "乗っ取りの印のある"}

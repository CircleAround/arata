package checks

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/hosting"
	"github.com/CircleAround/arata/internal/iporgs"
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
//   - 乗っ取りの印が N だけ (R・D・state・new_id が無い) なら、重なり (出どころ・アカウントの変更。overlaps) があるときだけ critical。
//     無ければ high に留める (組織と国の判定でも medium に下げない。ADR 0099 の追記 2026-12-23)
//   - 変更の重なりは、critical_wide に届いた窓の始まりから 24 時間の中を見る (収集がその窓の日の値に足す)。hourly はいつも前の日も評価するので (ADR 0147)、
//     次の日の変更で前の日の Key のまま上がる (次の日の Key は作らない。ADR 0099 の追記 2026-12-23)
//   - finding は (利用者, 日) ごとに 1 つ (key は `<kind>:<id>|<日>`)。同じ利用者が 2 つのソースに出たら、critical になる方、広い送り元の多い方の順に 1 つの値を使う
//   - allowlist の source_ips の送り元は数えない。収集は IP を最大 20 まで残すので、IP の数がそれ以下 (全部残っている) のときだけ数え直す
//   - クラウドの事業者の範囲 (ip_ranges) と怪しい IP の一覧 (ip_list) は送り元の data に添えるだけで、重大度を変えない (VPN の出口と重なる)
//   - 中継の出口 (ADR 0104): relay_ranges を書けば、同じ中継の事業者の出口を、まとめて 1 つの広い送り元として数える (data の relay_sources・wide_sources_raw)。
//     書かなくても、送り元の data に relay {provider, region} を添える
//   - 止める案 (block_hint。7 節): 送り元の IP を /32 (IPv6 は /128) だけで出す。範囲は出さない。巻き添えの根拠は、評価する日の前の 14 日の
//     ip_user_days (同じソース) の利用者の数の和 (other_users_14d) と、その IP を見た日の数。表は利用者と IP の組を持たないので、
//     この利用者が前の日に同じ IP を使っていれば、その日の数に入る (多めに出る。止めない向き)
//   - 組織と国 (ADR 0129): high_countries と high_orgs を書けば、high を送り元の組織・国・クラウド・Tor で絞り、どれにも当たらなければ medium にする。
//     材料が 1 つでも欠けたら high のまま (multi_origin.go)。書かなければ、判定も data も今までと同じ
//   - ホスティング (ADR 0130): high_hosting も書けば、ホスティングの事業者の AS 番号の IP を含むときも high に残す
//   - 片付け: high 以上は ack できない (ADR 0068。triage.go)
//   - hourly と daily の両方に入る
type UserMultiSource struct {
	Config config.UserMultiSource
	// IPList は怪しい IP の一覧の設定 (ADR 0069)、Ranges はクラウドの事業者の範囲 (ADR 0095)。どちらも nil なら添えない。
	IPList *config.IPList
	Ranges *ipranges.Table
	// Orgs は組織と国の表 (ADR 0129。nil なら無い)、OrgsUnreadable は書いてあるのに読めなかった印。組織と国の判定 (Config.OriginEnabled) だけが使う。
	Orgs           *iporgs.Table
	OrgsUnreadable bool
	// Hosting はホスティングの事業者の AS 番号の一覧 (ADR 0130)。Config.HighHosting だけが使う。nil なら読めなかった (high のままにする)。
	Hosting *hosting.List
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
	newWide        float64 // 作ったばかり (new_id) に当たる窓の広い送り元の数と、その始まり (無ければ 0)
	newHour        float64
	first          map[string]float64
	requests, pass map[string]float64
	marks          map[string]float64
	states         map[string]bool
	writes         map[string]float64 // benign_writes の材料 (cwlogs.MultiWrites…。書いたときだけ。ADR 0186)
}

func (c UserMultiSource) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (A が行の上限に当たった日、残さなかった利用者の数) を添えて返す (Noter)。
func (c UserMultiSource) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// 前の日も評価する (ADR 0147。hourlyDates)。収集は次の日の変更を前の日の値に書き足すので (ADR 0099 の追記 2026-12-23)、
	// 前の日の Key の finding もここで critical に上がる。前の日の注記は出さない (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 {
		return nil, nil, nil
	}
	per := map[string]map[string]map[string]*multiUser{} // 日 → 利用者 → ソース → 値
	var notes []string
	noSignup := map[string]bool{}
	truncated := map[string]bool{} // <ソース>|<日> (A が行の上限に当たった)
	for _, name := range []string{cwlogs.MetricMultiNoSignup, cwlogs.MetricMultiWide, cwlogs.MetricMultiDetail, cwlogs.MetricMultiIPs, cwlogs.MetricMultiIPRequests, cwlogs.MetricMultiIPPassed,
		cwlogs.MetricMultiMarks, cwlogs.MetricMultiWrites, cwlogs.MetricMultiStates, cwlogs.MetricMultiDropped, cwlogs.MetricActivityTruncated} {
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
				if !own[m.Date] {
					continue // 注記は窓の日だけ (前の日の注記は、前の日の run が出した)
				}
				notes = append(notes, fmt.Sprintf("user_multi_source: %s の %s は、広い送り元の多い利用者が %.0f 人多く、残していない", m.Source, m.Date, m.Value))
				continue
			case cwlogs.MetricActivityTruncated:
				truncated[m.Source+"|"+m.Date] = truncated[m.Source+"|"+m.Date] || m.Value > 0
				if !own[m.Date] {
					continue
				}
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
				case "new_id_wide":
					v.newWide = m.Value
				case "new_id_hour":
					v.newHour = m.Value
				}
			case cwlogs.MetricMultiIPs:
				v.first[rest] = m.Value
			case cwlogs.MetricMultiIPRequests:
				v.requests[rest] = m.Value
			case cwlogs.MetricMultiIPPassed:
				v.pass[rest] = m.Value
			case cwlogs.MetricMultiMarks:
				v.marks[rest] = m.Value
			case cwlogs.MetricMultiWrites:
				if v.writes == nil {
					v.writes = map[string]float64{}
				}
				v.writes[rest] = m.Value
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
	judge, err := c.originJudge(ctx, q, w, dates, al, truncated)
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	for _, date := range dates {
		for _, user := range sortedMapKeys(per[date]) {
			var best *multiUser
			var bestRelay map[string]map[string]int
			var bestMark multiMark
			bestN := 0
			counts, relays := map[string]int{}, map[string]map[string]map[string]int{}
			changes := map[string]bool{} // アカウントの変更は、どのソースの物でも重なりに数える
			for src, v := range per[date][user] {
				counts[src], relays[src] = c.wideCount(v, al)
				for _, k := range config.AccountChangeKinds {
					changes[k] = changes[k] || v.marks[k] > 0
				}
			}
			origin := judge.user(date, user, counts)
			for _, src := range sortedMapKeys(per[date][user]) {
				v, n := per[date][user][src], counts[src]
				mark := c.mark(v, n, origin, changes)
				if a, b := mark.rank(), bestMark.rank(); best == nil || a > b || a == b && n > bestN {
					best, bestN, bestRelay, bestMark = v, n, relays[src], mark
				}
			}
			if best == nil {
				continue
			}
			if o, ok := c.observe(user, date, best, bestN, bestRelay, bestMark, al, suspect[date], origin); ok {
				hit := false
				for ip := range best.first {
					hit = hit || tools[date][ip]
				}
				if own[date] && origin != nil && o.Severity != Critical {
					origin.count() // 組織と国の注記の数は窓の日だけ (前の日は、その日の run が数えた)
				}
				addClientRelated(o, hit)
				if err := addBlockHint(ctx, q, o, best.source, date); err != nil {
					return nil, nil, err
				}
				obs = append(obs, o)
			}
		}
	}
	notes = append(notes, judge.notes()...)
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

// Counter は広い送り元の数え方 (allowlist の source_ips を除き、relay_ranges を書いたなら同じ中継の事業者の出口を 1 つにまとめる)。
// 収集 (日の値に残す窓の選び方) とチェックが同じ物を使う (ADR 0104 の追記)。
func (c UserMultiSource) Counter(al *allowlist.List) cwlogs.MultiCounter {
	var out cwlogs.MultiCounter
	if al != nil {
		out.Allowed = func(a netip.Addr) bool { return al.SourceIPAllowed(a.String()) }
	}
	if c.Config.RelayRanges && c.Ranges.HasRelay() {
		out.Relay = func(a netip.Addr) (string, bool) {
			r, ok := c.Ranges.LookupRelay(a)
			return r.Provider, ok
		}
	}
	return out
}

// wideCount は残した IP を数え直した広い送り元の数と、まとめた中継の事業者ごとの数 (relay_sources。まとめないときは nil)。
func (c UserMultiSource) wideCount(v *multiUser, al *allowlist.List) (int, map[string]map[string]int) {
	var kept []netip.Addr
	for ip := range v.first {
		if a, err := netip.ParseAddr(ip); err == nil {
			kept = append(kept, a)
		}
	}
	return c.Counter(al).Count(kept, int(v.ips), int(v.wide))
}

// mark は critical の印の理由と、乗っ取りの印 (R・N・D)。広い送り元が critical_wide に届いた印だけ (届かなければ空)。
//
// 決定: state と R・N・D はその日の印なので、残した窓の数で決める。new_id だけは窓に依るので、当たる窓の数 (new_id_wide) で決める
// (残した窓が当たらなくても落とさない。前の版が作った日の値には無いので、そのときは残した窓の数)。
//
// 決定 (ADR 0099 の追記 2026-12-23): 乗っ取りの印が N だけなら、重なり (overlaps) があるときだけ理由にする。無ければ floor (high が下限)。
func (c UserMultiSource) mark(v *multiUser, n int, origin *originVerdict, changes map[string]bool) multiMark {
	var reasons, signals []string
	for _, s := range []string{"R", "N", "D"} {
		if v.marks[s] > 0 {
			signals = append(signals, s)
		}
	}
	enough := n >= c.Config.CriticalWide
	if enough && v.marks["state"] > 0 {
		reasons = append(reasons, "state")
	}
	if _, ok := v.marks["new_id"]; ok && (v.newHour == 0 && enough || v.newHour > 0 && int(v.newWide) >= c.Config.CriticalWide) {
		reasons = append(reasons, "new_id")
	}
	out := multiMark{signals: signals}
	if enough && len(signals) > 0 {
		if v.marks["N"] > 0 {
			out.overlaps = overlaps(v, origin, changes)
		}
		if v.marks["N"] == 0 || len(out.overlaps) > 0 {
			reasons = append(reasons, "takeover_mark")
		}
		out.floor = len(reasons) == 0
	}
	out.reasons = reasons
	if out.benign = c.benign(v, out, origin); out.benign.lowered() {
		out.reasons = nil
	}
	return out
}

// multiMark は利用者 1 人・1 つのソースの、印から決めたこと。
type multiMark struct {
	reasons  []string       // critical の理由 (空なら critical でない)
	signals  []string       // 乗っ取りの印 (R・N・D)
	overlaps []string       // 印 N に重なった印の名前 (広い送り元が critical_wide に届いた N のときだけ。無ければ空の並び。それ以外は nil)
	floor    bool           // N だけで重なりが無い: high が下限
	benign   *benignVerdict // 正規の一括の作業として high に下げる判定 (していなければ nil)
}

// rank は 2 つのソースのどちらを先に採るか (critical、N だけの high、ほか)。
func (m multiMark) rank() int {
	switch {
	case len(m.reasons) > 0:
		return 2
	case m.floor, m.benign.lowered():
		return 1
	}
	return 0
}

// overlaps は印 N に重なった印の名前: ほかの印 (R・D・state・new_id)、出どころ (originVerdict.overlap)、アカウントの変更 (その日と、窓の始まりから 24 時間)。
// new_id は、当たる窓が critical_wide に届かなくても重なりに数える (今までどおり critical。見落とさない向き)。
func overlaps(v *multiUser, origin *originVerdict, changes map[string]bool) []string {
	out := []string{}
	for _, k := range []string{"R", "D", "state", "new_id"} {
		if v.marks[k] > 0 {
			out = append(out, k)
		}
	}
	if origin != nil {
		out = append(out, origin.overlap...)
	}
	for _, k := range config.AccountChangeKinds {
		if changes[k] {
			out = append(out, k)
		}
	}
	return out
}

// multiOverlapLabel は重なった印の、見出しの言葉。
func multiOverlapLabel(k string) string {
	if l, ok := multiOverlapLabels[k]; ok {
		return l
	}
	return afterKindLabels[k]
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

func (c UserMultiSource) observe(user, date string, v *multiUser, n int, relay map[string]map[string]int, mark multiMark, al *allowlist.List, suspect map[string][]string, origin *originVerdict) (Observation, bool) {
	reasons, signals := mark.reasons, mark.signals
	var sev Severity
	switch {
	case len(reasons) > 0:
		sev = Critical
	case mark.floor, mark.benign.lowered():
		sev = High
	case origin != nil && origin.sev != "":
		sev = origin.sev
	case origin == nil && n >= c.Config.HighWide:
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
	if mark.overlaps != nil {
		data["corroboration"] = mark.overlaps
	}
	if mark.benign != nil {
		data["benign_writes"] = mark.benign.data()
	}
	if t := v.marks["new_id"]; t > 0 && slices.Contains(reasons, "new_id") {
		data["created_at"] = rfc3339(t)
		if v.newHour > 0 && v.newHour != v.hour {
			data["new_id_hour"], data["new_id_wide_sources"] = rfc3339(v.newHour), int(v.newWide)
		}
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
	if h, ok := data["new_id_hour"].(string); ok {
		summary += fmt.Sprintf("。作ったばかりに当たる 1 時間 (%s から) は %.0f", h, v.newWide)
	}
	if len(mark.overlaps) > 0 {
		var with []string
		for _, k := range mark.overlaps {
			with = append(with, multiOverlapLabel(k))
		}
		summary += "。重なった印: " + strings.Join(with, "・")
	}
	if mark.floor {
		summary += "。乗っ取りの印は N だけ (認証の行なしの復帰) で、重なる印が無いので critical にしない"
	}
	if mark.benign.lowered() {
		summary += mark.benign.text()
	}
	if relay != nil {
		summary += fmt.Sprintf("。中継の出口は事業者ごとに 1 つと数えた (まとめる前は %.0f)", v.wide)
	}
	if origin != nil {
		data["origin"] = origin.data()
		if sev != Critical {
			summary += origin.text(v.source, hour)
		}
	}
	fp := fingerprint(sev, nil, strings.Join(reasons, ","))
	return Observation{Check: c.Name(), Key: user + "|" + date, Severity: sev, Summary: summary, Fingerprint: fp, Data: data,
		grow: replaceSameDay("date"), keep: []string{"reasons", "signals", "corroboration", "sources"}}, true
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

// multiOverlapLabels は印 N に重なった印の言葉 (アカウントの変更は afterKindLabels)。
// account_update は名前などの変更も含む入口なので、そう書く (ADR 0099 の追記)。
var multiOverlapLabels = map[string]string{"R": "再設定の後の利用", "D": "休眠", "state": "有効でない", "new_id": "作ったばかり",
	"cloud": "クラウドの IP", "tor": "Tor の出口", "hosting": "ホスティングの IP", "countries": "多くの国", "orgs": "多くの会社",
	"account_update": "アカウントの情報の更新 (名前などの変更も含む)"}

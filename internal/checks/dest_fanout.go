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
	"github.com/CircleAround/arata/internal/iplist"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// DestFanout は、1 つの送り元が 60 分の窓に多くの別の宛先へ、再設定の申し込み・確認メールの再送・ログインを送ったことを報告する (ADR 0117)。
// 材料は cwlogs の http_dest の日の値 (クエリ D を時の単位で続きから読んで作る、送り元・まとまりごとの窓の最大の宛先の数)。Insights は流さない。
// 宛先の値 (アプリの鍵付きのハッシュの先頭 16 ビット) は日の値に無く、ここでも読まない。
//
// 決定 (ADR 0117 の 5・6 節):
//   - 固定の閾値 (平常帯を持たない)。IP の窓の宛先の数 d が min_dests 以上で medium、high_dests 以上で high。
//     min_dests 以上で、匿名のネットワークの出口 (anonymous を書いたとき) か、怪しい IP の一覧の強い理由 (strong_ip_reasons) に当たれば high (1 段上げる)
//   - 中継の出口は上げない (多くの正規の利用者の出口)。data の relay・cloud には添える
//   - source_ips の送り元は数えない。shared_sources (その日に期限内) の送り元は、下限を shared_min_dests にして medium (上げない)
//   - まとまり (IPv4 の /24・IPv6 の /64。IP が 2 つ以上の窓) の d が group_min_dests 以上で medium。ただしその日に、まとまりの中の IP が IP の finding になったら出さない
//   - Key は <ip>|<日> と group=<まとまり>|<日> (signup_burst と同じ形)。複数のソースの値は足さずに大きい方を取る
//   - 判定は宛先の数だけ。要求の数は data に添える (ADR 0117 の 7 節)
//   - hourly と daily の両方に入る (日の値は時ごとに作り直される。signup_burst と同じ)
type DestFanout struct {
	Config config.DestFanout
	// Ranges はクラウドの事業者の範囲・中継の出口・匿名のネットワークの出口 (ADR 0095・0104・0107)。nil なら添えず、上げない。
	Ranges *ipranges.Table
	// IPList は怪しい IP の一覧の設定 (ADR 0069)。nil なら strong_ip_reasons を使わない。
	IPList *config.IPList
	// Signup は signup_burst の設定 (同じ日の同じ送り元の登録の集中を related で指す)。sources・path_sources が空なら見ない。
	Signup config.SignupBurst
}

const destFanoutName = "dest_fanout"

// 理由 (data の reasons)。
const (
	destReasonMin       = "min_dests"
	destReasonHigh      = "high_dests"
	destReasonAnonymous = "anonymous"
	destReasonIPList    = "ip_list"
	destReasonShared    = "shared_min_dests"
	destReasonGroup     = "group_min_dests"
)

// destGroupKeyPrefix はまとまりの finding の Key の接頭辞。
const destGroupKeyPrefix = "group="

func (DestFanout) Name() string         { return destFanoutName }
func (DestFanout) Cadence() Cadence     { return Hourly }
func (DestFanout) Mode() Mode           { return ModeEvent }
func (DestFanout) Needs() []record.Kind { return []record.Kind{record.KindHTTPDest} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c DestFanout) Disabled() string {
	if len(c.Config.Sources) == 0 {
		return "checks." + destFanoutName + ".sources is empty (nothing to read; the app must emit dest lines, see `arata help ai dest`)"
	}
	return ""
}

func (c DestFanout) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// destValue は送り元 (IP かまとまり) 1 つの、ある日の窓の値 (ソースをまたいで大きい方)。
type destValue struct {
	max, at, requests, ips float64
	ops                    map[string]map[string]float64 // 入口 → dests・requests
}

func (c DestFanout) metrics(ctx context.Context, q store.Query, dates []string, name string, fn func(m record.Metric)) error {
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1], Sources: c.Config.Sources})
	if err != nil {
		return err
	}
	for _, m := range ms {
		if c.Config.Covers(m.Source) && finiteNonNeg(m.Value) {
			fn(m)
		}
	}
	return nil
}

// load は日 → 送り元 → 値。窓の最大の名前・始まりの名前・3 つ目の名前 (要求の数か IP の数) で読む。
func (c DestFanout) load(ctx context.Context, q store.Query, dates []string, maxName, atName, thirdName string, third func(v *destValue, x float64)) (map[string]map[string]*destValue, error) {
	vals := map[string]map[string]*destValue{}
	get := func(date, key string) *destValue {
		if vals[date] == nil {
			vals[date] = map[string]*destValue{}
		}
		v := vals[date][key]
		if v == nil {
			v = &destValue{}
			vals[date][key] = v
		}
		return v
	}
	if err := c.metrics(ctx, q, dates, maxName, func(m record.Metric) { v := get(m.Date, m.Key); v.max = max(v.max, m.Value) }); err != nil {
		return nil, err
	}
	if err := c.metrics(ctx, q, dates, atName, func(m record.Metric) {
		if v := vals[m.Date][m.Key]; v != nil && m.Value > 0 && (v.at == 0 || m.Value < v.at) {
			v.at = m.Value
		}
	}); err != nil {
		return nil, err
	}
	if err := c.metrics(ctx, q, dates, thirdName, func(m record.Metric) {
		if v := vals[m.Date][m.Key]; v != nil {
			third(v, m.Value)
		}
	}); err != nil {
		return nil, err
	}
	return vals, nil
}

// validDestIP は日の値の key が正規の形の IP か (信用できない入力。ストアの値をもう一度確かめる)。
func validDestIP(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == "" && a.Unmap().String() == s
}

func (c DestFanout) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates := hourlyDates(w) // hourly はいつも前の日も評価する (ADR 0147)
	if len(dates) == 0 {
		return nil, nil, nil
	}
	ipVals, err := c.load(ctx, q, dates, cwlogs.MetricDestWindowMax, cwlogs.MetricDestWindowAt, cwlogs.MetricDestWindowRequests,
		func(v *destValue, x float64) { v.requests = max(v.requests, x) })
	if err != nil {
		return nil, nil, err
	}
	// 最大の窓の入口ごとの値 (key は <ip>|<入口>)
	for _, name := range []string{cwlogs.MetricDestWindowOp, cwlogs.MetricDestWindowOpRequests} {
		if err := c.metrics(ctx, q, dates, name, func(m record.Metric) {
			ip, op, ok := strings.Cut(m.Key, "|")
			v := ipVals[m.Date][ip]
			if !ok || v == nil || !c.Config.Counts(op) {
				return
			}
			if v.ops == nil {
				v.ops = map[string]map[string]float64{}
			}
			if v.ops[op] == nil {
				v.ops[op] = map[string]float64{}
			}
			field := "dests"
			if name == cwlogs.MetricDestWindowOpRequests {
				field = "requests"
			}
			v.ops[op][field] = max(v.ops[op][field], m.Value)
		}); err != nil {
			return nil, nil, err
		}
	}
	groupVals, err := c.load(ctx, q, dates, cwlogs.MetricDestGroupWindowMax, cwlogs.MetricDestGroupWindowAt, cwlogs.MetricDestGroupWindowIPs,
		func(v *destValue, x float64) { v.ips = max(v.ips, x) })
	if err != nil {
		return nil, nil, err
	}
	strong, err := c.strongIPs(ctx, q, al, dates)
	if err != nil {
		return nil, nil, err
	}
	signup, err := c.signupIPs(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	for _, date := range dates {
		hitGroups := map[string]bool{} // IP の finding になった IP のまとまり
		for _, ip := range sortedMapKeys(ipVals[date]) {
			v := ipVals[date][ip]
			if !validDestIP(ip) || al.SourceIPAllowed(ip) {
				continue
			}
			o, ok := c.observeIP(ip, date, *v, al, strong[date][ip], signup[date][ip])
			if !ok {
				continue
			}
			obs = append(obs, o)
			if a, err := netip.ParseAddr(ip); err == nil {
				hitGroups[(*ipranges.Table)(nil).SourceGroup(a)] = true
			}
		}
		for _, g := range sortedMapKeys(groupVals[date]) {
			v := groupVals[date][g]
			if !ipranges.ValidSourceGroup(g) || strings.HasPrefix(g, "relay:") || hitGroups[g] || v.ips < 2 || v.max < c.Config.GroupMinDests {
				continue
			}
			obs = append(obs, c.observeGroup(g, date, *v))
		}
	}
	notes, err := c.notes(ctx, q, sortedMapKeys(ownDates(w))) // 注記は窓の日だけ (ADR 0147)
	return obs, notes, err
}

func (c DestFanout) observeIP(ip, date string, v destValue, al *allowlist.List, strongIP bool, signup bool) (Observation, bool) {
	minDests := c.Config.MinDests
	shared, isShared := sharedSourceOn(al, ip, date)
	if isShared {
		minDests = c.Config.SharedMinDests
	}
	if v.max < minDests {
		return Observation{}, false
	}
	data := map[string]any{"ip": ip, "date": date, "max_dests": v.max, "requests": v.requests, "window": "60m", "min_dests": minDests, "high_dests": c.Config.HighDests}
	start := ""
	if v.at > 0 {
		start = rfc3339(v.at)
		data["window_start"] = start
	}
	if len(v.ops) > 0 {
		data["ops"] = v.ops
	}
	sev := Medium
	reasons := []string{destReasonMin}
	_, anonymous := c.Ranges.LookupAnonymousString(ip)
	if anonymous {
		data["anonymous"] = true
	}
	if r, ok := c.Ranges.LookupRelayString(ip); ok {
		data["relay"] = map[string]any{"provider": r.Provider, "region": r.Region}
	}
	if strongIP {
		data["ip_list"] = true
	}
	switch {
	case isShared:
		reasons = []string{destReasonShared} // 人の多い送信元は上げない (ADR 0117 の 6 節)
	case v.max >= c.Config.HighDests:
		sev, reasons = High, append(reasons, destReasonHigh)
	default:
		if anonymous && c.Config.Anonymous {
			sev, reasons = High, append(reasons, destReasonAnonymous)
		}
		if strongIP {
			sev, reasons = High, append(reasons, destReasonIPList)
		}
	}
	data["reasons"] = reasons
	if signup {
		data["related"] = []string{signupBurstName}
	}
	summary := fmt.Sprintf("1 つの送り元から多くの宛先: %s が 60 分に %.0f つの宛先へ申し込み・再送・ログイン (%s から。要求 %.0f 件、下限 %.0f)", ip, v.max, start, v.requests, minDests)
	switch {
	case isShared:
		addShared(data, shared)
		summary += "。人の多い送信元 (shared_sources) の下限を超えた"
	case sev == High && v.max < c.Config.HighDests:
		summary += "。匿名のネットワークの出口か怪しい IP の一覧の送り元なので 1 段上げた"
	}
	summary = addCloud(c.Ranges, data, ip, summary)
	return Observation{Check: c.Name(), Key: ip + "|" + date, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, strings.Join(reasons, ",")), Data: data, grow: replaceSameDay("date"), keep: []string{"reasons"}}, true
}

func (c DestFanout) observeGroup(g, date string, v destValue) Observation {
	data := map[string]any{"group": g, "date": date, "max_dests": v.max, "ips": v.ips, "window": "60m", "min_dests": c.Config.GroupMinDests, "reasons": []string{destReasonGroup}}
	start := ""
	if v.at > 0 {
		start = rfc3339(v.at)
		data["window_start"] = start
	}
	summary := fmt.Sprintf("1 つのまとまりから多くの宛先: %s の %.0f つの IP が 60 分に %.0f つの宛先へ申し込み・再送・ログイン (%s から。下限 %.0f)", g, v.ips, v.max, start, c.Config.GroupMinDests)
	return Observation{Check: c.Name(), Key: destGroupKeyPrefix + g + "|" + date, Severity: Medium, Summary: summary,
		Fingerprint: fingerprint(Medium, nil, destReasonGroup), Data: data, grow: replaceSameDay("date")}
}

// strongIPs は日 → 怪しい IP の一覧の強い理由 (strong_ip_reasons) でアクティブな IP。一覧か理由が無ければ空。
func (c DestFanout) strongIPs(ctx context.Context, q store.Query, al *allowlist.List, dates []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	if c.IPList == nil || len(c.Config.StrongIPReasons) == 0 {
		return out, nil
	}
	n := c.IPList.ActiveDays()
	known := func(ip string) bool { return al != nil && al.SourceIPAllowed(ip) }
	for _, date := range dates {
		d, err := time.Parse(record.DateLayout, date)
		if err != nil {
			continue
		}
		rows, err := q.IPListDays(ctx, d.AddDate(0, 0, -(n-1)).Format(record.DateLayout), date)
		if err != nil {
			return nil, err
		}
		out[date] = map[string]bool{}
		for _, ip := range iplist.Select(rows, date, n, c.Config.StrongIPReasons, known).IPs {
			out[date][ip] = true
		}
	}
	return out, nil
}

// signupIPs は日 → signup_burst の下限 (min_count) に届いた送り元 (related)。signup_burst を読まない設定なら空。
func (c DestFanout) signupIPs(ctx context.Context, q store.Query, dates []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	if len(c.Signup.Sources) == 0 && len(c.Signup.PathSources) == 0 {
		return out, nil
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricSignupWindowMax, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if !c.Signup.Counts(m.Source) || m.Value < c.Signup.MinCount {
			continue
		}
		if out[m.Date] == nil {
			out[m.Date] = map[string]bool{}
		}
		out[m.Date][m.Key] = true
	}
	return out, nil
}

// destIPsOn は日 → dest_fanout の下限 (min_dests) に届いた送り元。signup_burst の related に使う。dest_fanout を読まない設定なら空。
func destIPsOn(ctx context.Context, q store.Query, d config.DestFanout, dates []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	if len(d.Sources) == 0 || len(dates) == 0 {
		return out, nil
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricDestWindowMax, From: dates[0], To: dates[len(dates)-1], Sources: d.Sources})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if !d.Covers(m.Source) || m.Value < d.MinDests {
			continue
		}
		if out[m.Date] == nil {
			out[m.Date] = map[string]bool{}
		}
		out[m.Date][m.Key] = true
	}
	return out, nil
}

// notes は coverage.notes: 行の無い入口、捨てた行、上限で切れた部品、使えない材料。
func (c DestFanout) notes(ctx context.Context, q store.Query, dates []string) ([]string, error) {
	type srcNotes struct {
		hours                     float64
		requests                  map[string]float64
		multi, invalid, truncated float64
	}
	by := map[string]*srcNotes{}
	get := func(src string) *srcNotes {
		if by[src] == nil {
			by[src] = &srcNotes{requests: map[string]float64{}}
		}
		return by[src]
	}
	for _, name := range []string{cwlogs.MetricDestHours, cwlogs.MetricDestRequests, cwlogs.MetricDestMulti, cwlogs.MetricDestInvalid, cwlogs.MetricDestTruncated} {
		if err := c.metrics(ctx, q, dates, name, func(m record.Metric) {
			s := get(m.Source)
			switch name {
			case cwlogs.MetricDestHours:
				s.hours += m.Value
			case cwlogs.MetricDestRequests:
				if c.Config.Counts(m.Key) {
					s.requests[m.Key] += m.Value
				}
			case cwlogs.MetricDestMulti:
				s.multi += m.Value
			case cwlogs.MetricDestInvalid:
				s.invalid += m.Value
			case cwlogs.MetricDestTruncated:
				s.truncated += m.Value
			}
		}); err != nil {
			return nil, err
		}
	}
	var notes []string
	srcs := make([]string, 0, len(by))
	for s := range by {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	for _, src := range srcs {
		s := by[src]
		if s.hours <= 0 {
			continue
		}
		var zero []string
		for _, op := range c.Config.Ops {
			if s.requests[op] <= 0 {
				zero = append(zero, op)
			}
		}
		if len(zero) > 0 {
			notes = append(notes, fmt.Sprintf("dest_fanout: %s の入口 %s の dest の行が窓の中で 0 件 (アプリが出していないか、request.dest の正規表現が当たっていない。arata help ai dest)", src, strings.Join(zero, "・")))
		}
		if s.multi > 0 || s.invalid > 0 {
			notes = append(notes, fmt.Sprintf("dest_fanout: %s で数えなかった dest の行のある要求: dest_multi %.0f (1 つの要求に 2 行以上)・dest_invalid %.0f (値の形が合わない)", src, s.multi, s.invalid))
		}
		if s.truncated > 0 {
			notes = append(notes, fmt.Sprintf("dest_fanout: %s の %.0f の部品が行の上限に当たった (宛先の数は少なめ)", src, s.truncated))
		}
	}
	if c.Config.Anonymous && !c.Ranges.HasAnonymous() {
		notes = append(notes, "dest_fanout: anonymous を書いたが ip_ranges に匿名のネットワークの出口の一覧 (tor_exit) が無いので、匿名のネットワークで上げていない (arata help ai ip_ranges)")
	}
	if len(c.Config.StrongIPReasons) > 0 && c.IPList == nil {
		notes = append(notes, "dest_fanout: strong_ip_reasons を書いたが ip_list が無いので、怪しい IP の一覧で上げていない")
	}
	return notes, nil
}

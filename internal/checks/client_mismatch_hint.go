package checks

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 止める案 (block_hint) と related (ADR 0100 の 3 節・5 節)。
//
// 決定 (ADR 0100 の 5 節の実装):
//   - 規則の案は「JA4 の頭が束の a 部と b 部に一致 かつ UA がこの系統を名乗る」(A も B も束)。根拠は評価する日の前の 14 日の client_mix の日の値
//     (rule_matches_14d: 規則に当たったはずの数、rule_legit_requests_14d: そのうち本物に見える数。A は形が ok で一覧に当たる JA4、B は分からないので null)。
//     days_with_data は 14 日のうち client_mix を読んだ日の数 (入れたばかりの日を 0 と取り違えない)
//   - B の規則の案は、exclude_waf_labels を except_labels (そのラベルの要求を除く)、exclude_waf_rules を after_rules (その規則の後ろに置く) として添える。
//     rule_matches_14d もそれらを数えていない (client_mix に入れていない) ので、添えた条件の規則の数になる (ADR 0100 の追記)
//   - IP は収集が引いた分だけ (client_ip。/32・/128)。ip_lookup は done・skipped (max_ip_lookups を超えた)・not_looked_up (まだ引いていない)。
//     allowlist の source_ips の IP は出さない
//   - other_users_14d は ip_user_days (user_multi_source のソースが作る) の前の 14 日の、日ごとのソースの最大の和。どのソースにも 14 日の記録が無ければ null。
//     WAF のソースとアプリのソースの対応は持たないので、記録のある全部のソースを見る
//   - related: 引いた IP が、同じ日の signup_burst (signup_window_max) か user_multi_source (multi_source_ips) の送り元にあれば、そのチェックを指す

// clientIPsOn は日 → IP → client_mismatch が止める案のために引いた IP か (signup_burst・user_multi_source の related。ADR 0100 の 3 節)。
func clientIPsOn(ctx context.Context, q store.Query, dates []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	if len(dates) == 0 {
		return out, nil
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricClientIP, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		i := strings.LastIndex(m.Key, "|")
		a, err := netip.ParseAddr(m.Key[i+1:])
		if i < 0 || err != nil {
			continue
		}
		if out[m.Date] == nil {
			out[m.Date] = map[string]bool{}
		}
		out[m.Date][a.Unmap().String()] = true
	}
	return out, nil
}

// addClientRelated は、送り元が client_mismatch の引いた IP なら、o の related に client_mismatch を足す。
func addClientRelated(o Observation, hit bool) {
	if !hit {
		return
	}
	r, _ := o.Data["related"].([]string)
	o.Data["related"] = append(append([]string(nil), r...), clientMismatchName)
}

// clientLooked は組の、収集が引いた IP の状態。
type clientLooked struct {
	hour    float64
	skipped bool
	ips     map[string]float64
}

// readClientIPs は日 → 束 (<系統>|<a 部と b 部>) → 引いた状態。複数のソースは足す。
func readClientIPs(ctx context.Context, q store.Query, cfg config.ClientMismatch, dates []string) (map[string]map[string]*clientLooked, error) {
	out := map[string]map[string]*clientLooked{}
	get := func(date, k string) *clientLooked {
		if out[date] == nil {
			out[date] = map[string]*clientLooked{}
		}
		if out[date][k] == nil {
			out[date][k] = &clientLooked{ips: map[string]float64{}}
		}
		return out[date][k]
	}
	for _, name := range []string{cwlogs.MetricClientIPHour, cwlogs.MetricClientIPSkipped, cwlogs.MetricClientIP} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !cfg.Covers(m.Source) {
				continue
			}
			switch name {
			case cwlogs.MetricClientIPHour:
				get(m.Date, m.Key).hour = m.Value
			case cwlogs.MetricClientIPSkipped:
				get(m.Date, m.Key).skipped = true
			default:
				i := strings.LastIndex(m.Key, "|")
				if i < 0 {
					continue
				}
				a, err := netip.ParseAddr(m.Key[i+1:])
				if err != nil || a.Zone() != "" {
					continue
				}
				get(m.Date, m.Key[:i]).ips[a.Unmap().String()] += m.Value
			}
		}
	}
	return out, nil
}

// clientBasis は評価する日の前の 14 日の根拠。
type clientBasis struct {
	mix      map[[2]string]float64 // (系統, JA4) → 形ごとの和は ok と全部
	ok       map[[2]string]float64
	days     int
	users    map[string]int // IP → 日ごとのソースの最大の和
	hasUsers bool
	signup   map[string]bool // 評価する日の signup_burst の送り元
	multi    map[string]bool // 評価する日の user_multi_source の送り元
}

func (c ClientMismatch) readBasis(ctx context.Context, q store.Query, date string) (*clientBasis, error) {
	d, err := time.Parse(record.DateLayout, date)
	if err != nil {
		return &clientBasis{}, nil
	}
	from, to := d.AddDate(0, 0, -config.BlockHintDays).Format(record.DateLayout), d.AddDate(0, 0, -1).Format(record.DateLayout)
	b := &clientBasis{mix: map[[2]string]float64{}, ok: map[[2]string]float64{}, users: map[string]int{}, signup: map[string]bool{}, multi: map[string]bool{}}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricClientMix, From: from, To: to})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		parts := strings.Split(m.Key, "|")
		if !c.Config.Covers(m.Source) || len(parts) != 3 || !ja4.Valid(parts[1]) {
			continue
		}
		k := [2]string{parts[0], parts[1]}
		b.mix[k] += m.Value
		if parts[2] == "ok" {
			b.ok[k] += m.Value
		}
	}
	hours, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricClientMixHours, From: from, To: to})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, m := range hours {
		if c.Config.Covers(m.Source) && !seen[m.Date] {
			seen[m.Date] = true
			b.days++
		}
	}
	rows, err := q.IPUserDays(ctx, from, to)
	if err != nil {
		return nil, err
	}
	perDay := map[string]map[string]int{}
	for _, r := range rows {
		if r.Date < from || r.Date > to {
			continue
		}
		b.hasUsers = true
		if perDay[r.Date] == nil {
			perDay[r.Date] = map[string]int{}
		}
		perDay[r.Date][r.IP] = max(perDay[r.Date][r.IP], r.Users)
	}
	for _, ips := range perDay {
		for ip, n := range ips {
			b.users[ip] += n
		}
	}
	for _, name := range []string{cwlogs.MetricSignupWindowMax, cwlogs.MetricMultiIPs} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: date, To: date})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			ip := m.Key
			if name == cwlogs.MetricMultiIPs {
				_, ip, _ = strings.Cut(m.Key, "|")
			}
			a, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			if name == cwlogs.MetricSignupWindowMax {
				b.signup[a.Unmap().String()] = true
			} else {
				b.multi[a.Unmap().String()] = true
			}
		}
	}
	return b, nil
}

// addBlockHint は o の data に止める案と related を足す。
func (c ClientMismatch) addBlockHint(o Observation, g *clientGroup, b *clientBasis, l *clientLooked, al *allowlist.List) {
	// 規則は束 (a 部と b 部) の頭の一致と名乗りの組 (ADR 0100 の追記で A も束)
	rule := map[string]any{"ja4_prefix": g.id, "ua_claim_family": g.family}
	if !g.app {
		// B は exclude_waf_labels・exclude_waf_rules の要求を数えていない。規則もそれらに当てない (ADR 0100 の追記):
		// except_labels はそのラベルの要求を除く条件、after_rules はその規則 (通す規則) の後ろに置くこと
		if len(c.Config.ExcludeWAFLabels) > 0 {
			rule["except_labels"] = append([]string(nil), c.Config.ExcludeWAFLabels...)
		}
		if len(c.Config.ExcludeWAFRules) > 0 {
			rule["after_rules"] = append([]string(nil), c.Config.ExcludeWAFRules...)
		}
	}
	var matches, lv float64
	f, _ := c.Config.Family(g.family)
	for k, v := range b.mix {
		if k[0] != g.family || !strings.HasPrefix(k[1], g.id+"_") {
			continue
		}
		matches += v
		if g.app && f.HasJA4(k[1]) {
			lv += b.ok[k]
		}
	}
	var legit any
	if g.app {
		legit = lv
	}
	hint := map[string]any{"rule": rule, "rule_matches_14d": matches, "rule_legit_requests_14d": legit, "basis_days": config.BlockHintDays, "days_with_data": b.days}
	switch {
	case l != nil && l.hour > 0:
		hint["ip_lookup"] = "done"
		hint["lookup_hour"] = rfc3339(l.hour)
		ips := make([]string, 0, len(l.ips))
		for ip := range l.ips {
			if al == nil || !al.SourceIPAllowed(ip) {
				ips = append(ips, ip)
			}
		}
		sort.Slice(ips, func(i, j int) bool {
			if l.ips[ips[i]] != l.ips[ips[j]] {
				return l.ips[ips[i]] > l.ips[ips[j]]
			}
			return ips[i] < ips[j]
		})
		list := []map[string]any{}
		var related []string
		relIPs := map[string][]string{}
		for _, ip := range ips {
			a, _ := netip.ParseAddr(ip)
			e := map[string]any{"ip": netip.PrefixFrom(a, a.BitLen()).String(), "requests": l.ips[ip], "other_users_14d": nil}
			if b.hasUsers {
				e["other_users_14d"] = b.users[ip]
			}
			list = append(list, e)
			if b.signup[ip] {
				relIPs[signupBurstName] = append(relIPs[signupBurstName], ip)
			}
			if b.multi[ip] {
				relIPs[userMultiSourceName] = append(relIPs[userMultiSourceName], ip)
			}
		}
		hint["ips"] = list
		for _, name := range []string{signupBurstName, userMultiSourceName} {
			if len(relIPs[name]) > 0 {
				related = append(related, name)
			}
		}
		if len(related) > 0 {
			o.Data["related"], o.Data["related_ips"] = related, relIPs
		}
	case l != nil && l.skipped:
		hint["ip_lookup"] = "skipped"
	default:
		hint["ip_lookup"] = "not_looked_up"
	}
	o.Data["block_hint"] = hint
}

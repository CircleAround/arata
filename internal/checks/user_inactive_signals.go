package checks

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/iplist"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 印 R・N・D の候補に X (怪しい送り元) を足して、報告する組を決める (ADR 0098 の 2 節。3 段目の後半)。
//
// 決定:
//   - high: R と、D か X のどちらか。N と D と X。ほかの組は報告せず、X を足した組の数を coverage.notes に出す
//   - X は、候補の再設定と利用の送り元が、怪しい IP の一覧 (suspect_ip_reasons の理由で、評価する日にアクティブ)・クラウドの事業者の範囲 (cloud_ranges)・
//     その日に reset_window の中で 2 つ以上の id を再設定した送り元 (収集の inactive_reset_ips)・その日の signup_burst の送り元、のどれかに当たるとき。
//     allowlist の source_ips の送り元は X にしない
//   - X の multi_source (ADR 0099 の 6 節): 候補の再設定か利用の送り元の時に、その利用者が user_multi_source の critical_wide 以上の広い送り元から使われた
//     (収集の inactive_signal_ip_wide。user_multi_source も同じソースを読むときだけ)
//   - 中継の出口 (ADR 0104 の 4 節): relay_ranges を書けば、中継の出口は ip_list・cloud の理由で X にしない (共有の出口で、多数の正規の利用者が使う)。
//     ほかの理由 (reset_many・signup_burst・multi_source) は今までどおり。再設定と利用の送り元が中継の出口なら、data の relay に
//     {provider, region} と、外した理由 (not_x) を残す (X を強い印・弱い印に分ける判断が使えるように)。relay_ranges を書かなくても relay は添える
//   - 同じ利用者・同じ日の S と重なれば 1 つの finding にまとめる (重大度は重い方。critical は critical のまま)
//   - 作られた ID が同じ日の signup_burst の送り元のものなら、related に signup_burst を、signup_ip にその送り元を書く

// xReason は X の理由。
const (
	xIPList      = "ip_list"
	xCloud       = "cloud"
	xResetMany   = "reset_many"
	xSignupBurst = "signup_burst"
	xMultiSource = "multi_source"
)

// signalCandidate は候補 1 人の、ある日の値 (ソースをまたいで足したもの)。
type signalCandidate struct {
	flags   map[string]bool
	at      float64
	ips     map[string]map[string]float64 // reset・use → 送り元 → 時刻
	wide    map[string]float64            // reset・use|送り元 → その時の広い送り元の数 (X の multi_source)
	prev    float64
	hasPrev bool
	source  string
}

var signalLabels = map[string]string{"S": "有効でない利用者", "R": "再設定の後の利用", "N": "認証の行なしの復帰", "D": "休眠", "X": "怪しい送り元"}

func orderedSignals(flags map[string]bool) []string {
	var out []string
	for _, s := range []string{"S", "R", "N", "D", "X"} {
		if flags[s] {
			out = append(out, s)
		}
	}
	return out
}

func (c UserInactiveAccess) candidates(ctx context.Context, q store.Query, dates []string) (map[string]map[string]*signalCandidate, map[string]map[string]bool, error) {
	cands := map[string]map[string]*signalCandidate{}
	resetMany := map[string]map[string]bool{} // 日 → 送り元
	for _, name := range []string{cwlogs.MetricSignalUsers, cwlogs.MetricSignalIPs, cwlogs.MetricSignalIPWide, cwlogs.MetricSignalPrev, cwlogs.MetricResetIPs} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if !c.Config.Covers(m.Source) {
				continue
			}
			ks := strings.Split(m.Key, "|")
			if name == cwlogs.MetricResetIPs {
				if resetMany[m.Date] == nil {
					resetMany[m.Date] = map[string]bool{}
				}
				resetMany[m.Date][m.Key] = true
				continue
			}
			v := cands[m.Date][ks[0]]
			if name != cwlogs.MetricSignalUsers && v == nil {
				continue // 候補の行の無い値 (残さなかった候補) は読まない
			}
			switch name {
			case cwlogs.MetricSignalUsers:
				if len(ks) != 2 {
					continue
				}
				if cands[m.Date] == nil {
					cands[m.Date] = map[string]*signalCandidate{}
				}
				if v == nil {
					v = &signalCandidate{flags: map[string]bool{}, ips: map[string]map[string]float64{}, wide: map[string]float64{}, source: m.Source}
					cands[m.Date][ks[0]] = v
				}
				for _, f := range strings.Split(ks[1], "+") {
					if f == "R" || f == "N" || f == "D" {
						v.flags[f] = true
					}
				}
				if v.at == 0 || m.Value < v.at {
					v.at = m.Value
				}
			case cwlogs.MetricSignalIPs:
				if len(ks) != 3 || ks[1] != "reset" && ks[1] != "use" {
					continue
				}
				if v.ips[ks[1]] == nil {
					v.ips[ks[1]] = map[string]float64{}
				}
				if t, ok := v.ips[ks[1]][ks[2]]; !ok || m.Value < t {
					v.ips[ks[1]][ks[2]] = m.Value
				}
			case cwlogs.MetricSignalIPWide:
				if len(ks) == 3 && c.Multi.Covers(m.Source) {
					v.wide[ks[1]+"|"+ks[2]] = max(v.wide[ks[1]+"|"+ks[2]], m.Value)
				}
			case cwlogs.MetricSignalPrev:
				v.prev, v.hasPrev = m.Value, true
			}
		}
	}
	return cands, resetMany, nil
}

// signupBursts は評価する窓の signup_burst の観測から、日 → 送り元 と、日 → 作られた ID → 送り元 を返す (signup_burst を読まない設定なら空)。
func (c UserInactiveAccess) signupBursts(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) (map[string]map[string]bool, map[string]map[string]string, error) {
	ips, created := map[string]map[string]bool{}, map[string]map[string]string{}
	sb := SignupBurst{Config: c.Signup}
	if sb.Disabled() != "" {
		return ips, created, nil
	}
	obs, err := sb.Evaluate(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range obs {
		ip, date := o.Data["ip"].(string), o.Data["date"].(string)
		if ips[date] == nil {
			ips[date], created[date] = map[string]bool{}, map[string]string{}
		}
		ips[date][ip] = true
		ids, _ := o.Data["created_ids"].([]string)
		for _, id := range ids {
			created[date][id] = ip
		}
	}
	return ips, created, nil
}

// suspectIPs は怪しい IP の一覧のうち、日ごとにアクティブな IP (suspect_ip_reasons の理由だけ)。
func (c UserInactiveAccess) suspectIPs(ctx context.Context, q store.Query, al *allowlist.List, dates []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	if c.IPList == nil || len(c.Config.SuspectIPReasons) == 0 {
		return out, nil
	}
	n := c.IPList.ActiveDays()
	for _, date := range dates {
		d, err := time.Parse(record.DateLayout, date)
		if err != nil {
			continue
		}
		rows, err := q.IPListDays(ctx, d.AddDate(0, 0, -(n-1)).Format(record.DateLayout), date)
		if err != nil {
			return nil, err
		}
		sel := iplist.Select(rows, date, n, c.Config.SuspectIPReasons, func(ip string) bool { return al != nil && al.SourceIPAllowed(ip) })
		out[date] = map[string]bool{}
		for _, ip := range sel.IPs {
			out[date][ip] = true
		}
	}
	return out, nil
}

// addSignals は R・N・D の候補に X を足し、報告する組の観測を obs に足す (同じ利用者・同じ日の S にはまとめる)。
// 返す combos はソース → X を足した組 → 窓の中の日の和 (coverage.notes)。
func (c UserInactiveAccess) addSignals(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List, dates []string, obs []Observation) ([]Observation, map[string]map[string]float64, error) {
	cands, resetMany, err := c.candidates(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	bursts, created, err := c.signupBursts(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	suspect, err := c.suspectIPs(ctx, q, al, dates)
	if err != nil {
		return nil, nil, err
	}
	// reasons は X の理由と、中継の出口のために外した理由 (not_x) を返す
	reasons := func(date, ip string) ([]string, []string) {
		if al != nil && al.SourceIPAllowed(ip) {
			return nil, nil
		}
		_, relay := c.Ranges.LookupRelayString(ip)
		relay = relay && c.Config.RelayRanges
		var out, notX []string
		weak := func(reason string) {
			if relay {
				notX = append(notX, reason)
			} else {
				out = append(out, reason)
			}
		}
		if suspect[date][ip] {
			weak(xIPList)
		}
		if c.Config.CloudRanges && c.Ranges != nil {
			if _, ok := c.Ranges.LookupString(ip); ok {
				weak(xCloud)
			}
		}
		if resetMany[date][ip] {
			out = append(out, xResetMany)
		}
		if bursts[date][ip] {
			out = append(out, xSignupBurst)
		}
		return out, notX
	}
	byKey := map[string]int{}
	for i, o := range obs {
		byKey[o.Key] = i
	}
	combos := map[string]map[string]float64{}
	for _, date := range dates {
		for _, user := range sortedMapKeys(cands[date]) {
			v := cands[date][user]
			x := map[string][]string{}
			relay := map[string]map[string]any{}
			for _, role := range []string{"reset", "use"} {
				for ip := range v.ips[role] {
					r, notX := reasons(date, ip)
					if e, ok := c.Ranges.LookupRelayString(ip); ok {
						if relay[ip] == nil {
							relay[ip] = map[string]any{"provider": e.Provider, "region": e.Region}
						}
						if len(notX) > 0 {
							relay[ip]["not_x"] = notX
						}
					}
					if c.Multi.CriticalWide > 0 && v.wide[role+"|"+ip] >= float64(c.Multi.CriticalWide) && !(al != nil && al.SourceIPAllowed(ip)) {
						r = append(r, xMultiSource)
					}
					for _, reason := range r {
						if !slices.Contains(x[ip], reason) {
							x[ip] = append(x[ip], reason)
						}
					}
				}
			}
			flags := map[string]bool{}
			for f := range v.flags {
				flags[f] = true
			}
			flags["X"] = len(x) > 0
			combo := strings.Join(orderedSignals(flags), "+")
			if combos[v.source] == nil {
				combos[v.source] = map[string]float64{}
			}
			combos[v.source][combo]++
			if !(flags["R"] && (flags["D"] || flags["X"]) || flags["N"] && flags["D"] && flags["X"]) {
				continue
			}
			o := c.observeSignals(user, date, flags, v, x)
			if len(relay) > 0 {
				o.Data["relay"] = relay
			}
			key := user + "|" + date
			if i, ok := byKey[key]; ok {
				obs[i] = mergeSignals(obs[i], o)
				continue
			}
			byKey[key] = len(obs)
			obs = append(obs, o)
		}
	}
	// related: 作られた ID が同じ日の signup_burst の送り元のもの
	for i, o := range obs {
		user, _ := o.Data["user"].(string)
		date, _ := o.Data["date"].(string)
		if ip, ok := created[date][user]; ok && user != "" {
			obs[i].Data["related"] = []string{signupBurstName}
			obs[i].Data["signup_ip"] = ip
		}
	}
	sort.SliceStable(obs, func(i, j int) bool { return obs[i].Key < obs[j].Key })
	return obs, combos, nil
}

func earliestIP(m map[string]float64) (string, float64) {
	best, at := "", 0.0
	for ip, t := range m {
		if best == "" || t < at || t == at && ip < best {
			best, at = ip, t
		}
	}
	return best, at
}

func rfc3339(unix float64) string { return time.Unix(int64(unix), 0).UTC().Format(time.RFC3339) }

func (c UserInactiveAccess) observeSignals(user, date string, flags map[string]bool, v *signalCandidate, x map[string][]string) Observation {
	signals := orderedSignals(flags)
	data := map[string]any{"user": user, "date": date, "signals": signals}
	var detail []string
	if ip, at := earliestIP(v.ips["reset"]); ip != "" {
		data["reset_ip"], data["reset_at"] = ip, rfc3339(at)
		detail = append(detail, "再設定 "+rfc3339(at)+" "+ip)
	}
	if ip, at := earliestIP(v.ips["use"]); ip != "" {
		data["use_ip"], data["use_at"] = ip, rfc3339(at)
		detail = append(detail, "利用 "+rfc3339(at)+" "+ip)
	}
	if flags["D"] {
		prev := "none"
		if v.hasPrev && v.prev > 0 {
			prev = time.Unix(int64(v.prev), 0).UTC().Format(record.DateLayout)
		}
		data["prev_date"] = prev
		detail = append(detail, "前回の活動 "+prev)
	}
	if len(x) > 0 {
		data["x_reasons"] = x
		var xs []string
		for _, ip := range sortedMapKeys(x) {
			sort.Strings(x[ip])
			xs = append(xs, ip+" ("+strings.Join(x[ip], "・")+")")
		}
		detail = append(detail, "怪しい送り元 "+strings.Join(xs, "、"))
	}
	var labels []string
	for _, s := range signals {
		labels = append(labels, signalLabels[s])
	}
	summary := fmt.Sprintf("アカウントの乗っ取りの兆候 (%s): %s (%s)", strings.Join(labels, "・"), user, strings.Join(detail, "、"))
	combo := strings.Join(signals, "+")
	return Observation{Check: c.Name(), Key: user + "|" + date, Severity: High, Summary: summary, Fingerprint: fingerprint(High, nil, combo), Data: data}
}

// mergeSignals は同じ利用者・同じ日の S の観測 s に、印の組の観測 o をまとめる。
func mergeSignals(s, o Observation) Observation {
	for k, v := range o.Data {
		if _, ok := s.Data[k]; !ok || k == "signals" {
			s.Data[k] = v
		}
	}
	s.Data["signals"] = append([]string{"S"}, o.Data["signals"].([]string)...)
	if o.Severity.Rank() > s.Severity.Rank() {
		s.Severity = o.Severity
	}
	s.Summary += "。" + o.Summary
	states, _ := s.Data["states"].([]string)
	s.Fingerprint = fingerprint(s.Severity, nil, strings.Join(states, ","), strings.Join(s.Data["signals"].([]string), "+"))
	return s
}

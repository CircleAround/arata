package checks

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// signup_burst の送り元の束と登録の方法の偏り (ADR 0106 の 4 節)。材料は cwlogs の signup_prefix_*・signup_via_hour (クエリは変えない)。
//
// 決定 (ADR 0106 の 4 節・追記):
//   - 束 (IPv4 の /24・IPv6 の /48): window の中の数の最大が prefix_min_count 以上で、その窓に 2 つ以上の送り元がある → medium (Key `prefix|<束>|<日>`)。
//     1 つの送り元だけの集中は送り元の判定が受け持つ。束が shared_sources に丸ごと覆われる日は下限を shared_min_count (大きい方) にする。
//     source_ips の送り元は、その日の数を窓の最大から引き、窓の送り元の数からも引く (窓の中の数は分からないので、少なめに数える向き)
//   - 同じ日に、その束の登録の方法が偏った方法 (下の via の finding) と同じか、その束の送り元に trap_hit の当たりがあれば high。重なったものを `with` に書く
//   - 方法 (`via`): 方法ごとの時の数が、直近 via_baseline_days のうち登録を読んだ日 (signup_hours のある日) の同じ時の中央値 × via_factor
//     (下限 via_min_count) を超えた → medium (Key `via=<方法>|<日>`。片付けの表の Key の接頭辞にするため `|` で区切らない)。読んだ日が via_min_baseline_days に満たない間は判定しない
//   - 複数のソースの値は、送り元の判定と同じく大きい方を取る (同じ登録を 2 つのソースが数えうる)。方法の時の数は signup の行で数えるソースだけで、足す

// signupViaKeyPrefix は方法の偏りの Key の接頭辞 (片付けの表で、上がる余地の無い行)。
const signupViaKeyPrefix = "via="

// prefixValue は束 1 つの、ある日の値。
type prefixValue struct {
	max, at, ips, count float64
	byIP, via           map[string]float64
}

// viaFinding は方法の偏りの判定の結果。
type viaFinding struct {
	hours  []string
	byHour map[string]hourBand
}

// evaluateVia は方法の偏りを判定し、日 → 方法 → 結果を返す。
func (c SignupBurst) evaluateVia(ctx context.Context, q store.Query, dates []string) (map[string]map[string]viaFinding, error) {
	out := map[string]map[string]viaFinding{}
	if len(c.Config.Sources) == 0 {
		return out, nil
	}
	from := addDays(dates[0], -c.Config.ViaBaselineDays)
	collected := map[string]bool{}
	hours := series{}
	read := map[string]map[string]float64{} // ソース → 日 → 読んだ時の数
	for _, name := range []string{cwlogs.MetricSignupHours, cwlogs.MetricSignupViaHour} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !c.Config.CountsLines(m.Source) || !(m.Value > 0) || math.IsInf(m.Value, 1) {
				continue
			}
			if name == cwlogs.MetricSignupHours {
				collected[m.Date] = true
				if read[m.Source] == nil {
					read[m.Source] = map[string]float64{}
				}
				read[m.Source][m.Date] = m.Value
				continue
			}
			via, hour, ok := strings.Cut(m.Key, "|")
			if !ok || via == "" || strings.Contains(hour, "|") || !validHour(hour) {
				continue
			}
			if hours[m.Date] == nil {
				hours[m.Date] = map[string]float64{}
			}
			hours[m.Date][m.Key] += m.Value
		}
	}
	minutes, err := loadMinutes(ctx, q, cwlogs.MinutesSignup, dates[0], dates[len(dates)-1])
	if err != nil {
		return nil, err
	}
	for _, d := range dates {
		bds := baseDates(d, c.Config.ViaBaselineDays)
		var withData int
		for _, bd := range bds {
			if collected[bd] {
				withData++
			}
		}
		if withData < c.Config.ViaMinBaselineDays {
			continue
		}
		for k, v := range hours[d] {
			med := median(collectedVals(bds, collected, func(bd string) float64 { return hours[bd][k] }))
			thr := math.Max(med*c.Config.ViaFactor, c.Config.ViaMinCount)
			if !(v > thr) {
				continue
			}
			via, hour, _ := strings.Cut(k, "|")
			if out[d] == nil {
				out[d] = map[string]viaFinding{}
			}
			f := out[d][via]
			if f.byHour == nil {
				f.byHour = map[string]hourBand{}
			}
			f.hours = append(f.hours, hour)
			f.byHour[hour] = hourBand{Count: v, Median: med, Threshold: thr, hourPart: signupPart(minutes, read, d, hour)}
			out[d][via] = f
		}
	}
	return out, nil
}

// signupPart は、方法の数を足すソースの全部で見た、(日, 時) の途中の印。
// 1 時間の部品のソースには時ごとの印が無いので、日の初めから続けて読むものとして、読んだ時の数で見る (読んだ時に抜けがあれば、途中の側に倒れる)。
func signupPart(minutes minutesRead, read map[string]map[string]float64, date, hour string) hourPart {
	sources, quarter := map[string]bool{}, map[string]bool{}
	for src := range read {
		sources[src] = true
	}
	for _, by := range minutes {
		for src := range by {
			quarter[src] = true // 15 分の部品のソース: 分の無い時は、まだ読んでいない
		}
	}
	h := float64(int(hour[0]-'0')*10 + int(hour[1]-'0'))
	return minutes.of(date, hour, sources, func(src string) bool { return !quarter[src] && read[src][date] > h })
}

// observeVia は方法の偏りの観測。totals は同じ日の、登録の全体の急な増えの Key (ADR 0176)。
func (c SignupBurst) observeVia(via, date string, f viaFinding, totals []string) Observation {
	sort.Strings(f.hours)
	data := map[string]any{"via": via, "date": date, "hours": f.hours, "by_hour": f.byHour, "factor": c.Config.ViaFactor, "min_count": c.Config.ViaMinCount,
		"baseline_days": c.Config.ViaBaselineDays}
	if len(totals) > 0 {
		data["related_findings"] = totals
	}
	summary := fmt.Sprintf("登録の方法の偏り: %s に方法 %s の登録が時間帯の平常帯を超えた (時 %s)", date, via, strings.Join(f.hours, "・")) + partialText(f.byHour)
	return Observation{Check: signupBurstName, Key: signupViaKeyPrefix + via + "|" + date, Severity: Medium, Summary: summary, Fingerprint: fingerprint(Medium, nil, "via"), Data: data,
		grow: growHours(f.byHour, nil, func(all map[string]hourBand) Observation {
			return c.observeVia(via, date, viaFinding{hours: sortedHours(all), byHour: all}, totals)
		})}
}

// loadPrefixes は日 → 束 → 値 (数えるソースの大きい方)。
func (c SignupBurst) loadPrefixes(ctx context.Context, q store.Query, dates []string) (map[string]map[string]*prefixValue, error) {
	vals := map[string]map[string]*prefixValue{}
	for _, name := range []string{cwlogs.MetricSignupPrefixWindowMax, cwlogs.MetricSignupPrefixWindowAt, cwlogs.MetricSignupPrefixWindowIPs,
		cwlogs.MetricSignupPrefixCount, cwlogs.MetricSignupPrefixIPs, cwlogs.MetricSignupPrefixVia} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			key, rest, _ := strings.Cut(m.Key, "|")
			p, err := netip.ParsePrefix(key)
			if err != nil || p.String() != key || !c.Config.Counts(m.Source) || !(m.Value > 0) || math.IsInf(m.Value, 1) {
				continue
			}
			if vals[m.Date] == nil {
				vals[m.Date] = map[string]*prefixValue{}
			}
			v := vals[m.Date][key]
			if v == nil {
				v = &prefixValue{byIP: map[string]float64{}, via: map[string]float64{}}
				vals[m.Date][key] = v
			}
			switch name {
			case cwlogs.MetricSignupPrefixWindowMax:
				v.max = max(v.max, m.Value)
			case cwlogs.MetricSignupPrefixWindowIPs:
				v.ips = max(v.ips, m.Value)
			case cwlogs.MetricSignupPrefixCount:
				v.count = max(v.count, m.Value)
			case cwlogs.MetricSignupPrefixWindowAt:
				if v.at == 0 || m.Value < v.at {
					v.at = m.Value
				}
			case cwlogs.MetricSignupPrefixIPs:
				if a, err := netip.ParseAddr(rest); err == nil && p.Contains(a) && a.String() == rest {
					v.byIP[rest] = max(v.byIP[rest], m.Value)
				}
			case cwlogs.MetricSignupPrefixVia:
				if rest != "" && !strings.Contains(rest, "|") {
					v.via[rest] = max(v.via[rest], m.Value)
				}
			}
		}
	}
	return vals, nil
}

// trapIPs は日 → trap_hit の当たり (lock・record・other) のあった送り元 (trap_hit の sources と names に従う)。
func (c SignupBurst) trapIPs(ctx context.Context, q store.Query, dates []string) (map[string][]netip.Addr, error) {
	out := map[string][]netip.Addr{}
	if len(c.Trap.Sources) == 0 {
		return out, nil
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricTrapIPHits, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		p := strings.Split(m.Key, "|")
		if len(p) != 4 || !c.Trap.Covers(m.Source) || !c.Trap.Counts(p[2]) || !(m.Value > 0) {
			continue
		}
		if a, err := netip.ParseAddr(p[0]); err == nil {
			out[m.Date] = append(out[m.Date], a.Unmap())
		}
	}
	return out, nil
}

// evaluatePrefixes は束の判定。ipObs は同じ日の送り元の finding の送り元 (日 → 送り元)、vias は方法の偏り。
func (c SignupBurst) evaluatePrefixes(ctx context.Context, q store.Query, dates []string, al *allowlist.List, ipObs map[string]map[string]bool,
	vias map[string]map[string]viaFinding, ja4s map[string]map[string][]netip.Addr) ([]Observation, error) {
	vals, err := c.loadPrefixes(ctx, q, dates)
	if err != nil {
		return nil, err
	}
	traps, err := c.trapIPs(ctx, q, dates)
	if err != nil {
		return nil, err
	}
	var obs []Observation
	for _, date := range dates {
		keys := make([]string, 0, len(vals[date]))
		for k := range vals[date] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, key := range keys {
			v := vals[date][key]
			p := netip.MustParsePrefix(key)
			// source_ips の送り元を引く
			for ip, n := range v.byIP {
				if al.SourceIPAllowed(ip) {
					v.max, v.ips, v.count = math.Max(0, v.max-n), v.ips-1, math.Max(0, v.count-n)
					delete(v.byIP, ip)
				}
			}
			if al.SourceIPAllowed(p.Addr().String()) && len(v.byIP) == 0 {
				continue
			}
			minCount := c.Config.PrefixMinCount
			var shared *allowlist.SharedSourceEntry
			if at, err := time.Parse(record.DateLayout, date); err == nil {
				if e, ok := al.SharedSourceCovering(p, at); ok {
					shared, minCount = e, math.Max(minCount, c.Config.SharedMinCount)
				}
			}
			if v.max < minCount || v.ips < 2 {
				continue
			}
			var with, related, relatedIPs []string
			relatedJA4 := ja4InPrefix(ja4s[date], p)
			if len(relatedJA4) > 0 {
				with = append(with, "ja4")
			}
			for via := range v.via {
				if _, ok := vias[date][via]; ok {
					with = append(with, "via")
					break
				}
			}
			for _, a := range traps[date] {
				if p.Contains(a) {
					with, related = append(with, "trap"), append(related, trapHitName)
					break
				}
			}
			for ip := range ipObs[date] {
				if a, err := netip.ParseAddr(ip); err == nil && p.Contains(a) {
					relatedIPs = append(relatedIPs, ip)
				}
			}
			sort.Strings(relatedIPs)
			if len(relatedIPs) > 0 || len(relatedJA4) > 0 {
				related = append([]string{signupBurstName}, related...)
			}
			o := c.observePrefix(key, date, *v, minCount, with, related, relatedIPs, shared)
			if len(relatedJA4) > 0 {
				o.Data["related_ja4"] = relatedJA4
			}
			obs = append(obs, o)
		}
	}
	return obs, nil
}

func (c SignupBurst) observePrefix(prefix, date string, v prefixValue, minCount float64, with, related, relatedIPs []string, shared *allowlist.SharedSourceEntry) Observation {
	sev := Medium
	if len(with) > 0 {
		sev = High
	}
	data := map[string]any{"prefix": prefix, "date": date, "max_count": v.max, "window_ips": v.ips, "count": v.count, "window": c.Config.Window,
		"min_count": minCount, "ips": v.byIP}
	start := ""
	if v.at > 0 {
		start = time.Unix(int64(v.at), 0).UTC().Format(time.RFC3339)
		data["window_start"] = start
	}
	if len(v.via) > 0 {
		data["via"] = v.via
	}
	summary := fmt.Sprintf("同じ送り元の束からの登録の集中: %s の %.0f つの送り元から %s の間に %.0f 件の登録の成功 (%s から。その日 %.0f 件、下限 %.0f)",
		prefix, v.ips, c.Config.Window, v.max, start, v.count, minCount)
	if len(with) > 0 {
		data["with"] = with
		labels := map[string]string{"ja4": "同じ指紋 (JA4) の作成の集中", "via": "偏った登録の方法", "trap": "罠の当たり"}
		var parts []string
		for _, w := range with {
			parts = append(parts, labels[w])
		}
		summary += "。" + strings.Join(parts, "・") + "が重なった"
	}
	if len(related) > 0 {
		data["related"] = related
	}
	if len(relatedIPs) > 0 {
		data["related_ips"] = relatedIPs
	}
	if shared != nil {
		addShared(data, shared)
		summary += "。人の多い送信元 (shared_sources) の下限を超えた"
	}
	return Observation{Check: signupBurstName, Key: "prefix|" + prefix + "|" + date, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, "prefix", shared != nil), Data: data, grow: replaceSameDay("date"), keep: []string{"with", "related_ips"}}
}

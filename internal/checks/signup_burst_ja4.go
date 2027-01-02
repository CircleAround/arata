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
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// signup_burst の同じ JA4 の作成の POST の束ね (ADR 0106 の 4 節)。材料は cwlogs の signup_waf_* (signup_waf のクエリ。wafv2 のソース)。
//
// 決定 (ADR 0106 の 4 節・追記):
//   - 同じ JA4 の作成の POST の、window の中の数の最大が ja4_min_count 以上、その窓の異なる送り元が ja4_min_ips 以上で、
//     その JA4 が直近 ja4_baseline_days のうち signup_waf を読んだ日の作成の POST に占める割合が ja4_common_share 未満 → medium (Key `ja4=<JA4>|<日>`)。
//     読んだ日が ja4_min_baseline_days に満たない間は判定しない。Key は方法の偏り (via=) と同じく、片付けの表の接頭辞にするため `|` で区切らない
//   - source_ips の送り元は、その日の数を窓の最大から引き、窓の送り元の数からも引く (束と同じく少なめに数える)
//   - 送り元の束の finding は、その束の送り元を含む JA4 の finding が同じ日にあれば high (with: ja4、related_ja4)
//   - 複数のソースの値は大きい方を取る (同じ作成の POST を 2 つの WebACL が数えることは少ないが、送り元の判定とそろえる)

// ja4Value は JA4 1 つの、ある日の値。
type ja4Value struct {
	max, at, ips, count float64
	byIP                map[string]float64
}

// OptionalNeeds は、signup_waf.sources を書いたときの waf_signup (signup_waf を流させる。取れなくても skip しない)。
func (c SignupBurst) OptionalNeeds() []record.Kind {
	if len(c.WAF.Sources) == 0 {
		return nil
	}
	return []record.Kind{record.KindWAFSignup}
}

// ja4Shares は日 → JA4 → 平常の割合 (読んだ日が足りない日は無い)。
func (c SignupBurst) ja4Shares(ctx context.Context, q store.Query, dates []string) (map[string]map[string]float64, error) {
	from := addDays(dates[0], -c.Config.JA4BaselineDays)
	read := map[string]bool{}
	total := map[string]float64{}
	posts := series{}
	for _, name := range []string{cwlogs.MetricWAFSignupHours, cwlogs.MetricWAFSignupPostsTotal, cwlogs.MetricWAFSignupPosts} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !c.WAF.Covers(m.Source) || !(m.Value > 0) || math.IsInf(m.Value, 1) {
				continue
			}
			switch name {
			case cwlogs.MetricWAFSignupHours:
				read[m.Date] = true
			case cwlogs.MetricWAFSignupPostsTotal:
				total[m.Date] += m.Value
			default:
				if ja4.Valid(m.Key) {
					if posts[m.Date] == nil {
						posts[m.Date] = map[string]float64{}
					}
					posts[m.Date][m.Key] += m.Value
				}
			}
		}
	}
	out := map[string]map[string]float64{}
	for _, d := range dates {
		var days int
		var sum float64
		by := map[string]float64{}
		for _, bd := range baseDates(d, c.Config.JA4BaselineDays) {
			if !read[bd] {
				continue
			}
			days++
			sum += total[bd]
			for k, v := range posts[bd] {
				by[k] += v
			}
		}
		if days < c.Config.JA4MinBaselineDays {
			continue
		}
		out[d] = map[string]float64{}
		for k, v := range by {
			if sum > 0 {
				out[d][k] = math.Min(1, v/sum)
			}
		}
		out[d][""] = sum // 分母 (data の baseline_posts)
	}
	return out, nil
}

// loadJA4 は日 → JA4 → 値 (数えるソースの大きい方)。
func (c SignupBurst) loadJA4(ctx context.Context, q store.Query, dates []string) (map[string]map[string]*ja4Value, error) {
	vals := map[string]map[string]*ja4Value{}
	for _, name := range []string{cwlogs.MetricWAFSignupJA4WindowMax, cwlogs.MetricWAFSignupJA4WindowAt, cwlogs.MetricWAFSignupJA4WindowIPs,
		cwlogs.MetricWAFSignupJA4Count, cwlogs.MetricWAFSignupJA4IPs} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			fp, rest, _ := strings.Cut(m.Key, "|")
			if !ja4.Valid(fp) || !c.WAF.Covers(m.Source) || !(m.Value > 0) || math.IsInf(m.Value, 1) {
				continue
			}
			if vals[m.Date] == nil {
				vals[m.Date] = map[string]*ja4Value{}
			}
			v := vals[m.Date][fp]
			if v == nil {
				v = &ja4Value{byIP: map[string]float64{}}
				vals[m.Date][fp] = v
			}
			switch name {
			case cwlogs.MetricWAFSignupJA4WindowMax:
				v.max = max(v.max, m.Value)
			case cwlogs.MetricWAFSignupJA4WindowIPs:
				v.ips = max(v.ips, m.Value)
			case cwlogs.MetricWAFSignupJA4Count:
				v.count = max(v.count, m.Value)
			case cwlogs.MetricWAFSignupJA4WindowAt:
				if v.at == 0 || m.Value < v.at {
					v.at = m.Value
				}
			case cwlogs.MetricWAFSignupJA4IPs:
				if a, err := netip.ParseAddr(rest); err == nil && a.String() == rest {
					v.byIP[rest] = max(v.byIP[rest], m.Value)
				}
			}
		}
	}
	return vals, nil
}

// evaluateJA4 は JA4 の束ねを判定し、観測と、日 → JA4 → 送り元 (束の重なりに使う) を返す。
func (c SignupBurst) evaluateJA4(ctx context.Context, q store.Query, dates []string, al *allowlist.List, ipObs map[string]map[string]bool) ([]Observation, map[string]map[string][]netip.Addr, error) {
	found := map[string]map[string][]netip.Addr{}
	if len(c.WAF.Sources) == 0 {
		return nil, found, nil
	}
	shares, err := c.ja4Shares(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	vals, err := c.loadJA4(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	for _, date := range dates {
		sh, ok := shares[date]
		if !ok {
			continue
		}
		keys := make([]string, 0, len(vals[date]))
		for k := range vals[date] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, fp := range keys {
			v := vals[date][fp]
			for ip, n := range v.byIP {
				if al.SourceIPAllowed(ip) {
					v.max, v.ips, v.count = math.Max(0, v.max-n), v.ips-1, math.Max(0, v.count-n)
					delete(v.byIP, ip)
				}
			}
			share := sh[fp]
			if v.max < c.Config.JA4MinCount || v.ips < c.Config.JA4MinIPs || len(v.byIP) < 2 || !(share < c.Config.JA4CommonShare) {
				continue
			}
			var addrs []netip.Addr
			var relatedIPs []string
			for ip := range v.byIP {
				a, _ := netip.ParseAddr(ip)
				addrs = append(addrs, a)
				if ipObs[date][ip] {
					relatedIPs = append(relatedIPs, ip)
				}
			}
			sort.Strings(relatedIPs)
			if found[date] == nil {
				found[date] = map[string][]netip.Addr{}
			}
			found[date][fp] = addrs
			obs = append(obs, c.observeJA4(fp, date, *v, share, sh[""], relatedIPs))
		}
	}
	return obs, found, nil
}

func (c SignupBurst) observeJA4(fp, date string, v ja4Value, share, base float64, relatedIPs []string) Observation {
	data := map[string]any{"ja4": fp, "date": date, "max_count": v.max, "window_ips": v.ips, "count": v.count, "window": c.Config.Window,
		"min_count": c.Config.JA4MinCount, "min_ips": c.Config.JA4MinIPs, "ips": v.byIP, "baseline_share": share, "baseline_posts": base,
		"common_share": c.Config.JA4CommonShare}
	start := ""
	if v.at > 0 {
		start = time.Unix(int64(v.at), 0).UTC().Format(time.RFC3339)
		data["window_start"] = start
	}
	if len(relatedIPs) > 0 {
		data["related"] = []string{signupBurstName}
		data["related_ips"] = relatedIPs
	}
	summary := fmt.Sprintf("同じ指紋 (JA4) からの作成の集中: %s の %.0f つの送り元から %s の間に %.0f 件の作成の POST (%s から。その日 %.0f 件、平常の割合 %.1f%%)",
		fp, v.ips, c.Config.Window, v.max, start, v.count, share*100)
	id := ja4Key(fp, date)
	return Observation{Check: signupBurstName, Key: id, Severity: Medium, Summary: summary,
		Fingerprint: fingerprint(Medium, nil, "ja4"), Data: data, grow: replaceSameDay("date"), keep: []string{"related_ips"}}
}

// ja4Key は JA4 の束ねの Key (`ja4=<JA4>|<日>`)。
func ja4Key(fp, date string) string { return signupJA4KeyPrefix + fp + "|" + date }

// signupJA4KeyPrefix は JA4 の束ねの Key の接頭辞 (片付けの表で、上がる余地の無い行)。
const signupJA4KeyPrefix = "ja4="

// ja4InPrefix は、日 date の JA4 の束ねのうち、束 p の送り元を含むもの (名前順)。
func ja4InPrefix(found map[string][]netip.Addr, p netip.Prefix) []string {
	var out []string
	for fp, addrs := range found {
		for _, a := range addrs {
			if p.Contains(a) {
				out = append(out, fp)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

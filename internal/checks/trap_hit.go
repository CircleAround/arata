package checks

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// TrapHit は、アプリの罠 (ふつうの利用者が触れない入口・項目・ID) に当たった送り元を報告する (ADR 0106 の 1 節)。
// lock (アプリが凍結した当たり) があれば high、record (記録だけ) か知らない結果 (other) があれば medium。skip (想定の当たり) は報告しない。
// 材料は cwlogs の trap_ip_* (http_user_activity。A を時の単位で続きから読んで作る日の値)。Insights は流さない。
//
// 決定 (ADR 0106 の 1 節・6 節):
//   - finding は (送り元, 日) ごとに 1 つ (Key は `ip|<送り元>|<日>`)。同じ送り元の別の罠・別の利用者の当たりは同じ finding の証拠に入る
//   - 重大度はその日の当たりの最も重いもの。record の後に lock が来れば同じ Key のまま high に上がる
//   - 同じ IPv4 の /24・IPv6 の /48 から 2 つ以上の送り元が当たった日は、互いを related で指す (Key は送り元のまま。束を Key にすると、
//     片付けた後に同じ束の新しい送り元が来ても新規にならない)
//   - 証拠の集合 (names・kinds・results・ids) を data に置き、checks.evidenceSpecs で証拠に写す (ADR 0103)。件数は fingerprint にも証拠にも入れない
//   - source_ips (allowlist) の送り元は数えない。shared_sources (ADR 0094) でも数える (罠は人の多い回線でもふつう当たらない)。印だけ付ける
//   - 複数のソースの値は足す (別のソースは別のアプリのログ)
//   - lock に凍結の行が無い当たり (lock_without_suspension。ADR 0106 の 2 節) は data と summary に添える。重大度は変えない
//     (罠が凍結を言ったのに凍結の行が無いのは、アプリの側の凍結の失敗か行の出し忘れ。送り元の怪しさは変わらない。doctor が warn にする)
//   - JA4 (ADR 0106 の 1 節・追記): trap_hit.waf_paths と signup_waf.sources を書けば、WAF のログの罠の入口の要求の JA4 (signup_waf_trap_ja4) を、
//     アプリの当たりの時刻 (最初と最後) の前後 1 分で送り元に引き当てる。同じ日に同じ JA4 の別の送り元の finding があれば、互いを related で指す (same_ja4_ips)。
//     JA4 は同じブラウザの多くの正規の利用者で同じ値になるので、Key にも重大度にも使わない
type TrapHit struct {
	Config config.TrapHit
	// WAF は signup_waf の設定 (罠の入口の要求の JA4 を読むソース)。sources が空か Config.WAFPaths が空なら JA4 を添えない。
	WAF config.SignupWAF
	// Ranges はクラウドの事業者の範囲 (ADR 0095)。nil なら data に cloud を添えない。
	Ranges *ipranges.Table
}

const trapHitName = "trap_hit"

func (TrapHit) Name() string         { return trapHitName }
func (TrapHit) Cadence() Cadence     { return Hourly }
func (TrapHit) Mode() Mode           { return ModeEvent }
func (TrapHit) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、罠の行を読むソースが無いとき (既定) に理由を返す (Insights も流さない。ADR 0014)。
func (c TrapHit) Disabled() string {
	if len(c.Config.Sources) == 0 {
		return "checks." + trapHitName + ".sources is empty (nothing to read; see `arata help ai playbook " + trapHitName + "`)"
	}
	return ""
}

// OptionalNeeds は、罠の入口のパスと signup_waf.sources を書いたときの waf_signup (JA4 を添える。取れなくても skip しない)。
func (c TrapHit) OptionalNeeds() []record.Kind {
	if !c.readsJA4() {
		return nil
	}
	return []record.Kind{record.KindWAFSignup}
}

func (c TrapHit) readsJA4() bool { return len(c.WAF.Sources) > 0 && len(c.Config.WAFPaths) > 0 }

// trapValue は送り元 1 つの、ある日の値 (ソースをまたいで足す)。
type trapValue struct {
	lock, record, other float64
	byName              map[string]float64
	names, kinds        map[string]bool
	ids                 map[string]float64 // ID → 最初の時刻 (UNIX 秒)
	reasons             map[string]float64
	first, last         float64
	noSusp              float64 // lock なのに凍結の行が無い数
	ja4                 map[string]bool
}

func (v *trapValue) severity() Severity {
	switch {
	case v.lock > 0:
		return High
	case v.record > 0 || v.other > 0:
		return Medium
	}
	return ""
}

func (c TrapHit) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	dates := hourlyDates(w) // hourly はいつも前の日も評価する (ADR 0147)
	if len(dates) == 0 {
		return nil, nil
	}
	vals := map[string]map[string]*trapValue{} // 日 → 送り元 → 値
	get := func(date, ip string) *trapValue {
		if vals[date] == nil {
			vals[date] = map[string]*trapValue{}
		}
		v := vals[date][ip]
		if v == nil {
			v = &trapValue{byName: map[string]float64{}, names: map[string]bool{}, kinds: map[string]bool{}, ids: map[string]float64{}, reasons: map[string]float64{}}
			vals[date][ip] = v
		}
		return v
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricTrapIPHits, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		parts := strings.Split(m.Key, "|")
		if len(parts) != 4 || !c.Config.Covers(m.Source) || !c.Config.Counts(parts[2]) || !(m.Value > 0) {
			continue
		}
		v := get(m.Date, parts[0])
		switch parts[1] {
		case cwlogs.TrapLock:
			v.lock += m.Value
		case cwlogs.TrapRecord:
			v.record += m.Value
		default:
			v.other += m.Value
		}
		v.byName[parts[2]] += m.Value
		v.names[parts[2]], v.kinds[parts[3]] = true, true
	}
	// 添える値 (当たりのある送り元だけ)
	for _, name := range []string{cwlogs.MetricTrapIPIDs, cwlogs.MetricTrapIPReasons, cwlogs.MetricTrapIPFirst, cwlogs.MetricTrapIPLast, cwlogs.MetricTrapIPNoSuspension} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			ip, rest, _ := strings.Cut(m.Key, "|")
			v := vals[m.Date][ip]
			if v == nil || !c.Config.Covers(m.Source) {
				continue
			}
			switch name {
			case cwlogs.MetricTrapIPIDs:
				if at, ok := v.ids[rest]; !ok || m.Value < at {
					v.ids[rest] = m.Value
				}
			case cwlogs.MetricTrapIPReasons:
				v.reasons[rest] += m.Value
			case cwlogs.MetricTrapIPFirst:
				if v.first == 0 || m.Value < v.first {
					v.first = m.Value
				}
			case cwlogs.MetricTrapIPLast:
				v.last = max(v.last, m.Value)
			case cwlogs.MetricTrapIPNoSuspension:
				v.noSusp += m.Value
			}
		}
	}
	if c.readsJA4() {
		if err := c.attachJA4(ctx, q, dates, vals); err != nil {
			return nil, err
		}
	}
	var obs []Observation
	for _, date := range dates {
		reported := map[string]*trapValue{}
		for ip, v := range vals[date] {
			if v.severity() == "" || al.SourceIPAllowed(ip) {
				continue
			}
			reported[ip] = v
		}
		groups := map[string][]string{} // 束 → 送り元
		byJA4 := map[string][]string{}  // JA4 → 送り元
		for ip, v := range reported {
			for fp := range v.ja4 {
				byJA4[fp] = append(byJA4[fp], ip)
			}
		}
		for ip := range reported {
			if p, ok := trapPrefix(ip); ok {
				groups[p] = append(groups[p], ip)
			}
		}
		ips := make([]string, 0, len(reported))
		for ip := range reported {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		for _, ip := range ips {
			p, _ := trapPrefix(ip)
			var siblings []string
			for _, s := range groups[p] {
				if s != ip {
					siblings = append(siblings, s)
				}
			}
			sort.Strings(siblings)
			sameJA4 := map[string]bool{}
			for fp := range reported[ip].ja4 {
				for _, s := range byJA4[fp] {
					if s != ip {
						sameJA4[s] = true
					}
				}
			}
			shared, _ := sharedSourceOn(al, ip, date)
			o := c.observe(ip, date, p, siblings, reported[ip], shared)
			if len(reported[ip].ja4) > 0 {
				o.Data["ja4"] = sortedKeys(reported[ip].ja4)
			}
			if len(sameJA4) > 0 {
				o.Data["related"] = []string{trapHitName}
				o.Data["same_ja4_ips"] = sortedKeys(sameJA4)
				o.Summary += fmt.Sprintf("。同じ指紋 (JA4) の %d つの送り元も当たった", len(sameJA4))
			}
			obs = append(obs, o)
		}
	}
	return obs, nil
}

// attachJA4 は、罠の入口の要求の JA4 を、当たりの時刻の前後 1 分で送り元に引き当てる (数える WAF のソースだけ)。
func (c TrapHit) attachJA4(ctx context.Context, q store.Query, dates []string, vals map[string]map[string]*trapValue) error {
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricWAFSignupTrapJA4, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return err
	}
	for _, m := range ms {
		parts := strings.Split(m.Key, "|")
		if len(parts) != 3 || !c.WAF.Covers(m.Source) || !(m.Value >= 1) || !ja4.Valid(parts[2]) {
			continue
		}
		v := vals[m.Date][parts[0]]
		sec, err := strconv.ParseFloat(parts[1], 64)
		if v == nil || err != nil || v.first == 0 || sec < v.first-60 || sec > v.last+60 {
			continue
		}
		if v.ja4 == nil {
			v.ja4 = map[string]bool{}
		}
		v.ja4[parts[2]] = true
	}
	return nil
}

// trapPrefix は送り元の束 (IPv4 の /24・IPv6 の /48)。
func trapPrefix(ip string) (string, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "", false
	}
	return p.String(), true
}

func (c TrapHit) observe(ip, date, prefix string, siblings []string, v *trapValue, shared *allowlist.SharedSourceEntry) Observation {
	sev := v.severity()
	results := []string{}
	for _, r := range []struct {
		name string
		n    float64
	}{{cwlogs.TrapLock, v.lock}, {"other", v.other}, {cwlogs.TrapRecord, v.record}} {
		if r.n > 0 {
			results = append(results, r.name)
		}
	}
	sort.Strings(results)
	ids := make([]string, 0, len(v.ids))
	for id := range v.ids {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if v.ids[ids[i]] != v.ids[ids[j]] {
			return v.ids[ids[i]] < v.ids[ids[j]]
		}
		return ids[i] < ids[j]
	})
	data := map[string]any{"ip": ip, "date": date, "lock": v.lock, "record": v.record, "other": v.other, "by_name": v.byName,
		"names": sortedKeys(v.names), "kinds": sortedKeys(v.kinds), "results": results, "ids": ids}
	if len(v.reasons) > 0 {
		data["reasons"] = v.reasons
	}
	if v.first > 0 {
		data["first_at"] = rfc3339(v.first)
	}
	if v.last > 0 {
		data["last_at"] = rfc3339(v.last)
	}
	if v.noSusp > 0 {
		data["lock_without_suspension"] = v.noSusp
	}
	summary := fmt.Sprintf("罠の当たり: %s が %s に罠 %s に当たった (lock %.0f、record %.0f", ip, date, strings.Join(sortedKeys(v.names), "・"), v.lock, v.record)
	if v.other > 0 {
		summary += fmt.Sprintf("、知らない結果 %.0f", v.other)
	}
	summary += fmt.Sprintf("。利用者 %d 人", len(ids))
	if v.noSusp > 0 {
		summary += fmt.Sprintf("。凍結の行が無い lock %.0f", v.noSusp)
	}
	summary += ")"
	if len(siblings) > 0 {
		data["related"] = []string{trapHitName}
		data["prefix"], data["same_prefix_ips"] = prefix, siblings
		summary += fmt.Sprintf("。同じ %s から %d つの送り元も当たった", prefix, len(siblings))
	}
	if shared != nil {
		addShared(data, shared)
		summary += "。人の多い送信元 (shared_sources)"
	}
	summary = addCloud(c.Ranges, data, ip, summary)
	return Observation{Check: c.Name(), Key: "ip|" + ip + "|" + date, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, shared != nil), Data: data}
}

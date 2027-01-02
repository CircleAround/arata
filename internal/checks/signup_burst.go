package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// SignupBurst は、同じ送り元 (IP) から window (既定 10 分) の中に min_count (既定 3) 件以上の登録の成功があったことを high で報告する (ADR 0098 の 3 節)。
// 材料は cwlogs の signup_window_max・signup_window_at・signup_count (http_signup。B を時の単位で続きから読んで作る日の値)。Insights は流さない。
//
// 決定 (ADR 0098 の実装の 1 段目):
//   - 学習しない (平常帯を持たない)。登録の成功が短い時間に 1 つの送り元に集まることは、ふだんの利用ではほとんど起きない
//   - finding は (送り元, 日) ごとに 1 つ (key は `<ip>|<日>`)。別の日の集中は別の finding (前の日を片付けても、次の日の集中が新規に出る)
//   - 複数のソースの値は足さずに大きい方を取る (ALB と nginx のように、同じ登録を 2 つのソースが数えうる)
//   - source_ips の送り元は数えない。shared_sources (人の多い送信元。ADR 0094) の送り元は、その日に期限内なら下限を shared_min_count にする
//   - hourly (min_severity high) と daily の両方に入る。日の値は時ごとに作り直されるので、hourly はその日の途中までの値で判定する
type SignupBurst struct {
	Config config.SignupBurst
	// Ranges はクラウドの事業者の範囲 (ADR 0095)。nil なら data に cloud を添えない。
	Ranges *ipranges.Table
	// Inactive は user_inactive_access の設定 (related。作られた ID が同じ日に S・R を持つか)。sources が空なら related を付けない。
	Inactive config.UserInactiveAccess
	// Trap は trap_hit の設定 (束の判定で、束の送り元の罠の当たりを重ねる。ADR 0106 の 4 節)。sources が空なら重ねない。
	Trap config.TrapHit
	// WAF は signup_waf の設定 (同じ JA4 の作成の POST の束ね。ADR 0106 の 4 節)。sources が空なら束ねない。
	WAF config.SignupWAF
	// Dest は dest_fanout の設定 (同じ日の同じ送り元の宛先の数を related で指す。ADR 0117 の 8 節)。sources が空なら見ない。
	Dest config.DestFanout
	// Orgs は国の表 (Registry.SetOrgs。total_surge.countries の材料。ADR 0179)。nil なら国外の割合は分からない。
	Orgs *iporgs.Table
}

const signupBurstName = "signup_burst"

func (SignupBurst) Name() string         { return signupBurstName }
func (SignupBurst) Cadence() Cadence     { return Hourly }
func (SignupBurst) Mode() Mode           { return ModeEvent }
func (SignupBurst) Needs() []record.Kind { return []record.Kind{record.KindHTTPSignup} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (Insights も流さない。ADR 0014)。
func (c SignupBurst) Disabled() string {
	if len(c.Config.PathSources) == 0 && len(c.Config.Sources) == 0 {
		return "checks." + signupBurstName + ".sources and path_sources are empty (nothing to read; see `arata help ai playbook " + signupBurstName + "`)"
	}
	return ""
}

func (c SignupBurst) minCount(al *allowlist.List, ip, date string) (float64, *allowlist.SharedSourceEntry) {
	if e, ok := sharedSourceOn(al, ip, date); ok {
		return c.Config.SharedMinCount, e
	}
	return c.Config.MinCount, nil
}

// signupValue は送り元 1 つの、ある日の値 (ソースをまたいで大きい方)。ids と via は signup の行で数える形のときだけ (ADR 0098 の 3 節)。
type signupValue struct {
	max, at, count float64
	ids            map[string]float64 // 作った <kind>:<id> → 時刻 (UNIX 秒)
	via            map[string]float64 // 経路 → 数 (経路の無い登録は none)
	uses           map[string]signupUse
	related        []string // 同じ日に user_inactive_access の印 (S・R) を持つ作られた ID
}

// signupUse は作った ID の、同じ日の登録の後の最初の利用。
type signupUse struct {
	ip string
	at float64
}

func (c SignupBurst) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (登録の全体の増えを判定しなかった窓) を添えて返す (Noter)。
func (c SignupBurst) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates := hourlyDates(w) // hourly はいつも前の日も評価する (ADR 0147)
	if len(dates) == 0 {
		return nil, nil, nil
	}
	vals := map[string]map[string]*signupValue{} // 日 → 送り元 → 値
	for _, name := range []string{cwlogs.MetricSignupWindowMax, cwlogs.MetricSignupWindowAt, cwlogs.MetricSignupCount} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if !c.Config.Counts(m.Source) {
				continue
			}
			if vals[m.Date] == nil {
				vals[m.Date] = map[string]*signupValue{}
			}
			v := vals[m.Date][m.Key]
			if v == nil {
				v = &signupValue{}
				vals[m.Date][m.Key] = v
			}
			switch name {
			case cwlogs.MetricSignupWindowMax:
				v.max = max(v.max, m.Value)
			case cwlogs.MetricSignupCount:
				v.count = max(v.count, m.Value)
			case cwlogs.MetricSignupWindowAt:
				if v.at == 0 || m.Value < v.at {
					v.at = m.Value
				}
			}
		}
	}
	// signup の行で数える形の、作った ID と経路 (key は <送り元>|<値>。窓の値を残した送り元の分だけある)
	for _, name := range []string{cwlogs.MetricSignupWindowIDs, cwlogs.MetricSignupWindowVia, cwlogs.MetricSignupWindowUse} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			ip, val, ok := strings.Cut(m.Key, "|")
			v := vals[m.Date][ip]
			if !ok || v == nil || !c.Config.CountsLines(m.Source) {
				continue
			}
			if name == cwlogs.MetricSignupWindowUse {
				id, use, ok := strings.Cut(val, "|")
				if !ok {
					continue
				}
				if v.uses == nil {
					v.uses = map[string]signupUse{}
				}
				if u, seen := v.uses[id]; !seen || m.Value < u.at {
					v.uses[id] = signupUse{ip: use, at: m.Value}
				}
				continue
			}
			if name == cwlogs.MetricSignupWindowIDs {
				if v.ids == nil {
					v.ids = map[string]float64{}
				}
				v.ids[val] = m.Value
				continue
			}
			if v.via == nil {
				v.via = map[string]float64{}
			}
			if val == "" {
				val = "none"
			}
			v.via[val] += m.Value
		}
	}
	marked, err := c.markedUsers(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	tools, err := clientIPsOn(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	dests, err := destIPsOn(ctx, q, c.Dest, dates)
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	ipObs := map[string]map[string]bool{} // 日 → finding にした送り元 (束の related)
	for _, date := range dates {
		ips := make([]string, 0, len(vals[date]))
		for ip := range vals[date] {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		for _, ip := range ips {
			v := vals[date][ip]
			if al.SourceIPAllowed(ip) {
				continue
			}
			minCount, shared := c.minCount(al, ip, date)
			if v.max < minCount {
				continue
			}
			for id := range v.ids {
				if marked[date][id] {
					v.related = append(v.related, id)
				}
			}
			sort.Strings(v.related)
			o := c.observe(ip, date, *v, minCount, shared)
			addClientRelated(o, tools[date][ip])
			if dests[date][ip] {
				r, _ := o.Data["related"].([]string)
				o.Data["related"] = append(append([]string(nil), r...), destFanoutName)
			}
			obs = append(obs, o)
			if ipObs[date] == nil {
				ipObs[date] = map[string]bool{}
			}
			ipObs[date][ip] = true
		}
	}
	// 登録の方法の偏り・同じ JA4 の束ね・送り元の束 (ADR 0106 の 4 節)
	vias, err := c.evaluateVia(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	// 登録の全体の急な増え (ADR 0176)。方法の偏りとは、同じ日なら互いに Key で指す
	totals, notes, err := c.evaluateTotal(ctx, q, dates, ownDates(w))
	if err != nil {
		return nil, nil, err
	}
	notes = append(notes, c.originNotes(w)...)
	totalKeys := map[string][]string{}
	for _, f := range totals {
		totalKeys[f.date] = append(totalKeys[f.date], f.key())
	}
	for _, date := range dates {
		for _, via := range sortedMapKeys(vias[date]) {
			obs = append(obs, c.observeVia(via, date, vias[date][via], totalKeys[date]))
		}
	}
	ja4Obs, ja4s, err := c.evaluateJA4(ctx, q, dates, al, ipObs)
	if err != nil {
		return nil, nil, err
	}
	obs = append(obs, ja4Obs...)
	prefixes, err := c.evaluatePrefixes(ctx, q, dates, al, ipObs, vias, ja4s)
	if err != nil {
		return nil, nil, err
	}
	obs = append(obs, prefixes...)
	related := map[string][]string{}
	for _, f := range totals {
		if _, ok := related[f.date]; !ok {
			related[f.date] = relatedKeys(obs, f.date)
		}
	}
	for _, f := range totals {
		obs = append(obs, c.observeTotal(f, related[f.date]))
	}
	return obs, notes, nil
}

func (c SignupBurst) observe(ip, date string, v signupValue, minCount float64, shared *allowlist.SharedSourceEntry) Observation {
	data := map[string]any{"ip": ip, "date": date, "max_count": v.max, "count": v.count, "window": c.Config.Window, "min_count": minCount}
	start := ""
	if v.at > 0 {
		start = time.Unix(int64(v.at), 0).UTC().Format(time.RFC3339)
		data["window_start"] = start
	}
	if len(v.ids) > 0 {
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
		data["created_ids"] = ids
		// 決定 (ADR 0098 の 3 段目の後半): ID ごとに、同じ日の登録の後の最初の利用の送り元を添える (利用が無ければ書かない。日をまたいで追わない)
		var uses []map[string]any
		for _, id := range ids {
			if u, ok := v.uses[id]; ok {
				uses = append(uses, map[string]any{"id": id, "first_ip": u.ip, "at": rfc3339(u.at), "same_ip": u.ip == ip})
			}
		}
		if len(uses) > 0 {
			data["first_use"] = uses
		}
	}
	if len(v.related) > 0 {
		data["related"] = []string{userInactiveAccessName}
		data["related_users"] = v.related
	}
	if len(v.via) > 0 {
		data["via"] = v.via
	}
	summary := fmt.Sprintf("同じ送り元からの登録の集中: %s から %s の間に %.0f 件の登録の成功 (%s から。その日 %.0f 件、下限 %.0f)", ip, c.Config.Window, v.max, start, v.count, minCount)
	if shared != nil {
		addShared(data, shared)
		summary += "。人の多い送信元 (shared_sources) の下限を超えた"
	}
	summary = addCloud(c.Ranges, data, ip, summary)
	return Observation{Check: c.Name(), Key: ip + "|" + date, Severity: High, Summary: summary,
		Fingerprint: fingerprint(High, nil, shared != nil), Data: data, grow: replaceSameDay("date"), keep: []string{"created_ids", "related_users"}}
}

// markedUsers は日 → 同じ日に user_inactive_access の印 S (states の状態の要求) か R を持つ利用者 (related)。user_inactive_access を読まない設定なら空。
func (c SignupBurst) markedUsers(ctx context.Context, q store.Query, dates []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	if len(c.Inactive.Sources) == 0 {
		return out, nil
	}
	for _, name := range []string{cwlogs.MetricInactiveRequests, cwlogs.MetricSignalUsers} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			user, rest, ok := strings.Cut(m.Key, "|")
			if !ok || !c.Inactive.Covers(m.Source) {
				continue
			}
			if name == cwlogs.MetricInactiveRequests && (c.Inactive.StateClass(rest) != config.StateWatched || m.Value <= 0) ||
				name == cwlogs.MetricSignalUsers && !strings.HasPrefix(rest, "R") {
				continue
			}
			if out[m.Date] == nil {
				out[m.Date] = map[string]bool{}
			}
			out[m.Date][user] = true
		}
	}
	return out, nil
}

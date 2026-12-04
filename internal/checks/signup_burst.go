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
}

func (c SignupBurst) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	dates := windowDates(w)
	if len(dates) == 0 {
		return nil, nil
	}
	vals := map[string]map[string]*signupValue{} // 日 → 送り元 → 値
	for _, name := range []string{cwlogs.MetricSignupWindowMax, cwlogs.MetricSignupWindowAt, cwlogs.MetricSignupCount} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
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
	for _, name := range []string{cwlogs.MetricSignupWindowIDs, cwlogs.MetricSignupWindowVia} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			ip, val, ok := strings.Cut(m.Key, "|")
			v := vals[m.Date][ip]
			if !ok || v == nil || !c.Config.CountsLines(m.Source) {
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
	var obs []Observation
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
			obs = append(obs, c.observe(ip, date, *v, minCount, shared))
		}
	}
	return obs, nil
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
		Fingerprint: fingerprint(High, nil, shared != nil), Data: data}
}
